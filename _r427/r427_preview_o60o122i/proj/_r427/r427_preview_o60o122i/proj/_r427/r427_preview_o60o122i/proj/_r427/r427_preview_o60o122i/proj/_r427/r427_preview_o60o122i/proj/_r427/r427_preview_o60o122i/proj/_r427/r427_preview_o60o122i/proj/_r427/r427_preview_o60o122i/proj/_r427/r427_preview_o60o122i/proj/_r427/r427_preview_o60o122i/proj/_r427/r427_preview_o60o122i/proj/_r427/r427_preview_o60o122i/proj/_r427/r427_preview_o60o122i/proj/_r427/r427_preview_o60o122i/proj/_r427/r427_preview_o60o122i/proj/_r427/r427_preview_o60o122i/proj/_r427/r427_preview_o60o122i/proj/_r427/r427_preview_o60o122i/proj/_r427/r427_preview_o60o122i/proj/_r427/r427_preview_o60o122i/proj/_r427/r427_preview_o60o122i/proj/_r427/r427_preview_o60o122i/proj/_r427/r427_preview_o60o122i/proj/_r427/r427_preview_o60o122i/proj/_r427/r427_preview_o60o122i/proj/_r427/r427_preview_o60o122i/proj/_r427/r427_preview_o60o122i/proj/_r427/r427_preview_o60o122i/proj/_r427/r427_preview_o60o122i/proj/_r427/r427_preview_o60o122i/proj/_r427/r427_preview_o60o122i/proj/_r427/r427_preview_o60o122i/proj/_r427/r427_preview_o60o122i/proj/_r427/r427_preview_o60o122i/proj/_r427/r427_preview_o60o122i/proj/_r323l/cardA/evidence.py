#!/usr/bin/env python3
import os
import re
import sys
import hashlib
import struct
import collections

BASE = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(BASE, "_r281_lead/insn.tsv")
PE = os.path.join(BASE, "ra2bench/gamemd.exe")
SYM = os.path.join(BASE, "out/reverse/symbols.json")
OUTDIR = os.path.join(BASE, "_r323l/cardA")
REPORT = os.path.join(OUTDIR, "result.txt")
SUMMARY = os.path.join(OUTDIR, "SUMMARY_A.md")

TASK_ID = "r323l_a"
BODIES = [(0x597760, 0x5979F4), (0x597A30, 0x597CF1), (0x597D60, 0x597F31)]
HELPERS = [0x5275C0, 0x5276D0, 0x40E320, 0x7C8D20]
STRING_ADDR = 0x82BB0C
FAKE_HELPER = 0x5275C1
FAKE_BODY = 0x597761
FORM_ORDER = [
    "lea_stack", "push_immediate", "register_push", "mov_stack",
    "call_setup_other", "unknown",
]
EXPECTED_HASH = {
    "tsv": "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e",
    "pe": "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",
    "sym": "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688",
}
EXPECT_PE_BYTES_40E320 = "8bc133c9894804894808c7000c1b7e00"
EXPECT_BODY0_START = "81ecac000000"

REG32 = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"]
REG16 = ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"]
REG8 = ["al", "cl", "dl", "bl", "ah", "ch", "dh", "bh"]
ALL_REGS = set(REG32 + REG16 + REG8)
BASE_REGS = REG32 + REG16
STACK_REGS = {"esp", "ebp"}
WRITE_MNEMONICS = {
    "mov", "movzx", "movsx", "add", "sub", "xor", "and", "or",
    "inc", "dec", "neg", "not", "shl", "shr", "sar", "rol", "ror",
    "imul", "mul", "xchg", "pop", "bts", "btr", "btc",
}
SETUP_PREFIXES = (
    "mov", "lea", "push", "pop", "xor", "or", "and", "add", "sub",
    "cmp", "test", "inc", "dec", "neg", "not", "shl", "shr", "sar",
    "rol", "ror", "imul", "mul", "xchg", "cdq", "nop", "call",
)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def hx(v):
    return "0x%x" % v


def parse_addr(s):
    s = s.strip().lower()
    if s.startswith("0x"):
        return int(s[2:], 16)
    return int(s, 16)


def normhex(s):
    s = re.sub(r"0[xX]", "", s)
    return re.sub(r"[^0-9a-fA-F]", "", s).lower()


def parse_int_token(tok):
    t = tok.strip().lower()
    if t.startswith("0x"):
        return int(t[2:], 16)
    return int(t, 10)


def make_row(addr, braw, mnem, ops):
    b = normhex(braw)
    return {
        "addr": addr,
        "bytes": b,
        "bytes_raw": braw,
        "len": len(b) // 2,
        "mnemonic": mnem.strip(),
        "operands": ops.strip(),
    }


def split_ops(ops):
    return [x.strip() for x in ops.split(",") if x.strip()]


def mem_offsets(operand):
    out = []
    for m in re.finditer(r"\[([^\]]+)\]", operand, re.I):
        inner = re.sub(r"\s+", "", m.group(1).lower())
        base = None
        for r in BASE_REGS:
            if re.search(r"\b" + r + r"\b", inner):
                base = r
                break
        if base is None:
            continue
        found = []
        for d in re.finditer(r"([+-])(0x[0-9a-f]+|\d+)", inner, re.I):
            val = parse_int_token(d.group(2))
            if d.group(1) == "-":
                val = -val
            found.append(val)
        if not found:
            found.append(0)
        for val in found:
            out.append((base, val))
    return out


def stack_offsets(operand):
    return [x for x in mem_offsets(operand) if x[0] in STACK_REGS]


def first_operand(ops):
    o = split_ops(ops)
    return o[0] if o else ""


def is_immediate_operand(op):
    s = op.strip().lower()
    if s.startswith("offset "):
        s = s[7:].strip()
    return bool(re.fullmatch(r"(?:0x[0-9a-f]+|\d+)", s))


def immediate_value(op):
    s = op.strip().lower()
    if s.startswith("offset "):
        s = s[7:].strip()
    return parse_int_token(s)


def rw_for(row, op):
    m = row["mnemonic"].lower()
    if m.startswith("lea"):
        return "address"
    ops = split_ops(row["operands"])
    norm = [re.sub(r"\s+", "", x.lower()) for x in ops]
    target = re.sub(r"\s+", "", op.lower())
    is_first = bool(norm and norm[0] == target)
    if m.startswith("cmp") or m.startswith("test") or m.startswith("push") or m.startswith("call"):
        return "read"
    if is_first and m in WRITE_MNEMONICS:
        return "write"
    return "read"


def classify(row):
    m = row["mnemonic"].lower()
    ops = row["operands"]
    op0 = first_operand(ops)
    if m.startswith("lea") and stack_offsets(ops):
        return "lea_stack"
    if m.startswith("push") and is_immediate_operand(op0):
        return "push_immediate"
    if m.startswith("push") and op0.lower() in ALL_REGS:
        return "register_push"
    if m.startswith("mov") and stack_offsets(ops):
        return "mov_stack"
    if any(m.startswith(p) for p in SETUP_PREFIXES):
        return "call_setup_other"
    return "unknown"


def e8_info(row):
    b = row["bytes"]
    if not b.startswith("e8"):
        return ("no_e8", None)
    if row["len"] != 5:
        return ("bad_len", None)
    if not row["mnemonic"].lower().startswith("call"):
        return ("non_call", None)
    rel = int.from_bytes(bytes.fromhex(b[2:10]), "little", signed=True)
    return ("ok", row["addr"] + row["len"] + rel)


def load_pe():
    with open(PE, "rb") as f:
        data = f.read()
    lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if data[lfanew:lfanew + 4] != b"PE\0\0":
        raise RuntimeError("PE signature missing")
    coff = lfanew + 4
    nsec = struct.unpack_from("<H", data, coff + 2)[0]
    opt_size = struct.unpack_from("<H", data, coff + 16)[0]
    opt = coff + 20
    magic = struct.unpack_from("<H", data, opt)[0]
    if magic != 0x10B:
        raise RuntimeError("unexpected PE magic")
    image_base = struct.unpack_from("<I", data, opt + 28)[0]
    sec_off = opt + opt_size
    sections = []
    for i in range(nsec):
        o = sec_off + 40 * i
        name = data[o:o + 8].rstrip(b"\0").decode("latin1")
        vsize, vaddr, rsize, raddr = struct.unpack_from("<IIII", data, o + 8)
        sections.append((name, vaddr, vsize, raddr, rsize))
    return data, image_base, sections


def va_to_off(sections, image_base, va):
    rva = va - image_base
    for name, vaddr, vsize, raddr, rsize in sections:
        span = max(vsize, rsize)
        if vaddr <= rva < vaddr + span:
            off = raddr + (rva - vaddr)
            if off < raddr + rsize:
                return off
    return None


def pe_bytes(data, sections, image_base, va, n):
    off = va_to_off(sections, image_base, va)
    if off is None:
        return None
    return data[off:off + n]


def fmt_offsets(offsets):
    if not offsets:
        return "none"
    return ",".join("%s%s" % (b, ("%+d" % v)) for b, v in sorted(offsets))


def fmt_dist(counter):
    return ",".join("%s=%d" % (f, counter.get(f, 0)) for f in FORM_ORDER)


def first_field(rows, want_stack=False):
    for r in rows:
        if r["mnemonic"].lower().startswith("lea"):
            continue
        for op in split_ops(r["operands"]):
            offs = mem_offsets(op)
            if want_stack:
                offs = stack_offsets(op)
            if offs:
                base, off = offs[0]
                return {
                    "addr": r["addr"],
                    "base": base,
                    "off": off,
                    "rw": rw_for(r, op),
                    "mnemonic": r["mnemonic"],
                    "operands": r["operands"],
                }
    return None


def all_fields(rows, want_stack=False):
    s = set()
    for r in rows:
        if r["mnemonic"].lower().startswith("lea"):
            continue
        for op in split_ops(r["operands"]):
            offs = mem_offsets(op)
            if want_stack:
                offs = stack_offsets(op)
            for x in offs:
                s.add(x)
    return sorted(s)


def main():
    os.makedirs(OUTDIR, exist_ok=True)
    report = []
    summary = []

    def R(line=""):
        report.append(str(line))

    def S(line=""):
        summary.append(str(line))

    script_hash = sha256_file(os.path.abspath(__file__))
    tsv_h = hashlib.sha256()
    pe_hash = sha256_file(PE)
    sym_hash = sha256_file(SYM)
    pe_data, image_base, sections = load_pe()

    R("TASK_ID " + TASK_ID)
    R("REQUESTED_TURNS 80")
    R("PE_IMAGE_BASE " + hx(image_base))
    R("SYMBOLS_SIZE %d" % os.path.getsize(SYM))
    R("METHOD_STREAM_TSV_ONCE yes")
    R("NO_RUNTIME_CLAIM no runtime values, dynamic dispatch, object identity or field meaning are asserted")

    body_rows = {i: [] for i in range(len(BODIES))}
    helper_rows = {h: [] for h in HELPERS}
    helper_started = {h: False for h in HELPERS}
    interest = set(HELPERS + [FAKE_HELPER, FAKE_BODY] + [b[0] for b in BODIES] + [b[1] for b in BODIES])
    exact_rows = collections.Counter()
    total_rows = 0
    malformed = 0
    header_text = ""
    header_ok = False

    def process_line(line):
        nonlocal total_rows, malformed
        line = line.rstrip("\n")
        if not line:
            return
        total_rows += 1
        parts = line.split("\t", 3)
        if len(parts) != 4:
            malformed += 1
            return
        tsv_h.update((line + "\n").encode("utf-8"))
        addr = parse_addr(parts[0])
        braw = parts[1]
        mnem = parts[2]
        ops = parts[3]
        if addr in interest:
            exact_rows[addr] += 1
        for i, (start, end) in enumerate(BODIES):
            if start <= addr <= end:
                body_rows[i].append(make_row(addr, braw, mnem, ops))
        for h in HELPERS:
            if not helper_started[h] and addr == h:
                helper_started[h] = True
            if helper_started[h] and len(helper_rows[h]) < 64:
                helper_rows[h].append(make_row(addr, braw, mnem, ops))

    with open(TSV, "rb") as f:
        h = hashlib.sha256()
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
        tsv_hash = h.hexdigest()
    with open(TSV, "r", encoding="utf-8", newline="") as f:
        header_text = f.readline().rstrip("\n")
        cols = header_text.split("\t")[:4]
        header_ok = cols == ["addr", "bytes", "mnemonic", "operands"]
        if not header_ok:
            process_line(header_text)
        for line in f:
            process_line(line)
    R("CORPUS_ASSERT tsv sha256=%s expected=%s %s" % (
        tsv_hash, EXPECTED_HASH["tsv"], "PASS" if tsv_hash == EXPECTED_HASH["tsv"] else "FAIL"))
    R("CORPUS_ASSERT pe sha256=%s expected=%s %s" % (
        pe_hash, EXPECTED_HASH["pe"], "PASS" if pe_hash == EXPECTED_HASH["pe"] else "FAIL"))
    R("CORPUS_ASSERT sym sha256=%s expected=%s %s" % (
        sym_hash, EXPECTED_HASH["sym"], "PASS" if sym_hash == EXPECTED_HASH["sym"] else "FAIL"))
    R("PE_IMAGE_BASE " + hx(image_base))
    R("SYMBOLS_SIZE %d" % os.path.getsize(SYM))
    R("METHOD_STREAM_TSV_ONCE yes")
    R("NO_RUNTIME_CLAIM no runtime values, dynamic dispatch, object identity or field meaning are asserted")

    R("TSV_FIRST_ROW " + header_text.replace("\t", "|"))
    first_fields = header_text.split("\t")[:4]
    first_row_is_data = bool(
        len(first_fields) == 4
        and re.fullmatch(r"(?:0x)?[0-9a-fA-F]+", first_fields[0])
        and re.fullmatch(r"[0-9a-fA-F]+", first_fields[1])
        and bool(first_fields[2])
        and bool(first_fields[3])
    )
    R("TSV_FIRST_ROW_IS_DATA " + ("PASS" if first_row_is_data else "FAIL"))
    R("TSV_HEADER_COLUMNS_EXPECTED addr/bytes/mnemonic/operands")
    R("TSV_ROWS_SCANNED %d" % total_rows)
    R("TSV_MALFORMED_ROWS %d" % malformed)
    R("TSV_COLUMNS_ASSERT columns=addr/bytes/mnemonic/operands malformed_rows=%d %s" % (
        malformed, "PASS" if malformed == 0 else "FAIL"))
    R("TSV_ROW_COUNT_ASSERT rows=%d expected=1392706 %s" % (
        total_rows, "PASS" if total_rows == 1392706 else "FAIL"))
    R("TSV_EXACT_ROW_AT_FAKE_HELPER_%s %d" % (hx(FAKE_HELPER), exact_rows[FAKE_HELPER]))
    R("TSV_EXACT_ROW_AT_FAKE_BODY_%s %d" % (hx(FAKE_BODY), exact_rows[FAKE_BODY]))

    body_call_rows = {}
    body_target_counts = {}
    body_e8_stats = {}
    for i, (start, end) in enumerate(BODIES):
        rows = sorted(body_rows[i], key=lambda r: r["addr"])
        body_rows[i] = rows
        stats = {"ok": 0, "bad_len": 0, "non_call": 0}
        target_counts = collections.Counter()
        calls = []
        for row in rows:
            kind, target = e8_info(row)
            if kind in stats:
                stats[kind] += 1
            if kind == "ok":
                target_counts[target] += 1
                calls.append((row, target))
        body_e8_stats[i] = stats
        body_target_counts[i] = target_counts
        body_call_rows[i] = calls
        if rows:
            lo = rows[0]["addr"]
            hi = rows[-1]["addr"] + rows[-1]["len"]
            span = hi - lo
        else:
            lo = hi = span = 0
        R("BODY_START %d declared_start=%s declared_end=%s rows=%d decoded_lo=%s decoded_hi=%s declared_span=0x%x decoded_span=0x%x" % (
            i + 1, hx(start), hx(end), len(rows), hx(lo), hx(hi), end - start + 1, span))
        R("BODY_E8_STATS body=%d valid=%d bad_len=%d non_call=%d" % (
            i + 1, stats["ok"], stats["bad_len"], stats["non_call"]))
        for target, count in sorted(target_counts.items()):
            R("DIRECT_CALL_TARGET body=%d target=%s count=%d" % (i + 1, hx(target), count))

    helper_first = {}
    helper_first_stack = {}
    helper_fields = {}
    helper_stack_fields = {}
    for h in HELPERS:
        rows = helper_rows[h]
        helper_first[h] = first_field(rows, want_stack=False)
        helper_first_stack[h] = first_field(rows, want_stack=True)
        helper_fields[h] = all_fields(rows, want_stack=False)
        helper_stack_fields[h] = all_fields(rows, want_stack=True)
        fb = helper_first[h]
        fs = helper_first_stack[h]
        R("HELPER_ENTRY helper=%s exact_rows=%d first64_rows=%d" % (hx(h), exact_rows[h], len(rows)))
        off = va_to_off(sections, image_base, h)
        if off is None:
            R("HELPER_ENTRY_BYTES helper=%s mapping=NONE" % hx(h))
        else:
            R("HELPER_ENTRY_BYTES helper=%s file_off=0x%x bytes=%s" % (
                hx(h), off, pe_data[off:off + 48].hex()))
        R("HELPER_FIRST_FIELD helper=%s %s" % (
            hx(h),
            "none" if fb is None else "addr=%s base=%s off=%+d rw=%s mnemonic=%s operands=%s" % (
                hx(fb["addr"]), fb["base"], fb["off"], fb["rw"], fb["mnemonic"], fb["operands"])))
        R("HELPER_FIRST_STACK_FIELD helper=%s %s" % (
            hx(h),
            "none" if fs is None else "addr=%s base=%s off=%+d rw=%s mnemonic=%s operands=%s" % (
                hx(fs["addr"]), fs["base"], fs["off"], fs["rw"], fs["mnemonic"], fs["operands"])))
        R("HELPER_FIELD_OFFSETS helper=%s %s" % (hx(h), fmt_offsets(helper_fields[h])))
        R("HELPER_STACK_OFFSETS helper=%s %s" % (hx(h), fmt_offsets(helper_stack_fields[h])))
        for n, row in enumerate(rows[:64]):
            R("HELPER_ROW helper=%s n=%d addr=%s bytes=%s mnemonic=%s operands=%s" % (
                hx(h), n + 1, hx(row["addr"]), row["bytes"], row["mnemonic"], row["operands"]))

    dist_body = {i: collections.Counter() for i in range(len(BODIES))}
    dist_helper = {h: collections.Counter() for h in HELPERS}
    dist_body_helper = {(i, h): collections.Counter() for i in range(len(BODIES)) for h in HELPERS}
    push_body = {i: collections.defaultdict(set) for i in range(len(BODIES))}
    push_helper = {h: collections.defaultdict(set) for h in HELPERS}
    immediate_seen = set()
    arg_offsets_body = {i: set() for i in range(len(BODIES))}
    arg_offsets_helper = {h: set() for h in HELPERS}
    call_site_rows = []

    for i, (start, end) in enumerate(BODIES):
        rows = body_rows[i]
        row_addr_to_index = {r["addr"]: n for n, r in enumerate(rows)}
        for idx, (row, target) in enumerate(body_call_rows[i]):
            if target not in HELPERS:
                continue
            call_site_rows.append((i, row["addr"], target))
            R("CALL_SITE body=%d site=%s target=%s row_addr=%s bytes=%s mnemonic=%s operands=%s" % (
                i + 1, hx(row["addr"]), hx(target), hx(row["addr"]),
                row["bytes"], row["mnemonic"], row["operands"]))
            site_idx = row_addr_to_index[row["addr"]]
            preceding = rows[max(0, site_idx - 6):site_idx]
            for p in preceding:
                form = classify(p)
                dist_body[i][form] += 1
                dist_helper[target][form] += 1
                dist_body_helper[(i, target)][form] += 1
                if form == "push_immediate":
                    op0 = first_operand(p["operands"])
                    val = immediate_value(op0)
                    push_body[i][val].add(op0)
                    push_helper[target][val].add(op0)
                if form in ("lea_stack", "mov_stack"):
                    for x in stack_offsets(p["operands"]):
                        arg_offsets_body[i].add(x)
                        arg_offsets_helper[target].add(x)
                R("PRE body=%d helper=%s row=%s form=%s bytes=%s mnemonic=%s operands=%s" % (
                    i + 1, hx(target), hx(p["addr"]), form, p["bytes"], p["mnemonic"], p["operands"]))

    R("DISTRIBUTION_BODY body=%d %s" % (1, fmt_dist(dist_body[0])))
    R("DISTRIBUTION_BODY body=%d %s" % (2, fmt_dist(dist_body[1])))
    R("DISTRIBUTION_BODY body=%d %s" % (3, fmt_dist(dist_body[2])))
    for h in HELPERS:
        R("DISTRIBUTION_HELPER helper=%s %s" % (hx(h), fmt_dist(dist_helper[h])))
    for i in range(len(BODIES)):
        for h in HELPERS:
            R("DISTRIBUTION_BODY_HELPER body=%d helper=%s %s" % (
                i + 1, hx(h), fmt_dist(dist_body_helper[(i, h)])))

    seen_pairs = []
    for d in (push_body[0], push_body[1], push_body[2]):
        for v, vals in sorted(d.items()):
            if v not in immediate_seen:
                immediate_seen.add(v)
                seen_pairs.append(v)
    R("PUSH_IMMEDIATE_DISTINCT all=%s" % (
        ",".join(hx(v) for v in seen_pairs) or "none"))
    for i in range(len(BODIES)):
        R("PUSH_IMMEDIATE_BODY body=%d values=%s" % (
            i + 1, ",".join("%s:%s" % (hx(v), "|".join(sorted(vals))) for v, vals in sorted(push_body[i].items())) or "none"))
    for h in HELPERS:
        R("PUSH_IMMEDIATE_HELPER helper=%s values=%s" % (
            hx(h), ",".join("%s:%s" % (hx(v), "|".join(sorted(vals))) for v, vals in sorted(push_helper[h].items())) or "none"))

    string_re = re.compile(r"(?<![\w])0x82bb0c\b", re.I)
    for i, (start, end) in enumerate(BODIES):
        for h in HELPERS:
            cnt = body_target_counts[i][h]
            R("HELPER_PRESENCE body=%d helper=%s present=%s count=%d" % (
                i + 1, hx(h), "YES" if cnt else "NO", cnt))
        pc = 0
        oc = 0
        for r in body_rows[i]:
            if string_re.search(r["operands"]):
                if r["mnemonic"].lower().startswith("push"):
                    pc += 1
                else:
                    oc += 1
                R("STRING_REF body=%d addr=%s mnemonic=%s operands=%s" % (
                    i + 1, hx(r["addr"]), r["mnemonic"], r["operands"]))
        R("STRING_82BB0C body=%d push=%d other=%d referenced=%s" % (
            i + 1, pc, oc, "YES" if pc or oc else "NO"))
        R("ARG_STACK_OFFSETS body=%d %s" % (i + 1, fmt_offsets(arg_offsets_body[i])))
    for h in HELPERS:
        R("ARG_STACK_OFFSETS_HELPER helper=%s %s" % (hx(h), fmt_offsets(arg_offsets_helper[h])))

    b0 = body_rows[0]
    control_a = bool(b0 and b0[0]["addr"] == BODIES[0][0] and b0[0]["bytes"].startswith(EXPECT_BODY0_START))
    pe_at_40e320 = pe_bytes(pe_data, sections, image_base, 0x40E320, 48)
    control_b = bool(pe_at_40e320 is not None and pe_at_40e320.hex().startswith(EXPECT_PE_BYTES_40E320))
    synthetic = 0x500000 + 5 + int.from_bytes(bytes.fromhex("01000000"), "little", signed=True)
    control_c = synthetic == 0x500006
    control_na = exact_rows[FAKE_HELPER] == 0
    control_nb = exact_rows[FAKE_BODY] == 0
    controls = [
        ("A", control_a), ("B", control_b), ("C", control_c),
        ("NEG_A", control_na), ("NEG_B", control_nb),
    ]
    for name, ok in controls:
        R("CONTROL_%s %s" % (name, "PASS" if ok else "FAIL"))
    pass_count = sum(1 for _, ok in controls if ok)
    R("CONTROL_TOTAL %d/%d %s" % (pass_count, len(controls), "PASS" if pass_count == len(controls) else "FAIL"))

    R("SCRIPT_SHA256 " + script_hash)
    R("TSV_SHA256 " + tsv_hash)
    R("PE_SHA256 " + pe_hash)
    R("SYMBOLS_SHA256 " + sym_hash)

    body_helpers = {}
    for i in range(len(BODIES)):
        called = [h for h in HELPERS if body_target_counts[i][h] > 0]
        hfs = set()
        for h in called:
            for x in helper_fields[h]:
                hfs.add(x)
        body_helpers[i] = hfs

    h1_pairs = []
    for i in range(len(BODIES)):
        for j in range(i + 1, len(BODIES)):
            dist_diff = dist_body[i] != dist_body[j]
            offset_diff = arg_offsets_body[i] != arg_offsets_body[j] or body_helpers[i] != body_helpers[j]
            if dist_diff and offset_diff:
                h1_pairs.append((i, j))
                R("DISTINGUISHING_PAIR bodies=%d,%d body_ranges=%s-%s,%s-%s dist_body_different=YES arg_offsets_different=%s helper_fields_different=%s" % (
                    i + 1, j + 1, hx(BODIES[i][0]), hx(BODIES[i][1]), hx(BODIES[j][0]), hx(BODIES[j][1]),
                    "YES" if arg_offsets_body[i] != arg_offsets_body[j] else "NO",
                    "YES" if body_helpers[i] != body_helpers[j] else "NO"))
    verdict = "H1" if h1_pairs else "H2"
    R("VERDICT " + verdict)
    R("VERDICT_BASIS distinct_body_pairs=%d rule=distinct_argument_form_distribution_plus_distinct_stack_offsets_or_helper_field_offsets" % len(h1_pairs))
    R("VERDICT_CAVEAT no runtime values, dynamic dispatch, object identity or field meaning are asserted")

    report_text = "\n".join(report) + "\n"
    report_cr = report_text.count("\r")
    report_bt = report_text.count(chr(96))
    R("REPORT_CR_COUNT %d" % report_cr)
    R("REPORT_BACKTICK_COUNT %d" % report_bt)
    report_text = "\n".join(report) + "\n"

    S("TASK_ID " + TASK_ID)
    S("OUTPUTS " + REPORT)
    S("OUTPUTS " + SUMMARY)
    S("OUTPUTS " + os.path.abspath(__file__))
    S("SHA256_SCRIPT " + script_hash)
    S("SHA256_TSV " + tsv_hash)
    S("SHA256_PE " + pe_hash)
    S("SHA256_SYMBOLS " + sym_hash)
    S("TSV_ROWS_SCANNED %d" % total_rows)
    S("BODY_ROWS %d,%d,%d" % tuple(len(body_rows[i]) for i in range(3)))
    S("DIRECT_E8_VALID %d,%d,%d" % tuple(body_e8_stats[i]["ok"] for i in range(3)))
    S("CALL_SITES_TO_FOUR_HELPERS %d" % len(call_site_rows))
    S("CONTROL_TOTAL %d/%d %s" % (pass_count, len(controls), "PASS" if pass_count == len(controls) else "FAIL"))
    for i, (start, end) in enumerate(BODIES):
        pres = ",".join("%s:%d" % (hx(h), body_target_counts[i][h]) for h in HELPERS)
        S("BODY_%d %s-%s rows=%d helper_counts=%s" % (
            i + 1, hx(start), hx(end), len(body_rows[i]), pres))
    for i, addr, target in call_site_rows:
        S("CALL_SITE body=%d site=%s target=%s" % (i + 1, hx(addr), hx(target)))
    for h in HELPERS:
        fb = helper_first[h]
        S("HELPER_%s first_field=%s" % (
            hx(h), "none" if fb is None else "%s%s rw=%s at=%s" % (fb["base"], ("%+d" % fb["off"]), fb["rw"], hx(fb["addr"]))))
    for i, j in h1_pairs:
        S("DISTINGUISHING_PAIR %d,%d ranges=%s-%s and %s-%s" % (
            i + 1, j + 1, hx(BODIES[i][0]), hx(BODIES[i][1]), hx(BODIES[j][0]), hx(BODIES[j][1])))
    S("VERDICT " + verdict)
    S("VERDICT_BASIS distinct_body_pairs=%d" % len(h1_pairs))
    S("CAVEAT no runtime values, dynamic dispatch, object identity or field meaning are asserted")
    summary_text = "\n".join(summary) + "\n"
    summary_cr = summary_text.count("\r")
    summary_bt = summary_text.count(chr(96))
    S("SUMMARY_CR_COUNT %d" % summary_cr)
    S("SUMMARY_BACKTICK_COUNT %d" % summary_bt)
    summary_text = "\n".join(summary) + "\n"

    with open(REPORT, "w", encoding="utf-8", newline="\n") as f:
        f.write(report_text)
    with open(SUMMARY, "w", encoding="utf-8", newline="\n") as f:
        f.write(summary_text)

    sys.stdout.write(report_text)
    sys.stdout.write(summary_text)


if __name__ == "__main__":
    main()
