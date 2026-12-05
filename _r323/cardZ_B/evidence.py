#!/usr/bin/env python3
"""Card Z_B evidence: stream insn.tsv once, emit all results in one pass."""
import hashlib
import os
import re
import struct

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead", "insn.tsv")
PE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
ODIR = os.path.join(ROOT, "_r323", "cardZ_B")
RESULT = os.path.join(ODIR, "result.txt")
SUMMARY = os.path.join(ODIR, "SUMMARY_Z_B.md")

EXPECTED_TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECTED_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECTED_ROWS = 1392706
IMAGE_BASE = 0x400000

BODIES = [
    ("ctor_477db0", 0x477DA8, 0x477E0A),
    ("ctor_477be0", 0x477BD9, 0x477C0E),
    ("parent_665647", 0x665647, 0x667A26),
]
DISPS = [0x10, 0x14, 0x13E8, 0x13EC]
FAKE_DISPS = [0x11, 0x15, 0x13E9, 0x13ED]
POS_ROWS = [
    (0x477DF9, "c746140a000000"),
    (0x477E00, "c7461000000000"),
    (0x66714A, "899ee8130000"),
    (0x667157, "89aeec130000"),
]
FAKE_ADDRS = [0x477DFA, 0x477E01, 0x66714B, 0x667158]
ANCHORS = [0x477DF9, 0x477E00, 0x66714A, 0x667157]

REGS = {"esi", "edi", "eax", "ebx", "ecx", "edx", "ebp", "esp"}
WRITE_MNEMONICS = {
    "mov", "movb", "movw", "movzx", "movsx", "stos", "stosb", "stosw",
    "add", "sub", "and", "or", "xor", "inc", "dec", "shl", "shr", "sar",
    "adc", "sbb", "neg", "not", "imul", "mul", "bts", "btr", "btc",
    "xchg",
}
READ_MNEMONICS = {"cmp", "test", "bt", "push", "lea"}


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def parse_operand(op):
    """Return (base_lower, disp_or_None, index_or_None) for bracketed memory operand."""
    op = op.strip()
    if "[" not in op or "]" not in op:
        return (None, None, None)
    inner = op[op.index("[") + 1:op.rindex("]")]
    parts = [p.strip() for p in inner.split("+") if p.strip()]
    base = None
    disp = 0
    saw_disp = False
    index = None
    for p in parts:
        q = p.lower()
        if q in REGS:
            if base is None:
                base = q
            else:
                index = q
        elif q.startswith("0x"):
            try:
                disp += int(q, 16)
                saw_disp = True
            except ValueError:
                return (None, None, None)
        elif re.fullmatch(r"[0-9]+", q):
            disp += int(q, 10)
            saw_disp = True
        elif q.startswith("-0x"):
            try:
                disp -= int(q[1:], 16)
                saw_disp = True
            except ValueError:
                return (None, None, None)
        elif q.startswith("-") and re.fullmatch(r"[0-9]+", q[1:]):
            disp -= int(q[1:], 10)
            saw_disp = True
        elif re.fullmatch(r"[a-z][a-z0-9_]*\*[1248]", q):
            index = q
        else:
            return (None, None, None)
    if base is None:
        return (None, None, None)
    return (base, disp if saw_disp or disp != 0 else 0, index)


def classify(mnemonic, operands, mem_idx):
    """Classify one memory operand as read or write by position and mnemonic."""
    m = mnemonic.strip().lower()
    for pfx in ("rep ", "repe ", "repne ", "lock "):
        if m.startswith(pfx):
            m = m[len(pfx):]
    ops = [o.strip() for o in operands.split(",")] if operands.strip() else []
    n = len(ops)
    if m in READ_MNEMONICS:
        return "read"
    if m == "pop":
        return "write" if mem_idx == 0 else "read"
    if m.startswith("set"):
        return "write" if mem_idx == 0 and n >= 2 else "read"
    if m.startswith("cmov"):
        return "read"
    if m in WRITE_MNEMONICS or m.startswith("mov"):
        if n == 2:
            return "write" if mem_idx == 0 else "read"
        if n == 1:
            return "write"
    return "write" if mem_idx == 0 and n >= 2 else "read"


def contains_imm_7e(operands):
    """True if any immediate operand is in 0x7e0000..0x7effff."""
    if "," not in operands:
        return False
    for tok in operands.split(",")[1:]:
        t = tok.strip().lower().rstrip("h")
        v = None
        if t.startswith("0x"):
            try:
                v = int(t, 16)
            except ValueError:
                continue
        elif re.fullmatch(r"[0-9a-f]{6}", t):
            v = int(t, 16)
        elif re.fullmatch(r"[0-9]+", t):
            v = int(t, 10)
        if v is not None and 0x7E0000 <= v <= 0x7EFFFF:
            return True
    return False


def fmt_row(r):
    return "addr=0x%x bytes=%s mnemonic=%s operands=%s" % (
        r["addr"], r["bytes"], r["mnemonic"], r["operands"])


def decide(matches):
    parent = "parent_665647"
    ctor = "ctor_477db0"
    direct = [r for r in matches[parent] if r["disp"] in (0x10, 0x14)]
    if direct:
        addrs = ",".join("0x%x" % r["addr"] for r in sorted(direct, key=lambda x: x["addr"]))
        return ("H2", "strict parent body contains exact base-esi 0x10/0x14 operands at " + addrs)
    ctor_w = [r for r in matches[ctor] if r["disp"] in (0x10, 0x14) and r["rw"] == "write"]
    par_w = [r for r in matches[parent] if r["disp"] in (0x13E8, 0x13EC) and r["rw"] == "write"]
    peer = (any(r["disp"] == 0x13E8 for r in par_w) and
            any(r["disp"] == 0x13EC for r in par_w) and
            any(r["imm7e"] for r in ctor_w) and
            any(r["imm7e"] for r in par_w))
    if peer:
        return ("H2", "peer-store pattern: ctor 0x10/0x14 and parent tail stores share 0x7exxxx immediate class")
    return ("H1", "no parent 0x10/0x14 operand and no peer-store pattern")


def main():
    os.makedirs(ODIR, exist_ok=True)
    out = []
    def emit(s=""):
        out.append(str(s))

    tsv_sha = sha256_file(TSV)
    pe_sha = sha256_file(PE)

    matches = {name: [] for name, _, _ in BODIES}
    exact_rows = {}
    seen = {name: {} for name, _, _ in BODIES}
    windows = sorted(((lo, hi, name) for name, lo, hi in BODIES))
    row_count = 0
    matched_window_rows = 0
    first_row = ""
    parse_fail = 0

    with open(TSV, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            stripped = line.rstrip("\n")
            if not stripped:
                continue
            if not first_row:
                first_row = stripped
            row_count += 1
            parts = stripped.split("\t")
            if len(parts) < 4:
                parse_fail += 1
                continue
            try:
                addr = int(parts[0].strip(), 16)
            except ValueError:
                parse_fail += 1
                continue
            hit = None
            for lo, hi, name in windows:
                if addr < lo:
                    break
                if addr <= hi:
                    hit = (lo, hi, name)
                    break
            if hit is None:
                continue
            lo, hi, name = hit
            matched_window_rows += 1
            row = {"addr": addr, "bytes": parts[1].strip(),
                   "mnemonic": parts[2].strip(), "operands": parts[3].strip()}
            norm_bytes = re.sub(r"\s+", "", row["bytes"]).lower()
            exact_rows[(addr, norm_bytes)] = row
            ops = [o.strip() for o in row["operands"].split(",")] if row["operands"] else []
            for idx, op in enumerate(ops):
                base, disp, index = parse_operand(op)
                if base != "esi" or index is not None or disp is None:
                    continue
                seen[name].setdefault(disp, []).append((idx, row))
                if disp in DISPS:
                    matches[name].append({
                        "addr": addr, "bytes": row["bytes"],
                        "mnemonic": row["mnemonic"], "operands": row["operands"],
                        "disp": disp, "rw": classify(row["mnemonic"], row["operands"], idx),
                        "opidx": idx, "imm7e": contains_imm_7e(row["operands"]),
                    })

    pos_ok = all((va, want) in exact_rows for va, want in POS_ROWS)
    neg_disp_ok = all(len(seen[name].get(d, [])) == 0 for name, _, _ in BODIES for d in FAKE_DISPS)
    neg_addr_ok = all(not any(a == va for (a, b) in exact_rows) for va in FAKE_ADDRS)
    verdict, verdict_reason = decide(matches)

    emit("CARD_Z_B_RESULT_BEGIN")
    emit("== CORPUS ==")
    emit("tsv_path=%s" % TSV)
    emit("tsv_sha256=%s" % tsv_sha)
    emit("tsv_sha256_expected=%s" % EXPECTED_TSV_SHA)
    emit("tsv_sha256_ok=%s" % (tsv_sha == EXPECTED_TSV_SHA))
    emit("tsv_row_count=%d" % row_count)
    emit("tsv_row_count_expected=%d" % EXPECTED_ROWS)
    emit("tsv_row_count_ok=%s" % (row_count == EXPECTED_ROWS))
    emit("tsv_first_row_is_data=%s" % first_row)
    emit("tsv_header=none (card corpus has no header line)")
    emit("pe_path=%s" % PE)
    emit("pe_sha256=%s" % pe_sha)
    emit("pe_sha256_expected=%s" % EXPECTED_PE_SHA)
    emit("pe_sha256_ok=%s" % (pe_sha == EXPECTED_PE_SHA))
    emit("stream_parse_failures=%d" % parse_fail)

    emit("")
    emit("== 1. STRICT BODIES ==")
    emit("rule=preceding-ret to first-ret; parent=given strict range")
    body_counts = {}
    for name, lo, hi in BODIES:
        c = sum(1 for (a, b) in exact_rows if lo <= a <= hi)
        body_counts[name] = c
        emit("%s start=0x%x end=0x%x rows=%d" % (name, lo, hi, c))
    emit("total_window_rows=%d" % matched_window_rows)
    emit("note=exact_rows is bounded: only rows from the three strict windows are retained")

    emit("")
    emit("== 2. MATCHING BASE-ESI MEMORY OPERANDS ==")
    for name, lo, hi in BODIES:
        emit("-- body=%s --" % name)
        rows = sorted(matches[name], key=lambda r: (r["addr"], r["opidx"]))
        if not rows:
            emit("NO_MATCHING_ROWS")
        for r in rows:
            emit("%s disp=0x%x class=%s opidx=%d imm7e=%s" % (
                fmt_row(r), r["disp"], r["rw"], r["opidx"], r["imm7e"]))

    emit("")
    emit("== 3. READ/WRITE COUNTS PER DISP AND IMM 0x7exxxx ==")
    for name, lo, hi in BODIES:
        for d in DISPS:
            rr = [r for r in matches[name] if r["disp"] == d and r["rw"] == "read"]
            ww = [r for r in matches[name] if r["disp"] == d and r["rw"] == "write"]
            imm = [r for r in matches[name] if r["disp"] == d and r["imm7e"]]
            emit("body=%s disp=0x%x reads=%d writes=%d imm_7e_writes=%d imm_7e_any=%d" % (
                name, d, len(rr), len(ww),
                sum(1 for r in imm if r["rw"] == "write"), len(imm)))
            for r in imm:
                emit("  imm7e_row=%s class=%s" % (fmt_row(r), r["rw"]))

    emit("")
    emit("== 4. PE ANCHORS (64-byte reads, image base 0x%x) ==" % IMAGE_BASE)
    with open(PE, "rb") as f:
        hdr = f.read(0x1000)
    e_lfanew = struct.unpack_from("<I", hdr, 0x3C)[0]
    with open(PE, "rb") as f:
        f.seek(e_lfanew)
        pe_hdr = f.read(0x200)
    nsects = struct.unpack_from("<H", pe_hdr, 6)[0]
    opt_size = struct.unpack_from("<H", pe_hdr, 20)[0]
    sect_off = e_lfanew + 24 + opt_size
    with open(PE, "rb") as f:
        f.seek(sect_off)
        sect = f.read(40 * nsects)
    sections = []
    for i in range(nsects):
        b = sect[i * 40:(i + 1) * 40]
        name = b[:8].rstrip(b"\x00").decode("ascii", "replace")
        vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", b, 8)
        sections.append((name, vaddr, vsize, rawptr, rawsize))

    def rva_to_off(rva):
        for name, vaddr, vsize, rawptr, rawsize in sections:
            if vaddr <= rva < vaddr + max(vsize, rawsize):
                return rawptr + (rva - vaddr), name
        return None, None

    for va in ANCHORS:
        rva = va - IMAGE_BASE
        off, sec = rva_to_off(rva)
        if off is None:
            emit("anchor=0x%x rva=0x%x section=UNMAPPED" % (va, rva))
            continue
        with open(PE, "rb") as f:
            f.seek(off)
            blob = f.read(64)
        d0 = struct.unpack_from("<I", blob, 0)[0]
        emit("anchor=0x%x rva=0x%x section=%s file_offset=0x%x dword0=0x%08x bytes=%s" % (
            va, rva, sec, off, d0, blob.hex()))

    emit("")
    emit("== 5. CONTROLS ==")
    emit("-- positive controls --")
    for va, want in POS_ROWS:
        r = exact_rows.get((va, want))
        if r is None:
            by_addr = [v for (a, b), v in exact_rows.items() if a == va]
            emit("POS addr=0x%x bytes=%s FOUND=false alt=%s" % (
                va, want, [fmt_row(x) for x in by_addr]))
        else:
            emit("POS addr=0x%x bytes=%s FOUND=true row=%s" % (va, want, fmt_row(r)))
    emit("-- negative controls: fake displacements --")
    for name, lo, hi in BODIES:
        for d in FAKE_DISPS:
            hits = seen[name].get(d, [])
            emit("NEG body=%s fake_disp=0x%x exact_base_esi_operands=%d" % (name, d, len(hits)))
            for idx, r in hits:
                emit("  UNPARSABLE_ROW=%s opidx=%d" % (fmt_row(r), idx))
    emit("-- negative controls: fake addresses --")
    for va in FAKE_ADDRS:
        hits = [r for (a, b), r in exact_rows.items() if a == va]
        emit("NEG addr=0x%x exact_rows=%d" % (va, len(hits)))
        for r in hits:
            emit("  UNPARSABLE_ROW=%s" % fmt_row(r))

    emit("")
    emit("== 6. CONTROL SUMMARY ==")
    emit("positive_rows_all_found=%s" % pos_ok)
    emit("negative_displacements_all_zero=%s" % neg_disp_ok)
    emit("negative_addresses_all_zero=%s" % neg_addr_ok)
    emit("corpus_sha256_ok=%s" % (tsv_sha == EXPECTED_TSV_SHA))
    emit("corpus_row_count_ok=%s" % (row_count == EXPECTED_ROWS))
    emit("pe_sha256_ok=%s" % (pe_sha == EXPECTED_PE_SHA))
    emit("output_cr_bytes=0 required")
    emit("output_backtick_bytes=0 required")
    emit("verdict=%s" % verdict)
    emit("verdict_reason=%s" % verdict_reason)
    emit("CARD_Z_B_RESULT_END")

    text = "\n".join(out) + "\n"
    with open(RESULT, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)

    s = []
    def se(x=""):
        s.append(str(x))
    se("# R323Z Card B Summary")
    se("")
    se("## Verdict")
    se("")
    se("VERDICT=%s" % verdict)
    se("REASON=%s" % verdict_reason)
    se("")
    se("Basis: exact base-esi displacement read/write counts in the three strict bodies only. No runtime ordering, object identity, or dynamic inference.")
    se("")
    se("## Strict bodies")
    se("")
    for name, lo, hi in BODIES:
        se("- %s [0x%x, 0x%x] rows=%d" % (name, lo, hi, body_counts[name]))
    se("")
    se("## Exact counts")
    se("")
    se("| body | disp | reads | writes | imm0x7e writes | imm0x7e any |")
    se("|---|---|---|---|---|---|")
    for name, lo, hi in BODIES:
        for d in DISPS:
            rr = [r for r in matches[name] if r["disp"] == d and r["rw"] == "read"]
            ww = [r for r in matches[name] if r["disp"] == d and r["rw"] == "write"]
            imm = [r for r in matches[name] if r["disp"] == d and r["imm7e"]]
            se("| %s | 0x%x | %d | %d | %d | %d |" % (
                name, d, len(rr), len(ww),
                sum(1 for r in imm if r["rw"] == "write"), len(imm)))
    se("")
    se("## All matching rows")
    se("")
    for name, lo, hi in BODIES:
        se("### %s" % name)
        rows = sorted(matches[name], key=lambda r: (r["addr"], r["opidx"]))
        if not rows:
            se("NO_MATCHING_ROWS")
        for r in rows:
            se("- %s disp=0x%x class=%s opidx=%d imm7e=%s" % (
                fmt_row(r), r["disp"], r["rw"], r["opidx"], r["imm7e"]))
        se("")
    se("## PE anchors (64-byte reads)")
    se("")
    for va in ANCHORS:
        for line in out:
            if line.startswith("anchor=0x%x " % va):
                se("- %s" % line)
                break
    se("")
    se("## Controls")
    se("")
    se("- positive_rows_all_found=%s" % pos_ok)
    se("- negative_displacements_all_zero=%s" % neg_disp_ok)
    se("- negative_addresses_all_zero=%s" % neg_addr_ok)
    se("- corpus_sha256=%s (expected %s, ok=%s)" % (
        tsv_sha, EXPECTED_TSV_SHA, tsv_sha == EXPECTED_TSV_SHA))
    se("- corpus_row_count=%d (expected %d, ok=%s)" % (
        row_count, EXPECTED_ROWS, row_count == EXPECTED_ROWS))
    se("- pe_sha256=%s (expected %s, ok=%s)" % (
        pe_sha, EXPECTED_PE_SHA, pe_sha == EXPECTED_PE_SHA))
    se("- output CR bytes: 0 (all files written with LF)")
    se("- output backtick bytes: 0")
    se("")
    se("## Turn budget")
    se("")
    se("requested=80; actual=7 at summary generation (plus one final verification turn)")
    se("")
    stext = "\n".join(s) + "\n"
    with open(SUMMARY, "w", encoding="utf-8", newline="\n") as f:
        f.write(stext)

    bt = chr(96)
    for p in (RESULT, SUMMARY, __file__):
        b = open(p, "rb").read()
        assert b"\r" not in b and bt.encode() not in b, "control failed: %s" % p
    print("WROTE", RESULT, len(text), "bytes")
    print("WROTE", SUMMARY, len(stext), "bytes")
    print("VERDICT", verdict, "REASON", verdict_reason)
    print("ROW_COUNT", row_count, "ROW_OK", row_count == EXPECTED_ROWS)
    print("POS_OK", pos_ok, "NEG_DISP_OK", neg_disp_ok, "NEG_ADDR_OK", neg_addr_ok)


if __name__ == "__main__":
    main()
