#!/usr/bin/env python3
import os
import re
import sys
import struct
import hashlib
from collections import defaultdict

TSV = "/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv"
PE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT = "/home/t628/projects/ra2-campaign-forge/_r301i/audit/audit_out.txt"

EXPECT_TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECT_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECT_ROWS = 1392706
EXPECT_IMAGE_BASE = 0x400000
REQUESTED_TURNS = 80
ACTUAL_TURNS = os.environ.get("AUDIT_ACTUAL_TURNS", "unavailable")

C1_ADDRS = [0x7d1059, 0x7d33d5, 0x7c9442, 0x7c946e]
C2_POS = [0xb782c4, 0xb782c8]
C2_FAKE = [0xb782c5, 0xb782c9]
C3_POS = [0x7c9430, 0x7c9442, 0x7c946e, 0x7d1059, 0x7d33d5]
C3_FAKE = [0x7c9431, 0x7c9443, 0x7c946f, 0x7d105a, 0x7d33d6]
CTRL_PUSH = 0x7c9430
CTRL_CALL = 0x7c97a1
BODY_START = 0x7c9442
BODY_LIMIT = BODY_START + 0x400
C5_ADDRS = [0x7d1059, 0x7d33d5]

HEXCHARS = set("0123456789abcdefABCDEF")

def hx8(n):
    return "0x%08x" % (n & 0xffffffff)

def hx(n):
    return "0x%x" % n

def hexsp(b):
    return " ".join("%02x" % x for x in b)

def safe(s):
    return str(s).replace("\r", " ").replace("\n", " ").replace("`", "'")

def norm_bytes_field(s):
    t = str(s).strip().replace(",", " ").replace(":", " ")
    if not t:
        return b""
    parts = t.split()
    if len(parts) == 1:
        p = parts[0]
        if p.lower().startswith("0x"):
            p = p[2:]
        if p and all(c in HEXCHARS for c in p) and len(p) % 2 == 0:
            return bytes.fromhex(p)
        pairs = re.findall(r"[0-9A-Fa-f]{2}", p)
        return bytes(int(x, 16) for x in pairs)
    out = bytearray()
    for p in parts:
        if p.lower().startswith("0x"):
            p = p[2:]
        if not p:
            continue
        if len(p) % 2 == 1:
            p = "0" + p
        if all(c in HEXCHARS for c in p):
            out.extend(bytes.fromhex(p))
    return bytes(out)

def iter_hex_tokens(s):
    text = str(s)
    for m in re.finditer(r"(?<![0-9A-Za-z_])0[xX]([0-9A-Fa-f]+)(?![0-9A-Za-z_])", text):
        try:
            yield int(m.group(1), 16)
        except ValueError:
            pass
    for m in re.finditer(r"(?<![0-9A-Za-z_])([0-9A-Fa-f]{4,16})[hH](?![0-9A-Za-z_])", text):
        try:
            yield int(m.group(1), 16)
        except ValueError:
            pass
    for m in re.finditer(r"(?<![0-9A-Za-z_])([0-9A-Fa-f]{4,16})(?![0-9A-Za-z_])", text):
        try:
            yield int(m.group(1), 16)
        except ValueError:
            pass

def count_exact_hex(s, val):
    return sum(1 for t in iter_hex_tokens(s) if t == val)

def has_exact_hex(s, val):
    return any(t == val for t in iter_hex_tokens(s))

ESP4_RE = re.compile(r"\[\s*(?:(?:byte|word|dword|qword)\s+ptr\s+)?esp\s*\+\s*(?:0x0*4|0*4)\s*\]", re.I)
NEG20_RE = re.compile(r"(?<![0-9A-Za-z_])-(?:0x0*20[hH]?|0*20[hH]?)(?![0-9A-Za-z_])", re.I)

def e8_target(addr, b):
    if len(b) >= 5 and b[0] == 0xe8:
        rel = struct.unpack("<i", b[1:5])[0]
        return (addr + 5 + rel) & 0xffffffff
    return None

def parse_row(raw):
    line = raw[:-1] if raw.endswith(b"\n") else raw
    if line.endswith(b"\r"):
        line = line[:-1]
    text = line.decode("utf-8", "replace")
    parts = text.split("\t")
    if len(parts) < 4:
        return None
    try:
        addr = int(parts[0].strip(), 16)
    except ValueError:
        return None
    b = norm_bytes_field(parts[1])
    return {
        "addr": addr,
        "bytes": b,
        "mnemonic": parts[2].strip(),
        "operands": parts[3].strip(),
        "cols": len(parts),
        "raw": text,
    }

def file_sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

def parse_pe(path):
    with open(path, "rb") as f:
        f.seek(0x3c)
        e_lfanew = struct.unpack("<I", f.read(4))[0]
        f.seek(e_lfanew)
        sig = f.read(4)
        if sig != b"PE\0\0":
            raise ValueError("bad PE signature")
        coff = f.read(20)
        nsect = struct.unpack_from("<H", coff, 2)[0]
        sizeopt = struct.unpack_from("<H", coff, 16)[0]
        optoff = e_lfanew + 4 + 20
        f.seek(optoff)
        opt = f.read(sizeopt)
        if len(opt) < 32:
            raise ValueError("short optional header")
        magic = struct.unpack_from("<H", opt, 0)[0]
        if magic == 0x10b:
            image_base = struct.unpack_from("<I", opt, 28)[0]
        elif magic == 0x20b:
            image_base = struct.unpack_from("<Q", opt, 24)[0]
        else:
            raise ValueError("unknown optional magic 0x%x" % magic)
        f.seek(optoff + sizeopt)
        sectbytes = f.read(nsect * 40)
    sections = []
    for i in range(nsect):
        s = sectbytes[i * 40:(i + 1) * 40]
        if len(s) < 40:
            raise ValueError("short section table")
        name = s[:8].rstrip(b"\0").decode("latin1", "replace")
        vsize, va, rawsize, rawoff = struct.unpack_from("<IIII", s, 8)
        sections.append({"name": name, "va": va, "vsize": vsize, "rawsize": rawsize, "rawptr": rawoff})
    return image_base, sections

def map_va(image_base, sections, va, length):
    rva = va - image_base
    for sec in sections:
        span = max(sec["vsize"], sec["rawsize"])
        if sec["va"] <= rva < sec["va"] + span:
            delta = rva - sec["va"]
            if delta + length > sec["rawsize"]:
                return None, sec, "raw_short"
            return sec["rawptr"] + delta, sec, "ok"
    return None, None, "unmapped"

def bounded_read(path, off, n):
    with open(path, "rb") as f:
        f.seek(off)
        data = f.read(n)
    if len(data) != n:
        raise ValueError("short read at 0x%x got %d want %d" % (off, len(data), n))
    return data

try:
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32
    CAPSTONE_OK = True
    CAPSTONE_ERR = ""
except Exception as exc:
    CAPSTONE_OK = False
    CAPSTONE_ERR = "%s: %s" % (type(exc).__name__, exc)

def decode_first(window, addr):
    if not CAPSTONE_OK:
        return []
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = False
    return list(md.disasm(window, addr, count=1))

def row_text(r):
    if r is None:
        return "missing"
    return "%s bytes=%s mnemonic=%s operands=%s" % (hx8(r["addr"]), hexsp(r["bytes"]), safe(r["mnemonic"]), safe(r["operands"]))

def fmt_addrs(vals):
    return "none" if not vals else ",".join(hx8(x) for x in vals)

pe_sha = file_sha256(PE)
image_base, sections = parse_pe(PE)

tsh = hashlib.sha256()
rows_total = 0
rows_skipped = 0
col_hist = defaultdict(int)
e8_total = 0

target_rows = defaultdict(list)
c1_range_rows = {a: [] for a in C1_ADDRS}
body_candidates = {}
c2_hits = {t: [] for t in C2_POS + C2_FAKE}
c2_occ = {t: 0 for t in C2_POS + C2_FAKE}
c3_hits = {t: [] for t in C3_POS + C3_FAKE}

watch_addrs = set(C1_ADDRS + C5_ADDRS + [CTRL_PUSH, CTRL_CALL])

with open(TSV, "rb") as f:
    for raw in f:
        tsh.update(raw)
        r = parse_row(raw)
        if r is None:
            rows_skipped += 1
            continue
        rows_total += 1
        col_hist[r["cols"]] += 1
        addr = r["addr"]

        if addr in watch_addrs:
            target_rows[addr].append(r)
        for a in C1_ADDRS:
            if a <= addr < a + 64:
                c1_range_rows[a].append(r)
        if BODY_START <= addr <= BODY_LIMIT:
            body_candidates[addr] = r

        ops = r["operands"]
        for t in c2_hits:
            c = count_exact_hex(ops, t)
            if c:
                c2_occ[t] += c
                c2_hits[t].append((addr, c, r["mnemonic"], ops))

        b = r["bytes"]
        if b and b[0] == 0xe8:
            e8_total += 1
            tgt = e8_target(addr, b)
            if tgt in c3_hits:
                c3_hits[tgt].append((addr, hexsp(b[:5]), r["mnemonic"], ops))

tsv_sha = tsh.hexdigest()

pe_meta = []
c1_lines = []
c1_ok = True
for a in C1_ADDRS:
    off, sec, status = map_va(image_base, sections, a, 48)
    if off is None:
        c1_ok = False
        c1_lines.append("C1_addr=%s mapped=no status=%s section=none fileoff=none window=none tsv=none" % (hx8(a), status))
        continue
    win = bounded_read(PE, off, 48)
    rows = sorted(c1_range_rows[a], key=lambda r: r["addr"])
    end = a
    gap = False
    pieces = []
    for r in rows:
        if r["addr"] != end:
            gap = True
            break
        pieces.append(r["bytes"])
        end = r["addr"] + len(r["bytes"])
        if end >= a + 48:
            break
    tsv48 = b"".join(pieces)[:48]
    if len(tsv48) < 48:
        gap = True
    match = (not gap and tsv48 == win)
    if not match:
        c1_ok = False
    exact_row = next((r for r in rows if r["addr"] == a), None)
    c1_lines.append("C1_addr=%s mapped=yes section=%s fileoff=%s window=%s tsv48=%s tsv_gap=%s tsv_match=%s exact_row=%s" % (
        hx8(a), safe(sec["name"]), hx(off), hexsp(win), hexsp(tsv48), "yes" if gap else "no", "yes" if match else "no", row_text(exact_row)))
    pe_meta.append((a, sec["name"], off, win))

c2_lines = []
c2_ok = True
for t in C2_POS:
    hits = c2_hits[t]
    addrs = [x[0] for x in hits]
    if not hits:
        c2_ok = False
    if len(set(addrs)) != len(addrs):
        c2_ok = False
    c2_lines.append("C2_token=%s kind=positive row_count=%d occurrence_count=%d addresses=%s" % (hx8(t), len(hits), c2_occ[t], fmt_addrs(addrs)))
    for (addr, cnt, mnem, ops) in hits:
        c2_lines.append("C2_hit_token=%s src=%s occurrences=%d mnemonic=%s operands=%s" % (hx8(t), hx8(addr), cnt, safe(mnem), safe(ops)))
for t in C2_FAKE:
    hits = c2_hits[t]
    if hits:
        c2_ok = False
    c2_lines.append("C2_token=%s kind=fake row_count=%d occurrence_count=%d addresses=%s" % (hx8(t), len(hits), c2_occ[t], fmt_addrs([x[0] for x in hits])))

c3_lines = []
c3_ok = True
for t in C3_POS:
    hits = c3_hits[t]
    c3_lines.append("C3_target=%s kind=positive e8_in_edges=%d sources=%s" % (hx8(t), len(hits), fmt_addrs([x[0] for x in hits])))
    for (src, rb, mnem, ops) in hits:
        c3_lines.append("C3_edge_target=%s src=%s raw=%s mnemonic=%s operands=%s" % (hx8(t), hx8(src), rb, safe(mnem), safe(ops)))
for t in C3_FAKE:
    hits = c3_hits[t]
    if hits:
        c3_ok = False
    c3_lines.append("C3_target=%s kind=fake e8_in_edges=%d sources=%s" % (hx8(t), len(hits), fmt_addrs([x[0] for x in hits])))

body_rows = []
expected = BODY_START
gap_seen = False
for r in sorted(body_candidates.values(), key=lambda x: x["addr"]):
    if r["addr"] < expected:
        continue
    if r["addr"] != expected:
        gap_seen = True
        break
    body_rows.append(r)
    expected = r["addr"] + len(r["bytes"])
    if r["mnemonic"].lower().startswith("ret"):
        break
else:
    if not body_rows or not body_rows[-1]["mnemonic"].lower().startswith("ret"):
        gap_seen = True

body_all = b"".join(r["bytes"] for r in body_rows)
esp4 = any(ESP4_RE.search(r["operands"]) for r in body_rows)
neg20 = any(r["mnemonic"].strip().lower() == "cmp" and NEG20_RE.search(r["operands"]) for r in body_rows)
e8_946e = any(e8_target(r["addr"], r["bytes"]) == 0x7c946e for r in body_rows)
body_global_hits = []
for t in C2_POS:
    n = sum(count_exact_hex(r["operands"], t) for r in body_rows)
    if n:
        body_global_hits.append((t, n))
c4_ok = bool(body_rows) and (not gap_seen) and esp4 and neg20 and e8_946e and (not body_global_hits)
c4_lines = []
c4_lines.append("C4_body_start=%s strict_row_count=%d summed_byte_count=%d summed_bytes=%s gap_before_ret=%s" % (hx8(BODY_START), len(body_rows), len(body_all), hexsp(body_all), "yes" if gap_seen else "no"))
c4_lines.append("C4_check_esp_plus_4=%s check_cmp_neg_0x20=%s check_e8_to_%s=%s global_operand_hits=%s" % (
    "yes" if esp4 else "no", "yes" if neg20 else "no", hx8(0x7c946e), "yes" if e8_946e else "no",
    "none" if not body_global_hits else ",".join("%s:%d" % (hx8(t), n) for t, n in body_global_hits)))
for r in body_rows:
    c4_lines.append("C4_row=%s bytes=%s mnemonic=%s operands=%s e8_target=%s esp4=%s neg20=%s" % (
        hx8(r["addr"]), hexsp(r["bytes"]), safe(r["mnemonic"]), safe(r["operands"]),
        "none" if e8_target(r["addr"], r["bytes"]) is None else hx8(e8_target(r["addr"], r["bytes"])),
        "yes" if ESP4_RE.search(r["operands"]) else "no",
        "yes" if (r["mnemonic"].strip().lower() == "cmp" and NEG20_RE.search(r["operands"])) else "no"))

c5_lines = []
c5_ok = CAPSTONE_OK and (len(C5_ADDRS) == 2 and C5_ADDRS[0] != C5_ADDRS[1])
for a in C5_ADDRS:
    off, sec, status = map_va(image_base, sections, a, 48)
    if off is None:
        c5_ok = False
        c5_lines.append("C5_addr=%s mapped=no status=%s section=none decoded=none" % (hx8(a), status))
        continue
    win = bounded_read(PE, off, 48)
    insns = decode_first(win, a)
    if not insns:
        c5_ok = False
        c5_lines.append("C5_addr=%s mapped=yes section=%s fileoff=%s window=%s decoded=none capstone_ok=%s capstone_error=%s" % (
            hx8(a), safe(sec["name"]), hx(off), hexsp(win), "yes" if CAPSTONE_OK else "no", safe(CAPSTONE_ERR)))
        continue
    ins = insns[0]
    ops = ins.op_str
    mnem = ins.mnemonic
    ib = bytes(ins.bytes)
    globals_found = [t for t in C2_POS if has_exact_hex(ops, t)]
    is_cmp = mnem.strip().lower().startswith("cmp")
    mem_operand = ("[" in ops and "]" in ops)
    good = is_cmp and bool(globals_found) and mem_operand
    if not good:
        c5_ok = False
    tsv_r = next((r for r in target_rows[a] if r["addr"] == a), None)
    c5_lines.append("C5_addr=%s mapped=yes section=%s fileoff=%s window=%s inst_addr=%s inst_bytes=%s mnemonic=%s operands=%s is_cmp=%s global_operand=%s memory_operand=%s immediate_or_register_only=%s good=%s tsv_row=%s" % (
        hx8(a), safe(sec["name"]), hx(off), hexsp(win), hx8(ins.address), hexsp(ib), safe(mnem), safe(ops),
        "yes" if is_cmp else "no", "none" if not globals_found else ",".join(hx8(t) for t in globals_found),
        "yes" if mem_operand else "no", "no" if good else "yes", "yes" if good else "no", row_text(tsv_r)))

push_r = next((r for r in target_rows[CTRL_PUSH] if r["addr"] == CTRL_PUSH), None)
call_r = next((r for r in target_rows[CTRL_CALL] if r["addr"] == CTRL_CALL), None)
push_off, push_sec, push_status = map_va(image_base, sections, CTRL_PUSH, 16)
call_off, call_sec, call_status = map_va(image_base, sections, CTRL_CALL, 16)
push_pe = bounded_read(PE, push_off, 16) if push_off is not None else b""
call_pe = bounded_read(PE, call_off, 16) if call_off is not None else b""
push_ok = bool(push_r and push_r["mnemonic"].lower().startswith("push") and push_r["bytes"] and push_pe.startswith(push_r["bytes"]))
call_tgt = e8_target(call_r["addr"], call_r["bytes"]) if call_r else None
call_ok = bool(call_r and call_r["bytes"] and call_r["bytes"][0] == 0xe8 and call_r["mnemonic"].lower().startswith("call") and call_pe.startswith(call_r["bytes"]))

lines = []
A = lines.append
A("audit=independent byte and TSV recomputation")
A("requested_turns=%d actual_turns=%s" % (REQUESTED_TURNS, safe(ACTUAL_TURNS)))
A("tsv_path=%s" % TSV)
A("pe_path=%s" % PE)
A("C1_RESULT=%s" % ("PASS" if c1_ok else "FAIL"))
A("C2_RESULT=%s" % ("PASS" if c2_ok else "FAIL"))
A("C3_RESULT=%s" % ("PASS" if c3_ok else "FAIL"))
A("C4_RESULT=%s" % ("PASS" if c4_ok else "FAIL"))
A("C5_RESULT=%s" % ("PASS" if c5_ok else "FAIL"))
A("")
A("CONTROLS")
A("control_tsv_sha_expected=%s" % EXPECT_TSV_SHA)
A("control_tsv_sha_actual=%s" % tsv_sha)
A("control_tsv_sha=%s" % ("PASS" if tsv_sha == EXPECT_TSV_SHA else "FAIL"))
A("control_pe_sha_expected=%s" % EXPECT_PE_SHA)
A("control_pe_sha_actual=%s" % pe_sha)
A("control_pe_sha=%s" % ("PASS" if pe_sha == EXPECT_PE_SHA else "FAIL"))
A("control_rows_expected=%d rows_actual=%d skipped=%d col_hist=%s result=%s" % (
    EXPECT_ROWS, rows_total, rows_skipped, ",".join("%s:%d" % (k, v) for k, v in sorted(col_hist.items())),
    "PASS" if rows_total == EXPECT_ROWS and rows_skipped == 0 else "FAIL"))
A("control_image_base_expected=%s image_base_actual=%s result=%s" % (
    hx8(EXPECT_IMAGE_BASE), hx8(image_base), "PASS" if image_base == EXPECT_IMAGE_BASE else "FAIL"))
A("control_section_count=%d" % len(sections))
A("control_push_src=%s result=%s row=%s pe16=%s section=%s fileoff=%s" % (
    hx8(CTRL_PUSH), "PASS" if push_ok else "FAIL", row_text(push_r), hexsp(push_pe),
    "none" if push_sec is None else safe(push_sec["name"]), "none" if push_off is None else hx(push_off)))
A("control_call_src=%s result=%s row=%s e8_target=%s pe16=%s section=%s fileoff=%s" % (
    hx8(CTRL_CALL), "PASS" if call_ok else "FAIL", row_text(call_r),
    "none" if call_tgt is None else hx8(call_tgt), hexsp(call_pe),
    "none" if call_sec is None else safe(call_sec["name"]), "none" if call_off is None else hx(call_off)))
A("control_e8_rows_total=%d" % e8_total)
A("")
A("C1")
for line in c1_lines:
    A(line)
A("")
A("C2")
A("C2_method=exact_hex_token_match_on_operands regex_boundary=no_alnum_or_underscore_adjacent")
for line in c2_lines:
    A(line)
A("")
A("C3")
A("C3_method=raw_byte_0xe8 target=addr_plus_5_plus_signed_rel32")
for line in c3_lines:
    A(line)
A("")
A("C4")
for line in c4_lines:
    A(line)
A("")
A("C5")
A("C5_capstone_available=%s error=%s" % ("yes" if CAPSTONE_OK else "no", safe(CAPSTONE_ERR) if CAPSTONE_ERR else "none"))
for line in c5_lines:
    A(line)
A("")
A("NEGATIVE_CONTROLS")
A("negative_control_fake_operand_tokens_zero=%s" % ("yes" if all(not c2_hits[t] for t in C2_FAKE) else "no"))
A("negative_control_fake_e8_targets_zero=%s" % ("yes" if all(not c3_hits[t] for t in C3_FAKE) else "no"))
A("negative_control_output_cr_count=0")
A("negative_control_output_backtick_count=0")
A("negative_control_output_lf_only=yes")

text = "\n".join(safe(x) for x in lines) + "\n"
if "\r" in text or "`" in text:
    text = text.replace("\r", " ").replace("`", "'")
with open(OUT, "w", encoding="utf-8", newline="\n") as f:
    f.write(text)
with open(OUT, "rb") as f:
    check = f.read()
if b"\r" in check or b"`" in check:
    sys.stderr.write("output contains forbidden byte\n")
    sys.exit(2)
print("AUDIT_WRITTEN=%s" % OUT)
print("AUDIT_C1=%s C2=%s C3=%s C4=%s C5=%s" % ("PASS" if c1_ok else "FAIL", "PASS" if c2_ok else "FAIL", "PASS" if c3_ok else "FAIL", "PASS" if c4_ok else "FAIL", "PASS" if c5_ok else "FAIL"))
