#!/usr/bin/env python3
"""R300J independent static audit. One streaming TSV pass, bounded PE seeks only."""
import hashlib
import os
import re
import struct

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead", "insn.tsv")
PE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
AUD = os.path.join(ROOT, "_r300j", "audit")
OUT = os.path.join(AUD, "audit_out.txt")

EX_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EX_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EX_ROWS = 1392706
EX_A_SHA = "8491a22920533d29bd8d7b02788d7dc2e8757727269f1e0e90f7ae0a064315b8"
IMAGE_BASE = 0x400000
GLOBAL = 0xB782C8
FAKES = (0xB782C9, 0xB782C7)
FOUR = (0x7D06CA, 0x7D06D2, 0x7D06E2, 0x7D06E8)
GATE = 0x7D06E8
GATE_END = 0x7D06FF
TARGET = 0x7C9442
FAKE_TARGET = 0x7C9443
CALL2 = 0x7C8E1D
REG_RE = re.compile(r"\b(eax|ebx|ecx|edx|esi|edi|ebp|esp|ax|bx|cx|dx|si|di|bp|sp)\b", re.I)
EAX_RE = re.compile(r"\beax\b", re.I)
WRITE_MNEMONICS = {"mov", "movzx", "movsx", "add", "sub", "and", "or", "xor",
                   "inc", "dec", "neg", "not", "shl", "shr", "sar", "rol",
                   "ror", "imul", "xchg", "pop", "lea"}


def hx(n):
    return "0x%x" % n


def sha256_file(path, block=1 << 20):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            b = fh.read(block)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def token_re(tok):
    h = "%x" % tok
    return re.compile(r"(?<![0-9A-Za-z_])(?:0x)?" + h + r"(?![0-9A-Za-z_])", re.I)


TOK = token_re(GLOBAL)
FAKE_TOK = {t: token_re(t) for t in FAKES}


def split_ops(ops):
    return [p.strip() for p in ops.split(",") if p.strip()]


def classify(mnem, ops, rx=TOK):
    parts = split_ops(ops)
    hits = [i for i, p in enumerate(parts) if rx.search(p)]
    if not hits:
        return "no_hit", 0
    i = hits[0]
    if mnem in ("cmp", "test") or mnem.startswith("j") or mnem in ("push", "call", "jmp"):
        return "read", i + 1
    if mnem == "mov" and i == 0 and re.match(r"^(?:dword|word|byte)\s+ptr\s+\[", parts[0], re.I):
        return "write", i + 1
    if mnem in WRITE_MNEMONICS and i == 0:
        return "write", i + 1
    if mnem == "xchg":
        return "write", i + 1
    return "read", i + 1


def is_indirect(row):
    if row[3] not in ("call", "jmp"):
        return False
    ops = row[4].strip()
    if re.fullmatch(r"0x[0-9A-Fa-f]+", ops):
        return False
    return "[" in ops or bool(REG_RE.search(ops)) or ops.startswith("*")


def parse_sections():
    with open(PE, "rb") as fh:
        head = fh.read(0x1000)
    if head[:2] != b"MZ":
        raise ValueError("missing MZ")
    pe_off = struct.unpack_from("<I", head, 0x3C)[0]
    if head[pe_off:pe_off + 4] != b"PE\0\0":
        raise ValueError("missing PE signature")
    coff = pe_off + 4
    nsec = struct.unpack_from("<H", head, coff + 2)[0]
    opt_size = struct.unpack_from("<H", head, coff + 16)[0]
    opt = coff + 20
    magic = struct.unpack_from("<H", head, opt)[0]
    if magic != 0x10B:
        raise ValueError("not PE32")
    image_base = struct.unpack_from("<I", head, opt + 28)[0]
    if image_base != IMAGE_BASE:
        raise ValueError("unexpected image base")
    sec_off = opt + opt_size
    sections = []
    for i in range(nsec):
        base = sec_off + i * 40
        name = head[base:base + 8].rstrip(b"\0").decode("ascii", "replace")
        vsize, va, rsize, raw = struct.unpack_from("<IIII", head, base + 8)
        sections.append({"name": name, "va": va, "vsize": vsize, "raw": raw, "rsize": rsize})
    return sections


def map_va(sections, va):
    rva = va - IMAGE_BASE
    if rva < 0:
        raise ValueError("VA below image base")
    for sec in sections:
        span = max(sec["vsize"], sec["rsize"])
        if sec["va"] <= rva < sec["va"] + span:
            delta = rva - sec["va"]
            if delta >= sec["rsize"]:
                raise ValueError("RVA not backed by raw bytes")
            return sec, sec["raw"] + delta
    raise ValueError("RVA not in any section")


def read_at(fh, sections, va, size):
    sec, off = map_va(sections, va)
    if off + size > sec["raw"] + sec["rsize"]:
        raise ValueError("requested bytes outside raw section")
    fh.seek(off)
    b = fh.read(size)
    if len(b) != size:
        raise ValueError("short PE read")
    return sec, off, b


KEEP = ((0x7D06B0, 0x7D0710), (0x7C8E00, 0x7C8E30), (0x7C9420, 0x7C9450))

tsv_hasher = hashlib.sha256()
row_count = 0
bad_cols = 0
token_hits = []
fake_counts = {t: 0 for t in FAKES}
rows_by_addr = {}
tsv_e8 = {TARGET: [], FAKE_TARGET: []}
tsv_e9 = {TARGET: [], FAKE_TARGET: []}

with open(TSV, "rb") as fh:
    for line_no, raw in enumerate(fh, 1):
        tsv_hasher.update(raw)
        row_count += 1
        parts = raw.rstrip(b"\r\n").split(b"\t")
        if len(parts) != 4:
            bad_cols += 1
            continue
        try:
            addr = int(parts[0], 16)
            bhex = parts[1].decode("ascii").lower()
            mnem = parts[2].decode("ascii", "replace").lower()
            ops = parts[3].decode("ascii", "replace")
        except ValueError:
            bad_cols += 1
            continue
        row = (line_no, addr, bhex, mnem, ops)
        if TOK.search(ops):
            token_hits.append(row)
        for tok_value in FAKES:
            if FAKE_TOK[tok_value].search(ops):
                fake_counts[tok_value] += 1
        if any(lo <= addr < hi for lo, hi in KEEP):
            rows_by_addr[addr] = row
        try:
            enc = bytes.fromhex(bhex)
        except ValueError:
            continue
        if len(enc) >= 5 and enc[0] in (0xE8, 0xE9):
            rel = int.from_bytes(enc[1:5], "little", signed=True)
            dst = (addr + len(enc) + rel) & 0xFFFFFFFF
            if dst in tsv_e8:
                (tsv_e8 if enc[0] == 0xE8 else tsv_e9)[dst].append(row)

tsv_sha = tsv_hasher.hexdigest()
pe_sha = sha256_file(PE)
sections = parse_sections()

lines = []
A = lines.append
A("R300J INDEPENDENT AUDIT")
A("TSV path=" + TSV)
A("PE path=" + PE)

# C1
c1 = (tsv_sha == EX_TSV and pe_sha == EX_PE and row_count == EX_ROWS and bad_cols == 0)
A("")
A("C1 %s tsv_sha256=%s expected=%s pe_sha256=%s expected=%s decoded_rows=%d expected=%d bad_column_rows=%d" %
  ("PASS" if c1 else "FAIL", tsv_sha, EX_TSV, pe_sha, EX_PE, row_count, EX_ROWS, bad_cols))

# C2
four_addrs = sorted(r[1] for r in token_hits)
class_rows = []
for r in sorted(token_hits, key=lambda x: x[1]):
    cls, pos = classify(r[3], r[4])
    class_rows.append((r[1], cls, pos))
expected_classes = [(0x7D06CA, "read", 2), (0x7D06D2, "write", 1),
                    (0x7D06E2, "read", 2), (0x7D06E8, "read", 2)]
c2 = (four_addrs == list(FOUR) and fake_counts[0xB782C9] == 0 and
      fake_counts[0xB782C7] == 0 and class_rows == expected_classes and len(token_hits) == 4)
A("")
A("C2 %s token=%s hits=%d expected_addrs=%s measured_addrs=%s fake_%s_hits=%d fake_%s_hits=%d" %
  ("PASS" if c2 else "FAIL", hx(GLOBAL), len(token_hits),
   ",".join(hx(a) for a in FOUR), ",".join(hx(a) for a in four_addrs),
   hx(0xB782C9), fake_counts[0xB782C9], hx(0xB782C7), fake_counts[0xB782C7]))
for r in sorted(token_hits, key=lambda x: x[1]):
    cls, pos = classify(r[3], r[4])
    A("C2_HIT addr=%s line=%d bytes=%s mnemonic=%s operands=%s class=%s operand_position=%d" %
      (hx(r[1]), r[0], r[2], r[3], r[4], cls, pos))

# C3
scan_lo, scan_hi = 0x7D06C0, 0x7D0703
with open(PE, "rb") as fh:
    sec, off, blob = read_at(fh, sections, scan_lo, scan_hi - scan_lo + 1)
raw_c3 = [scan_lo + i for i, b in enumerate(blob) if b == 0xC3]
tsv_ret = sorted(a for a, r in rows_by_addr.items()
                 if scan_lo <= a <= scan_hi and r[2] == "c3")
expect_c3 = [0x7D06E1, 0x7D06E7, 0x7D06FF, 0x7D0702]
gate_addrs = sorted(a for a in rows_by_addr if GATE <= a <= scan_hi and rows_by_addr[a][2] == "c3")
gate_end = gate_addrs[0] if gate_addrs else None
getter_next = sorted(a for a in rows_by_addr if a > 0x7D06E2)
getter_end = getter_next[0] if getter_next else None
c3_ok = (raw_c3 == expect_c3 and tsv_ret == expect_c3 and
         gate_end == GATE_END and getter_end == 0x7D06E7)
A("")
A("C3 %s bounded_pe_range=%s..%s section=%s file_offset=%s bytes_read=%d raw_c3_positions=%s tsv_ret_positions=%s expected=%s gate=%s..%s getter=%s..%s" %
  ("PASS" if c3_ok else "FAIL", hx(scan_lo), hx(scan_hi), sec["name"], hx(off), len(blob),
   ",".join(hx(a) for a in raw_c3), ",".join(hx(a) for a in tsv_ret),
   ",".join(hx(a) for a in expect_c3), hx(GATE), hx(gate_end) if gate_end else "none",
   hx(0x7D06E2), hx(getter_end) if getter_end else "none"))

# C4
gate_rows = [rows_by_addr[a] for a in sorted(rows_by_addr) if GATE <= a <= GATE_END]
gate_calls = [r for r in gate_rows if is_indirect(r) and r[3] == "call"]
gate_jmps = [r for r in gate_rows if is_indirect(r) and r[3] == "jmp"]
gate_writes = [r for r in gate_rows if TOK.search(r[4]) and classify(r[3], r[4])[0] == "write"]
call_row = next((r for r in gate_rows if r[1] == 0x7D06F5), None)
eax_def = None
if call_row is not None:
    for r in gate_rows:
        if r[1] >= call_row[1] or r[3] not in ("mov", "lea"):
            continue
        parts = split_ops(r[4])
        if parts and re.fullmatch(r"eax", parts[0], re.I):
            eax_def = r
with open(PE, "rb") as fh:
    sec4, off4, call_bytes = read_at(fh, sections, 0x7D06F5, 2)
call_ok = (len(gate_calls) == 1 and gate_calls[0][1] == 0x7D06F5 and
           gate_calls[0][2] == "ffd0" and gate_calls[0][4].strip().lower() == "eax" and
           call_bytes == b"\xff\xd0")
def_ok = (eax_def is not None and eax_def[1] == GATE and
          eax_def[2] == "a1c882b700" and
          eax_def[4].strip().lower() == "eax, dword ptr [0xb782c8]")
c4 = (call_ok and def_ok and len(gate_jmps) == 0 and len(gate_writes) == 0 and len(gate_rows) == 11)
A("")
A("C4 %s gate_range=%s..%s gate_rows=%d indirect_calls=%d indirect_jmps=%d global_writes_in_gate=%d call_bytes=%s eax_def_addr=%s eax_def_bytes=%s eax_def_operands=%s" %
  ("PASS" if c4 else "FAIL", hx(GATE), hx(GATE_END), len(gate_rows), len(gate_calls),
   len(gate_jmps), len(gate_writes), call_bytes.hex(),
   hx(eax_def[1]) if eax_def else "none", eax_def[2] if eax_def else "none",
   eax_def[4] if eax_def else "none"))
for r in gate_calls:
    A("C4_CALL addr=%s bytes=%s mnemonic=%s operands=%s" % (hx(r[1]), r[2], r[3], r[4]))

# C5
def raw_e8_edges(dst):
    text = next(s for s in sections if s["name"] == ".text")
    found = []
    with open(PE, "rb") as fh:
        chunk = 1 << 20
        pos = text["raw"]
        end = text["raw"] + text["rsize"]
        carry = b""
        while pos < end:
            want = min(chunk, end - pos)
            fh.seek(pos)
            buf = carry + fh.read(want)
            base_off = pos - len(carry)
            for i in range(len(buf) - 4):
                if buf[i] != 0xE8:
                    continue
                off_abs = base_off + i
                if off_abs < text["raw"]:
                    continue
                src = IMAGE_BASE + text["va"] + (off_abs - text["raw"])
                rel = int.from_bytes(buf[i + 1:i + 5], "little", signed=True)
                if (src + 5 + rel) & 0xFFFFFFFF == dst:
                    found.append((src, buf[i:i + 5].hex()))
            pos += want
            carry = buf[-4:]
    return found


raw_real = raw_e8_edges(TARGET)
raw_fake = raw_e8_edges(FAKE_TARGET)
real_srcs = sorted(s for s, _ in raw_real)
tsv_real_srcs = sorted(r[1] for r in tsv_e8[TARGET])
tsv_fake_srcs = sorted(r[1] for r in tsv_e8[FAKE_TARGET])
ret2 = sorted(a for a in rows_by_addr if 0x7C8E00 <= a <= 0x7C8E30 and rows_by_addr[a][2] == "c3")
before_ret = max((a for a in ret2 if a < CALL2), default=None)
after_ret = min((a for a in ret2 if a > CALL2), default=None)
body_start = before_ret + 1 if before_ret is not None else None
body_end = after_ret
body = [rows_by_addr[a] for a in sorted(rows_by_addr)
        if body_start is not None and body_start <= a <= body_end]
expected_body = [(0x7C8E17, "6a01", "push", "1"),
                 (0x7C8E19, "ff742408", "push", "dword ptr [esp + 8]"),
                 (0x7C8E1D, "e820060000", "call", "0x7c9442"),
                 (0x7C8E22, "59", "pop", "ecx"),
                 (0x7C8E23, "59", "pop", "ecx"),
                 (0x7C8E24, "c3", "ret", "")]
body_measured = [(r[1], r[2], r[3], r[4]) for r in body]
post_call = [r for r in body if r[1] > CALL2]
post_eax = [r for r in post_call if EAX_RE.search(r[4])]
scale_rows = [r for r in body if "[" in r[4] and "*" in r[4]]
body_ok = (body_measured == expected_body and len(post_eax) == 0 and len(scale_rows) == 0)
edges_ok = (real_srcs == [0x7C8E1D, 0x7C943A] and len(raw_real) == 2 and
            len(raw_fake) == 0 and tsv_real_srcs == [0x7C8E1D, 0x7C943A] and
            len(tsv_fake_srcs) == 0 and len(tsv_e9[TARGET]) == 0 and len(tsv_e9[FAKE_TARGET]) == 0)
c5 = edges_ok and body_ok
A("")
A("C5 %s target=%s raw_e8_count=%d sources=%s tsv_e8_sources=%s fake_target=%s raw_e8_count=%d tsv_e8_sources=%s body=%s..%s rows=%d post_call_eax_uses=%d scale_indexed_stores=%d" %
  ("PASS" if c5 else "FAIL", hx(TARGET), len(raw_real),
   ",".join(hx(s) for s in real_srcs), ",".join(hx(s) for s in tsv_real_srcs),
   hx(FAKE_TARGET), len(raw_fake), ",".join(hx(s) for s in tsv_fake_srcs),
   hx(body_start) if body_start else "none", hx(body_end) if body_end else "none",
   len(body), len(post_eax), len(scale_rows)))
for r in body:
    A("C5_BODY addr=%s bytes=%s mnemonic=%s operands=%s" % (hx(r[1]), r[2], r[3], r[4]))

# C6
files = ((os.path.join(AUD, "..", "cardA", "result.txt"), "cardA_result"),
         (os.path.join(AUD, "..", "cardB", "result.txt"), "cardB_result"),
         (os.path.join(AUD, "..", "cardA", "SUMMARY_A.md"), "cardA_summary"),
         (os.path.join(AUD, "..", "cardB", "SUMMARY_B.md"), "cardB_summary"))
file_info = []
for path, label in files:
    with open(path, "rb") as fh:
        data = fh.read()
    file_info.append((label, os.path.normpath(path), hashlib.sha256(data).hexdigest(),
                      len(data), data.count(b"\r"), data.count(b"\x60")))
a_sha = next(v[2] for v in file_info if v[0] == "cardA_result")
b_sha = next(v[2] for v in file_info if v[0] == "cardB_result")
c6 = (all(v[4] == 0 and v[5] == 0 for v in file_info) and a_sha == EX_A_SHA and
      len(b_sha) == 64)
A("")
A("C6 %s cardA_result_sha256=%s expected=%s cardB_result_sha256=%s files_checked=%d total_cr=%d total_backticks=%d" %
  ("PASS" if c6 else "FAIL", a_sha, EX_A_SHA, b_sha, len(file_info),
   sum(v[4] for v in file_info), sum(v[5] for v in file_info)))
for label, path, digest, size, cr, bt in file_info:
    A("C6_FILE label=%s path=%s size=%d sha256=%s cr_count=%d backtick_count=%d" %
      (label, path, size, digest, cr, bt))

verdict = "PASS" if all((c1, c2, c3_ok, c4, c5, c6)) else "FAIL"
A("")
A("OVERALL %s" % verdict)

text = "\n".join(lines) + "\n"
if "\r" in text or chr(96) in text:
    raise SystemExit("FATAL: output contains CR or backtick")
os.makedirs(AUD, exist_ok=True)
with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
    fh.write(text)
print("wrote %s (%d bytes)" % (OUT, len(text.encode("utf-8"))))
print("verdict=%s C1=%s C2=%s C3=%s C4=%s C5=%s C6=%s" %
      (verdict, c1, c2, c3_ok, c4, c5, c6))
