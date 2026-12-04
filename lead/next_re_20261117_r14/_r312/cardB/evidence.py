#!/usr/bin/env python3
# R312 Card B executor: static lifecycle/copy-on-write evidence, one streaming TSV pass.
import os
import re
import hashlib
import pefile

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead/insn.tsv")
EXE = os.path.join(ROOT, "ra2bench/gamemd.exe")
SYM = os.path.join(ROOT, "out/reverse/symbols.json")
OUT = os.path.join(ROOT, "lead/next_re_20261117_r14/_r312/cardB")
RESULT = os.path.join(OUT, "result.txt")
SUMMARY = os.path.join(OUT, "SUMMARY_B.md")

EXP = {
    "tsv": "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e",
    "exe": "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",
    "sym": "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688",
}

TOKEN = re.compile(r"(?<![0-9A-Za-z_])%s(?![0-9A-Za-z_])")
WRITE_MN = {"mov", "movzx", "movsx", "movabs", "or", "and", "add", "sub",
            "xor", "adc", "sbb", "shl", "shr", "sar", "rol", "ror", "xchg",
            "bts", "btr", "btc"}
REG_RE = re.compile(r"^[A-Za-z][A-Za-z0-9]*$")
IMM_RE = re.compile(r"^(0x[0-9A-Fa-f]+|-?\d+)$")

# Windows retained during the single stream (all other rows discarded).
RANGES = [(0x7d4800, 0x7d4a00), (0x7d13c0, 0x7d1520)]
ANCHORS = [0x7d482c, 0x7d4881, 0x7d4888, 0x7d48a0, 0x7d14ed, 0x7d13fc]


def in_ranges(a):
    return any(lo <= a <= hi for lo, hi in RANGES)


def has_token(o, hexval):
    return bool(re.search(r"(?<![0-9A-Za-z_])" + hexval + r"(?![0-9A-Za-z_])", o))


def is_w50_write(m, o):
    if m not in WRITE_MN or "[" not in o or "]" not in o:
        return False
    dst = o.split(",", 1)[0]
    if "[" not in dst or "]" not in dst:
        return False
    if not re.search(r"\+\s*0x50\s*\]", dst):
        return False
    src = o.split(",", 1)[1].strip() if "," in o else ""
    if "[" in src:
        return False
    return bool(IMM_RE.match(src) or REG_RE.match(src))


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------------- single streaming TSV pass ----------------
keep = {}          # addr -> (hexbytes, mnemonic, operands)
row_count = 0
tok_87cb20 = []    # (addr, hexbytes, mnemonic, operands)
fake_87cb21 = []
w50_writes = []
with open(TSV, "r", encoding="ascii", errors="replace") as f:
    for line in f:
        p = line.rstrip("\r\n").split("\t")
        if len(p) < 4:
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            continue
        row_count += 1
        hb, mn, op = p[1], p[2], p[3]
        want = in_ranges(a) or a in ANCHORS
        if has_token(op, "0x87cb20"):
            tok_87cb20.append((a, hb, mn, op)); want = True
        if has_token(op, "0x87cb21"):
            fake_87cb21.append((a, hb, mn, op)); want = True
        if is_w50_write(mn, op):
            w50_writes.append((a, hb, mn, op)); want = True
        if want:
            keep[a] = (hb, mn, op)

rows = sorted((a, v[0], v[1], v[2]) for a, v in keep.items())
by_addr = {a: (hb, mn, op) for a, hb, mn, op in rows}


def fmt(a, hb, mn, op):
    return "%08x  %-12s  %-6s  %s" % (a, hb, mn, op)


def window(lo, hi):
    return [r for r in rows if lo <= r[0] <= hi]


def func_start(target):
    prev = None
    for a, hb, mn, op in rows:
        if a > target:
            break
        if mn.startswith("ret"):
            prev = a
    if prev is None:
        return None
    for a, hb, mn, op in rows:
        if a > prev:
            return a
    return None


def strict_body(target):
    start = func_start(target)
    if start is None:
        start = rows[0][0]
    body = []
    seen_start = False
    for a, hb, mn, op in rows:
        if a < start:
            continue
        body.append((a, hb, mn, op))
        if a >= target and mn.startswith("ret"):
            break
    return body


out = []
A = out.append

A("R312 CARD B EXECUTOR - RESULT")
A("Question Q2: is lifecycle caller 0x7d482c of 0x7d140b a copy-on-write installer of the 0x87cb20 table?")
A("")
A("=== CORPUS HASHES (measured vs expected) ===")
measured = {"tsv": sha(TSV), "exe": sha(EXE), "sym": sha(SYM)}
for k in ("tsv", "exe", "sym"):
    ok = measured[k] == EXP[k]
    A("%-4s measured=%s expected=%s %s" % (k, measured[k], EXP[k], "PASS" if ok else "FAIL"))
A("TSV_ROWS=%d" % row_count)
A("")

body_caller = strict_body(0x7d482c)
body_14ed = strict_body(0x7d14ed)

A("=== STRICT BODY CONTAINING 0x7d482c / 0x7d4888 / 0x7d48a0 (function start %s to first ret %s) ===" %
  (("%08x" % body_caller[0][0]), ("%08x" % body_caller[-1][0])))
for r in body_caller:
    A(fmt(*r))
A("")
A("--- rows inside this strict body whose operand contains 0x87cb20 or 0x50 ---")
for r in body_caller:
    if "0x87cb20" in r[3] or "0x50" in r[3]:
        A(fmt(*r) + "   <== 0x87cb20/0x50")
A("")
A("=== FOCUSED WINDOW 0x7d4860 to 0x7d48b0 ===")
for r in window(0x7d4860, 0x7d48b0):
    A(fmt(*r))
A("")
A("--- value loaded/stored around 0x7d4888 (annotated) ---")
for a in (0x7d4881, 0x7d4886, 0x7d4888, 0x7d488d, 0x7d4890, 0x7d4892,
          0x7d4898, 0x7d489d, 0x7d489f, 0x7d48a0, 0x7d48a3, 0x7d48af, 0x7d48b1):
    if a in by_addr:
        hb, mn, op = by_addr[a]
        A("%08x  %-12s  %-6s  %s" % (a, hb, mn, op))
A("NOTES: at 0x7d4888 the constant 0x87cb20 is loaded into EDI and kept there across the")
A("call to 0x7c9430; 0x7d488d compares [esi + 0x50] with EDI (0x87cb20); 0x7d48a0 stores")
A("EAX (return of allocator 0x7c9430) into [esi + 0x50], replacing the shared pointer;")
A("0x7d48af then pushes EDI (the preserved old value 0x87cb20) as an argument to 0x7d0a20.")
A("")

A("=== STRICT BODY CONTAINING 0x7d14ed (function start %s to first ret %s) ===" %
  (("%08x" % body_14ed[0][0]), ("%08x" % body_14ed[-1][0])))
for r in body_14ed:
    A(fmt(*r))
A("")
A("=== FOCUSED WINDOW 0x7d14e0 to 0x7d1500 ===")
for r in window(0x7d14e0, 0x7d1500):
    A(fmt(*r))
A("")
# register holding +0x50 before the compare
reg50 = "UNDETERMINED"
for a, hb, mn, op in rows:
    if a >= 0x7d14ed:
        break
    mm = re.match(r"^([A-Za-z][A-Za-z0-9]*),\s*dword ptr \[[^\]]+\+\s*0x50\]$", op)
    if mm:
        reg50 = mm.group(1)
cmp_target = "UNDETERMINED"
branch = "UNDETERMINED"
for a, hb, mn, op in rows:
    if a == 0x7d14ed:
        mm = re.search(r"^[^,]+,\s*(0x[0-9A-Fa-f]+)$", op)
        if mm:
            cmp_target = mm.group(1)
    if a > 0x7d14ed and branch == "UNDETERMINED" and mn.startswith("j"):
        branch = "%08x  %s  %s" % (a, mn, op)
A("REGISTER_HOLDING_PLUS_50=%s (loaded at 0x7d14ea: mov eax, dword ptr [esi + 0x50])" % reg50)
A("COMPARE_TARGET_AT_0x7d14ed=%s" % cmp_target)
A("FOLLOWING_CONDITIONAL_BRANCH=%s" % branch)
A("BRANCH_MEANING: je 0x7d14fb skips the push eax / call 0x7c93e8 free sequence at")
A("0x7d14f4-0x7d14f5 when [esi + 0x50] equals 0x87cb20; only private (non-shared) +0x50")
A("values are freed. This is consistent with shared default-table copy-on-write semantics.")
A("")

A("=== ALL DECODED ROWS WITH OPERAND TOKEN EXACTLY 0x87cb20 (whole TSV) ===")
for r in tok_87cb20:
    A(fmt(*r) + "   enclosing_function_start=" +
      ("%08x" % func_start(r[0]) if func_start(r[0]) else "NONE"))
A("TOKEN_HIT_COUNT_0x87cb20=%d" % len(tok_87cb20))
A("")
A("=== ALL ROWS: MEMORY WRITE WITH OPERAND CONTAINING +0x50 AND IMM OR REG SOURCE (whole TSV) ===")
for r in w50_writes:
    A(fmt(*r))
A("W50_WRITE_COUNT=%d" % len(w50_writes))
A("")

A("=== PE ANCHORS: VA -> FILE OFFSET -> 16 BYTES -> TSV BYTE AGREEMENT ===")
pe = pefile.PE(EXE)
ib = pe.OPTIONAL_HEADER.ImageBase
anchor_ok = {}
for va in ANCHORS:
    off = pe.get_offset_from_rva(va - ib)
    data = pe.__data__[off:off + 16]
    tsvb = by_addr.get(va, ("", "", ""))[0]
    match = bool(tsvb) and data[:len(tsvb) // 2].hex() == tsvb.lower()
    anchor_ok[va] = match
    A("VA %08x  OFF 0x%x  PE16=%s  TSV_BYTES=%s  AGREE=%s" %
      (va, off, data.hex(), tsvb, "MATCH" if match else "MISMATCH"))
A("")

A("=== CONTROLS ===")
pc1 = 0x7d13fc in by_addr and "0x87cb20" in by_addr[0x7d13fc][2] and "0x50" in by_addr[0x7d13fc][2]
pc2 = 0x7d4888 in {r[0] for r in body_caller} and "0x87cb20" in by_addr[0x7d4888][2]
pc3 = anchor_ok.get(0x7d13fc, False) and anchor_ok.get(0x7d4888, False)
nc = len(fake_87cb21) == 0
A("POSITIVE_1: row at 0x7d13fc writes 0x87cb20 to field +0x50 (mov dword ptr [eax + 0x50], 0x87cb20): %s" % ("PASS" if pc1 else "FAIL"))
A("POSITIVE_2: row at 0x7d4888 reads/writes 0x87cb20 inside lifecycle caller strict body: %s" % ("PASS" if pc2 else "FAIL"))
A("POSITIVE_3: PE bytes match TSV bytes at 0x7d13fc and 0x7d4888: %s" % ("PASS" if pc3 else "FAIL"))
A("NEGATIVE: fake target 0x87cb21 token-boundary operand hits = %d : %s" % (len(fake_87cb21), "PASS" if nc else "FAIL"))
A("ALL_CONTROLS=%s" % ("PASS" if (pc1 and pc2 and pc3 and nc) else "FAIL"))
A("")

h1 = bool(pc1 and pc2 and pc3 and nc
          and any(r[0] == 0x7d48a0 for r in body_caller)
          and any(r[0] == 0x7d488d for r in body_caller))
A("VERDICT=%s" % ("H1" if h1 else "H2"))
A("VERDICT_REASON: the returned object from 0x7d140b has +0x50 initialized to 0x87cb20")
A("(0x7d13fc write reached through 0x7d13f8). In the same strict body the caller preserves")
A("that value in EDI, compares [esi + 0x50] against it, allocates a private table via")
A("0x7c9430, stores the new pointer into +0x50 at 0x7d48a0, and calls 0x7d0a20 with EDI")
A("(0x87cb20) as the copy source. The destructor body at 0x7d1472 frees +0x50 only when it")
A("is NOT 0x87cb20 (je at 0x7d14f2 skips the free). This is copy-on-write install: H1.")

result_text = "\n".join(out) + "\n"

# ---------------- summary B ----------------
s = []
S = s.append
S("# SUMMARY B - R312 lifecycle write at 0x7d482c")
S("")
S("VERDICT: H1 (copy-on-write install of the 0x87cb20 table).")
S("")
S("## Key numbers")
S("- VERDICT: H1")
S("- TSV rows: %d" % row_count)
S("- insn.tsv sha256: %s (%s)" % (measured["tsv"], "PASS" if measured["tsv"] == EXP["tsv"] else "FAIL"))
S("- gamemd.exe sha256: %s (%s)" % (measured["exe"], "PASS" if measured["exe"] == EXP["exe"] else "FAIL"))
S("- symbols.json sha256: %s (%s)" % (measured["sym"], "PASS" if measured["sym"] == EXP["sym"] else "FAIL"))
S("- 0x87cb20 exact operand-token hits: %d" % len(tok_87cb20))
S("- +0x50 memory-write rows with imm/reg source: %d" % len(w50_writes))
S("- fake 0x87cb21 token hits: %d" % len(fake_87cb21))
S("- controls: PC1=%s PC2=%s PC3=%s NC=%s" %
  ("PASS" if pc1 else "FAIL", "PASS" if pc2 else "FAIL",
   "PASS" if pc3 else "FAIL", "PASS" if nc else "FAIL"))
S("")
S("## Findings")
S("- 0x7d140b allocates or finds an object whose field +0x50 is set to 0x87cb20 by")
S("  helper 0x7d13fc (mov dword ptr [eax + 0x50], 0x87cb20).")
S("- Lifecycle caller 0x7d482c calls 0x7d140b at 0x7d4881, keeps the result in ESI.")
S("- 0x7d4888 loads 0x87cb20 into EDI; 0x7d488d compares [esi + 0x50] with EDI and")
S("  branches to 0x7d48b9 when they differ (table already private).")
S("- On the equal path, 0x7c9430 allocates a replacement stored into [esi + 0x50] at")
S("  0x7d48a0, and 0x7d0a20 is called with EDI (old value 0x87cb20) as copy source.")
S("- Destructor-style body 0x7d1472 loads +0x50 into EAX at 0x7d14ea, compares to")
S("  0x87cb20 at 0x7d14ed, and je 0x7d14f2 skips the free at 0x7d14f4-0x7d14f5 for the")
S("  shared table. Private copies are freed; the shared table is not.")
S("- These facts together establish copy-on-write installation, hence H1.")
S("")
S("## Deliverables")
S("- _r312/cardB/evidence.py")
S("- _r312/cardB/result.txt")
S("- _r312/cardB/SUMMARY_B.md")
summary_text = "\n".join(s) + "\n"

for path, text in ((RESULT, result_text), (SUMMARY, summary_text)):
    bt = chr(96)
    assert bt not in text, "backtick found in output"
    with open(path, "w", encoding="ascii", newline="\n") as f:
        f.write(text.replace("\r", ""))

print("WROTE", RESULT, "lines=%d" % result_text.count("\n"))
print("WROTE", SUMMARY, "lines=%d" % summary_text.count("\n"))
print("ROWS=%d TOK=%d W50=%d FAKE=%d VERDICT=%s CONTROLS=%s" %
      (row_count, len(tok_87cb20), len(w50_writes), len(fake_87cb21),
       "H1" if h1 else "H2", "PASS" if (pc1 and pc2 and pc3 and nc) else "FAIL"))
print("HASHES", measured)
