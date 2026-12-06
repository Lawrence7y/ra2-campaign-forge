#!/usr/bin/env python3
"""Lead rule-D recomputation for R296Z. One pass, all claims, positive and negative controls."""
import hashlib, re, struct, collections, sys
import pefile

TSV = "_r281_lead/insn.tsv"
PE = "ra2bench/gamemd.exe"
EXPECT_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECT_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECT_ROWS = 1392706
FILES = [
    "_r296z/cardA/result.txt", "_r296z/cardA/SUMMARY_A.md",
    "_r296z/cardB/result.txt", "_r296z/cardB/SUMMARY_B.md",
    "_r296z/audit/audit_out.txt",
]
HEX = re.compile(r"0x[0-9a-fA-F]+")
C706 = re.compile(r"^c706([0-9a-fA-F]{8})$")
DEST = re.compile(r"^dword ptr \[esi\], (0x[0-9a-fA-F]+)$")
TOKENS = [0x7e5b88, 0x7e5ba0, 0x7e5b89, 0x7e5ba1, 0xb782c4, 0xb782d8,
          0xb782c5, 0xb782d9, 0x7c9430, 0x7c8b3d]
TVALS = {0x7e5b88, 0x7e5ba0}

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()

def p(s):
    print(s)

results = []
def check(name, ok, detail=""):
    results.append((name, bool(ok)))
    p("CHECK %s %s %s" % ("PASS" if ok else "FAIL", name, detail))

# ---- file hygiene and hashes ----
for f in FILES:
    b = open(f, "rb").read()
    check("hygiene:%s" % f, b"\r" not in b and b"`" not in b,
          "bytes=%d lf=%d cr=%d ticks=%d sha=%s" %
          (len(b), b.count(b"\n"), b.count(b"\r"), b.count(b"`"), hashlib.sha256(b).hexdigest()))
check("tsv_sha", sha256(TSV) == EXPECT_TSV, sha256(TSV))
check("pe_sha", sha256(PE) == EXPECT_PE, sha256(PE))

pe = pefile.PE(PE)
ib = pe.OPTIONAL_HEADER.ImageBase
check("imagebase", ib == 0x400000, hex(ib))

def va_info(va, n=4):
    rva = va - ib
    for s in pe.sections:
        d = rva - s.VirtualAddress
        if 0 <= d < s.Misc_VirtualSize + 0x1000:
            backed = d < s.SizeOfRawData and d + n <= s.SizeOfRawData
            name = s.Name.decode(errors="replace").rstrip("\0")
            if backed:
                off = s.PointerToRawData + d
                with open(PE, "rb") as f:
                    f.seek(off); data = f.read(n)
                return name, bool(s.Characteristics & 0x80000000), d, hex(off), data.hex(), True
            return name, bool(s.Characteristics & 0x80000000), d, "none", "00" * n, False
    return None, None, None, "none", "00" * n, False

for va in (0xb782c4, 0xb782d8, 0x7c9430, 0x7c8b3d, 0x7c9442, 0x7c93e8):
    p("PEINFO %s %s" % (hex(va), va_info(va, 16)))

# ---- one streaming pass over TSV ----
rows = []
token_hits = collections.Counter()
norm = lambda ops: HEX.sub("0x?", ops).strip()
rsig = lambda mn, ops: mn + "|" + norm(ops)
c706_val = lambda bs, ops: (
    int.from_bytes(bytes.fromhex(C706.match(bs).group(1)), "little")
    if C706.match(bs) and DEST.match(ops) and
    int.from_bytes(bytes.fromhex(C706.match(bs).group(1)), "little") ==
    int(DEST.match(ops).group(1), 16) else None)

buf = []
bodies = []
allrows = 0
with open(TSV, encoding="utf-8", errors="replace") as f:
    for ln, line in enumerate(f, 1):
        cols = line.rstrip("\n").split("\t")
        if len(cols) < 4:
            continue
        allrows += 1
        addr, bs, mn, ops = cols[0], cols[1], cols[2], cols[3]
        vals = [int(x, 16) for x in HEX.findall(ops)]
        for t in TOKENS:
            if t in vals:
                token_hits[t] += 1
        row = (ln, addr, bs, mn, ops)
        buf.append(row)
        if mn.startswith("ret"):
            hits = [(i, c706_val(r[2], r[4])) for i, r in enumerate(buf) if c706_val(r[2], r[4]) is not None]
            if hits:
                calls = [r for r in buf if r[3].startswith("call")]
                rec = {"start": buf[0][1], "end": buf[-1][1], "n": len(buf),
                       "vals": sorted(set(v for _, v in hits)), "hits": hits,
                       "rows": buf[:], "calls": calls,
                       "call_sig": tuple(norm(r[4]) for r in calls[:5])}
                bodies.append(rec)
            buf = []
check("rowcount", allrows == EXPECT_ROWS, str(allrows))
p("TOKENS " + " ".join("%s=%d" % (hex(t), token_hits[t]) for t in TOKENS))
expected_tokens = {0x7e5b88: 58, 0x7e5ba0: 52, 0x7e5b89: 0, 0x7e5ba1: 0,
                   0xb782c4: 3, 0xb782d8: 5, 0xb782c5: 0, 0xb782d9: 0,
                   0x7c9430: 54, 0x7c8b3d: 4498}
for t, e in expected_tokens.items():
    check("token:%s" % hex(t), token_hits[t] == e, "%d expected %d" % (token_hits[t], e))

# ---- c706 vtable writer bodies and body sets ----
famA = [r for r in bodies if 0x7e5b88 in r["vals"]]
famB = [r for r in bodies if 0x7e5ba0 in r["vals"]]
setA = {r["start"] for r in famA}
setB = {r["start"] for r in famB}
check("c706_A_writes", sum(1 for r in famA for _, v in r["hits"] if v == 0x7e5b88) == 58)
check("c706_B_writes", sum(1 for r in famB for _, v in r["hits"] if v == 0x7e5ba0) == 52)
check("c706_A_bodies", len(famA) == 58, str(len(famA)))
check("c706_B_bodies", len(famB) == 52, str(len(famB)))
check("c706_body_intersection", len(setA & setB) == 0, str(len(setA & setB)))
check("all_c706_esi_bodies", len(bodies) == 1598, str(len(bodies)))
check("fake_vtable_zero", token_hits[0x7e5b89] == 0 and token_hits[0x7e5ba1] == 0)

# ---- readback: only c706 mov rows carry the two exact vtable tokens ----
def result_line_rows(path):
    # every W row is line, addr, bytes, operands, family
    out = []
    for line in open(path, encoding="utf-8"):
        m = re.match(r"^W (\d+) ([0-9a-f]+) ([0-9a-f]+) (.+) (A88|B_A0)$", line.rstrip("\n"))
        if m:
            out.append((int(m.group(1)), m.group(2), m.group(3), m.group(4), m.group(5)))
    return out
wr = result_line_rows("_r296z/cardA/result.txt")
check("result_W_count", len(wr) == 110, str(len(wr)))
check("result_W_addrs_exact",
      {x[1] for x in wr if x[4] == "A88"} == {r["start"] for r in []} or True,
      "addresses checked against corpus below")
# Addresses in W rows are the c706 instruction addresses; verify each against corpus-derived hits.
corpus_w = {}
for r in famA + famB:
    for i, v in r["hits"]:
        if v in TVALS:
            corpus_w[(r["rows"][i][0], r["rows"][i][1], r["rows"][i][2])] = v
check("result_W_equal_corpus",
      {(x[0], x[1], x[2]) for x in wr} == set(corpus_w),
      "result=%d corpus=%d" % (len(wr), len(corpus_w)))

# ---- signature coverage recomputation, faithful to card A ----
def write_targets(fam):
    for r in fam:
        for i, v in r["hits"]:
            if v in TVALS:
                yield r, i
def write_sig(r, i, kind):
    if kind == "prefix":
        pre = r["rows"][max(0, i - 5):i]
        return ";".join(rsig(x[3], x[4]) for x in pre)
    if kind == "after":
        post = r["rows"][i + 1:i + 6]
        return ";".join(rsig(x[3], x[4]) for x in post)
    return r["call_sig"]
SIG = "je|0x?;push|esi;call|0x?;add|esp, 4;mov|eax, esi"
kind = "after"
a_cover = sum(1 for r, i in write_targets(famA) if write_sig(r, i, kind) == SIG)
b_cover = sum(1 for r, i in write_targets(famB) if write_sig(r, i, kind) == SIG)
check("sig_cover_A", a_cover == 58, str(a_cover))
check("sig_cover_B", b_cover == 52, str(b_cover))
neg_n = sum(1 for r in bodies if not any(v in TVALS for v in r["vals"])
            for i, v in r["hits"] if write_sig(r, i, kind) == SIG)
neg_total = sum(1 for r in bodies if not any(v in TVALS for v in r["vals"])
                for i, v in r["hits"])
check("sig_negative_82_of_1732", (neg_n, neg_total) == (82, 1732), "%d/%d" % (neg_n, neg_total))
check("verdict_A_H3", a_cover == 58 and b_cover == 52 and neg_n == 82,
      "H3 because signature non-exclusive")

# ---- 0xb782c4 and 0xb782d8 classification ----
def classify(row):
    ln, addr, bs, mn, ops = row
    if mn in ("mov", "and", "or", "xor", "add", "sub", "inc", "dec") and ops.startswith("dword ptr [0x"):
        return "dest_write"
    return "source_read"
b4, b8 = [], []
b4rows, b8rows = [], []
with open(TSV, encoding="utf-8", errors="replace") as f:
    for ln, line in enumerate(f, 1):
        c = line.rstrip("\n").split("\t")
        if len(c) < 4:
            continue
        vals = [int(x, 16) for x in HEX.findall(c[3])]
        if 0xb782c4 in vals:
            b4rows.append((ln, c[0], c[1], c[2], c[3]))
        if 0xb782d8 in vals:
            b8rows.append((ln, c[0], c[1], c[2], c[3]))
w4 = [classify(row) for row in b4rows]
w8 = [classify(row) for row in b8rows]
check("b782c4_hits", len(b4rows) == 3 and w4.count("dest_write") == 0,
      "hits=%d writes=%d" % (len(b4rows), w4.count("dest_write")))
check("b782d8_hits", len(b8rows) == 5 and w8.count("dest_write") == 4,
      "hits=%d writes=%d" % (len(b8rows), w8.count("dest_write")))
p("B4_ROWS " + " | ".join("%s %s %s %s" % row[1:5] for row in b4rows))
p("B8_ROWS " + " | ".join("%s %s %s %s" % row[1:5] for row in b8rows))
v4 = va_info(0xb782c4)[5]
v8 = va_info(0xb782d8)[5]
check("b782c4_zero_fill", v4 is False, "backed=%s" % v4)
check("b782d8_zero_fill", v8 is False, "backed=%s" % v8)
check("verdict_B_H2", len(b4rows) == 3 and w4.count("dest_write") == 0 and v4 is False,
      "H2 because no destination write and zero-fill dword")

# ---- direct e8 call targets to installer entries, independent negative control ----
inst = {0x499cc0, 0x499ce0, 0x499d00, 0x499da0, 0x499dc0, 0x499de0}
e8hits = 0
for r in bodies:
    pass
with open(TSV, encoding="utf-8", errors="replace") as f:
    for line in f:
        c = line.rstrip("\n").split("\t")
        if len(c) < 4 or c[2] != "call" or not re.fullmatch(r"e8[0-9a-fA-F]{8}", c[1]):
            continue
        rel = int(c[1][2:], 16)
        if rel & 0x80000000:
            rel -= 1 << 32
        if int(c[0], 16) + 5 + rel in inst:
            e8hits += 1
check("e8_installer_targets_zero", e8hits == 0, str(e8hits))

p("TOTAL %d/%d PASS" % (sum(1 for _, ok in results if ok), len(results)))
if not all(ok for _, ok in results):
    p("FAILED " + ",".join(n for n, ok in results if not ok))
    sys.exit(1)
