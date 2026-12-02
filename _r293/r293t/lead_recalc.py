import hashlib
import json
import re
import struct

EXE = "ra2bench/gamemd.exe"
TSV = "_r281_lead/insn.tsv"
SYM = "out/reverse/symbols.json"
EXPECT_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"

rows = []
with open(TSV, "r", encoding="utf-8", errors="replace") as f:
    for line in f:
        p = line.rstrip("\n").split("\t")
        if len(p) >= 4:
            rows.append((int(p[0], 16), p[1], p[2], p[3]))
idx = {r[0]: i for i, r in enumerate(rows)}

b = open(EXE, "rb").read()
pe = struct.unpack_from("<I", b, 0x3C)[0]
assert b[pe:pe + 4] == b"PE\0\0"
coff = pe + 4
nsec = struct.unpack_from("<H", b, coff + 2)[0]
opt = coff + 20
sizeopt = struct.unpack_from("<H", b, coff + 16)[0]
base = struct.unpack_from("<I", b, opt + 28)[0]
secs = []
for i in range(nsec):
    o = opt + sizeopt + i * 40
    nm = b[o:o + 8].rstrip(b"\0").decode("ascii", "replace")
    vs, va, rs, ro = struct.unpack_from("<IIII", b, o + 8)
    secs.append((nm, base + va, vs, ro, rs))

def rawbytes(va, n):
    for nm, s, vs, ro, rs in secs:
        if s <= va < s + vs:
            return b[ro + (va - s):ro + (va - s) + n]
    return b""

d = json.load(open(SYM, "r", encoding="utf-8"))
vtas = set()
for cv in d["classes"].values():
    v = cv.get("vtable_va") if isinstance(cv, dict) else None
    if v is not None:
        vtas.add(int(v, 16) if isinstance(v, str) else int(v))

def func_boundary(site):
    i = idx[site]
    j = i - 1
    while j >= 0 and rows[j][2] != "ret":
        j -= 1
    k = j + 1
    while k < i and rows[k][2] in ("nop", "nopw", "nopd"):
        k += 1
    e = i
    while e < len(rows) and rows[e][2] != "ret":
        e += 1
    return rows[k][0], rows[e][0], e - k + 1

P = []
F = []
def ck(label, cond, detail):
    (P if cond else F).append((label, detail))

sha = hashlib.sha256(b).hexdigest()
ck("E1-exe-sha", sha == EXPECT_SHA, sha[:16])
ck("E1-tsv-rows", len(rows) == 1392706, len(rows))
ck("E1-tsv-ascending", all(rows[i][0] < rows[i + 1][0] for i in range(len(rows) - 1)), "ok")
ck("E1-classes", len(d["classes"]) == 988, len(d["classes"]))
ck("E1-vtable-distinct", len(vtas) == 954, len(vtas))
ck("E1-0x7eed20", 0x7eed20 in vtas, "yes")

SITES = [0x490556, 0x5D7F56, 0x5F1966, 0x5D5D59]
EXPECT_BYTES = {
    0x490556: "8b4e383bcf7406",
    0x5D7F56: "8b4e3885c97406",
    0x5F1966: "8b4e383bcf7409",
    0x5D5D59: "8b4e383bcb7406",
}
for s in SITES:
    ent, ret, n = func_boundary(s)
    rb = rawbytes(s, 7).hex()
    tsvb = "".join(rows[idx[s] + k][1] for k in range(3))
    ck("E2-bytes-raw-%x" % s, rb == EXPECT_BYTES[s], rb)
    ck("E2-bytes-tsv-%x" % s, tsvb == EXPECT_BYTES[s], tsvb)
    ck("E2-raw-tsv-agree-%x" % s, rb == tsvb, rb)
print("BOUNDARIES")
for s in SITES:
    ent, ret, n = func_boundary(s)
    print(hex(s), "entry", hex(ent), "firstret", hex(ret), "n", n)
ck("E2-entry-490490", func_boundary(0x490556)[0] == 0x490490, "ok")
ck("E2-n-630", func_boundary(0x490556)[2] == 630, "ok")

i0, i1 = idx[0x4904A6], idx[0x4908C8]
back = []
ff = []
disp = {}
for i in range(i0, i1 + 1):
    a, by, m, op = rows[i]
    if m.startswith("j"):
        try:
            t = int(op.split()[0], 16)
            if t <= a:
                back.append((hex(a), by, m, hex(t)))
        except ValueError:
            pass
    if m == "call" and by in ("ff10", "ff12"):
        ff.append((hex(a), by, op))
    for mm in re.finditer(r"\[(?:eax|ebx|ecx|edx|esi|edi|ebp|esp)(?: \+ (0x[0-9a-f]+))?\]", op):
        k = mm.group(1) or "0x0"
        disp[k] = disp.get(k, 0) + 1
ck("E3-no-backward-jump", len(back) == 0, len(back))
ck("E3-ff-calls-56", len(ff) == 56, len(ff))
ck("E3-all-ff-disp0", all(op == "dword ptr [edx]" or op == "dword ptr [eax]" for _, _, op in ff), "ok")
ck("E3-writeback-490563", rows[idx[0x490563]][1] == "897e38", rows[idx[0x490563]][1])

from collections import Counter
c = Counter()
sites_by_form = {}
for i in range(len(rows) - 2):
    if rows[i][1] != "8b4e38":
        continue
    if rows[i + 1][2] not in ("cmp", "test") or not rows[i + 2][2].startswith("j"):
        continue
    c[rows[i + 1][1]] += 1
    sites_by_form.setdefault(rows[i + 1][1], []).append(rows[i][0])
ck("E5-narrow-3bcf-2", c["3bcf"] == 2, dict(c))
ck("E5-narrow-85c9-8", c["85c9"] == 8, dict(c))
ck("E5-narrow-3bcb-4", c["3bcb"] == 4, dict(c))

for a, want in [(0x490494, "33ff"), (0x5F1964, "33ff"), (0x5D5D25, "33db")]:
    ck("E4-zero-seed-%x" % a, rows[idx[a]][1] == want, rows[idx[a]][1])

# Card B definition: mov r32,[r32+0x38] with a 3-byte opcode (6 hex chars, starts 8b),
# second instruction cmp/test encoded as 3bcf/85c9/3bcb, no third-instruction condition in Card B.
wide = {"3bcf": [], "85c9": [], "3bcb": []}
pat38b = re.compile(r"^(e(?:ax|bx|cx|dx|si|di|bp|sp)),\s*dword ptr \[e(?:ax|bx|cx|dx|si|di|bp|sp) \+ 0x38\]$")
for i in range(len(rows) - 1):
    if rows[i][2] != "mov" or not pat38b.match(rows[i][3]):
        continue
    if len(rows[i][1]) != 6 or not rows[i][1].startswith("8b"):
        continue
    f = rows[i + 1][1]
    if f in wide:
        wide[f].append(rows[i][0])
ck("E6-wide-3bcf-3", len(wide["3bcf"]) == 3, [hex(x) for x in wide["3bcf"]])
ck("E6-wide-85c9-16", len(wide["85c9"]) == 16, len(wide["85c9"]))
ck("E6-wide-3bcb-4", len(wide["3bcb"]) == 4, len(wide["3bcb"]))
ck("E6-59e2f2-wide-3bcf", 0x59E2F2 in wide["3bcf"], "yes")

# Call-site provenance: 0x490490 is a ConvertClass helper (lead-session increment).
e8sites = []
for i in range(len(rows) - 1):
    a, by, m, op = rows[i]
    if m == "call" and by.startswith("e8") and len(by) == 10:
        rel = struct.unpack("<i", bytes.fromhex(by[2:]))[0]
        if a + 5 + rel == 0x490490:
            e8sites.append(a)
ck("E7-e8-calls-490490-3", e8sites == [0x49040A, 0x4911DF, 0x49121A], [hex(x) for x in e8sites])
cc = d["classes"].get("ConvertClass", {})
ck("E7-0x7e5358-ConvertClass", int(cc.get("vtable_va", "0"), 16) == 0x7E5358, cc.get("vtable_va"))
ck("E7-ConvertClass-vfunc-491210", cc.get("vfuncs") == ["00491210"], cc.get("vfuncs"))
vptr_installs = [rows[i][0] for i in range(len(rows))
                 if rows[i][2] == "mov" and "0x7e5358" in rows[i][3]]
ck("E7-3-vptr-installs", vptr_installs == [0x48E93B, 0x490404, 0x491214], [hex(x) for x in vptr_installs])
ck("E7-callers-install-vptr", rows[idx[0x490404]][1] == "c70658537e00" and rows[idx[0x491214]][1] == "c70658537e00", "ok")

print("WIDE FORMS")
for k, v in wide.items():
    print(k, len(v), [hex(x) for x in v[:20]])
print("DISP TOP", sorted(disp.items(), key=lambda x: -x[1])[:12])
print("SELF-CHECK totals: %d PASS, %d FAIL" % (len(P), len(F)))
for label, detail in F:
    print("FAIL", label, detail)
assert not F
