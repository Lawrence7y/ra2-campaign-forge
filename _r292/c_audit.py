# R292-C read-only cross-family audit. Single streaming pass over _r281_lead/insn.tsv.
import re, bisect
from collections import Counter

TSV = "_r281_lead/insn.tsv"
PE  = "ra2bench/gamemd.exe"
DATA = open(PE, "rb").read()

RANGES = [
    ("A1set 0x68ace0-0x68ad30", 0x68ace0, 0x68ad30),
    ("A3A4 0x64c8e0-0x64caa0", 0x64c8e0, 0x64caa0),
    ("B1 0x5b7090-0x5b7200", 0x5b7090, 0x5b7200),
    ("B2a 0x53ecb0-0x53ece0", 0x53ecb0, 0x53ece0),
    ("B2b 0x53ee70-0x53eef8", 0x53ee70, 0x53eef8),
    ("B3a 0x696f90-0x696fc0", 0x696f90, 0x696fc0),
    ("B3b 0x687f20-0x687f48", 0x687f20, 0x687f48),
    ("B4 0x687f50-0x687fc8", 0x687f50, 0x687fc8),
    ("B5 0x697cf0-0x697d40", 0x697cf0, 0x697d40),
    ("B6a 0x5c4d09-0x5c4e10", 0x5c4d09, 0x5c4e10),
    ("B6b 0x5e12a2-0x5e1460", 0x5e12a2, 0x5e1460),
    ("B6c 0x696f00-0x697040", 0x696f00, 0x697040),
    ("A2a 0x50b700-0x50b760", 0x50b700, 0x50b760),
    ("A2b 0x500bb0-0x500bf0", 0x500bb0, 0x500bf0),
    ("A2c 0x50a5c0-0x50a620", 0x50a5c0, 0x50a620),
]
RD = {lab: [] for lab, _, _ in RANGES}

WIDE_FNS = [(0x5b7090,0x5b7200),(0x5c4c00,0x5c4e50),(0x5dcb00,0x5dce00),
            (0x5e1200,0x5e1460),(0x696f00,0x697040),(0x697c00,0x697e00),
            (0x687f00,0x688200),(0x696900,0x696b00),(0x796d00,0x797100),
            (0x6ad600,0x6ad700),(0x69b800,0x69ba00)]
WIDE_HITS = []; GLOBAL_HI = 0

MEM = re.compile(r'(byte ptr |word ptr |dword ptr |qword ptr )?\[([^\]]*)\]')
ABS = re.compile(r'^0x[0-9a-f]+$')
PUSH = re.compile(r'^0x([0-9a-f]+)$')

CALLT = set()
CALLROWS = []      # (addr, op) for all direct call <abs>
HIT = []           # rows mentioning 0x1ec or 0x1ee as operand text
PUSH8 = []         # all rows: push 0x8xxxxx
RETS = []          # all rows: ret*
ROWS = 0

with open(TSV, "r", encoding="utf-8", errors="replace") as f:
    for line in f:
        ROWS += 1
        p = line.rstrip("\n").split("\t")
        if len(p) < 4: continue
        a = int(p[0], 16); mn = p[2]; op = p[3]
        if mn == "call":
            if ABS.match(op):
                CALLT.add(int(op, 16)); CALLROWS.append((a, int(op, 16)))
        if mn.startswith("ret"):
            RETS.append(a)
        if mn == "push":
            m = PUSH.match(op)
            if m:
                v = int(m.group(1), 16)
                if 0x800000 <= v <= 0x8ffffff: PUSH8.append((a, v))
        if "0x1ec" in op or "0x1ee" in op:
            HIT.append((a, mn, op))
        for lab, ra, rb in RANGES:
            if ra <= a < rb:
                RD[lab].append((a, mn, op, p[1])); break
        for m2 in MEM.finditer(op):
            inner = m2.group(2)
            mm = re.search(r'([+-]) 0x([0-9a-f]+)$', inner)
            if not mm: continue
            dv = int(mm.group(2), 16)
            if not (0x7c <= dv <= 0x86): continue
            base = inner.split()[0]
            if base in ("esp", "ebp"): continue
            GLOBAL_HI += 1
            for wa, wb in WIDE_FNS:
                if wa <= a < wb:
                    WIDE_HITS.append((a, mn, op)); break
            break

CALLT = sorted(CALLT)
def fent(a):
    i = bisect.bisect_right(CALLT, a) - 1
    return CALLT[i] if i >= 0 else None
def nxt(a):
    i = bisect.bisect_right(CALLT, a)
    return CALLT[i] if i < len(CALLT) else None

print("ROWS=%d CALLT=%d CALLROWS=%d PUSH8=%d RETS=%d" % (ROWS, len(CALLT), len(CALLROWS), len(PUSH8), len(RETS)))
for t in (0x689e90, 0x68ad0c, 0x64c380, 0x64c9f4, 0x64c4fb, 0x50b730, 0x64c505):
    print("fent(0x%06x)=0x%06x  next(0x%06x)=0x%06x" % (t, fent(t), fent(t), nxt(fent(t))))

BA = (0x689e90, nxt(0x689e90) - 1)
BB = (0x64c380, nxt(0x64c380) - 1)
for nm, (lo, hi) in (("A", BA), ("B", BB)):
    print("BODY %s = 0x%06x..0x%06x bytes=0x%x" % (nm, lo, hi, hi - lo + 1))
    print("  inner call targets: %s" % ["0x%x" % c for c in CALLT if lo < c <= hi])
    print("  rets in body: %s" % ["0x%x" % r for r in RETS if lo <= r <= hi])
    print("  push 0x8xxxxx in body: %d" % len([1 for (a, v) in PUSH8 if lo <= a <= hi]))
    print("  callers of 0x%x: %s" % (lo, ["0x%x" % a for (a, t) in CALLROWS if t == lo]))

def parse(op, off):
    for m in MEM.finditer(op):
        inner = m.group(2)
        if re.search(r'\b%s\b' % off, inner):
            w = (m.group(1) or "none").strip()
            rw = "W" if op[m.end():].startswith(", ") else "R"
            return w, rw, inner
    return None

for nm, (lo, hi) in (("A", BA), ("B", BB)):
    for off in ("0x1ec", "0x1ee", "0x1ed"):
        sel = [x for x in HIT if lo <= x[0] <= hi and re.search(r'\b%s\b' % off, x[2]) and "[" in x[2]]
        print("REF body %s off %s = %d" % (nm, off, len(sel)))
        for a, mn, op in sel:
            c = parse(op, off)
            print("   0x%08x %-6s %-34s -> %s/%s [%s]" % (a, mn, op, c[0], c[1], c[2]))

# ---------- corpus-wide 0x1ec census ----------
def census(off):
    cnt = Counter(); acc = {}
    for (a, mn, op) in HIT:
        if "[" not in op or not re.search(r'\b%s\b' % off, op): continue
        c = parse(op, off)
        if not c: continue
        w, rw, inner = c
        base = inner.split()[0]
        k = (w, rw)
        cnt[k] += 1
        acc.setdefault(k, []).append((a, mn, base))
    return cnt, acc

cnt, acc = census("0x1ec")
for k in sorted(cnt): print("1EC %-10s %s = %d" % (k[0], k[1], cnt[k]))
def S(w, rw, filt=None):
    L = acc.get((w, rw), [])
    if filt: L = [x for x in L if filt(x)]
    return set(x[0] for x in L)
bR = S("byte ptr","R"); dR = S("dword ptr","R"); wR = S("word ptr","R"); nR = S("none","R")
bW = S("byte ptr","W"); dW = S("dword ptr","W")
print("SETS byteR=%d dwordR=%d wordR=%d noneR=%d byteW=%d dwordW=%d" % (len(bR),len(dR),len(wR),len(nR),len(bW),len(dW)))
print("byteW addrs: %s" % ["0x%x"%x for x in sorted(bW)])
print("dwordW addrs: %s" % ["0x%x"%x for x in sorted(dW)])
print("byteR by mnemonic: %s" % sorted(Counter(x[1] for x in acc[("byte ptr","R")]).items()))
print("dwordR by mnemonic: %s" % sorted(Counter(x[1] for x in acc[("dword ptr","R")]).items()))
print("byteR stack-base=%d nonstack=%d" % (
    len([x for x in acc[("byte ptr","R")] if x[2] in ("esp","ebp")]),
    len([x for x in acc[("byte ptr","R")] if x[2] not in ("esp","ebp")])))
print("byteR cmp-form=%d -> byteR-minus-cmp=%d" % (
    len([x for x in acc[("byte ptr","R")] if x[1]=="cmp"]),
    len(bR - S("byte ptr","R", lambda x: x[1]=="cmp"))))
print("dwordR call-indirect=%d -> dwordR-minus-call=%d" % (
    len([x for x in acc[("dword ptr","R")] if x[1]=="call"]),
    len(dR - S("dword ptr","R", lambda x: x[1]=="call"))))
print("dwordR stack-base=%d nonstack=%d" % (
    len([x for x in acc[("dword ptr","R")] if x[2] in ("esp","ebp")]),
    len([x for x in acc[("dword ptr","R")] if x[2] not in ("esp","ebp")])))
c2, a2 = census("0x1ee")
print("1EE census: %s" % sorted(c2.items()))

# diff vs A_REPORT lists
rep = open("_r292/A_REPORT.md", encoding="utf-8").read()
def grab(header):
    i = rep.index(header); seg = rep[i:].split("\n")
    out = []
    for line in seg[1:]:
        if not line.strip(): break
        out += [int(x,16) for x in re.findall(r'0x([0-9a-f]{8})', line)]
    return out
bl = set(grab("byte 读地址清单")); dl = set(grab("dword 读地址清单"))
print("REPORT lists byte=%d dword=%d" % (len(bl), len(dl)))
for nm, rs, mi in (("byteR", bl, bR), ("dwordR", dl, dR)):
    print("%s report-only=%s" % (nm, ["0x%x"%x for x in sorted(rs-mi)]))
    print("%s mine-only=%s" % (nm, ["0x%x"%x for x in sorted(mi-rs)]))

# ---------- dump ranges ----------
for lab, ra, rb in RANGES:
    print("\n==== %s ====" % lab)
    for a, mn, op, by in RD[lab]:
        print("%08x  %-20s %s %s" % (a, by, mn, op))

print("\n==== WIDE disp 0x7c..0x86 (non stack/ebp) total=%d, in descriptor windows=%d ====" % (GLOBAL_HI, len(WIDE_HITS)))
for a, mn, op in WIDE_HITS:
    print("%08x  %-6s %s" % (a, mn, op))

print("\n==== PUSH8 in B bodies with text ====")
def cstr(va):
    # rva->off
    import pefile
    return None
