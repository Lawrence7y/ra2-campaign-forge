import os, sys, re, bisect

BASE = "/home/t628/projects/ra2-campaign-forge"
os.chdir(BASE)
sys.path.insert(0, "_r287b")
from lib import rd, dis, show

ADDR = []
INS = {}
with open("_r281_lead/insn.tsv", encoding="utf-8", errors="replace") as f:
    for line in f:
        p = line.rstrip("\n").split("\t")
        a = int(p[0], 16)
        ADDR.append(a)
        INS[a] = (p[1], p[2], p[3])

HEXOP = re.compile(r"^0x([0-9a-fA-F]+)$")
CALLT = sorted({int(HEXOP.match(op).group(1), 16)
                for a, (raw, mn, op) in INS.items()
                if mn == "call" and HEXOP.match(op)})


def fent(a):
    i = bisect.bisect_right(CALLT, a) - 1
    return CALLT[i] if i >= 0 else None


def il(a):
    raw, mn, op = INS[a]
    return "%08x  %-22s %-8s %s" % (a, raw, mn, op)


def cstr(va, n=200):
    b = rd(va, n)
    return b.split(b"\x00")[0].decode("latin-1", "replace") if b else "<unmapped>"


def window(a0, a1, tag):
    i = bisect.bisect_left(ADDR, a0)
    j = bisect.bisect_right(ADDR, a1)
    print("--- %s %08x..%08x ---" % (tag, a0, a1))
    for k in range(i, j):
        print(il(ADDR[k]))


L = []
def P(s=""):
    L.append(str(s))


def cap(a0, a1, tag):
    P("--- %s %08x..%08x ---" % (tag, a0, a1))
    i = bisect.bisect_left(ADDR, a0)
    j = bisect.bisect_right(ADDR, a1)
    for k in range(i, j):
        P(il(ADDR[k]))


# 1) 0x689e90: the Header / StartX / StartY anchor strings vs 0x68ad0c
P("=== 0x689e90: Header / StartX / StartY anchor strings (push 0x8xxxxx) ===")
for a in ADDR:
    if not (0x689E90 <= a <= 0x68AD65):
        continue
    raw, mn, op = INS[a]
    m = HEXOP.match(op)
    if mn != "push" or not m:
        continue
    v = int(m.group(1), 16)
    if not (0x800000 <= v <= 0x8FFFFF):
        continue
    s = cstr(v)
    if re.search(r"Header|StartX|StartY|Start|House|Player|Scene|Map|Mission|Coord|Location|Cell|Edge|Camera|Share|Difficulty", s, re.I):
        P(" %08x  %-22s %-8s %s  -> %s  %s" %
          (a, raw, mn, op, s, "BEFORE" if a < 0x68AD0C else "AFTER"))
P()

P("=== 0x689e90 entry first 24 insns ===")
i = bisect.bisect_left(ADDR, 0x689E90)
for k in range(i, i + 24):
    P(il(ADDR[k]))
P()

P("=== caller 0x687853 owner function ===")
P("fent(0x687853)=%08x" % fent(0x687853))
cap(0x687830, 0x687868, "caller context")
P()

# 2) 0x64c9f4 after-context (reset sequence) and 0x64c4fb branch destination
P("=== 0x64c9f4 after-context (0x64c9d0..0x64ca60) ===")
cap(0x64C9D0, 0x64CA60, "reset sequence")
P()
P("=== 0x64c513 branch destination (0x64c513..0x64c560) ===")
cap(0x64C513, 0x64C560, "player-side branch")
P()
P("=== 0x64cc3d branch destination (0x64cc3d..0x64cc60) ===")
cap(0x64CC3D, 0x64CC60, "non-player branch")
P()

P("=== 0x501640 identity: first 0x40 bytes (called right after 0x64c9f4) ===")
for a, sz, mn, op in dis(0x501640, 0x40):
    P(" %08x  %-22s %s %s" % (a, " ".join("%02x" % b for b in rd(a, sz)), mn, op))
P()

# 3) mode global 0xa8b238 writers
P("=== writers of mode global 0xa8b238 ===")
for a in ADDR:
    raw, mn, op = INS[a]
    if mn == "mov" and op.rstrip().endswith("[0xa8b238]"):
        P(il(a))
P()

# 4) distinguishing +0x1EC vs +0x1ED in 0x687f10 / 0x50a5c0
P("=== 0x687f10 0x1ec/0x1ed write sites ===")
for t in (0x6880AD, 0x68810F, 0x6881B1):
    P("fent(%08x)=%08x" % (t, fent(t)))
    cap(t - 12, t + 14, "site %08x" % t)
P()
P("=== 0x50a5c0 0x1ec/0x1ed write sites ===")
for t in (0x50A5D0, 0x50A5F4, 0x50A5FB):
    cap(t - 8, t + 12, "site %08x" % t)
P()
P("=== 0x500b40 INI PlayerControl site ===")
cap(0x500BB4, 0x500BE6, "INI PlayerControl")
P("=== 0x5012ec save side ===")
cap(0x5012E2, 0x501300, "save PlayerControl")
P()

# 5) byte readers grouped by owning function, with identity string of that function
P("=== +0x1EC byte readers grouped by function (identity hint from push literals) ===")
groups = {}
for a in ADDR:
    raw, mn, op = INS[a]
    if "[esp" in op or mn == "mov":
        # include mov src-side reads; exclude pure stores
        parts = op.split(",", 1)
        if mn == "mov" and len(parts) == 2 and re.search(r"\+\s*0x1ec\]", parts[0], re.I):
            continue
    if not re.search(r"\+\s*0x1ec\]", op, re.I):
        continue
    groups.setdefault(fent(a), []).append(a)
for fn in sorted(groups, key=lambda x: (x is None, x)):
    hint = []
    if fn is not None:
        i = bisect.bisect_left(ADDR, fn)
        for k in range(i, min(i + 600, len(ADDR))):
            a = ADDR[k]
            if fent(a) != fn:
                break
            raw, mn, op = INS[a]
            m = HEXOP.match(op)
            if mn == "push" and m:
                v = int(m.group(1), 16)
                if 0x800000 <= v <= 0x8FFFFF:
                    s = cstr(v, 60)
                    if len(s) > 3 and not any(ord(c) < 32 for c in s):
                        hint.append(s)
                        if len(hint) >= 2:
                            break
    P(" fn=%-8s n=%-3d hints=%s addrs=%s" %
      (("%08x" % fn) if fn else "?", len(groups[fn]), " | ".join(hint),
       " ".join("%08x" % a for a in groups[fn])))
P()

# controls
assert fent(0x68AD0C) == 0x689E90
assert fent(0x64C9F4) == 0x64C380
assert not any("0x1ee]" in op and re.search(r"\+\s*0x1ec\]", op, re.I)
               for a, (raw, mn, op) in INS.items()), "0x1ee control failed"
assert INS[0x500BDD][2] == "byte ptr [ebx + 0x1ed], al", "INI writes 0x1ed control failed"
assert INS[0x68AD18][2] == "byte ptr [eax + 0x1ed], 1", "pair set control failed"
P("ASSERTIONS: PASS")

with open("_r292/a_context.txt", "w", encoding="utf-8") as f:
    f.write("\n".join(L) + "\n")
print("WROTE _r292/a_context.txt lines=%d" % len(L))
for line in L:
    if line.startswith("===") or line.startswith("ASSERTIONS") or "fent(0x" in line:
        print(line)
print("=== key anchors ===")
for line in L:
    if re.search(r"Header|StartX|StartY|BEFORE|fn=0064c380|fn=0050b730|hint", line, re.I):
        print(line[:300])
