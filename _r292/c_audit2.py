# R292-C audit pass 2. Read-only. Streams insn.tsv once.
import re, bisect
from collections import Counter, defaultdict

TSV = "_r281_lead/insn.tsv"
MEM = re.compile(r'(byte ptr |word ptr |dword ptr |qword ptr )?\[([^\]]*)\]')
ABS = re.compile(r'^0x[0-9a-f]+$')
READMN = {"cmp", "test", "push", "call", "jmp", "bt", "or", "and", "xor", "add", "sub", "inc", "dec", "movzx", "movsx"}
CMPISH = {"cmp", "test"}

CALLT = set(); ROWS = 0
REFS = []            # (addr, mn, op, size, rw, base, off)
P85 = []             # push 0x85
CALLS = []           # (addr, target)
RETS = []
WIN = [(0x5b7090,0x5b7200),(0x5c4c00,0x5c4e50),(0x5dcb00,0x5dce00),
       (0x5e1200,0x5e1460),(0x696f00,0x697040),(0x697c00,0x697e00),
       (0x687f00,0x688200),(0x696900,0x696b00),(0x796d00,0x797100),
       (0x6ad600,0x6ad700),(0x69b800,0x69ba00)]
WINHIT = []          # (addr, mn, op, size, off, base)

def inwin(a):
    for lo, hi in WIN:
        if lo <= a < hi: return True
    return False

with open(TSV, "r", encoding="utf-8", errors="replace") as f:
    for line in f:
        ROWS += 1
        p = line.rstrip("\n").split("\t")
        if len(p) < 4: continue
        a = int(p[0], 16); mn = p[2]; op = p[3]
        if mn.startswith("ret"): RETS.append(a)
        if mn == "call" and ABS.match(op):
            CALLT.add(int(op, 16)); CALLS.append((a, int(op, 16)))
        if mn == "push" and op.startswith("0x85"):
            P85.append(a)
        if "[" not in op: continue
        for m in MEM.finditer(op):
            inner = m.group(2)
            mm = re.search(r'[+-] 0x([0-9a-f]+)$', inner)
            if not mm: continue
            off = int(mm.group(1), 16)
            base = inner.split()[0]
            size = (m.group(1) or "none").strip().replace(" ptr", "")
            dst = (op[:m.start()].strip() == "")
            if mn in CMPISH: rw = "R"
            elif dst: rw = "W"
            else: rw = "R"
            if off in (0x1ec, 0x1ed, 0x1ee, 0x1ef):
                REFS.append((a, mn, op, size, rw, base, off))
            if inwin(a) and size in ("byte", "word"):
                WINHIT.append((a, mn, op, size, off, base))
            break

CALLT = sorted(CALLT)
def fent(a):
    i = bisect.bisect_right(CALLT, a) - 1
    return CALLT[i] if i >= 0 else None
def nxt(a):
    i = bisect.bisect_right(CALLT, a)
    return CALLT[i] if i < len(CALLT) else None

print("ROWS=%d CALLT=%d RETS=%d" % (ROWS, len(CALLT), len(RETS)))
print("push 0x85 count=%d" % len(P85))
print("call 0x7c8e17 count=%d ; call 0x50b730 count=%d ; call 0x53ecb0 count=%d ; call 0x501640 count=%d" % (
    len([1 for (a,t) in CALLS if t==0x7c8e17]),
    len([1 for (a,t) in CALLS if t==0x50b730]),
    len([1 for (a,t) in CALLS if t==0x53ecb0]),
    len([1 for (a,t) in CALLS if t==0x501640])))
for t in (0x53ecb0, 0x53ee70, 0x53ed60, 0x7c8e17, 0x735060, 0x687f10, 0x6880b0):
    print("fent(0x%06x)=0x%06x next=0x%06x" % (t, fent(t), nxt(fent(t))))

# push 0x85 -> call 0x7c8e17 pairing within 7 insns
cal = sorted(CALLS)
ci = [t for a,t in cal]
pa = sorted(P85)
pairs = 0; unp = []
for a in pa:
    i = bisect.bisect_right([x for x,_ in cal], a)
    ok = False
    for (ca, ct) in cal[i:i+7]:
        if ct == 0x7c8e17: ok = True; break
    if ok: pairs += 1
    else: unp.append(a)
print("push85-paired=%d unpaired=%s" % (pairs, ["0x%x"%x for x in unp]))

BA = (0x689e90, nxt(0x689e90) - 1); BB = (0x64c380, nxt(0x64c380) - 1)
print("BODY_A=0x%x..0x%x bytes=0x%x | rets=%s | callers=%s" % (
    BA[0], BA[1], BA[1]-BA[0]+1, ["0x%x"%r for r in RETS if BA[0]<=r<=BA[1]],
    ["0x%x"%a for (a,t) in CALLS if t==BA[0]]))
print("BODY_B=0x%x..0x%x bytes=0x%x | rets=%s | callers=%s" % (
    BB[0], BB[1], BB[1]-BB[0]+1, ["0x%x"%r for r in RETS if BB[0]<=r<=BB[1]],
    ["0x%x"%a for (a,t) in CALLS if t==BB[0]]))
print("first-ret spans: A 0x%x..0x%x=0x%x bytes ; B 0x%x..0x%x=0x%x bytes" % (
    BA[0], 0x68ad65, 0x68ad65-BA[0]+1, BB[0], 0x64cc5e, 0x64cc5e-BB[0]+1))

# refs inside bodies
for nm,(lo,hi) in (("A",BA),("B",BB)):
    for off in (0x1ec,0x1ed,0x1ee,0x1ef):
        sel = [r for r in REFS if lo<=r[0]<=hi and r[6]==off]
        print("REF %s +0x%x = %d" % (nm, off, len(sel)))
        for r in sel: print("   0x%08x %-5s %-32s %s %s/%s" % (r[0], r[1], r[2], r[3], r[5], r[4]))

# census 0x1ec
print("\n== 0x1ec census (mnemonic-aware) ==")
cnt = Counter(); acc = defaultdict(list)
for r in REFS:
    if r[6] != 0x1ec: continue
    cnt[(r[3], r[4])] += 1; acc[(r[3], r[4])].append(r)
for k in sorted(cnt): print("  %-6s %s = %d" % (k[0], k[1], cnt[k]))
def st(size, rw, pred=None):
    L = acc.get((size, rw), [])
    if pred: L = [r for r in L if pred(r)]
    return set(r[0] for r in L)
bR = st("byte","R"); dR = st("dword","R"); wR = st("word","R"); nR = st("none","R")
print("  byteR=%d dwordR=%d wordR=%d noneR=%d" % (len(bR),len(dR),len(wR),len(nR)))
print("  byteW=%d dwordW=%d wordW=%d" % (len(st("byte","W")),len(st("dword","W")),len(st("word","W"))))
print("  byteR mnemonics=%s" % sorted(Counter(r[1] for r in acc[("byte","R")]).items()))
print("  dwordR mnemonics=%s" % sorted(Counter(r[1] for r in acc[("dword","R")]).items()))
print("  byteW mnemonics=%s" % sorted(Counter(r[1] for r in acc[("byte","W")]).items()))
print("  dwordW mnemonics=%s" % sorted(Counter(r[1] for r in acc[("dword","W")]).items()))
print("  byteR cmpish=%d ; byteR stackbase=%d ; byteR nonstack=%d ; byteR nonstack-nocmp=%d" % (
    len(st("byte","R",lambda r: r[1] in CMPISH)),
    len(st("byte","R",lambda r: r[5] in ("esp","ebp"))),
    len(st("byte","R",lambda r: r[5] not in ("esp","ebp"))),
    len(st("byte","R",lambda r: r[5] not in ("esp","ebp") and r[1] not in CMPISH))))
print("  dwordR callindirect=%d ; dwordR stackbase=%d ; dwordR nonstack=%d ; dwordR nonstack-nocall=%d" % (
    len(st("dword","R",lambda r: r[1]=="call")),
    len(st("dword","R",lambda r: r[5] in ("esp","ebp"))),
    len(st("dword","R",lambda r: r[5] not in ("esp","ebp"))),
    len(st("dword","R",lambda r: r[5] not in ("esp","ebp") and r[1]!="call"))))
print("  byteW addrs=%s" % ["0x%x"%x for x in sorted(st("byte","W"))])
print("  dwordW addrs=%s" % ["0x%x"%x for x in sorted(st("dword","W"))])
print("  noneR rows=%s" % ["0x%x %s"%(r[0],r[2]) for r in acc[("none","R")]][:6])
print("  0x1ed census=%s" % sorted(Counter((r[3],r[4]) for r in REFS if r[6]==0x1ed).items()))
print("  0x1ed addrs R=%s" % ["0x%x"%r[0] for r in REFS if r[6]==0x1ed and r[4]=="R"])
print("  0x1ed addrs W=%s" % ["0x%x"%r[0] for r in REFS if r[6]==0x1ed and r[4]=="W"])
print("  0x1ee census=%s" % sorted(Counter((r[3],r[4]) for r in REFS if r[6]==0x1ee).items()))

# diff vs report lists
rep = open("_r292/A_REPORT.md", encoding="utf-8").read()
def grab(header):
    i = rep.index(header); lines = rep[i:].split("\n")[1:]
    out = []; started = False
    for line in lines:
        if not line.strip():
            if started: break
            continue
        started = True
        out += [int(x,16) for x in re.findall(r'0x([0-9a-f]{8})', line)]
    return out
bl = grab("byte 读地址清单"); dl = grab("dword 读地址清单")
print("\n== diff vs A_REPORT lists ==  report byte=%d dword=%d" % (len(bl), len(dl)))
for nm, rs, mine in (("byteR", set(bl), bR), ("dwordR", set(dl), dR)):
    print("  %s report-only=%s" % (nm, ["0x%x"%x for x in sorted(rs-mine)]))
    print("  %s mine-only=%s" % (nm, ["0x%x"%x for x in sorted(mine-rs)]))

# B6: byte/word accesses in descriptor windows
print("\n== B6 byte/word disp histogram inside descriptor windows ==")
h = Counter()
for (a,mn,op,size,off,base) in WINHIT:
    if off <= 0x90: h[off] += 1
print("  offsets:", sorted(h.items()))
print("  non-dword rows at off>0x7b and <=0x90:")
for r in WINHIT:
    if 0x7b < r[4] <= 0x90:
        print("   0x%08x %-5s %-34s %s +0x%x base=%s" % (r[0], r[1], r[2], r[3], r[4], r[5]))
