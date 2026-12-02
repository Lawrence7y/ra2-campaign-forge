# R292-C audit pass 3: exact 口径 reconstruction + raw-byte evidence. Read-only.
import re, bisect
from collections import Counter, defaultdict
import pefile

TSV = "_r281_lead/insn.tsv"
PE = "ra2bench/gamemd.exe"
DATA = open(PE, "rb").read()
_pe = pefile.PE(PE, fast_load=True); IB = _pe.OPTIONAL_HEADER.ImageBase
SECS = [(s.Name.rstrip(b"\x00").decode(), s.VirtualAddress,
         max(s.Misc_VirtualSize, s.SizeOfRawData), s.PointerToRawData) for s in _pe.sections]
def r2o(va):
    rva = va - IB
    for n, v, sz, pr in SECS:
        if v <= rva < v + sz: return pr + (rva - v)
def rd(va, n):
    o = r2o(va); return DATA[o:o+n] if o is not None else b""
def cstr(va, n=64):
    b = rd(va, n); return b.split(b"\x00")[0]

MEM = re.compile(r'(byte ptr |word ptr |dword ptr |qword ptr )?\[([^\]]*)\]')
ABS = re.compile(r'^0x[0-9a-f]+$')
READMN = {"cmp","test","push","call","jmp","bt","or","and","xor","add","sub","inc","dec","movzx","movsx","cmpsb","cmpsw","cmpsd","lodsb","scasb","lea","xchg"}

CALLT = set(); CALLS = []; INS = []   # INS: (addr, mn, op) ordered, only for window lookups
REFS = []
P85 = []
ROWS = 0
IDX = {}   # addr -> (mn,op,by) for the last ~40 insns (window lookups)
order = []

with open(TSV, "r", encoding="utf-8", errors="replace") as f:
    for line in f:
        ROWS += 1
        p = line.rstrip("\n").split("\t")
        if len(p) < 4: continue
        a = int(p[0],16); mn = p[2]; op = p[3]; by = p[1]
        order.append((a, mn, op, by))
        if mn == "call" and ABS.match(op):
            CALLT.add(int(op,16)); CALLS.append((a,int(op,16)))
        if mn == "push" and op.startswith("0x85"):
            P85.append(len(order)-1)
        if "[" not in op: continue
        m = MEM.search(op)
        inner = m.group(2)
        mm = re.search(r'[+-] 0x([0-9a-f]+)$', inner)
        if not mm: continue
        off = int(mm.group(1),16)
        if off not in (0x1ec,0x1ed,0x1ee,0x1ef): continue
        size = (m.group(1) or "none").strip().replace(" ptr","")
        base = inner.split()[0]
        prefix = op[:m.start()].strip()
        if mn in ("cmp","test","push","call","jmp","bt","cmpsb","cmpsw"):
            rw = "R"
        elif prefix == "":
            rw = "W"
        else:
            rw = "R"
        REFS.append((a, mn, op, size, rw, base, off, by))

CALLT = sorted(CALLT)
def fent(a):
    i = bisect.bisect_right(CALLT,a)-1
    return CALLT[i] if i>=0 else None
def nxt(a):
    i = bisect.bisect_right(CALLT,a)
    return CALLT[i] if i<len(CALLT) else None

print("ROWS=%d CALLT=%d push85=%d" % (ROWS, len(CALLT), len(P85)))

# --- push 0x85 pairing using instruction window (not call window) ---
print("\n== push 0x85 pairing (5-instruction lookahead, ordered) ==")
paired = []; unp = []
for i in P85:
    a = order[i][0]
    ok = False
    for j in range(i+1, min(i+6, len(order))):
        if order[j][1] == "call" and order[j][2] == "0x7c8e17":
            ok = True; paired.append((a, order[j][0])); break
    if not ok: unp.append((a, order[i+1][1] if i+1<len(order) else "?", order[i+1][2] if i+1<len(order) else "?"))
print("paired=%d unpaired=%d" % (len(paired), len(unp)))
print("unpaired:", ["0x%x -> %s %s" % u for u in unp])
print("paired: %s" % ["0x%x->0x%x" % x for x in paired])

# --- descriptor function union ---
bodies = set()
for (pa, ca) in paired:
    fe = fent(ca)
    bodies.add((fe, nxt(fe)))
print("\n== fent union of the %d paired sites: %d distinct bodies ==" % (len(paired), len(bodies)))
for lo, hi in sorted(bodies):
    print("  0x%x..0x%x bytes=0x%x" % (lo, hi, hi-lo))

def inbodies(a, bs):
    for lo,hi in bs:
        if lo <= a < hi: return True
    return False

# --- B6: byte/word accesses inside ALL descriptor bodies, 0x00..0x90, non-stack base ---
print("\n== B6 byte/word disp accesses (non esp/ebp base) in descriptor bodies, disp 0x7c..0x86 ==")
hits = []
for (a,mn,op,by) in order:
    if "[" not in op: continue
    if not inbodies(a, bodies): continue
    m = MEM.search(op)
    if not m: continue
    size = (m.group(1) or "").strip()
    if size not in ("byte ptr","word ptr"): continue
    inner = m.group(2); base = inner.split()[0]
    if base in ("esp","ebp"): continue
    mm = re.search(r'[+-] 0x([0-9a-f]+)$', inner)
    if not mm: continue
    off = int(mm.group(1),16)
    if 0x7c <= off <= 0x86: hits.append((a,mn,op,by,size,off,base))
for h in hits: print("  0x%08x %-5s %-32s %s %s +0x%x base=%s" % (h[0],h[1],h[2],h[3],h[4],h[5],h[6]))
print("  count=%d (this is the ONLY evidence bearing on '0x7f..0x84 无字段写站点')" % len(hits))

print("\n== B6b all non-stack byte/word disps in descriptor bodies, histogram ==")
hh = Counter()
for (a,mn,op,by) in order:
    if "[" not in op: continue
    if not inbodies(a, bodies): continue
    m = MEM.search(op)
    if not m: continue
    size = (m.group(1) or "").strip()
    if size not in ("byte ptr","word ptr"): continue
    inner = m.group(2); base = inner.split()[0]
    if base in ("esp","ebp"): continue
    mm = re.search(r'[+-] 0x([0-9a-f]+)$', inner)
    if not mm: continue
    hh[int(mm.group(1),16)] += 1
print("  ", sorted(hh.items()))

# --- +0x34 / +0x28 conflict check ---
print("\n== +0x28 / +0x34 / +0x38 / +0x39 writers in descriptor bodies ==")
for off in (0x28,0x2c,0x30,0x34,0x38,0x39):
    rows=[]
    for (a,mn,op,by) in order:
        if "[" not in op: continue
        if not inbodies(a, bodies): continue
        m = MEM.search(op)
        if not m: continue
        inner = m.group(2); base = inner.split()[0]
        mm = re.search(r'[+-] 0x([0-9a-f]+)$', inner)
        if not mm or int(mm.group(1),16)!=off: continue
        prefix = op[:m.start()].strip()
        rw = "W" if prefix=="" and mn not in ("cmp","test") else "R"
        if rw=="W": rows.append((a,mn,op,by))
    print("  +0x%02x W: %s" % (off, ["0x%x %s"%(r[0],r[2]) for r in rows]))

# --- vector destinations of each paired alloc site ---
print("\n== container vector per alloc site (next 0x60 bytes window) ==")
for (pa,ca) in paired[:8]:
    print("  alloc 0x%x:" % ca)
    j = [k for k,(a,mn,op,by) in enumerate(order) if a==ca][0]
    for k in range(j, min(j+70, len(order))):
        a,mn,op,by = order[k]
        if "0xa8da" in op and "mov" in mn and "[" in op and "*4]" in op:
            print("     0x%08x %s %s" % (a,mn,op)); break

# --- A6 口径 reconstruction ---
print("\n== A6 exact 口径 ==")
rep = open("_r292/A_REPORT.md", encoding="utf-8").read()
def grab(h):
    i = rep.index(h); out=[]; st=False
    for line in rep[i:].split("\n")[1:]:
        if not line.strip():
            if st: break
            continue
        st=True; out += [int(x,16) for x in re.findall(r'0x([0-9a-f]{8})', line)]
    return set(out)
rB = grab("byte 读地址清单"); rD = grab("dword 读地址清单")
def sel(off,size,rw,pred=None):
    L=[r for r in REFS if r[6]==off and r[3]==size and r[4]==rw]
    if pred: L=[r for r in L if pred(r)]
    return L
bR = sel(0x1ec,"byte","R"); dR = sel(0x1ec,"dword","R")
print("byteR total=%d  (mov=%d cmp=%d)  stack=%d nonstack=%d" % (
    len(bR), len([r for r in bR if r[1]=="mov"]), len([r for r in bR if r[1]=="cmp"]),
    len([r for r in bR if r[5] in ("esp","ebp")]), len([r for r in bR if r[5] not in ("esp","ebp")])))
print("byteR set - report(92) = %s" % ["0x%x"%r[0] for r in bR if r[0] not in rB])
print("   those excluded rows:")
for r in bR:
    if r[0] not in rB: print("      0x%08x %-5s %-34s base=%s" % (r[0],r[1],r[2],r[5]))
print("   report(92) - byteR set = %s" % ["0x%x"%x for x in sorted(rB - set(r[0] for r in bR))])
print("dwordR total=%d (mnem: %s) stack=%d nonstack=%d ; call-form=%d" % (
    len(dR), sorted(Counter(r[1] for r in dR).items()),
    len([r for r in dR if r[5] in ("esp","ebp")]), len([r for r in dR if r[5] not in ("esp","ebp")]),
    len([r for r in dR if r[1]=="call"])))
print("   report(68) only: %d entries ; mine-only: %s" % (
    len(rD - set(r[0] for r in dR)), ["0x%x"%x for x in sorted(set(r[0] for r in dR)-rD)]))
print("   REPORT set == dwordR non-stack incl call ? ", rD == set(r[0] for r in dR if r[5] not in ("esp","ebp")))
print("   report∩callform=%d ; report dwordR non-call=%d" % (
    len(rD & set(r[0] for r in dR if r[1]=="call")), len(rD) - len(rD & set(r[0] for r in dR if r[1]=="call"))))
print("byteW=%s" % ["0x%x"%r[0] for r in sel(0x1ec,"byte","W")])
print("dwordW=%s" % ["0x%x"%r[0] for r in sel(0x1ec,"dword","W")])
print("word reads=%d word writes=%d" % (len(sel(0x1ec,"word","R")), len(sel(0x1ec,"word","W"))))
print("1EE byteR=%d byteW=%d ; 1EF byteR=%d" % (
    len(sel(0x1ee,"byte","R")), len(sel(0x1ee,"byte","W")), len(sel(0x1ef,"byte","R"))))

# --- raw bytes for the required evidence rows ---
print("\n== RAW BYTES (require: addr / bytes / disasm) ==")
import capstone
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); MD.detail=False
def show(va, size, lab=""):
    print("-- %s 0x%08x-%08x" % (lab, va, va+size))
    for a,sz,mn,op in MD.disasm_lite(rd(va,size), va):
        print("  %08x  %-18s %s %s" % (a, " ".join("%02x"%b for b in rd(a,sz)), mn, op))
show(0x64c4e0,0x40,"A3 fallback chain")
show(0x64c9e0,0xb0,"A4 clear point")
show(0x64cc30,0x18,"A3 skip target")
show(0x68ad00,0x28,"A1 write")
show(0x5b70a5,0x55,"B1 alloc+ctor")
show(0x53ecb0,0x24,"B2 ctor")
show(0x53ee70,0x90,"B2 cmp")
show(0x696f90,0x24,"B3 setter")
show(0x687f20,0x20,"B3 -3 filter")
show(0x687f60,0x70,"B4 min loop")
show(0x697cf0,0x50,"B5 reset")
show(0x69b835,0x30,"B6 lea +0x84 context")
show(0x5e1355,0x60,"+0x28 12-byte writer")
print("\n== strings ==")
for va,nm in ((0x824fd8,"Computer"),(0x837e04,"Removing a player"),
              (0x820e0c,"Processing EXIT"),(0x824e28,"PlayerControl"),
              (0x837f40,"Moving EXIT event"),(0x83de68,"Header")):
    print("  0x%x %-22s %r" % (va, nm, cstr(va)))
