# R292-C pass 4: final targeted checks. Read-only.
import re, bisect
from collections import Counter, defaultdict
import pefile, capstone

TSV="_r281_lead/insn.tsv"
PE="ra2bench/gamemd.exe"
DATA=open(PE,"rb").read()
_pe=pefile.PE(PE,fast_load=True); IB=_pe.OPTIONAL_HEADER.ImageBase
SECS=[(s.Name.rstrip(b"\x00").decode(),s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData) for s in _pe.sections]
def r2o(va):
    rva=va-IB
    for n,v,sz,pr in SECS:
        if v<=rva<v+sz: return pr+(rva-v)
def rd(va,n):
    o=r2o(va); return DATA[o:o+n] if o is not None else b""
MD=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); MD.detail=False
def show(va,size,lab=""):
    print("-- %s 0x%08x-%08x"%(lab,va,va+size))
    for a,sz,mn,op in MD.disasm_lite(rd(va,size),va):
        print("  %08x  %-20s %s %s"%(a," ".join("%02x"%b for b in rd(a,sz)),mn,op))

MEM=re.compile(r'(byte ptr |word ptr |dword ptr |qword ptr )?\[([^\]]*)\]')
ABS=re.compile(r'^0x[0-9a-f]+$')
CALLT=set(); CALLS=[]; ROWS=0; REFS=[]; VECUSE=[]
order=[]
with open(TSV,encoding="utf-8",errors="replace") as f:
    for line in f:
        ROWS+=1
        p=line.rstrip("\n").split("\t")
        if len(p)<4: continue
        a=int(p[0],16); mn=p[2]; op=p[3]; by=p[1]
        order.append((a,mn,op,by))
        if mn=="call" and ABS.match(op):
            CALLT.add(int(op,16)); CALLS.append((a,int(op,16)))
        if "0xa8da78" in op: VECUSE.append((a,mn,op))
        if "[" not in op: continue
        m=MEM.search(op)
        inner=m.group(2)
        mm=re.search(r'[+-] 0x([0-9a-f]+)$',inner)
        if not mm: continue
        off=int(mm.group(1),16)
        if off not in (0x1ec,0x1ed,0x1ee,0x1ef): continue
        size=(m.group(1) or "none").strip().replace(" ptr","")
        base=inner.split()[0]; pre=op[:m.start()].strip()
        rw="R" if (mn in("cmp","test","push","call","jmp","bt") or pre) else "W"
        REFS.append((a,mn,op,size,rw,base,off,by))
CALLT=sorted(CALLT)
def fent(a):
    i=bisect.bisect_right(CALLT,a)-1
    return CALLT[i] if i>=0 else None
def nxt(a):
    i=bisect.bisect_right(CALLT,a)
    return CALLT[i] if i<len(CALLT) else None
print("ROWS=%d CALLT=%d"%(ROWS,len(CALLT)))

print("\n== extra dword writes at +0x1ec NOT in A_REPORT's 7 ==")
rep7={0x5f7134,0x5f8bea,0x5f92b5,0x6112ec,0x665916,0x669805,0x6f2cd5}
for r in REFS:
    if r[6]==0x1ec and r[3]=="dword" and r[4]=="W" and r[0] not in rep7:
        print("  0x%08x %-5s %-40s %s base=%s fent=0x%x"%(r[0],r[1],r[2],r[7],r[5],fent(r[0])))
print("  report-7 all present as dword W?",
      [hex(x) for x in rep7 if not any(r[0]==x and r[3]=="dword" and r[4]=="W" for r in REFS)])

print("\n== the 12 esp-based byte reads excluded from A's 92 ==")
print("  fent set:", sorted(set(hex(fent(r[0])) for r in REFS if r[6]==0x1ec and r[3]=="byte" and r[4]=="R" and r[5] in ("esp","ebp"))))

print("\n== 0xa8da78 vector uses (loads/stores) ==")
for a,mn,op in VECUSE: print("  0x%08x %-5s %s"%(a,mn,op))

print("\n== 0x735060 body (wide copy into +0x00) ==")
show(0x735060,0x34,"0x735060")
print("\n== 0x69b840 context (+0x84 address taken) ==")
show(0x69b820,0x60,"0x69b820")
print("\n== 0x69a310 / 0x4fce00 context signature ==")
show(0x69a310,0x30,"0x69a310 head")
print("\n== 0x697c00 loop head (vector 0x2840 used by +0x73 reset) ==")
show(0x697bb1,0x50,"0x697bb1")

print("\n== A/B string anchors (raw) ==")
def cstr(va,n=64): return rd(va,n).split(b"\x00")[0]
for va in (0x824fd8,0x837e04,0x820e0c,0x824e28,0x837f40,0x83de68,0x83de70,0x8374a0):
    print("  0x%x %r"%(va,cstr(va)))

print("\n== global 0xa8b380 neighbourhood: dword writes to 0xa8b380..0xa8b3b0 ==")
for a,mn,op,by in order:
    if mn!="mov" or "dword ptr [0xa8b3" not in op: continue
    mm=re.search(r'0xa8b3([0-9a-f]{2})',op)
    if mm: pass
print("  (skipped; buffer extent not determinable from insn stream alone)")

print("\n== first-ret vs body arithmetic ==")
for lo,nx,ret,claim in ((0x689e90,0x68ad70,0x68ad65,0xed8),(0x64c380,0x64cda0,0x64cc5e,0x8e1)):
    print("  0x%x body->0x%x len=0x%x | to-first-ret 0x%x = 0x%x | report claims 0x%x | delta=%d"%(
        lo,nx-1,nx-lo,ret,ret-lo+1,claim,claim-(ret-lo+1)))
