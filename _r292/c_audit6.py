# R292-C pass 6: final. Read-only.
import re, bisect
from collections import Counter, defaultdict
import pefile, capstone
TSV="_r281_lead/insn.tsv"; PE="ra2bench/gamemd.exe"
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
        print("  %08x  %-18s %s %s"%(a," ".join("%02x"%b for b in rd(a,sz)),mn,op))

MEM=re.compile(r'(byte ptr |word ptr |dword ptr |qword ptr )?\[([^\]]*)\]')
ABS=re.compile(r'^0x[0-9a-f]+$')
CALLT=set(); CALLS=[]; ROWS=0; W73=[]; W34=[]; W28=[]; order=[]
DESCB=[(0x5b7090,0x5b7360),(0x5bac60,0x5bb290),(0x5c3ec0,0x5c4f30),(0x5dc350,0x5dd8a0),
       (0x5dd8a0,0x5de360),(0x5e00b0,0x5e2340),(0x5e87a0,0x5e8a20),(0x6acee0,0x6adc20),
       (0x789b60,0x78a470),(0x796de0,0x796ed0),(0x796ed0,0x796fc0),(0x796fc0,0x797640),
       (0x7a41a0,0x7ac500)]
def ind(a_):
    return any(lo<=a_<hi for lo,hi in DESCB)
with open(TSV,encoding="utf-8",errors="replace") as f:
    for line in f:
        ROWS+=1
        p=line.rstrip("\n").split("\t")
        if len(p)<4: continue
        a=int(p[0],16); mn=p[2]; op=p[3]; by=p[1]
        order.append((a,mn,op,by))
        if mn=="call" and ABS.match(op):
            CALLT.add(int(op,16)); CALLS.append((a,int(op,16)))
        if "[" not in op: continue
        m=MEM.search(op); inner=m.group(2); base=inner.split()[0]
        mm=re.search(r'[+-] 0x([0-9a-f]+)$',inner)
        if not mm: continue
        off=int(mm.group(1),16); pre=op[:m.start()].strip()
        w="R" if (pre or mn in("cmp","test","call","jmp","push")) else "W"
        if off==0x73 and base not in ("esp","ebp") and w=="W": W73.append((a,mn,op,by))
        if off==0x34 and base not in ("esp","ebp") and ind(a): W34.append((a,mn,op,by))
        if off==0x28 and base not in ("esp","ebp") and ind(a): W28.append((a,mn,op,by))
CALLT=sorted(CALLT)
def fent(a):
    i=bisect.bisect_right(CALLT,a)-1; return CALLT[i] if i>=0 else None
def nxt(a):
    i=bisect.bisect_right(CALLT,a); return CALLT[i] if i<len(CALLT) else None
print("ROWS=%d CALLT=%d"%(ROWS,len(CALLT)))
print("fent(0x687853)=0x%x (A_REPORT claims 0x686b20)"%fent(0x687853))
print("fent(0x7c8e17)=0x%x size=0x%x"%(fent(0x7c8e17),nxt(fent(0x7c8e17))-fent(0x7c8e17)))

print("\n### all non-stack WRITES to disp +0x73 (is any value != -1?)")
for x in W73: print("  0x%08x %-5s %-40s %s"%(x[0],x[1],x[2],x[3]))

print("\n### disp +0x34 writes inside descriptor bodies")
for x in W34: print("  0x%08x %-5s %-40s %s"%(x[0],x[1],x[2],x[3]))

print("\n### disp +0x28 writes inside descriptor bodies (incl unaligned base+eax*4)")
n=0
for a,mn,op,by in order:
    if not ind(a): continue
    if "[" not in op: continue
    for m in MEM.finditer(op):
        inner=m.group(2); base=inner.split()[0]
        if base in ("esp","ebp"): continue
        mm=re.search(r'[+-] 0x([0-9a-f]+)$',inner)
        if not mm: continue
        if int(mm.group(1),16) in (0x28,0x2c,0x30,0x32,0x33) and op[:m.start()].strip()=="":
            n+=1; print("  0x%08x %-5s %-40s %s"%(a,mn,op,by))
print("  count=%d"%n)
print("### lea [reg+0x28] call 0x53ed60 sites")
for a,mn,op,by in order:
    if mn=="call" and op=="0x53ed60": print("  0x%08x"%a)

print("\n### 0x53eef7 tail of 0x53ee70")
show(0x53eef7,0x40,"53eef7")
print("\n### 0x53ed60 (the other +0x28 consumer, never mentioned in B_REPORT)")
show(0x53ed60,0x40,"53ed60")
print("\n### 0x5dcf80..0x5dcfb0  (is 0x5dcfa2 a real instruction boundary?)")
show(0x5dcf80,0x40,"5dcf80")
print("\n### 0x68e0.. src"); show(0x5dcf60,0x60,"5dcf60")
print("\n### 0x7a5440 context of call [edx+0x84]"); show(0x7a5440,0x30,"7a5440")
print("\n### 0x78a3e0 context of call [eax+0x7c]"); show(0x78a3e0,0x30,"78a3e0")
print("\n### 0x5c6120 (B calls it the vector dtor)"); show(0x5c6120,0x34,"5c6120")
print("\n### 0x7c8e17 (allocator?)"); show(0x7c8e17,0x20,"7c8e17")
print("\n### 0x6880b0..0x6880e0 (B's +0x53 citations)"); show(0x6880b0,0x40,"6880b0")
print("\n### 0x687f97..0x687fb0 (mark-used byte)"); show(0x687f97,0x1a,"687f97")
print("\n### 0x50b700 head (A2 §6 claims 139 call sites)")
show(0x50b6f0,0x18,"50b6f0")
