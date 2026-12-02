# R292-C pass 7: final open items. Read-only.
import re, bisect
from collections import Counter
import pefile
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
ABS=re.compile(r'^0x[0-9a-f]+$')
MEM=re.compile(r'(byte ptr |word ptr |dword ptr )?\[([^\]]*)\]')
CALLT=set(); CALLS=[]; order=[]; ROWS=0
with open(TSV,encoding="utf-8",errors="replace") as f:
    for line in f:
        ROWS+=1
        p=line.rstrip("\n").split("\t")
        if len(p)<4: continue
        a=int(p[0],16); mn=p[2]; op=p[3]; by=p[1]
        order.append((a,mn,op,by))
        if mn=="call" and ABS.match(op): CALLT.add(int(op,16)); CALLS.append((a,int(op,16)))
CALLT=sorted(CALLT)
def fent(a):
    i=bisect.bisect_right(CALLT,a)-1; return CALLT[i] if i>=0 else None
IDX={a:i for i,(a,mn,op,by) in enumerate(order)}

# (a) ebp-frame status of the 12 ebp-based byte reads that A kept in its 92
print("### (a) ebp usage: is ebp assigned from esp (frame) or ecx/object near each site?")
for a in (0x4f7b76,0x4f9f0c,0x4faf18,0x4fb5cf,0x4fcd0a,0x4fd9b0,0x4feb8c,
          0x50a5d0,0x50a7a1,0x50e165,0x50e232,0x50e2f2):
    f=fent(a); i=IDX[a]; hits=[]
    for k in range(max(0,i-40),i):
        aa,mn,op,by=order[k]
        if mn=="mov" and op.startswith("ebp, "):
            hits.append("0x%x: mov %s"%(aa,op))
    print("  0x%06x fent=0x%06x  %s"%(a,f,hits[-2:] if hits else "NO ebp assign in prev 40 insns"))

# (b) sizes feeding call 0x53ecb0 (the +0x28 ctor)
print("\n### (b) immediate pushed within 6 insns before each call 0x53ecb0")
def prev_imm(i_p, span=6):
    for k in range(i_p-1,max(-1,i_p-span-1),-1):
        aa,mn,op,by=order[k]
        if mn=="push" and re.match(r'^0x[0-9a-f]+$',op): return op
        if mn=="push" and re.match(r'^(eax|ebx|ecx|edx|esi|edi|ebp)$',op): return "reg:"+op
    return "none"
cnt=Counter(); ex=[]
for (a,t) in CALLS:
    if t!=0x53ecb0: continue
    s=prev_imm(IDX[a]); cnt[s]+=1
    if s not in ("0x85",): ex.append((a,s))
print("  total call 0x53ecb0 = %d ; push-imm histogram = %s"%(sum(cnt.values()),sorted(cnt.items())))
print("  non-0x85 examples = %s"%["0x%x(%s)"%(a,s) for a,s in ex[:12]])

# (c) exact ordering at 0x5e12a2 .. 0x5e1377
print("\n### (c) 0x5e12a2 insertion: ctor then 12-byte overwrite at +0x28")
for k in range(IDX[0x5e12a2], IDX[0x5e137a]):
    aa,mn,op,by=order[k]
    if any(x in op for x in ("0x28","0xa8d80","0x38","0x39","0x34")) or (aa in (0x5e12a2,0x5e12a7,0x5e12ac,0x5e12b9,0x5e12bc)):
        print("  %08x  %-18s %s %s"%(aa,by,mn,op))

# (d) 0x735060 pushed limit at 0x5b70d8
print("\n### (d) +0x00 wide-copy limit argument")
for k in range(IDX[0x5b70c5], IDX[0x5b70e1]):
    aa,mn,op,by=order[k]; print("  %08x  %-18s %s %s"%(aa,by,mn,op))

# (e) is 0x5dcfa2's object the same 0x85 descriptor? check esi origin and vector
print("\n### (e) 0x5dcf99-0x5dcfb4 by")
for k in range(IDX[0x5dcf95], IDX[0x5dcfba]):
    aa,mn,op,by=order[k]; print("  %08x  %-18s %s %s"%(aa,by,mn,op))

# (f) reverse control: disp 0x84 elsewhere
print("\n### (f) 0x69b84b context is an 8-dword scan of [ebx+0x84], NOT the descriptor")
for k in range(IDX[0x69b829], IDX[0x69b865]):
    aa,mn,op,by=order[k]; print("  %08x  %-18s %s %s"%(aa,by,mn,op))

# (g) artifact hashes
import hashlib,os
print("\n### (g) artifacts")
for fn in ("_r292/A_REPORT.md","_r292/B_REPORT.md","_r281_lead/insn.tsv","_r287b/lib.py",
           "_r292/c_audit.py","_r292/c_audit2.py","_r292/c_audit3.py","_r292/c_audit4.py",
           "_r292/c_audit5.py","_r292/c_audit6.py","_r292/c_audit7.py"):
    if os.path.exists(fn):
        print("  %-24s %d bytes  %s"%(fn,os.path.getsize(fn),hashlib.sha256(open(fn,'rb').read()).hexdigest()))
print("ROWS=%d"%ROWS)
