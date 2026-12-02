# R292-C pass 5: close the remaining open items. Read-only.
import re, bisect
from collections import Counter, defaultdict
import pefile, capstone
TSV="_r281_lead/insn.tsv"; PE="ra2bench/gamemd.exe"
DATA=open(PE,"rb").read()
_pe=pefile.PE(PE,fast_load=True); IB=_pe.OPTIONAL_HEADER.ImageBase
SECS=[(s.Name.rstrip(b"\x00").decode(),s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData) for s in _pe.sections]
print("ImageBase=0x%x sections=%s"%(IB,[(n,hex(v),hex(sz)) for n,v,sz,pr in SECS]))
def r2o(va):
    rva=va-IB
    for n,v,sz,pr in SECS:
        if v<=rva<v+sz: return pr+(rva-v)
    return None
def rd(va,n):
    o=r2o(va)
    return DATA[o:o+n] if o is not None else b""
MD=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); MD.detail=False
def show(va,size,lab=""):
    print("-- %s 0x%08x-%08x (off=%s)"%(lab,va,va+size,r2o(va)))
    for a,sz,mn,op in MD.disasm_lite(rd(va,size),va):
        print("  %08x  %-20s %s %s"%(a," ".join("%02x"%b for b in rd(a,sz)),mn,op))

print("\n### r2o sanity for 0x69b84b:", r2o(0x69b84b), "bytes:", rd(0x69b84b,6).hex())

MEM=re.compile(r'(byte ptr |word ptr |dword ptr |qword ptr )?\[([^\]]*)\]')
ABS=re.compile(r'^0x[0-9a-f]+$')
RMN={"cmp","test","push","call","jmp","bt","call","cmpsb","cmpsw","cmpsd","scasb","lodsb"}
CALLT=set(); CALLS=[]; ROWS=0; REFS=[]; P85=[]; order=[]
with open(TSV,encoding="utf-8",errors="replace") as f:
    for line in f:
        ROWS+=1
        p=line.rstrip("\n").split("\t")
        if len(p)<4: continue
        a=int(p[0],16); mn=p[2]; op=p[3]; by=p[1]
        order.append((a,mn,op,by))
        if mn=="call" and ABS.match(op):
            CALLT.add(int(op,16)); CALLS.append((a,int(op,16)))
        if mn=="push" and op=="0x85": P85.append(len(order)-1)
        if "[" not in op: continue
        m=MEM.search(op); inner=m.group(2)
        mm=re.search(r'[+-] 0x([0-9a-f]+)$',inner)
        if not mm: continue
        off=int(mm.group(1),16)
        if off not in (0x1ec,0x1ed,0x1ee,0x1ef): continue
        size=(m.group(1) or "none").strip().replace(" ptr","")
        base=inner.split()[0]; pre=op[:m.start()].strip()
        rw="R" if (mn in RMN or pre) else "W"
        REFS.append((a,mn,op,size,rw,base,off,by))
CALLT=sorted(CALLT)
def fent(a):
    i=bisect.bisect_right(CALLT,a)-1; return CALLT[i] if i>=0 else None
def nxt(a):
    i=bisect.bisect_right(CALLT,a); return CALLT[i] if i<len(CALLT) else None
print("ROWS=%d CALLT=%d push 0x85 exact=%d"%(ROWS,len(CALLT),len(P85)))
print("push 0x85 addrs: %s"%["0x%x"%order[i][0] for i in P85])

# --- A6: which stack-based byte reads are in A's 92? ---
rep=open("_r292/A_REPORT.md",encoding="utf-8").read()
def grab(h):
    i=rep.index(h); out=[]; st=False
    for line in rep[i:].split("\n")[1:]:
        if not line.strip():
            if st: break
            continue
        st=True; out+=[int(x,16) for x in re.findall(r'0x([0-9a-f]{8})',line)]
    return set(out)
rB=grab("byte 读地址清单"); rD=grab("dword 读地址清单")
bR=[r for r in REFS if r[6]==0x1ec and r[3]=="byte" and r[4]=="R"]
dR=[r for r in REFS if r[6]==0x1ec and r[3]=="dword" and r[4]=="R"]
print("\n### A6 byteR: rows=%d distinct=%d | in report=%d"%(
    len(bR),len(set(r[0] for r in bR)),len([r for r in bR if r[0] in rB])))
print("### stack-based byteR rows=%d ; of those in A's 92=%d"%(
    len([r for r in bR if r[5] in ("esp","ebp")]),
    len([r for r in bR if r[5] in ("esp","ebp") and r[0] in rB])))
print("### stack-based AND in A's list: %s"%[
    "0x%x %s (%s)"%(r[0],r[2],r[5]) for r in bR if r[5] in ("esp","ebp") and r[0] in rB])
print("### non-stack byteR not in A's list: %s"%[
    "0x%x"%r[0] for r in bR if r[5] not in ("esp","ebp") and r[0] not in rB])
print("### byteR cmp-form rows=%s"%["0x%x(%s)"%(r[0],r[5]) for r in bR if r[1]=="cmp"])
print("### byteR cmp in report? %s"%["0x%x"%r[0] for r in bR if r[1]=="cmp" and r[0] in rB])
print("### dwordR rows=%d distinct=%d | in report=%d | stack=%d"%(
    len(dR),len(set(r[0] for r in dR)),len([r for r in dR if r[0] in rD]),
    len([r for r in dR if r[5] in ("esp","ebp")])))
print("### dwordR report entries NOT stack-form: %d ; call-form in report: %d"%(
    len([r for r in dR if r[0] in rD and r[5] not in ("esp","ebp")]),
    len([r for r in dR if r[0] in rD and r[1]=="call"])))
print("### dwordR mov-form addrs: %s"%["0x%x %s"%(r[0],r[2]) for r in dR if r[1]=="mov"])
print("### byteW=%s"%["0x%x %s"%(r[0],r[2]) for r in REFS if r[6]==0x1ec and r[3]=="byte" and r[4]=="W"])
print("### dwordW(mov)=%s"%["0x%x %s"%(r[0],r[2]) for r in REFS if r[6]==0x1ec and r[3]=="dword" and r[4]=="W" and r[1]!="call"])
print("### dwordW(call-form, i.e. indirect CALL not a write)=%d"%len([1 for r in REFS if r[6]==0x1ec and r[1]=="call"]))

# --- B1: each of 29 pairs -> ctor + vector ---
print("\n### B1 pairing detail (push 0x85 -> call 0x7c8e17 -> ctor 0x53ecb0 -> store base global)")
pairs=[]
for i in P85:
    a=order[i][0]
    for j in range(i+1,min(i+6,len(order))):
        if order[j][1]=="call" and order[j][2]=="0x7c8e17":
            pairs.append((a,order[j][0],i,j)); break
print("paired=%d ; unpaired push85=%s"%(len(pairs),
      ["0x%x (next: %s %s)"%(order[i][0],order[i+1][1],order[i+1][2]) for i in P85
       if not any(x[2]==i for x in pairs)]))
for (pa,ca,i,j) in pairs:
    seg=order[j:j+30]
    ctor=[("0x%x"%x[0]) for x in seg if x[1]=="call" and x[2]=="0x53ecb0"]
    vec=[]
    for k,x in enumerate(seg):
        if x[1]=="mov" and "0xa8da" in x[2] and "[" in x[2] and x[2].startswith("ecx, dword ptr"):
            for y in seg[k:k+8]:
                if y[1]=="mov" and "+ eax*4]" in y[2]:
                    vec.append("%s via %s"%(x[2].split("[")[1].rstrip("]"),y[2])); break
            break
    print("  0x%06x -> 0x%06x ctor=%-8s store=%s"%(pa,ca,ctor[0] if ctor else "NONE",vec[0] if vec else "NONE"))

# --- B6: dword disp 0x7c..0x86 in the 13 descriptor bodies ---
bs=set()
for (pa,ca,i,j) in pairs:
    fe=fent(ca); bs.add((fe,nxt(fe)))
def inb(a_):
    return any(lo<=a_<hi for lo,hi in bs)
print("\n### B6 dword disp 0x7c..0x86 inside descriptor bodies (base not esp/ebp)")
n=0
for a,mn,op,by in order:
    if not inb(a): continue
    if "[" not in op: continue
    m=MEM.search(op); size=(m.group(1) or "").strip()
    if size!="dword ptr": continue
    inner=m.group(2); base=inner.split()[0]
    if base in ("esp","ebp"): continue
    mm=re.search(r'[+-] 0x([0-9a-f]+)$',inner)
    if not mm: continue
    off=int(mm.group(1),16)
    if 0x7c<=off<=0x86:
        n+=1; print("   0x%08x %-5s %-38s %s base=%s"%(a,mn,op,by,base))
print("   dword count in 0x7c..0x86 = %d"%n)

# --- B6: full byte/word dword-visible field extents: any write covering 0x7f..0x84? ---
print("\n### B6 unaligned-window check: any write whose [base+disp] range covers 0x7f..0x84")
for a,mn,op,by in order:
    if not inb(a): continue
    if "[" not in op or mn in RMN: continue
    m=MEM.search(op); inner=m.group(2); base=inner.split()[0]
    if base in ("esp","ebp"): continue
    mm=re.search(r'[+-] 0x([0-9a-f]+)$',inner)
    if not mm: continue
    off=int(mm.group(1),16)
    size=(m.group(1) or "").strip()
    w={"byte ptr":1,"word ptr":2,"dword ptr":4,"qword ptr":8}.get(size,0)
    if w and not (off+w-1<0x7f or off>0x84):
        print("   0x%08x %-5s %-38s %s [%02x..%02x]"%(a,mn,op,by,off,off+w-1))

print("\n### 0x69b84b raw (lea edx,[ebx+0x84])")
show(0x69b835,0x40,"69b835")
print("\n### 0x5e1355 region: 12-byte write at +0x28")
show(0x5e1355,0x40,"5e1355")
print("\n### 0x5e12a2 alloc site")
show(0x5e12a2,0x28,"5e12a2")
print("\n### 0x5e130f (B's +0x34 row claims 894130 mov [eax+0x30],edi)")
print("   bytes at 0x5e130f:",rd(0x5e130f,3).hex())
