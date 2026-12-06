import struct, pefile, json, collections, random
from capstone import *
from capstone.x86 import *
P="ra2bench/gamemd.exe"; data=open(P,"rb").read()
pe=pefile.PE(P, fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b"\0").decode(errors="replace"), base+s.VirtualAddress, s.Misc_VirtualSize or s.SizeOfRawData, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
def secname(va):
    for n,v,vs,pr,rs in secs:
        if v<=va<v+vs: return n
    return None
def off(va):
    for n,v,vs,pr,rs in secs:
        if v<=va<v+vs:
            d=va-v
            if 0<=d<rs: return pr+d
    return None
def dw(va):
    o=off(va); return None if o is None else struct.unpack("<I",data[o:o+4])[0]
def cstr(va,mx=220):
    o=off(va)
    if o is None: return None
    e=data.find(b"\0",o,o+mx)
    return data[o:e].decode("ascii","replace") if e>0 else None
def tdn(td):
    if td is None or secname(td) not in (".data",".rdata"): return None
    nm=cstr(td+8); return nm if nm and nm.startswith(".?A") else None
text=[s for s in secs if s[0]==".text"][0]; TV,TVSZ,TPR,TRS=text[1],text[2],text[3],text[4]
ext=json.load(open("_r253_r17/m/extent.json")); VT=sorted(int(k,16) for k in ext["lawA"])
VTS=set(VT)
def slots(V):
    n=0
    while True:
        w=dw(V+4*n)
        if w is None or not (TV<=w<TV+TVSZ): break
        n+=1
    return n
TT={V:dict(col=dw(V-4),voff=dw(dw(V-4)+4),name=tdn(dw(dw(V-4)+0xC)),slots=slots(V)) for V in VT}
RN=["eax","ecx","edx","ebx","esp","ebp","esi","edi"]
blob=data[TPR:TPR+TRS]
cust={}
def cs():
    m=Cs(CS_ARCH_X86,CS_MODE_32); m.detail=True; return m
MD=cs()
# strict c7/0 scan
raw=[]
N=len(blob)
for p in range(0,N-6):
    if blob[p]!=0xC7: continue
    m=blob[p+1]; mod=m>>6; reg=(m>>3)&7; rm=m&7
    if reg!=0 or mod==3: continue
    q=p+2; base_reg=rm
    if mod==0:
        if rm==5: q+=4; base_reg=None
        elif rm==4:
            sib=blob[p+2]; q=p+3; base_reg=sib&7
            if base_reg==5 and (sib>>6)==0: q+=4; base_reg=None
    elif mod==1: q=p+(4 if rm==4 else 3)
    else: q=p+(7 if rm==4 else 6)
    if q+4>N: continue
    imm=struct.unpack("<I",blob[q:q+4])[0]
    if imm not in VTS: continue
    if base_reg is not None and RN[base_reg] in ("esp","ebp"): continue
    raw.append(dict(p=p,va=TV+p,imm=imm,base=RN[base_reg] if base_reg is not None else "abs",
                    mod=mod,rm=rm,sib=(blob[p+2] if rm==4 else None)))
print("[1] candidate strict c7/0 stores (non-stack): %d ; abs=%d reg=%d"%(len(raw),
   sum(1 for r in raw if r["base"]=="abs"), sum(1 for r in raw if r["base"]!="abs")))
# disp
def disp(r):
    p=r["p"]; mod=r["mod"]; rm=r["rm"]; sib=r["sib"]
    if r["base"]=="abs": return None
    if mod==0: return 0
    if mod==1: return struct.unpack("<b",blob[(p+3 if rm==4 else p+2):(p+3 if rm==4 else p+2)+1])[0]
    if mod==2: return struct.unpack("<i",blob[(p+3 if rm==4 else p+2):(p+3 if rm==4 else p+2)+4])[0]
    return None
# backward provenance for base register: find delta s.t. base == object+delta
def prov(r, window=96):
    regname=r["base"]
    if regname=="abs": return ("abs", None)
    p=r["p"]; start=max(0,p-window)
    # find instruction boundary containing p+? : disasm a window and take full insns that END before p
    try: ins=list(MD.disasm(blob[start:p], TV+start))
    except: return (None,None)
    ins=[x for x in ins if x.address+x.size<=TV+p]
    for x in reversed(ins):
        try: acc=x.regs_access()
        except: return (None,None)
        w=set(acc[1])
        try: rw=MD.reg_name(MD.regs_access()[0][0])
        except: pass
        # does x write regname?
        writes=False
        for rr in acc[1]:
            if MD.reg_name(rr)==regname: writes=True; break
        if not writes: continue
        if x.mnemonic=="lea" and len(x.operands)==2 and x.operands[1].type==X86_OP_MEM:
            m=x.operands[1].mem
            if m.index!=0: return (None,None)
            return ("lea", (m.disp, x.address, x.op_str))
        if x.mnemonic=="add" and len(x.operands)==2 and x.operands[1].type==X86_OP_IMM:
            return ("add", (x.operands[1].imm, x.address, x.op_str))
        if x.mnemonic=="mov" and len(x.operands)==2 and x.operands[1].type==X86_OP_IMM:
            return ("mov", (x.operands[1].imm, x.address, x.op_str))
        if x.mnemonic=="mov" and len(x.operands)==2:
            return ("mov_from", (None, x.address, x.op_str))
        return ("other:"+x.mnemonic, (None, x.address, x.op_str))
    return (None,None)
res=collections.Counter(); detail=[]
for r in raw:
    voff=TT[r["imm"]]["voff"]; d=disp(r)
    if r["base"]=="abs": res["abs"]+=1; continue
    if d==voff: res["direct"]+=1; continue
    kind,pv=prov(r)
    if kind in ("lea","add") and pv and d+pv[0]==voff: res["interior"]+=1; detail.append((r,kind,pv))
    elif kind=="abs": res["abs"]+=1
    else: res["unexp"]+=1
tot=len(raw); ok=res["direct"]+res["interior"]+res["abs"]
print("[2] direct=%d interior=%d absolute=%d unexplained=%d ; TOTAL explained=%d/%d = %.2f%%"%(
    res["direct"],res["interior"],res["abs"],res["unexp"],ok,tot,100.0*ok/tot))
nz=[r for r in raw if TT[r["imm"]]["voff"]!=0]
okz=0
for r in nz:
    voff=TT[r["imm"]]["voff"]; d=disp(r)
    if r["base"]=="abs": continue
    if d==voff: okz+=1; continue
    k,pv=prov(r)
    if k in ("lea","add") and pv and d+pv[0]==voff: okz+=1
print("[3] voff!=0 stores: %d ; explained %d = %.2f%%"%(len(nz),okz,100.0*okz/len(nz)))
print("[4] interior samples:")
for r,k,pv in detail[:6]:
    print("    imm=0x%06x %-34s voff=%-5d store@0x%06x %s disp=%s ; %s %s @0x%06x"%(r["imm"],TT[r["imm"]]["name"],TT[r["imm"]]["voff"],r["va"],r["base"],disp(r),k,pv[2],pv[1]))
print("[5] unexplained count=%d"%res["unexp"])
json.dump(dict(tot=tot,direct=res["direct"],interior=res["interior"],abs=res["abs"],
  unexp=res["unexp"],rate=ok/tot,nz=len(nz),nz_ok=okz,
  interior_samples=[[hex(r["imm"]),TT[r["imm"]]["name"],TT[r["imm"]]["voff"],hex(r["va"]),r["base"],disp(r),k,pv[2],hex(pv[1])] for r,k,pv in detail[:20]]),
  open("_r254_r17/m32.json","w"))
