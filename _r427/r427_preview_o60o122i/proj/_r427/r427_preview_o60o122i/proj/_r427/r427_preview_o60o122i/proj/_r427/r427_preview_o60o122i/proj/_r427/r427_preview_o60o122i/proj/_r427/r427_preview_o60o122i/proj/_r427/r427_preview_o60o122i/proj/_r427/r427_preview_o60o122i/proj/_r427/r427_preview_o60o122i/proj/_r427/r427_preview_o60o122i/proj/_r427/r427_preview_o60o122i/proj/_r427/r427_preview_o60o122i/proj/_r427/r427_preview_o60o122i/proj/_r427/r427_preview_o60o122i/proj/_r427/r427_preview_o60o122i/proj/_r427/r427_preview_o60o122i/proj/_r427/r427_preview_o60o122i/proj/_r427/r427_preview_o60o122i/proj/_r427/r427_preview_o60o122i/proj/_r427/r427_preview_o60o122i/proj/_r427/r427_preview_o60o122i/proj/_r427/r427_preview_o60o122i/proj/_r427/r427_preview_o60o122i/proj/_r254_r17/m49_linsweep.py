# -*- coding: utf-8 -*-
"""R254 rule D: canonical instruction-boundary sweep (disasm_lite) vs byte-pattern enumeration."""
import struct, pefile, json, collections
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
P="/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
data=open(P,"rb").read()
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
ext=json.load(open("/home/t628/projects/ra2-campaign-forge/_r253_r17/m/extent.json"))
VT=sorted(int(k,16) for k in ext["lawA"]); VTS=set(VT)
def slots(V):
    n=0
    while True:
        w=dw(V+4*n)
        if w is None or not (TV<=w<TV+TVSZ): break
        n+=1
    return n
TT={V:dict(voff=dw(dw(V-4)+4),name=tdn(dw(dw(V-4)+0xC)),slots=slots(V)) for V in VT}
RN=["eax","ecx","edx","ebx","esp","ebp","esi","edi"]
blob=data[TPR:TPR+TRS]
md=Cs(CS_ARCH_X86,CS_MODE_32)
# canonical linear sweep with 16-byte sliding restart at undecodable bytes
starts={}
i=0; N=len(blob)
while i<N:
    got=False
    for a,sz,m,op in md.disasm_lite(blob[i:i+16], TV+i):
        if a!=TV+i: break
        starts[TV+i]=(sz,m,op); i+=sz; got=True; break
    if not got: i+=1
print("[1] canonical instruction starts in .text: %d (bytes covered %d/%d = %.2f%%)"%(
    len(starts),sum(v[0] for v in starts.values()),N,100.0*sum(v[0] for v in starts.values())/N))
cnt=0; agree=0; tables=set(); cnt_reg=0
bad=[]
for va,(sz,m,op) in starts.items():
    if m!="mov": continue
    o=off(va); b=data[o:o+sz]
    if not b or b[0]!=0xC7: continue
    mm=b[1]; mod=mm>>6; reg=(mm>>3)&7; rm=mm&7
    if reg!=0 or mod==3: continue
    q=2; sib=None; br=rm
    if mod==0:
        if rm==5: q=6; br=None
        elif rm==4:
            sib=b[2]; q=3; br=sib&7
            if br==5 and (sib>>6)==0: q=7; br=None
    elif mod==1: q=3+(1 if rm==4 else 0)
    elif mod==2: q=6+(1 if rm==4 else 0)
    if q+4>len(b): continue
    imm=struct.unpack("<I",b[q:q+4])[0]
    if imm not in VTS: continue
    if br is None: continue
    if RN[br] in ("esp","ebp"): continue
    idx=(sib>>3)&7 if (rm==4 and sib is not None) else 4
    if idx!=4: continue
    cnt+=1; tables.add(imm)
    if mod==0: d=0
    elif mod==1: d=struct.unpack("<b",b[q-1:q])[0]
    else: d=struct.unpack("<i",b[q-4:q])[0]
    if d==TT[imm]["voff"]: agree+=1
    else: bad.append((hex(imm),TT[imm]["name"],TT[imm]["voff"],d,hex(va)))
print("[2] CANONICAL (instruction-boundary) no-index reg stores: %d tables=%d agree=%d rate=%.4f"%(
    cnt,len(tables),agree,100.0*agree/cnt))
print("    auditor 4051/1073/3735/92.1995 ; byte-pattern 4053/1073/3737/92.2033")
# compare set of store addresses
pat=set()
for p in range(0,N-6):
    if blob[p]!=0xC7: continue
    m=blob[p+1]; mod=m>>6; reg=(m>>3)&7; rm=m&7
    if reg!=0 or mod==3: continue
    q=p+2; br=rm; sib=None
    if mod==0:
        if rm==5: q+=4; br=None
        elif rm==4:
            sib=blob[p+2]; q=p+3; br=sib&7
            if br==5 and (sib>>6)==0: q+=4; br=None
    elif mod==1: q=p+(4 if rm==4 else 3)
    else: q=p+(7 if rm==4 else 6)
    if q+4>N: continue
    imm=struct.unpack("<I",blob[q:q+4])[0]
    if imm not in VTS: continue
    if br is None or RN[br] in ("esp","ebp"): continue
    idx=(sib>>3)&7 if (rm==4 and sib is not None) else 4
    if idx!=4: continue
    pat.add(TV+p)
cset=set()
for va,(sz,m,op) in starts.items():
    b=data[off(va):off(va)+sz]
    if not b or b[0]!=0xC7: continue
    mm=b[1]; mod=mm>>6; reg=(mm>>3)&7; rm=mm&7
    if reg!=0 or mod==3: continue
    q=2; sib=None; br=rm
    if mod==0:
        if rm==5: q=6; br=None
        elif rm==4:
            sib=b[2]; q=3; br=sib&7
            if br==5 and (sib>>6)==0: q=7; br=None
    elif mod==1: q=3+(1 if rm==4 else 0)
    elif mod==2: q=6+(1 if rm==4 else 0)
    if q+4>len(b): continue
    imm=struct.unpack("<I",b[q:q+4])[0]
    if imm not in VTS: continue
    if br is None or RN[br] in ("esp","ebp"): continue
    idx=(sib>>3)&7 if (rm==4 and sib is not None) else 4
    if idx!=4: continue
    cset.add(va)
print("[3] byte-pattern sites=%d ; canonical sites=%d ; pattern-only=%d ; canon-only=%d"%(
    len(pat),len(cset),len(pat-cset),len(cset-pat)))
only=sorted(pat-cset)[:6]
for va in only:
    o=off(va); print("    pattern-only site 0x%06x bytes=%s ctx=%s"%(va,data[o:o+8].hex(),data[o-6:o+10].hex()))
json.dump(dict(starts=len(starts),canon=[cnt,len(tables),agree],pat=len(pat),cset=len(cset),
  patonly=len(pat-cset),canononly=len(cset-pat),bad=bad[:20],
  sites_only=[[hex(x),data[off(x):off(x)+8].hex()] for x in only]),open("/home/t628/projects/ra2-campaign-forge/_r254_r17/m/linsweep.json","w"),indent=1,ensure_ascii=False)
