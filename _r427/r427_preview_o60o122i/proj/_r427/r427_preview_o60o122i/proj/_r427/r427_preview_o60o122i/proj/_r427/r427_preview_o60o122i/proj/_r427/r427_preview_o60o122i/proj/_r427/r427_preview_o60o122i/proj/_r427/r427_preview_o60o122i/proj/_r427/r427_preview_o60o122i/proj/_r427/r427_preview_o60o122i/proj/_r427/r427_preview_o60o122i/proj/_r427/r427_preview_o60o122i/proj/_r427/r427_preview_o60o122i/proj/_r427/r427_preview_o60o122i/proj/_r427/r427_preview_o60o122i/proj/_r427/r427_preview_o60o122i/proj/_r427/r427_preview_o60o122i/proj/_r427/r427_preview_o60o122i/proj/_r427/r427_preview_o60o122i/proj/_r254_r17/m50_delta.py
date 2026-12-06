# -*- coding: utf-8 -*-
"""R254 rule D final: identify the exact 2 phantom sites byte-pattern includes and canonical excludes."""
import struct, pefile, json
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
P="/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
data=open(P,"rb").read()
pe=pefile.PE(P, fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b"\0").decode(errors="replace"), base+s.VirtualAddress, s.Misc_VirtualSize or s.SizeOfRawData, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
def off(va):
    for n,v,vs,pr,rs in secs:
        if v<=va<v+vs:
            d=va-v
            if 0<=d<rs: return pr+d
    return None
def dw(va):
    o=off(va); return None if o is None else struct.unpack("<I",data[o:o+4])[0]
def secname(va):
    for n,v,vs,pr,rs in secs:
        if v<=va<v+vs: return n
    return None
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
blob=data[TPR:TPR+TRS]; N=len(blob)
RN=["eax","ecx","edx","ebx","esp","ebp","esi","edi"]
md=Cs(CS_ARCH_X86,CS_MODE_32)
starts=set(); i=0
while i<N:
    got=False
    for a,sz,m,op in md.disasm_lite(blob[i:i+16],TV+i):
        if a!=TV+i: break
        starts.add(TV+i); i+=sz; got=True; break
    if not got: i+=1
def sites(useCanon):
    out={}
    for p in range(0,N-6):
        if blob[p]!=0xC7: continue
        va=TV+p
        if useCanon and va not in starts: continue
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
        out[va]=(imm,q)
    return out
pat=sites(False); can=sites(True)
only=sorted(set(pat)-set(can))
print("[1] byte-pattern sites=%d ; canonical sites=%d ; PHANTOM (pattern-only)=%d"%(len(pat),len(can),len(only)))
for va in only:
    o=off(va); imm,q=pat[va]
    print("    phantom 0x%06x imm=0x%06x voff=%d bytes=%s ctx16=%s"%(
        va,imm,dw(dw(imm-4)+4),data[o:o+8].hex(),data[o-6:o+10].hex()))
    # what instruction actually covers va?
    for a,sz,m,op in md.disasm_lite(data[off(va-8):off(va)+8],va-8):
        if a<=va<a+sz:
            print("       真实覆盖指令: 0x%06x size=%d %s %s"%(a,sz,m,op)); break
print("[2] canonical-only sites=%d"%len(set(can)-set(pat)))
json.dump(dict(pat=len(pat),can=len(can),phantom=[[hex(v),data[off(v):off(v)+8].hex(),data[off(v)-6:off(v)+10].hex()] for v in only]),
  open("/home/t628/projects/ra2-campaign-forge/_r254_r17/m/delta.json","w"),indent=1,ensure_ascii=False)
