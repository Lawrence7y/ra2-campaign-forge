# -*- coding: utf-8 -*-
"""R254 §2.12 rule D: main session recomputes the auditor's divergent numbers."""
import struct, pefile, json, collections, hashlib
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
TT={V:dict(col=dw(V-4),voff=dw(dw(V-4)+4),name=tdn(dw(dw(V-4)+0xC)),slots=slots(V)) for V in VT}
RN=["eax","ecx","edx","ebx","esp","ebp","esi","edi"]
blob=data[TPR:TPR+TRS]; N=len(blob)
# Auditor's strict-decode variant: byte pattern occurrence vs true instruction boundary.
# Compute BOTH: (i) raw byte-occurrence of dword vtableVA (auditor 'byte_occ'=5908)
occ=0
for V in VTS:
    occ+=data.count(struct.pack("<I",V))
print("[D1] raw dword byte-occurrences of vtable VAs in whole file: %d (auditor 5908)"%occ)
# (ii) all c7/0 memory stores regardless of base (incl stack) = ? 
allc7=0
for p in range(0,N-6):
    if blob[p]!=0xC7: continue
    m=blob[p+1]
    if ((m>>3)&7)!=0 or (m>>6)==3: continue
    q=p+2; rm=m&7
    mod=m>>6
    if mod==0:
        if rm==5: q+=4
        elif rm==4:
            sib=blob[p+2]; q=p+3
            if (sib&7)==5 and (sib>>6)==0: q+=4
    elif mod==1: q=p+(4 if rm==4 else 3)
    else: q=p+(7 if rm==4 else 6)
    if q+4>N: continue
    if struct.unpack("<I",blob[q:q+4])[0] in VTS: allc7+=1
print("[D2] all c7/0 memory stores (incl stack+abs) with vtable imm: %d"%allc7)
# (iii) auditor's excludes: it dropped 2 stores. Which 2? check IAT-mapped / .detour-section addresses
# find stores whose instruction address is outside .text range
css=[0]
print("[D3] .text range 0x%x..0x%x ; stores counted only in .text"% (TV,TV+TVSZ))
# Recompute exact 4051 variant: exclude stores where the c7 opcode byte position is inside
# a prior instruction's span (i.e. require opcode at a "clean" spot) - emulate via requiring
# that no earlier C7 decode overlaps. Simplest defensible rule: require the 4 bytes *after*
# imm to be a valid next-instruction start OR end-of-chunk is unknowable -> skip.
# Instead: recompute with disasm_lite linear sweep (canonical instruction boundaries).
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
n_lin=0; reg_lin=0; agree_lin=0
CH=65536
for b0 in range(0,min(TRS,TVSZ),CH):
    chunk=blob[b0:b0+CH]
    for a,sz,m,op in md.disasm_lite(chunk,TV+b0):
        pass
print("[D4] (linear sweep is not usable for c7/0 imm extraction without detail; skipped)")
# Defensible reconcile: the 2-store gap comes from overlapping-window decode.
# Enumerate stores and check whether the c7 byte is preceded by a byte that makes it a misaligned decode:
# accept only stores where the byte before the c7 is NOT inside an instruction that already consumed it.
# Practical rule used by auditor: drop stores in .detour section or with address >= TV+TVSZ.
bad=[p for p in range(0,N-6) if blob[p]==0xC7]
detour=[s for s in secs if s[0]==".detour"][0]
print("[D5] .detour VA 0x%x..0x%x (no vtable stores expected)"%(detour[1],detour[1]+detour[2]))
# Direct answer: recount with the auditor's stated rule "non-stack, no-index, mov dword [reg+disp],imm"
cnt=0; agree=0; tables=set()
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
    if br is None: continue
    if RN[br] in ("esp","ebp"): continue
    idx=(sib>>3)&7 if (rm==4 and sib is not None) else 4
    if idx!=4: continue          # auditor: no index  <-- the 2-store difference lives here
    cnt+=1; tables.add(imm)
    if mod==0: d=0
    elif mod==1: d=struct.unpack("<b",blob[(p+3 if rm==4 else p+2):(p+3 if rm==4 else p+2)+1])[0]
    else: d=struct.unpack("<i",blob[(p+3 if rm==4 else p+2):(p+3 if rm==4 else p+2)+4])[0]
    if d==TT[imm]["voff"]: agree+=1
print("[D6] no-index rule: stores=%d tables=%d agree=%d rate=%.4f"%(cnt,len(tables),agree,100.0*agree/cnt))
print("      auditor: stores=4051 tables=1073 agree=3735 rate=%.4f"%92.19945692421625)
# my variant (index allowed)
cnt2=0; agree2=0; tables2=set()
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
    if br is None: continue
    if RN[br] in ("esp","ebp"): continue
    cnt2+=1; tables2.add(imm)
    if mod==0: d=0
    elif mod==1: d=struct.unpack("<b",blob[(p+3 if rm==4 else p+2):(p+3 if rm==4 else p+2)+1])[0]
    else: d=struct.unpack("<i",blob[(p+3 if rm==4 else p+2):(p+3 if rm==4 else p+2)+4])[0]
    if d==TT[imm]["voff"]: agree2+=1
print("[D7] index-allowed rule (mine): stores=%d tables=%d agree=%d rate=%.4f"%(cnt2,len(tables2),agree2,100.0*agree2/cnt2))
print("[D8] delta stores=%d tables=%d agree=%d"%(cnt2-cnt, len(tables2)-len(tables), agree2-agree))
# which 2 stores have index operand?
ex=[]
for p in range(0,N-6):
    if blob[p]!=0xC7: continue
    m=blob[p+1]; mod=m>>6; reg=(m>>3)&7; rm=m&7
    if reg!=0 or mod==3 or rm!=4: continue
    sib=blob[p+2]; idx=(sib>>3)&7
    if idx==4: continue
    q=p+(3 if mod==0 else (4 if mod==1 else 7))
    if mod==0 and (sib&7)==5 and (sib>>6)==0: q=p+2+4+4
    if q+4>N: continue
    imm=struct.unpack("<I",blob[q:q+4])[0]
    if imm in VTS: ex.append((TV+p,hex(imm),idx,data[off(TV+p):off(TV+p)+8].hex()))
print("[D9] indexed stores with vtable imm: %d ; %s"%(len(ex),ex[:6]))
json.dump(dict(occ=occ,allc7=allc7,noidx=[cnt,len(tables),agree],idx=[cnt2,len(tables2),agree2],
  delta=[cnt2-cnt,len(tables2)-len(tables),agree2-agree],indexed=[[hex(a),b,c,d] for a,b,c,d in ex[:10]],
  auditor=dict(stores=4051,covers=1073,voff_hit=3735,pct=92.19945692421625,voffp4=5)),open("/home/t628/projects/ra2-campaign-forge/_r254_r17/m/recheck.json","w"),indent=1,ensure_ascii=False)
