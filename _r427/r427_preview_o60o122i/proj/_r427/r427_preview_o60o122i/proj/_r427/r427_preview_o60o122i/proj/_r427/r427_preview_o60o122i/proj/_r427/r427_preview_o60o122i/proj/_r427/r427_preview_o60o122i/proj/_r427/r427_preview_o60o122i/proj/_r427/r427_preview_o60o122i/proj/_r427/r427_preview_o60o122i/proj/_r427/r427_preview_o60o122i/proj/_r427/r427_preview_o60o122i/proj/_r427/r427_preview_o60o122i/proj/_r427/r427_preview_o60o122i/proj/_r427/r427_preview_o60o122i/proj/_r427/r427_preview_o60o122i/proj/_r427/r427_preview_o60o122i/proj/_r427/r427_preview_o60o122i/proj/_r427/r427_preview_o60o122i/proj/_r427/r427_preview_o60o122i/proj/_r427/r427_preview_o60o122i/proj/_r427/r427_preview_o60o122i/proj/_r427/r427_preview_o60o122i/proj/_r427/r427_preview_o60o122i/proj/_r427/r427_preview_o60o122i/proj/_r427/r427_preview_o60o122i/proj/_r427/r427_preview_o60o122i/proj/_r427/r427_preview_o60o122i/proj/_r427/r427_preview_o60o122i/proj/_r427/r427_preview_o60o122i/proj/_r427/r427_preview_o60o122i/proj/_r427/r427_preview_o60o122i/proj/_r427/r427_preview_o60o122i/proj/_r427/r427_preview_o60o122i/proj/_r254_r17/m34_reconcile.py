import struct, pefile, json, collections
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
TT={V:dw(dw(V-4)+4) for V in VT}
RN=["eax","ecx","edx","ebx","esp","ebp","esi","edi"]
blob=data[TPR:TPR+TRS]; N=len(blob)
cnt=collections.Counter(); tables=set(); tables_abs=set()
dup=[]
for p in range(0,N-6):
    if blob[p]!=0xC7: continue
    m=blob[p+1]; mod=m>>6; reg=(m>>3)&7; rm=m&7
    if reg!=0 or mod==3: continue
    q=p+2; br=rm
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
    b=RN[br] if br is not None else "abs"
    if b in ("esp","ebp"): cnt["stack"]+=1; continue
    if b=="abs": cnt["abs"]+=1; tables_abs.add(imm); continue
    cnt["reg"]+=1; tables.add(imm)
print("[1] strict counts:",dict(cnt))
print("[2] tables covered by register-form only: %d ; by abs only: %d ; union non-stack: %d"%(
    len(tables),len(tables_abs),len(tables|tables_abs)))
# note: double counting? each va may appear once; check duplicates by va
seen={}
dups=0
for p in range(0,N-6):
    pass
print("[3] audit reported stores=4051 covers=1073 ; mine reg=4053 covers=%d ; diff stores=2 diff covers=%d"%(
    len(tables), len(tables)-1073))
# find the 2 extra: which tables are covered by me but not by a cap?
# check overlapping encodings: same VA appearing in two overlapping c7 patterns
# (i.e. a store whose imm matches inside another instruction)
occ=collections.Counter()
for p in range(0,N-6):
    if blob[p]!=0xC7: continue
    m=blob[p+1]; mod=m>>6; reg=(m>>3)&7; rm=m&7
    if reg!=0 or mod==3: continue
    q=p+2; br=rm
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
    b=RN[br] if br is not None else "abs"
    if b in ("esp","ebp") or b=="abs": continue
    occ[TV+p]+=1
print("[4] duplicate store addresses:",[hex(k) for k,v in occ.items() if v>1])
json.dump(dict(cnt=dict(cnt),reg_tables=len(tables),abs_tables=len(tables_abs),union=len(tables|tables_abs)),
  open("_r254_r17/m34.json","w"))
