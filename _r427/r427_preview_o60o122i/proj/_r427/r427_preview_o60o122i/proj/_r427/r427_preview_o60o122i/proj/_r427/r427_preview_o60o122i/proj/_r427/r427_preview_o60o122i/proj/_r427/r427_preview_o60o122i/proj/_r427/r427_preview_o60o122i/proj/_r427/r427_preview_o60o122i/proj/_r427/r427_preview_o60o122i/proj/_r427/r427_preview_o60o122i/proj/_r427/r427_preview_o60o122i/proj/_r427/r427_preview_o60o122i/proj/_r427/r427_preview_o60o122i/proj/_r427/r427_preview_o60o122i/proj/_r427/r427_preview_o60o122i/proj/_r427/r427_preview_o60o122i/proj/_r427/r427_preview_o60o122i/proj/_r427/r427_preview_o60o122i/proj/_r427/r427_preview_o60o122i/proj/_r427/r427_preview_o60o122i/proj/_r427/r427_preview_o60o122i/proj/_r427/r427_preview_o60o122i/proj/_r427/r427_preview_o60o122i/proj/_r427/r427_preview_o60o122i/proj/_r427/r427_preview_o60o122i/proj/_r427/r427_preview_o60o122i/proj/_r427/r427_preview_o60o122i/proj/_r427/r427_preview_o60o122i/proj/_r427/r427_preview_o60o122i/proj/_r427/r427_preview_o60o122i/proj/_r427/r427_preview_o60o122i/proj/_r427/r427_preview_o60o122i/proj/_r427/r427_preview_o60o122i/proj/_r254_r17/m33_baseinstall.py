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
raw=[]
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
    if b in ("esp","ebp"): continue
    if b=="abs": d=None
    elif mod==0: d=0
    elif mod==1: d=struct.unpack("<b",blob[(p+3 if rm==4 else p+2):(p+3 if rm==4 else p+2)+1])[0]
    else: d=struct.unpack("<i",blob[(p+3 if rm==4 else p+2):(p+3 if rm==4 else p+2)+4])[0]
    raw.append(dict(va=TV+p,imm=imm,base=b,disp=d))
print("[1] non-stack imm stores: %d"%len(raw))
# residual = register form with disp != voff
res=[r for r in raw if r["base"]!="abs" and r["disp"]!=TT[r["imm"]]["voff"]]
print("[2] residual (disp != voff): %d"%len(res))
byv=collections.Counter(TT[r["imm"]]["voff"] for r in res)
print("[3] residual by table voff:",dict(byv))
# hypothesis: residual stores put a voff==0 table at nonzero disp => base-subobject install.
# test: for those residuals, does the *displacement* equal the voff of ANOTHER table of the same class? (impossible, voff 0)
# better test: is the same class's primary table also stored in the SAME function at disp 0?
def sinks(V):
    return [r for r in raw if r["imm"]==V and r["base"]!="abs"]
ok=0; no=0; ex=[]
G=collections.defaultdict(list)
for V in VT: G[TT[V]["name"]].append(V)
for r in res:
    if TT[r["imm"]]["voff"]!=0: continue
    cls=TT[r["imm"]]["name"]; grp=[W for W in G[cls] if TT[W]["voff"]==0]
    near=[s for W in grp for s in sinks(W) if abs(s["va"]-r["va"])<0x400 and s["disp"]==0]
    if near: ok+=1
    else:
        no+=1
        if len(ex)<6: ex.append((hex(r["imm"]),cls,r["disp"],hex(r["va"])))
print("[4] voff==0 residuals whose class ALSO has a disp==0 store within 0x400: %d ; without: %d"%(ok,no))
print("[5] without-samples:",ex)
# what are the displacements of voff==0 residuals?
print("[6] disp histogram of voff==0 residuals:",collections.Counter(r["disp"] for r in res if TT[r["imm"]]["voff"]==0).most_common(10))
print("[7] disp histogram of voff!=0 residuals:",collections.Counter(r["disp"] for r in res if TT[r["imm"]]["voff"]!=0).most_common(10))
json.dump(dict(total=len(raw),res=len(res),byv=dict(byv),ok=ok,no=no,
  disp0=collections.Counter(r["disp"] for r in res if TT[r["imm"]]["voff"]==0).most_common(12),
  dispnz=collections.Counter(r["disp"] for r in res if TT[r["imm"]]["voff"]!=0).most_common(12),
  ex=ex),open("_r254_r17/m33.json","w"))
