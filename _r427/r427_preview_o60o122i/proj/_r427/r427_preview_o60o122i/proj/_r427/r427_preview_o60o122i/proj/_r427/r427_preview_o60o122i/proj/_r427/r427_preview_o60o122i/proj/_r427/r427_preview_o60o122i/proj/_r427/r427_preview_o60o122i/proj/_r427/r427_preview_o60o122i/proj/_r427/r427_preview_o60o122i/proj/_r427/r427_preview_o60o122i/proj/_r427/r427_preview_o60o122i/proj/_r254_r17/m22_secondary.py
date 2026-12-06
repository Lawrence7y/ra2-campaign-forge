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
text=[s for s in secs if s[0]==".text"][0]; TV,TVSZ=text[1],text[2]
ext=json.load(open("_r253_r17/m/extent.json")); VT=sorted(int(k,16) for k in ext["lawA"])
def slots(V):
    n=0
    while True:
        w=dw(V+4*n)
        if w is None or not (TV<=w<TV+TVSZ): break
        n+=1
    return n
TT={V:dict(col=dw(V-4),voff=dw(dw(V-4)+4),name=tdn(dw(dw(V-4)+0xC)),slots=slots(V)) for V in VT}
G=collections.defaultdict(list)
for V in VT: G[TT[V]["name"]].append(V)
# within multi groups, list every member's voff/slots to see the standard 4-partition shape
shapes=collections.Counter()
for nm,g in G.items():
    if len(g)<2: continue
    g=sorted(g)
    shapes[tuple((TT[V]["voff"],TT[V]["slots"]) for V in g)]+=1
print("[1] group shapes (voff,slots) tuples, top 8:")
for s,c in shapes.most_common(8): print("    %s x%d"%(s,c))
print("[2] distinct shapes=%d over %d multi groups"%(len(shapes),sum(1 for g in G.values() if len(g)>=2)))
# identity of the 1-slot secondary: what do they contain generically (the shared slot0 funcs)?
one=[V for V in VT if TT[V]["slots"]==1]
by0=collections.defaultdict(list)
for V in one: by0[(TT[V]["voff"],dw(V))].append(V)
print("[3] 1-slot (voff,slot0) buckets:")
for k,v in sorted(by0.items())[:8]: print("    voff=%d slot0=0x%x  tables=%d  sample=%s"%(k[0],k[1],len(v),[hex(x) for x in v[:3]]))
# slot contents of the standard 4-partition primary/secondary for a concrete class
for target in (".?AVUnitClass@@",".?AVHouseClass@@",".?AVWeaponTypeClass@@"):
    print("[4] %s"%target)
    for V in sorted(G[target]):
        t=TT[V]
        print("    V=0x%06x voff=%-3d slots=%-3d slot0=0x%06x last=0x%06x"%(V,t["voff"],t["slots"],dw(V),dw(V+4*(t["slots"]-1))))
# global: total tables by voff bucket
print("[5] tables by voff:",sorted(collections.Counter(TT[V]["voff"] for V in VT).items())[:12])
print("[6] of the 260 voff!=0 tables: slot counts dist:",sorted(collections.Counter(TT[V]["slots"] for V in VT if TT[V]["voff"]!=0).items()))
print("[7] sum slots of voff!=0 tables: %d ; of voff==0: %d (total %d)"%(
    sum(TT[V]["slots"] for V in VT if TT[V]["voff"]!=0),
    sum(TT[V]["slots"] for V in VT if TT[V]["voff"]==0), sum(TT[V]["slots"] for V in VT)))
json.dump(dict(shapes=[[list(map(list,s)),c] for s,c in shapes.most_common(12)],nshapes=len(shapes),
  one=len(one),voff_dist=sorted(collections.Counter(TT[V]["voff"] for V in VT).items()),
  nonzero_slots=sum(TT[V]["slots"] for V in VT if TT[V]["voff"]!=0),
  zero_slots=sum(TT[V]["slots"] for V in VT if TT[V]["voff"]==0)),open("_r254_r17/m22.json","w"))
