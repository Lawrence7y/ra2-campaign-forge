import struct, pefile, json, collections, random, hashlib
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
nz=[V for V in VT if TT[V]["voff"]!=0]; z=[V for V in VT if TT[V]["voff"]==0]
print("[1] IDENT-1: distinct names=%d ; tables with voff==0=%d ; equal=%s"%(len(G),len(z),len(G)==len(z)))
print("[2] IDENT-2: extra tables=1214-954=%d ; tables with voff!=0=%d ; equal=%s"%(len(VT)-len(G),len(nz),len(VT)-len(G)==len(nz)))
one0=sum(1 for nm,g in G.items() if sum(1 for V in g if TT[V]["voff"]==0)==1)
print("[3] IDENT-3: groups with exactly one voff==0 member: %d/%d"%(one0,len(G)))
uniq=sum(1 for nm,g in G.items() if len(set(TT[V]["voff"] for V in g))==len(g))
print("[4] IDENT-4: groups whose voff values are pairwise distinct: %d/%d"%(uniq,len(G)))
# content duplication of secondary vtables across different classes
def lst(V): return tuple(dw(V+4*i) for i in range(TT[V]["slots"]))
buckets=collections.Counter(lst(V) for V in nz)
print("[5] secondary (voff!=0) tables=%d ; distinct slot-content tuples=%d ; duplicated content: %d tuples cover %d tables"%(
    len(nz),len(buckets),sum(1 for c in buckets.values() if c>1),sum(c for c in buckets.values() if c>1)))
print("[6] top duplicated secondary contents:",[(list(map(hex,t)),c) for t,c in buckets.most_common(3)])
# voff/interface mapping: for each (voff, content) pair, how many classes
pair=collections.Counter((TT[V]["voff"],lst(V)) for V in nz)
print("[7] (voff,content) pairs:",[(k[0],[hex(x) for x in k[1]][:4],c) for k,c in pair.most_common(5)])
print("[8] distinct (voff,content) pairs=%d"%len(pair))
# the four standard interfaces: byte dump of their slot functions
for a in (0x410580,0x410590,0x4105e0,0x410230,0x410260):
    o=off(a); print("    fn 0x%06x bytes=%s"%(a,data[o:o+12].hex()))
# negative controls
random.seed(31)
names=list(G); vals=[TT[V]["voff"] for V in VT]
# NC1: shuffle voff across all tables -> IDENT-1 breaks
random.shuffle(vals); m1=sum(1 for v in vals if v==0)
print("[9] NC1: shuffle voff over all 1214 tables -> #voff==0 = %d (observed 954)"%m1)
# NC2: shuffle names across tables -> distinct-name identity persists trivially? count groups consistency
nv=[TT[V]["name"] for V in VT]; random.shuffle(nv)
GG=collections.defaultdict(list)
for V,n in zip(VT,nv): GG[n].append(V)
c=sum(1 for n,g in GG.items() if sum(1 for V in g if TT[V]["voff"]==0)==1)
print("[10] NC2: shuffle names across tables -> groups with exactly one voff==0 member = %d/%d"%(c,len(GG)))
# NC3: slot-count law with window 64 -> max must be 64 (reproduce R253 retraction)
w64=collections.Counter()
for V in VT:
    n=0
    while n<64:
        w=dw(V+4*n)
        if w is None or not (TV<=w<TV+TVSZ): break
        n+=1
    w64[n]+=1
print("[11] NC3: 64-dword window -> max slots=%d (unbounded 344)"%max(w64))
json.dump(dict(names=len(G),voff0=len(z),ident1=len(G)==len(z),extra=len(VT)-len(G),voffnz=len(nz),
  ident2=(len(VT)-len(G))==len(nz),one0=one0,uniq=uniq,sec_distinct=len(buckets),
  sec_dup_tuples=sum(1 for c in buckets.values() if c>1),sec_dup_tables=sum(c for c in buckets.values() if c>1),
  pairs=len(pair),nc1=m1,nc2=c,nc2tot=len(GG),nc3=max(w64)),open("_r254_r17/m23.json","w"))
