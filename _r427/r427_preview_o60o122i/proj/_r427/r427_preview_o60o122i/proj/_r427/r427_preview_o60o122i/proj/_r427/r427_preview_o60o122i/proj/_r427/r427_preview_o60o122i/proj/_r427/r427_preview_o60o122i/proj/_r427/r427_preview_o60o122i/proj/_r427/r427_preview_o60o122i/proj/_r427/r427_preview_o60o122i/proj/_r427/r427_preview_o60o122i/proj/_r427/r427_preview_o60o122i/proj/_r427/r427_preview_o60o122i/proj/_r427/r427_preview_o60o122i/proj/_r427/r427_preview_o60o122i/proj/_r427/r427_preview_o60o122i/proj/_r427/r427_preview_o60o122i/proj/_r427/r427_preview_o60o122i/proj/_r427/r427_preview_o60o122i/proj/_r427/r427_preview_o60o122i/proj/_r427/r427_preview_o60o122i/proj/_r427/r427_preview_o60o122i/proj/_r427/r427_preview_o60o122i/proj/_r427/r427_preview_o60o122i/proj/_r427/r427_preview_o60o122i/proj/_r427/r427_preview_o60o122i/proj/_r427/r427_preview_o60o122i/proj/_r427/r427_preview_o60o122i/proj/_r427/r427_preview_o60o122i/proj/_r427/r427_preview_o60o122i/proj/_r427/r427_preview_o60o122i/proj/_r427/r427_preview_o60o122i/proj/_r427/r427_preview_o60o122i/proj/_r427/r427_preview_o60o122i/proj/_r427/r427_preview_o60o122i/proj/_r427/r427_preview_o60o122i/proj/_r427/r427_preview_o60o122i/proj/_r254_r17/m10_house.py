import struct, pefile, json, collections, bisect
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
            if 0<=d<rs and d+4<=len(data): return pr+d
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
VS=set(VT)
COLPOS=sorted(V-4 for V in VT)
def slots(V):
    n=0
    while True:
        w=dw(V+4*n)
        if w is None or not (TV<=w<TV+TVSZ): break
        n+=1
    return n
def table(V):
    col=dw(V-4); td=dw(col+0xC); cd=dw(col+0x10)
    chd=(dw(cd+8),dw(cd+0xC))
    n=slots(V); end=V+4*n
    i=bisect.bisect_left(COLPOS,end)
    nxt=COLPOS[i] if i<len(COLPOS) else None
    return dict(V=V,col=col,name=tdn(td),slots=n,end=end,term=dw(end),nxtcol=nxt,
                sig=dw(col),coff=dw(col+4),cdoff=dw(col+8),chd=cd,nbase=dw(cd+8),basearr=dw(cd+0xC),
                lst=[dw(V+4*k) for k in range(n)])
G=collections.defaultdict(list)
for V in VT:
    col=dw(V-4); G[tdn(dw(col+0xC))].append(V)
for target in (".?AVHouseClass@@",".?AVWeaponTypeClass@@",".?AVUnitClass@@"):
    g=sorted(G[target]); print("=== %s  tables=%d"%(target,len(g)))
    prev=None
    for V in g:
        t=table(V)
        flag=""
        if t["nxtcol"] is not None: flag="gap=%d"%(t["nxtcol"]-t["end"])
        print("  V=0x%06x COL=0x%06x coff=%-10d cdoff=%-6d slots=%-3d end=0x%06x term=0x%-10x %s nbase=%d lst[:4]=%s"%(
            V,t["col"],t["coff"] if t["coff"] is not None else -1,t["cdoff"] or 0,t["slots"],t["end"],
            t["term"] or 0,flag,t["nbase"],[hex(x) for x in t["lst"][:4]]))
    offs=[dw(dw(V-4)+4) for V in g]
    print("  COL+4 offsets:",offs)
# overlap in this group
cov={}
for V in VT:
    for k in range(slots(V)):
        a=V+4*k
        cov[a]=cov.get(a,0)+1
print("[O] positions covered >1:",sum(1 for v in cov.values() if v>1))
# check the 1-slot tables' COL+4
ones=[V for V in VT if slots(V)==1]
print("[1] 1-slot tables=%d ; COL+4 offsets top:"%len(ones),collections.Counter(dw(dw(V-4)+4) for V in ones).most_common(6))
print("[1b] 1-slot names top:",collections.Counter(tdn(dw(dw(V-4)+0xC)) for V in ones).most_common(6))
print("[1c] 1-slot slot0 values top:",collections.Counter(dw(V) for V in ones).most_common(4))
# CHD identity across group
for target in (".?AVHouseClass@@",):
    g=G[target]
    print("[2] %s distinct CHD=%d distinct TD=%d distinct (nbase,basearr)=%d"%(
        target,len(set(dw(dw(V-4)+0x10) for V in g)),len(set(dw(dw(V-4)+0xC) for V in g)),
        len(set((dw(dw(dw(V-4)+0x10)+8),dw(dw(dw(V-4)+0x10)+0xC)) for V in g))))
json.dump({t:[table(V) for V in sorted(G[t])] for t in (".?AVHouseClass@@",".?AVUnitClass@@")},open("_r254_r17/m10.json","w"))
