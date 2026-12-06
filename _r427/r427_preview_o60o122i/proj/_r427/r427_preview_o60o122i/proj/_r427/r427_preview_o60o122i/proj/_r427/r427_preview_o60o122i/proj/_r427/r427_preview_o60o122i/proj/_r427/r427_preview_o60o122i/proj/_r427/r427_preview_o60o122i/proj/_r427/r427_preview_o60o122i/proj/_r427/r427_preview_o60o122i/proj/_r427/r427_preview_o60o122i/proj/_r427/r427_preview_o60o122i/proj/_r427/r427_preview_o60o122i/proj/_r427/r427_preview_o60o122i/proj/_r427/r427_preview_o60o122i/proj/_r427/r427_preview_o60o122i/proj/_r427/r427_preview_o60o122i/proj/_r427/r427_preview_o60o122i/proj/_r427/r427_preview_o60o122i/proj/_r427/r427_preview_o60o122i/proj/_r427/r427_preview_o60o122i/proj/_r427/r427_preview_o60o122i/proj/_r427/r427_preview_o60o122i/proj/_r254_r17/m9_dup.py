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
T={}
for V in VT:
    col=dw(V-4); td=dw(col+0xC); cd=dw(col+0x10)
    n=0
    while True:
        w=dw(V+4*n)
        if w is None or not (TV<=w<TV+TVSZ): break
        n+=1
    T[V]=dict(name=tdn(td),col=col,td=td,chd=cd,slots=n,
              lst=[dw(V+4*i) for i in range(n)])
G=collections.defaultdict(list)
for V in VT: G[T[V]["name"]].append(V)
print("[1] names=%d; groups with >=2 tables=%d ; tables in such groups=%d"%(
    len(G),sum(1 for g in G.values() if len(g)>=2),sum(len(g) for g in G.values() if len(g)>=2)))
# CHD sharing per group
chdshare=collections.Counter()
for nm,g in G.items():
    if len(g)>=2: chdshare[len(set(T[V]["chd"] for V in g))]+=1
print("[2] per-group distinct CHD count:",dict(chdshare))
# slot-list equality classes within groups
ident=diff=same_len_diff_vals=0; diffslots=collections.Counter(); det=[]
for nm,g in G.items():
    if len(g)<2: continue
    classes=collections.defaultdict(list)
    for V in g: classes[tuple(T[V]["lst"])].append(V)
    k=len(classes)
    if k==1: ident+=1
    else:
        diff+=1
        # compare first two classes
        ks=list(classes)
        a,b=ks[0],ks[1]
        if len(a)==len(b): same_len_diff_vals+=1
        n=min(len(a),len(b)); d=[i for i in range(n) if a[i]!=b[i]]
        for i in d: diffslots[i]+=1
        if len(det)<6: det.append((nm,len(g),k,sorted(set(T[V]["slots"] for V in g)),d[:6]))
print("[3] groups all-identical slot lists: %d ; groups with >=2 distinct lists: %d (same length diff values: %d)"%(ident,diff,same_len_diff_vals))
print("[3b] differing slot indices (top):",diffslots.most_common(8))
print("[3c] samples name,#tables,#classes,slotcounts,diffidx:",det)
# per-group table count histogram
print("[4] group size hist:",sorted(collections.Counter(len(g) for g in G.values()).items()))
# adjacency: are same-group tables adjacent in .rdata?
adj=0; nonadj=[]
for nm,g in G.items():
    if len(g)<2: continue
    gs=sorted(g)
    if all(gs[i+1]-gs[i]<=0x40 for i in range(len(gs)-1)): adj+=1
    else: nonadj.append((nm,[hex(x) for x in gs],[T[V]["slots"] for V in gs]))
print("[5] groups whose tables are all within 0x40 of each other: %d/%d"%(adj,sum(1 for g in G.values() if len(g)>=2)))
print("    non-adjacent samples:",nonadj[:4])
# the 7-table UnitClass group? and biggest groups detail
big=sorted(((len(g),nm,g) for nm,g in G.items() if len(g)>=4),reverse=True)[:4]
for cnt,nm,g in big:
    print("[6] %s x%d slots=%s cols=%s"%(nm,cnt,[T[V]["slots"] for V in sorted(g)],[hex(T[V]["col"]) for V in sorted(g)]))
json.dump(dict(names=len(G),multi=sum(1 for g in G.values() if len(g)>=2),
  tables_in_multi=sum(len(g) for g in G.values() if len(g)>=2),
  chd_per_group=dict(chdshare),ident=ident,diff=diff,same_len_diff=same_len_diff_vals,
  diffslots=diffslots.most_common(20),groupsize=sorted(collections.Counter(len(g) for g in G.values()).items()),
  adj=adj),open("_r254_r17/m9.json","w"))
