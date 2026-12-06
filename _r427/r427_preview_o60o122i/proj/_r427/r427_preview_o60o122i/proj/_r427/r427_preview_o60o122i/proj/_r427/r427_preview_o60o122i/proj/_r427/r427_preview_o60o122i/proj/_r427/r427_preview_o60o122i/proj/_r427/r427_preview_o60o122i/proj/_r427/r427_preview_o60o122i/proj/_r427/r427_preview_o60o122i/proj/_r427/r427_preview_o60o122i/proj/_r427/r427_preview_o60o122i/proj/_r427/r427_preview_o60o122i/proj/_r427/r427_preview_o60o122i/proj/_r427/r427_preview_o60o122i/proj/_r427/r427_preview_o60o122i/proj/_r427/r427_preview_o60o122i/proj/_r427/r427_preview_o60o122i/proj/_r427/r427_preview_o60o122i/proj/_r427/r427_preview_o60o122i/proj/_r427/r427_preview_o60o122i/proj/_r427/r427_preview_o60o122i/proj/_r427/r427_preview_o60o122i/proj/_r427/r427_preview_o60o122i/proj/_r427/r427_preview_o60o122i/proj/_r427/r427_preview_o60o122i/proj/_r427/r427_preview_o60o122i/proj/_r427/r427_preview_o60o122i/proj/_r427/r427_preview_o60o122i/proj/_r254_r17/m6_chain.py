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
    nm=cstr(td+8)
    return nm if nm and nm.startswith(".?A") else None
text=[s for s in secs if s[0]==".text"][0]; TV,TVSZ=text[1],text[2]
ext=json.load(open("_r253_r17/m/extent.json")); VT=sorted(int(k,16) for k in ext["lawA"])
slots={}
for V in VT:
    n=0
    while True:
        w=dw(V+4*n)
        if w is None or not (TV<=w<TV+TVSZ): break
        n+=1
    slots[V]=n
R={}
for V in VT:
    col=dw(V-4); td=dw(col+0xC); cd=dw(col+0x10)
    nb=dw(cd+8); ba=dw(cd+0xC)
    chain=[]
    for i in range(nb or 0):
        e=ba+4*i
        dsc=dw(e)                      # base array holds POINTERS to BaseClassDescriptor
        if dsc is None or secname(dsc) not in (".data",".rdata"):
            chain.append(dict(e=e,dsc=dsc,nm=None)); continue
        chain.append(dict(e=e,dsc=dsc,nm=tdn(dw(dsc)),ncont=dw(dsc+4),
                          md=dw(dsc+8),pd=dw(dsc+0xC),vd=dw(dsc+0x10),attr=dw(dsc+0x14),selfcd=dw(dsc+0x18)))
    R[V]=dict(name=tdn(td),cd=cd,decl=(nb,ba),chain=chain,slots=slots[V])
D={k:dict(name=r["name"],decl=r["decl"],chain=r["chain"],slots=r["slots"]) for k,r in R.items()}
# [1] descriptor stride & name resolution
stride=collections.Counter(); namenone=0
for V,r in R.items():
    ch=[c for c in r["chain"] if c.get("dsc")]
    for i in range(len(ch)-1):
        stride[ch[i+1]["dsc"]-ch[i]["dsc"]]+=1
    namenone+=sum(1 for c in r["chain"] if not c.get("nm"))
print("[1] base-descriptor stride dist:",dict(stride)," unresolved names:",namenone)
# [2] linearity by ncont
lin=0; nonlin=[]
for V,r in R.items():
    ch=r["chain"]; n=len(ch)
    if all(ch[i].get("ncont")==n-1-i for i in range(n)): lin+=1
    else: nonlin.append(V)
print("[2] purely linear declarations: %d/%d ; non-linear: %d"%(lin,len(R),len(nonlin)))
print("    nonlin sample:",[(hex(v),R[v]["name"],[c.get("ncont") for c in R[v]["chain"]]) for v in nonlin[:2]])
# [2b] PMD
pm=collections.Counter()
for V,r in R.items():
    for c in r["chain"]:
        if c.get("nm"): pm[(c.get("md"),c.get("pd"),c.get("vd"))]+=1
print("[2b] PMD triples: distinct=%d top=%s"%(len(pm),pm.most_common(4)))
# [3] chain names: does chain[0] == own name? and deepest base?
self0=sum(1 for V,r in R.items() if r["chain"] and r["chain"][0].get("nm")==r["name"])
roots=collections.Counter(R[V]["chain"][-1].get("nm") for V in R if R[V]["chain"])
print("[3] chain[0]==own name: %d/%d ; top roots: %s"%(self0,len(R),roots.most_common(5)))
# [4] hierarchy rank attribution: for shared PAs, what do claimants' names share?
pa=collections.defaultdict(list)
for V in VT:
    for i in range(slots[V]): pa[dw(V+4*i)].append(V)
shared={p:vs for p,vs in pa.items() if len(vs)>1}
def chainnames(V): return [c.get("nm") for c in R[V]["chain"]]
# for each shared PA, check common ancestor existence in claimants' chains
import itertools
anc_ok=0; anc_bad=[]
for p,vs in shared.items():
    sets=[set(x for x in chainnames(v) if x) for v in vs]
    common=set.intersection(*sets) if sets else set()
    if common: anc_ok+=1
    elif len(anc_bad)<3: anc_bad.append((hex(p),[R[v]["name"] for v in vs]))
print("[4] shared PAs (%d): claimants share a common RTTI ancestor: %d ; no common ancestor: %d"%(len(shared),anc_ok,len(shared)-anc_ok))
print("    no-ancestor samples:",anc_bad)
# [5] rank test: within a shared PA, is the slot index consistent with hierarchy order?
# slot index of PA in each claimant
rank_cons=0; rank_incons=0
for p,vs in shared.items():
    idxs={}
    for v in vs:
        for i in range(slots[v]):
            if dw(v+4*i)==p: idxs[v]=i; break
    if len(set(idxs.values()))==1: rank_cons+=1
    else: rank_incons+=1
print("[5] shared PAs whose slot index is identical across claimants: %d ; differing: %d"%(rank_cons,rank_incons))
json.dump(dict(stride=dict(stride),unresolved=namenone,linear=lin,nonlinear=len(nonlin),
               self0=self0,roots=dict(roots),shared=len(shared),anc_ok=anc_ok,
               rank_cons=rank_cons,rank_incons=rank_incons,
               chains={hex(V):[c.get("nm") for c in R[V]["chain"]] for V in VT},
               slots={hex(V):slots[V] for V in VT}),open("_r254_r17/m6.json","w"))
