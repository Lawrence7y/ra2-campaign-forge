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
ext=json.load(open("_r253_r17/m/extent.json")); VT=sorted(int(k,16) for k in ext["lawA"])
rec={}
for V in VT:
    col=dw(V-4); td=dw(col+0xC); cd=dw(col+0x10)
    nb=dw(cd+8); ba=dw(cd+0xC)
    rec[V]=dict(name=tdn(td), nbase=nb, basearr=ba)
# declarations: group by (nbase, basearr)
decl=collections.defaultdict(list)
for V,r in rec.items(): decl[(r["nbase"],r["basearr"])].append(V)
print("[1] tables=%d distinct (nbase,basearr) declarations=%d"%(len(rec),len(decl)))
distinct_named=set(r["name"] for r in rec.values())
print("[1b] distinct declared class names=%d ; tables=%d ; avg tables per name=%.3f"%(
    len(distinct_named),len(rec),len(rec)/len(distinct_named)))
sz=sorted(((len(v),k) for k,v in decl.items()),reverse=True)
print("[2] top declarations by table count:",[(n,hex(k[0]),hex(k[1])) for n,k in sz[:8]])
print("[3] declarations with exactly 1 table: %d ; with >=2: %d"%(sum(1 for n,_ in sz if n==1),sum(1 for n,_ in sz if n>=2)))

# PA index: PA -> list of (V) claiming it
pa=collections.defaultdict(list)
slots={}
for V in VT:
    n=0
    txt=[s for s in secs if s[0]==".text"][0]
    while True:
        w=dw(V+4*n)
        if w is None or not (txt[1]<=w<txt[1]+txt[2]): break
        n+=1
    slots[V]=n
    for i in range(n): pa[dw(V+4*i)].append(V)
print("[4] distinct PAs=%d ; PAs used by >1 table=%d"%(len(pa),sum(1 for p,v in pa.items() if len(v)>1)))
shared=collections.Counter()
for p,vs in pa.items():
    if len(vs)>1:
        base=max(set(rec[v]["name"] for v in vs), key=lambda n: sum(1 for v in vs if rec[v]["name"]==n))
        shared[base]+=1
print("[5] shared PAs grouped by dominant declared name:",shared.most_common(6))
# union/derived vtable rule test: for each shared PA, do claimants' names share a hierarchy?
# build hierarchy depth: nbase
def depth(V, seen=None):
    if seen is None: seen=set()
    if V in seen: return 0
    seen.add(V)
    nb=rec[V]["nbase"]
    return nb
from collections import Counter
d=Counter(rec[V]["nbase"] for V in VT)
print("[6] nbase histogram:",sorted(d.items()))
json.dump(dict(tables=len(rec),decls=len(decl),distinct_names=len(distinct_named),
               pa=len(pa),shared_pa=sum(1 for p,v in pa.items() if len(v)>1),
               nbase_hist=sorted(d.items())),open("_r254_r17/m5.json","w"))
