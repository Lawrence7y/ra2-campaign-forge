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
def slots(V):
    n=0
    while True:
        w=dw(V+4*n)
        if w is None or not (TV<=w<TV+TVSZ): break
        n+=1
    return n
TT={}
for V in VT:
    col=dw(V-4)
    TT[V]=dict(col=col,name=tdn(dw(col+0xC)),sig=dw(col),voff=dw(col+4),cdoff=dw(col+8),
               td=dw(col+0xC),chd=dw(col+0x10),slots=slots(V))
print("[1] COL+0 (signature) distinct:",sorted(set(t["sig"] for t in TT.values())))
print("[2] COL+8 (cdOffset) distinct:",sorted(set(t["cdoff"] for t in TT.values())))
vo=collections.Counter(t["voff"] for t in TT.values())
print("[3] COL+4 offset: distinct=%d ; all multiple of 4: %s ; max=%d ; dist top=%s"%(
    len(vo),all(v%4==0 for v in vo),max(vo),vo.most_common(8)))
single=[V for V in VT if len([1 for W in VT if TT[W]["name"]==TT[V]["name"]])==1]
print("[4] single-table classes=%d ; their COL+4 values distinct=%s"%(len(single),sorted(set(TT[V]["voff"] for V in single))))
G=collections.defaultdict(list)
for V in VT: G[TT[V]["name"]].append(V)
multi={k:sorted(v) for k,v in G.items() if len(v)>1}
desc=0; uniq=0; contig=0; ex=[]
for k,g in multi.items():
    offs=[TT[V]["voff"] for V in g]
    if offs==sorted(offs,reverse=True): desc+=1
    else:
        if len(ex)<3: ex.append((k,[hex(V) for V in g],offs))
    if len(set(offs))==len(offs): uniq+=1
    ok=True
    for i in range(len(g)-1):
        if g[i]+4*TT[g[i]]["slots"] != g[i+1]-4: ok=False
    if ok: contig+=1
print("[5] multi groups=%d ; COL+4 strictly descending in memory order=%d ; unique within group=%d ; contiguous chain(gap==4B)=%d"%(
    len(multi),desc,uniq,contig))
print("    非降序样例:",ex)
print("[5b] group offsets:",[(len(g),[TT[V]['voff'] for V in g]) for k,g in list(multi.items())[:6]])
# is voff == position of vptr in object? cross-check with the fact that primary (voff==0) table is the LAST in the block
pri=[k for k,g in multi.items() if g[-1] and TT[g[-1]]["voff"]==0]
print("[6] groups whose memory-last table has voff==0: %d/%d"%(len(pri),len(multi)))
# total slots per group vs voff arithmetic: does max(voff)+4 bound the object head size
print("[7] max voff per group (top):",sorted(collections.Counter(max(TT[V]["voff"] for V in g) for g in multi.values()).items())[:10])
json.dump(dict(sig=sorted(set(t["sig"] for t in TT.values())),cdoff=sorted(set(t["cdoff"] for t in TT.values())),
  voff_distinct=len(vo),voff_top=vo.most_common(10),single=len(single),
  single_voff=sorted(set(TT[V]["voff"] for V in single)),multi=len(multi),desc=desc,uniq=uniq,contig=contig,
  pri=len(pri)),open("_r254_r17/m11.json","w"))
