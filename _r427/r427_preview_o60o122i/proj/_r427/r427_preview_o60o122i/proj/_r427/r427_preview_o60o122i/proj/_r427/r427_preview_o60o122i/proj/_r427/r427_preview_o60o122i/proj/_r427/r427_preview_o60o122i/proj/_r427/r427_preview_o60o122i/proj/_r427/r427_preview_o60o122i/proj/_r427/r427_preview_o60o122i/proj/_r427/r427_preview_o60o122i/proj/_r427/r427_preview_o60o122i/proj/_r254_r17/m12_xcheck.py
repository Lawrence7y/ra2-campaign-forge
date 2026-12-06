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
def slots(V):
    n=0
    while True:
        w=dw(V+4*n)
        if w is None or not (TV<=w<TV+TVSZ): break
        n+=1
    return n
TT={V:dict(col=dw(V-4),voff=dw(dw(V-4)+4),name=tdn(dw(dw(V-4)+0xC)),slots=slots(V)) for V in VT}
print("=== R253 UDP chain vtables: voff ===")
for v in (0x7f79bc,0x7f7a1c,0x7f7a3c,0x7f7a6c,0x7f7aec,0x7f7b0c):
    t=TT.get(v)
    print("  0x%06x -> %s"%(v, ("COL=0x%x voff=%d name=%s slots=%d"%(t["col"],t["voff"],t["name"],t["slots"])) if t else "NOT a vtable start"))
print("=== outstanding voff values ===")
G=collections.defaultdict(list)
for V in VT: G[TT[V]["name"]].append(V)
for k,g in sorted(G.items(), key=lambda kv:-max(TT[v]["voff"] for v in kv[1]))[:6]:
    g=sorted(g)
    print("  %-52s tables=%d offsets=%s slots=%s"%(k,len(g),[TT[v]["voff"] for v in g],[TT[v]["slots"] for v in g]))
odd=[(k,sorted(g)) for k,g in G.items() if any(TT[v]["voff"]>=100 for v in g)]
for k,g in odd: print("  BIG %-46s offsets=%s slots=%s Vs=%s"%(k,[TT[v]["voff"] for v in g],[TT[v]["slots"] for v in g],[hex(v) for v in g]))
# group with voff=44 and 1728
for target in (44,1728):
    for V in VT:
        if TT[V]["voff"]==target:
            print("  voff=%d V=0x%x name=%s slots=%d"%(target,V,TT[V]["name"],TT[V]["slots"]))
json.dump({hex(V):TT[V] for V in VT},open("_r254_r17/m12.json","w"))
