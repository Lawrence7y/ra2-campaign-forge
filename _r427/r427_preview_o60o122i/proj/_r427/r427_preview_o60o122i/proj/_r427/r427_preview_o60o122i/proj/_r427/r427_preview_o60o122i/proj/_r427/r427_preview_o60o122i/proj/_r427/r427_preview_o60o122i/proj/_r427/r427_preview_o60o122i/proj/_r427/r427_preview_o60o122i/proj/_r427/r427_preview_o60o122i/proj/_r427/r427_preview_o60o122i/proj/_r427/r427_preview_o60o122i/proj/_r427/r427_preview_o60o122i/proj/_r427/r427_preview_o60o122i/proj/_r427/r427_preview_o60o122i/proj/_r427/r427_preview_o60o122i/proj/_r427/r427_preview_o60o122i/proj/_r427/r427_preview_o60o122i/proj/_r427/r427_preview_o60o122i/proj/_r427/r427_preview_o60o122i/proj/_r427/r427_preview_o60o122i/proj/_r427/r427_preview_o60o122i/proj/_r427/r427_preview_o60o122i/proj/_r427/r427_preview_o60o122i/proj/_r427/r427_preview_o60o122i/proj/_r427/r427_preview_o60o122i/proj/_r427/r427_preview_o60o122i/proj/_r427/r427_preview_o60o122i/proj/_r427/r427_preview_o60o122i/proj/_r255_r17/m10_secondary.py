import struct, pefile, json, collections
P="ra2bench/gamemd.exe"; data=open(P,"rb").read()
pe=pefile.PE(P); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b"\0").decode(errors="replace"), base+s.VirtualAddress, s.Misc_VirtualSize or s.SizeOfRawData, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
def sec_of(va):
    for s in secs:
        if s[1]<=va<s[1]+s[2]: return s
def off(va):
    s=sec_of(va)
    if not s: return None
    d=va-s[1]; return s[3]+d if 0<=d<s[4] else None
def dw(va):
    o=off(va); return None if o is None else struct.unpack("<I",data[o:o+4])[0]
def sdw(va):
    v=dw(va); return None if v is None else struct.unpack("<i",struct.pack("<I",v))[0]
def cstr(va,mx=200):
    o=off(va)
    if o is None: return None
    e=data.find(b"\0",o,o+mx)
    return data[o:e].decode("ascii","replace") if e>0 else None
text=[s for s in secs if s[0]==".text"][0]; TV,TVSZ=text[1],text[2]
ext=json.load(open("_r253_r17/m/extent.json")); VT=sorted(int(k,16) for k in ext["lawA"])
def slots(V):
    n=0
    while True:
        w=dw(V+4*n)
        if w is None or not (TV<=w<TV+TVSZ): break
        n+=1
    return n
T={}
for V in VT:
    col=dw(V-4); chd=dw(col+0x10); n=dw(chd+8); arr=dw(chd+0xC); td=dw(col+0xC)
    b=[]
    for i in range(n):
        x=dw(arr+4*i); t=dw(x)
        b.append(dict(td=cstr(t+8) if t else None,mdisp=sdw(x+8)))
    T[V]=dict(col=col,voff=dw(col+4),name=cstr(td+8) if td else None,chd=chd,bcds=b,slots=slots(V),
              vec=[dw(V+4*k) for k in range(slots(V))])
prim={}   # class name -> primary vtable (voff 0)
for V,d in T.items():
    if d["voff"]==0: prim.setdefault(d["name"],[]).append(V)
print("classes with primary table:",len(prim))
print("== TEST: secondary table's base identification vs that base's primary table content ==")
res=collections.Counter(); mism=[]
for V,d in T.items():
    if d["voff"]==0: continue
    cands=[b for b in d["bcds"] if b["mdisp"]==d["voff"]]
    names=set(b["td"] for b in cands)
    # exclude the class itself
    names.discard(d["name"])
    hit=None
    for nm in names:
        if nm in prim and len(prim[nm])==1:
            hit=nm; break
    if hit is None:
        res["no_base_primary"]+=1; continue
    PV=prim[hit][0]; pvec=T[PV]["vec"]
    if len(pvec)!=len(d["vec"]):
        res["slotcount_diff"]+=1; mism.append((V,d["name"],d["voff"],hit,len(d["vec"]),len(pvec))); continue
    same=sum(1 for a,b in zip(d["vec"],pvec) if a==b)
    if same==len(pvec): res["identical"]+=1
    else:
        res["partial"]+=1
        mism.append((V,d["name"],d["voff"],hit,"partial",same,len(pvec)))
print(" ",dict(res))
for m in mism[:12]: print("   ",m[1],hex(m[0]),"voff",m[2],"base",m[3],m[4:])
print()
print("== trio cross-check ==")
for V in (0x7e195c,0x7edfac,0x7f108c):
    d=T[V]; print(" V=%#x %-20s voff=%d vec=%s"%(V,d["name"],d["voff"],[hex(x) for x in d["vec"]]))
    print("   VINoticeSink primary 0x7e1fbc vec=",[hex(x) for x in T[0x7e1fbc]["vec"]], "slots",T[0x7e1fbc]["slots"])
print()
print("== voff!=0 slot totals by voff, and how they compare to base primary slot counts ==")
g=collections.defaultdict(list)
for V,d in T.items():
    if d["voff"]: g[d["voff"]].append((V,d["slots"],d["name"]))
for voff,l in sorted(g.items(), key=lambda kv:(-len(kv[1]))):
    print("  voff=%-6d tables=%-4d slotcounts=%s"%(voff,len(l),sorted(set(x[1] for x in l))[:8]))
json.dump({"res":dict(res),"primary_classes":len(prim)},open("_r255_r17/m10.json","w"))
print("DONE")
