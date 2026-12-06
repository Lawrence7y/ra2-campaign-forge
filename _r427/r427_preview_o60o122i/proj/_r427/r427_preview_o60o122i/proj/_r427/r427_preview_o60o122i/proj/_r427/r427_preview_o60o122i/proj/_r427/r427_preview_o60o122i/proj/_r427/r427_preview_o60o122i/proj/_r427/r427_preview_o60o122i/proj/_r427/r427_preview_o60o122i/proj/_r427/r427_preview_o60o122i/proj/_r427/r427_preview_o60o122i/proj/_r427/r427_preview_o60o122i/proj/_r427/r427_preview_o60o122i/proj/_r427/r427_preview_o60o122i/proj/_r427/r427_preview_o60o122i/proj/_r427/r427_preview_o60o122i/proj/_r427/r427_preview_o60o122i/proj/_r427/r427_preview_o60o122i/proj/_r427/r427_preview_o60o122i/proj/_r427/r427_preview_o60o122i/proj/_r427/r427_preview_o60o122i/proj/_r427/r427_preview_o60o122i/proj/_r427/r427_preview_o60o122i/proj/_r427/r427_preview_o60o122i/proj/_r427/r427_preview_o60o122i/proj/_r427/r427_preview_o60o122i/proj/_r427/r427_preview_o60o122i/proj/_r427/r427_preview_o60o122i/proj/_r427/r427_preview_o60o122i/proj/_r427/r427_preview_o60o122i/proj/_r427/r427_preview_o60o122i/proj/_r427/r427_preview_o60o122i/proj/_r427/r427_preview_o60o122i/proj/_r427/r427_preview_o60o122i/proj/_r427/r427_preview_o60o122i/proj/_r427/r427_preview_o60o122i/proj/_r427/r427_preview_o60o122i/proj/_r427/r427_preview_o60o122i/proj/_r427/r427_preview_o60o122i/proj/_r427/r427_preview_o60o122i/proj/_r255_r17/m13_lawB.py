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
TV,TVSZ=0x401000,0x3df38d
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
        b.append(dict(td=cstr(t+8) if t else None,mdisp=sdw(x+8),ncb=dw(x+4),bcd=x))
    T[V]=dict(col=col,voff=dw(col+4),name=cstr(td+8) if td else None,chd=chd,n=n,bcds=b,slots=slots(V))
print("== LAW B: voff == mdisp of the BCD whose class OWNS a primary vtable, position >0 ==")
prim={}
for V,d in T.items():
    if d["voff"]==0: prim.setdefault(d["name"],[]).append(V)
nz=[V for V in T if T[V]["voff"]]
ok=0; rows=[]
for V in nz:
    d=T[V]; m=d["voff"]
    ii=[i for i,b in enumerate(d["bcds"]) if b["mdisp"]==m]
    base=set(d["bcds"][i]["td"] for i in ii)
    base.discard(d["name"])
    owners=[b for b in base if b in prim]
    rows.append((V,d["name"],m,tuple(sorted(ii)),tuple(sorted(base)),len(owners)))
    if ii: ok+=1
print("  voff!=0 tables:",len(nz)," with mdisp match at some BCD:",ok)
pos=sum(1 for r in rows if r[3] and min(r[3])>0)
print("  match position strictly >0 (never self/index0):",pos,"/",len(rows))
print("  matched base owns a primary vtable:",sum(1 for r in rows if r[5]>0),"/",len(rows))
print("  no-base-primary (interface-only) rows:",sum(1 for r in rows if r[5]==0))
print()
print("== 1-slot secondary tables: is the slot a ctor-installed dtor/adjustor? ==")
one=[V for V in nz if T[V]["slots"]==1]
print("  1-slot secondary:",len(one))
tgt=collections.Counter(T[V][ "vec"][0] if False else dw(V) for V in one)
print("  distinct slot targets:",len(tgt))
for t,c in tgt.most_common(8): print("   target %#x used by %d tables"%(t,c))
print()
print("== LAW B negative controls ==")
import random
random.seed(3)
# control: use voff of a random other table
pool=[T[V]["voff"] for V in nz]
hit=sum(1 for V in nz if T[V]["voff"]+4 in [b["mdisp"] for b in T[V]["bcds"]])
print("  voff+4 matches own mdisp list:",hit,"/",len(nz))
hit=sum(1 for V in nz if T[V]["voff"]-4 in [b["mdisp"] for b in T[V]["bcds"]])
print("  voff-4 matches own mdisp list:",hit,"/",len(nz))
cnt=0
for V in nz:
    o=random.choice(nz)
    if T[o]["voff"] in [b["mdisp"] for b in T[V]["bcds"]]: cnt+=1
print("  random other table's voff in own mdisp list:",cnt,"/",len(nz))
# structural control: mdisp of a base must be < sizeof(object) - can't test without sizeof
print()
print("== trio final table ==")
for V in (0x7e195c,0x7edfac,0x7f108c):
    d=T[V]
    print("  V=%#x %-18s voff=%-6d slots=%d chd=%#x base=%s"%(V,d["name"],d["voff"],d["slots"],d["chd"],
        [b["td"] for b in d["bcds"] if b["mdisp"]==d["voff"]]))
json.dump({"nz":len(nz),"mdisp_match":ok,"pos_gt0":pos,
  "voff_set":sorted(set(T[V]["voff"] for V in nz))},open("_r255_r17/m13.json","w"))
print("DONE")
