import struct, pefile, json, collections
P="ra2bench/gamemd.exe"; data=open(P,"rb").read()
pe=pefile.PE(P); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b"\0").decode(errors="replace"), base+s.VirtualAddress, s.Misc_VirtualSize or s.SizeOfRawData, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
def sec_of(va):
    for s in secs:
        if s[1]<=va<s[1]+s[2]: return s
def secname(va):
    s=sec_of(va); return s[0] if s else None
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
    col=dw(V-4); chd=dw(col+0x10); n=dw(chd+8); arr=dw(chd+0xC)
    b=[]
    for i in range(n):
        x=dw(arr+4*i); td=dw(x)
        b.append(dict(bcd=x,td=cstr(td+8) if td else None,ncb=dw(x+4),mdisp=sdw(x+8),pdisp=sdw(x+0xC),vdisp=sdw(x+0x10)))
    td=dw(col+0xC)
    T[V]=dict(col=col,voff=dw(col+4),name=cstr(td+8) if td else None,chd=chd,n=n,arr=arr,bcds=b,slots=slots(V))
print("== 1. how many of 1214 CHDs contain mdisp 21784, and where ==")
cnt=collections.Counter(); who=[]
for V,d in T.items():
    for i,b in enumerate(d["bcds"]):
        if b["mdisp"]==21784:
            cnt[(d["name"],b["td"],i)]+=1; who.append((V,d["name"],i,b["td"]))
print("  CHDs containing mdisp 21784:",len(set(w[0] for w in who))," (V,...) entries:",len(who))
for w in who[:10]: print("   V=%#x %-20s idx=%d base=%s"%(w[0],w[1],w[2],w[3]))
print()
print("== 2. mdisp 1214x: distribution of nonzero mdisp values (top 15) ==")
c=collections.Counter()
for V,d in T.items():
    for b in d["bcds"]:
        if b["mdisp"]: c[b["mdisp"]]+=1
print("  distinct nonzero mdisp:",len(c)," total occurrences:",sum(c.values()))
print("  top:",c.most_common(15))
print("  values >8192:",sorted(v for v in c if v>8192))
print()
print("== 3. monotonicity of mdisp sequence per CHD ==")
nondec=sum(1 for V,d in T.items() if all(d["bcds"][i]["mdisp"]<=d["bcds"][i+1]["mdisp"] for i in range(len(d["bcds"])-1)))
print("  non-decreasing:",nondec,"/",len(T))
zero_only=sum(1 for V,d in T.items() if all(b["mdisp"]==0 for b in d["bcds"]))
print("  all-zero mdisp CHDs:",zero_only)
one_last=sum(1 for V,d in T.items() if all(b["mdisp"]==0 for b in d["bcds"][:-1]) and d["bcds"][-1]["mdisp"]!=0)
print("  all-zero except last nonzero:",one_last)
print()
print("== 4. primary tables (voff==0) for the trio's classes: their mdisp lists ==")
for nm in (".?AVMouseClass@@",".?AVTabClass@@",".?AVScrollClass@@",".?AVINoticeSink@@"):
    for V,d in T.items():
        if d["name"]==nm and d["voff"]==0:
            print("  %-20s V=%#x slots=%d nBase=%d chd=%#x"%(nm,V,d["slots"],d["n"],d["chd"]))
            for i,b in enumerate(d["bcds"]):
                print("     [%2d] %-30s ncb=%-4d mdisp=%-6d vdisp=%d"%(i,b["td"],b["ncb"],b["mdisp"],b["vdisp"]))
print()
print("== 5. same-class secondary tables (voff!=0) vs primary: do they share CHD? ==")
byname=collections.defaultdict(list)
for V,d in T.items(): byname[d["name"]].append((V,d["voff"],d["chd"],d["slots"]))
shared=0; tot=0
for nm,lst in byname.items():
    if len(lst)<2: continue
    tot+=1
    if len(set(x[2] for x in lst))==1: shared+=1
print("  multi-table classes:",tot," sharing one CHD:",shared)
for nm in (".?AVMouseClass@@",".?AVTabClass@@",".?AVScrollClass@@"):
    print("  ",nm,[(hex(V),voff,hex(chd),s) for V,voff,chd,s in byname[nm]])
print()
print("== 6. 1-slot secondary tables overall ==")
one=[(V,d) for V,d in T.items() if d["voff"]!=0 and d["slots"]==1]
print("  1-slot secondary tables:",len(one),[ (hex(V),d["name"]) for V,d in one])
