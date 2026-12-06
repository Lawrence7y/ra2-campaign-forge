import struct, pefile, json, collections
P="ra2bench/gamemd.exe"; data=open(P,"rb").read()
pe=pefile.PE(P, fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b"\0").decode(errors="replace"), base+s.VirtualAddress, s.Misc_VirtualSize or s.SizeOfRawData, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
def off(va):
    for n,v,vs,pr,rs in secs:
        if v<=va<v+vs:
            d=va-v
            if 0<=d<rs: return pr+d
    return None
def dw(va):
    o=off(va); return None if o is None else struct.unpack("<I",data[o:o+4])[0]
def secname(va):
    for n,v,vs,pr,rs in secs:
        if v<=va<v+vs: return n
    return None
res=json.load(open("_r254_r17/m41.json"))
print("other positions count:",res["other"])
# the non-ascii, non-IAT uncovered: where are they
others=[int(x[0],16) for x in res["other_s"]]
print("[0] first others:",[hex(x) for x in others])
# recompute all 'other' positions
text=[s for s in secs if s[0]==".text"][0]; TV,TVSZ=text[1],text[2]
rd=[s for s in secs if s[0]==".rdata"][0]; RV,RRS=rd[1],rd[4]
ext=json.load(open("_r253_r17/m/extent.json")); VT=sorted(int(k,16) for k in ext["lawA"]); VTS=set(VT)
def ist(w): return w is not None and TV<=w<TV+TVSZ
runs=[]; i=0; n=RRS//4
while i<n:
    va=RV+4*i
    if ist(dw(va)):
        j=i
        while j<n and ist(dw(RV+4*j)): j+=1
        runs.append((va,j-i)); i=j
    else: i+=1
ge3=[r for r in runs if r[1]>=3]
cov=set()
for V in VT:
    k=0
    while True:
        w=dw(V+4*k)
        if not ist(w): break
        cov.add(V+4*k); k+=1
unc=set(a+4*k for a,l in ge3 for k in range(l))-cov
pe2=pefile.PE(P); iat=set()
for e in getattr(pe2,"DIRECTORY_ENTRY_IMPORT",[]):
    for imp in e.imports: iat.add(imp.address)
non=set(x for x in unc if x not in iat)
def ascii_like(x):
    o=off(x); b=data[o:o+4]
    return all(32<=c<127 or c==0 for c in b)
ot=sorted(x for x in non if not ascii_like(x))
print("[1] non-IAT, non-ascii uncovered: %d ; sections=%s"%(len(ot),dict(collections.Counter(secname(x) for x in ot))))
# group into runs
grp=[]; cur=[]
for x in ot:
    if cur and x!=cur[-1]+4: grp.append(cur); cur=[]
    cur.append(x)
if cur: grp.append(cur)
print("[2] runs=%d lens=%s"%(len(grp),[len(g) for g in grp][:12]))
for g in grp[:8]:
    a=g[0]
    print("    start=0x%06x len=%-4d prev=0x%x  vals=%s"%(a,len(g),dw(a-4) or 0,[hex(dw(a+4*k) or 0) for k in range(min(4,len(g)))]))
# are these targets all within one narrow .text band (e.g. 0x410000-0x410bff)? -> jump tables
tg=set(dw(x) for x in ot)
print("[3] distinct target fns=%d ; range 0x%x..0x%x"%(len(tg),min(tg),max(tg)))
print("[4] how many of these positions are referenced by code (as imm dword)?")
cnt=0
for x in ot[:5]:
    pat=struct.pack("<I",x)
    c=data.count(pat)
    print("    pos 0x%06x referenced as dword %d times"%(x,c))
json.dump(dict(non_iat_non_ascii=len(ot),runs=len(grp),lens=[len(g) for g in grp],
  targets=len(tg),tmin=min(tg),tmax=max(tg),
  starts=[[hex(g[0]),len(g)] for g in grp]),open("_r254_r17/m42.json","w"))
