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
            if 0<=d<rs: return pr+d
    return None
def dw(va):
    o=off(va); return None if o is None else struct.unpack("<I",data[o:o+4])[0]
text=[s for s in secs if s[0]==".text"][0]; TV,TVSZ=text[1],text[2]
rd=[s for s in secs if s[0]==".rdata"][0]; RV,RRS=rd[1],rd[4]
ext=json.load(open("_r253_r17/m/extent.json")); VT=sorted(int(k,16) for k in ext["lawA"]); VTS=set(VT)
def istext(w): return w is not None and TV<=w<TV+TVSZ or w is None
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
unknown=[r for r in ge3 if r[0] not in VTS]
cov=set()
for V in VT:
    k=0
    while True:
        w=dw(V+4*k)
        if not ist(w): break
        cov.add(V+4*k); k+=1
r3=set()
for a,l in ge3:
    for k in range(l): r3.add(a+4*k)
print("[1] runs=%d ; ge3=%d ; ge3 dwords=%d ; cov=%d"%(len(runs),len(ge3),len(r3),len(cov)))
print("[2] ge3_dwords=14519 vs cov=14044 ; ge3 minus cov = %d ; cov minus ge3 = %d"%(len(r3-cov),len(cov-r3)))
unc=sorted(r3-cov)
print("[3] uncovered .text-dword positions: %d ; sample %s"%(len(unc),[hex(x) for x in unc[:10]]))
# group the uncovered into runs
grp=[]; cur=[]
for x in unc:
    if cur and x!=cur[-1]+4: grp.append(cur); cur=[]
    cur.append(x)
if cur: grp.append(cur)
print("[4] uncovered runs: %d ; lens=%s"%(len(grp),[len(g) for g in grp][:20]))
print("[5] uncovered run start/preceding dword:")
for g in grp[:14]:
    a=g[0]; print("    0x%06x len=%-4d prev=%s first=%s"%(a,len(g),hex(dw(a-4) or 0),[hex(dw(a+4*k) or 0) for k in range(min(3,len(g)))]))
# are uncovered positions referenced by code (as immediates) at all?
allw=set(dw(a) for a in unc)
print("[6] distinct uncovered slot values: %d ; appearing anywhere else in slots: %d"%(
    len(allw), len(allw & set(dw(V+4*i) for V in VT for i in range(0) ) )))
json.dump(dict(runs=len(runs),ge3=len(ge3),ge3dw=len(r3),cov=len(cov),uncov=len(unc),
  runs_uncov=len(grp),lens=[len(g) for g in grp],
  samp=[[hex(g[0]),len(g),hex(dw(g[0]-4) or 0)] for g in grp[:20]]),open("_r254_r17/m37.json","w"))
