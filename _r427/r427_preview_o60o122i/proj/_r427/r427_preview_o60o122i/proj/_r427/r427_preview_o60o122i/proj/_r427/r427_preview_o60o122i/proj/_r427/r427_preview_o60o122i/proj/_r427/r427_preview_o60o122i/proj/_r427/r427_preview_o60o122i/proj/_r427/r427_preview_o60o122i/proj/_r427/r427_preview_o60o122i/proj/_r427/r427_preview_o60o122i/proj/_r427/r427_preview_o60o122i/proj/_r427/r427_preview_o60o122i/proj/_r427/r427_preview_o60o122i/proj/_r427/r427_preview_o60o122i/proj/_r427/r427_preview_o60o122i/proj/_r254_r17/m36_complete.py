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
def cstr(va,mx=220):
    o=off(va)
    if o is None: return None
    e=data.find(b"\0",o,o+mx)
    return data[o:e].decode("ascii","replace") if e>0 else None
def tdn(td):
    if td is None or secname(td) not in (".data",".rdata"): return None
    nm=cstr(td+8); return nm if nm and nm.startswith(".?A") else None
text=[s for s in secs if s[0]==".text"][0]; TV,TVSZ=text[1],text[2]
rd=[s for s in secs if s[0]==".rdata"][0]
ext=json.load(open("_r253_r17/m/extent.json")); VT=sorted(int(k,16) for k in ext["lawA"])
VTS=set(VT)
def istext(w): return w is not None and TV<=w<TV+TVSZ
def colvalid(va):
    sig=dw(va); td=dw(va+0xC)
    if sig!=0 or td is None: return False
    if secname(td) not in (".data",".rdata"): return False
    nm=cstr(td+8)
    return bool(nm and nm.startswith(".?A"))
# scan .rdata for every maximal run of consecutive .text dwords of length>=3
runs=[]
i=0; n=rd[4]//4
RV=rd[1]
while i<n:
    va=RV+4*i
    if istext(dw(va)):
        j=i
        while j<n and istext(dw(RV+4*j)): j+=1
        runs.append((va, j-i))
        i=j
    else: i+=1
print("[1] maximal .text-pointer runs in .rdata (len>=1): %d"%len(runs))
ge3=[r for r in runs if r[1]>=3]
print("[2] runs with len>=3: %d ; total dwords in them: %d"%(len(ge3),sum(r[1] for r in ge3)))
known=[r for r in ge3 if r[0] in VTS]
unknown=[r for r in ge3 if r[0] not in VTS]
print("[3] runs whose start IS a known vtable V: %d ; NOT: %d"%(len(known),len(unknown)))
print("[4] unknown-run sample (start,len, preceded by COL?):")
for va,ln in unknown[:12]:
    print("    0x%06x len=%-4d prev=0x%08x COL?=%s next=0x%08x"%(va,ln,dw(va-4) or 0,
        colvalid(dw(va-4)) if dw(va-4) else False, dw(va+4*ln) or 0))
# for unknown runs, are they "tail fragments" of a known run that was split by a non-text dword? no by construction.
# are they inside another table's slot range? check membership
cov=set()
for V in VT:
    k=0
    while True:
        w=dw(V+4*k)
        if w is None or not istext(w): break
        cov.add(V+4*k); k+=1
inside=sum(1 for va,ln in unknown if va in cov)
print("[5] unknown runs whose start lies inside a known table's slot range: %d/%d"%(inside,len(unknown)))
# classify unknown by length
print("[6] unknown run length dist:",sorted(collections.Counter(ln for _,ln in unknown).items())[:12])
# total .text dwords in .rdata not covered by any known table
uncov=[va for va,ln in ge3 for va in [RV+4*k for k in range(ln)] if va not in cov]
print("[7] .text-dword positions in .rdata belonging to runs>=3 but NOT in any known table: %d"%len(uncov))
json.dump(dict(runs=len(runs),ge3=len(ge3),ge3_dw=sum(r[1] for r in ge3),known=len(known),
  unknown=len(unknown),unknown_samples=[[hex(a),l,hex(dw(a-4) or 0),colvalid(dw(a-4)) if dw(a-4) else False] for a,l in unknown[:20]],
  inside=inside,unk_len=sorted(collections.Counter(ln for _,ln in unknown).items())[:20],
  uncov=len(uncov)),open("_r254_r17/m36.json","w"))
