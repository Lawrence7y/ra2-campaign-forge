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
unc=sorted(set(a+4*k for a,l in ge3 for k in range(l))-cov)
pe2=pefile.PE(P); iat=set()
for e in getattr(pe2,"DIRECTORY_ENTRY_IMPORT",[]):
    for imp in e.imports: iat.add(imp.address)
inIat=[x for x in unc if x in iat]; out=[x for x in unc if x not in iat]
def ascii_like(x):
    o=off(x); b=data[o:o+4]
    return all(32<=c<127 or c==0 for c in b)
a=[x for x in out if ascii_like(x)]; b=[x for x in out if not ascii_like(x)]
print("[1] uncovered=%d = IAT slot %d + outside %d (ascii-like %d, other %d)"%(len(unc),len(inIat),len(out),len(a),len(b)))
print("[2] other sample:",[(hex(x),data[off(x):off(x)+4].hex()) for x in b[:10]])
# verify IAT block boundary: all inIat inside 0x7e1000..0x7e1600 ?
print("[3] inIat min/max: 0x%x..0x%x"%(min(inIat),max(inIat)))
# how many covered positions lie in the IAT block? none expected
block=set(range(0x7e1000,0x7e1000+4*385,4))
print("[4] IAT-block dwords=%d ; IAT slots inside=%d ; uncovered inside=%d ; covered inside=%d"%(
    len(block),sum(1 for x in block if x in iat),sum(1 for x in block if x in set(unc)),sum(1 for x in block if x in cov)))
# the ASCII false positives: how many distinct string blobs
print("[5] ascii FP positions=%d ; contexts:"%len(a))
seen=set()
for x in a:
    o=off(x)
    ctx=data[o-8:o+12]
    if ctx in seen: continue
    seen.add(ctx)
    if len(seen)<=6: print("    0x%06x %r"%(x,ctx))
print("[6] distinct 20-byte contexts among ascii FPs: %d"%len(seen))
json.dump(dict(uncov=len(unc),iat=len(inIat),out=len(out),ascii_fp=len(a),other=len(b),
  other_s=[[hex(x),data[off(x):off(x)+4].hex()] for x in b[:10]],
  block_dw=len(block),block_iat=sum(1 for x in block if x in iat),
  block_uncov=sum(1 for x in block if x in set(unc)),block_cov=sum(1 for x in block if x in cov),
  contexts=len(seen)),open("_r254_r17/m41.json","w"))
