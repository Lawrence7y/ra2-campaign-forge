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
pe2=pefile.PE(P)
iat=set()
for e in getattr(pe2,"DIRECTORY_ENTRY_IMPORT",[]):
    for imp in e.imports: iat.add(imp.address)
print("[1] IAT slot addresses=%d ; distinct=%d ; range in .rdata: %d"%(len(iat),len(iat),
   sum(1 for a in iat if secname(a)==".rdata")))
inIat=[x for x in unc if x in iat]
notIat=[x for x in unc if x not in iat]
print("[2] uncovered=%d ; IAT slot=%d ; not IAT=%d"%(len(unc),len(inIat),len(notIat)))
# notIat: are they within the contiguous IAT block (between min and max IAT in .rdata)?
rd_iat=sorted(a for a in iat if secname(a)==".rdata")
lo,hi=rd_iat[0],rd_iat[-1]
print("[3] .rdata IAT block 0x%x..0x%x len=%d"%(lo,hi,(hi-lo)//4+1))
insideBlock=[x for x in notIat if lo<=x<=hi]
outside=[x for x in notIat if not (lo<=x<=hi)]
print("[4] not-IAT but inside IAT block: %d ; truly outside: %d"%(len(insideBlock),len(outside)))
for x in outside[:10]:
    o=off(x); print("     0x%06x ctx=%r first=%s"%(x,data[o-8:o+12],[hex(dw(x+4*k) or 0) for k in range(min(3,4))]))
json.dump(dict(uncov=len(unc),iat=len(inIat),notiat=len(notIat),block=[lo,hi],
  inblock=len(insideBlock),outside=len(outside),
  out_s=[[hex(x),data[off(x)-8:off(x)+12].decode("latin1")] for x in outside[:10]]),open("_r254_r17/m40.json","w"))
