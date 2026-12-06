import struct, pefile, collections, json, sys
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
def blk(va,n):
    o=off(va); return data[o:o+n] if o is not None else b""
R=[]
def say(*a): s=" ".join(str(x) for x in a); R.append(s); print(s)

D=pe.OPTIONAL_HEADER.DATA_DIRECTORY
IAT_RVA=D[12].VirtualAddress; IAT_SZ=D[12].Size
IAT_VA=base+IAT_RVA
say("== A. IAT data directory ==")
say(" IAT dir RVA=%#x VA=%#x size=%d (0x%x)"%(IAT_RVA,IAT_VA,IAT_SZ,IAT_SZ))

ents=[]
for e in pe.DIRECTORY_ENTRY_IMPORT:
    ft=e.struct.FirstThunk+base
    for i,imp in enumerate(e.imports):
        ents.append((e.dll.decode(),i,ft+4*i,imp.name.decode() if imp.name else "ord#%d"%imp.ordinal))
say(" import entries=%d dlls=%d"%(len(ents),len(pe.DIRECTORY_ENTRY_IMPORT)))
inside=[x for x in ents if IAT_VA<=x[2]<IAT_VA+IAT_SZ]
outside=[x for x in ents if not (IAT_VA<=x[2]<IAT_VA+IAT_SZ)]
say(" slots inside declared IAT: %d ; outside: %d %s"%(len(inside),len(outside),[(x[0],hex(x[2])) for x in outside]))
say(" declared IAT span %#x..%#x ; slot span %#x..%#x ; slack=%d dwords"%(
    IAT_VA,IAT_VA+IAT_SZ, min(x[2] for x in inside), max(x[2] for x in inside)+4,
    (IAT_VA+IAT_SZ-(max(x[2] for x in inside)+4))//4))

say("== B. byte-identical duplicate search for the declared IAT block inside .rdata ==")
probe=blk(IAT_VA, IAT_SZ)
rd=[s for s in secs if s[0]==".rdata"][0]
rdb=data[rd[3]:rd[3]+rd[4]]
pos=[]; k=0
while True:
    p=rdb.find(probe,k)
    if p<0: break
    pos.append(rd[1]+p); k=p+1
say(" exact %d-byte copies of IAT block in .rdata: %s"%(IAT_SZ,[hex(x) for x in pos]))
for p in pos:
    say("  copy at %#x: max fwd identical=%d"% (p, sum(1 for i in range(IAT_SZ) if blk(p+i,1)==blk(IAT_VA+i,1))))

say("== C. self-similarity map of .rdata (>=32B duplicated spans) ==")
N=len(rdb); W=32
h=collections.defaultdict(list)
for p in range(0,N-W+1,4):
    h[rdb[p:p+W]].append(p)
pairs=set()
for key,ps in h.items():
    if len(ps)>1:
        for i in range(len(ps)):
            for j in range(i+1,len(ps)):
                pairs.add((ps[j]-ps[i],ps[i]))
runs=[]
open_={}
for delta,p in sorted(pairs, key=lambda t:(t[0],t[1])):
    if (delta,p-4) in pairs: continue
    q=p; ln=W
    while (delta,q+4) in pairs: q+=4; ln+=W
    runs.append((delta,p,ln))
runs=[r for r in runs if r[2]>=32]
runs.sort(key=lambda r:-r[2])
say(" duplicated spans (delta,srcVA,len): %d"%len(runs))
for delta,p,ln in runs[:14]:
    say("  src %#x dst %#x delta %+#x len %d (%d dwords)"%(rd[1]+p, rd[1]+p+delta, delta, ln, ln//4))
say(" total bytes inside duplicated spans: %d of .rdata %d (%.2f%%)"%(sum(r[2] for r in runs), len(rdb), 100.0*sum(r[2] for r in runs)/len(rdb)))

say("== D. do IAT slot file values point at ff25 stubs? ==")
tb=blk(0x401000,0x3e0000); TV=0x401000
stub=collections.Counter()
i=0
while i<len(tb)-6:
    if tb[i]==0xff and tb[i+1]==0x25:
        t=struct.unpack("<I",tb[i+2:i+6])[0]
        if IAT_VA<=t<IAT_VA+IAT_SZ: stub[t]+=1
    i+=1
say(" ff25 stubs targeting declared IAT: %d sites, %d distinct slots"%(sum(stub.values()),len(stub)))
calli=0; calli_sites=[]
i=0
while i<len(tb)-6:
    if tb[i]==0xff and tb[i+1]==0x15:
        t=struct.unpack("<I",tb[i+2:i+6])[0]
        if IAT_VA<=t<IAT_VA+IAT_SZ: calli+=1
    i+=1
say(" ff15 call-indirect sites via declared IAT: %d"%calli)
matched=0; miseq=[]
for dll,i2,va,nm in ents:
    v=dw(va)
    b=blk(v,6) if v is not None and secname(v)==".text" else b""
    if len(b)==6 and b[0]==0xff and b[1]==0x25 and struct.unpack("<I",b[2:6])[0]==va:
        matched+=1
    else: miseq.append((dll,i2,hex(va),hex(v) if v is not None else None,b.hex(' ')))
say(" slots whose file value is a stub ff25 ->jmp back to itself: %d/%d"%(matched,len(ents)))
say(" mismatches: %d %s"%(len(miseq), miseq[:6]))
say("== E. duplicate copy: same relation holds? ==")
if pos:
    dp=pos[0]; ok=0
    for i2,(dll,i3,va,nm) in enumerate(ents):
        if not (IAT_VA<=va<IAT_VA+IAT_SZ): continue
        v=dw(dp+(va-IAT_VA)); b=blk(v,6) if v is not None else b""
        if len(b)==6 and b[0]==0xff and b[1]==0x25 and struct.unpack("<I",b[2:6])[0]==va: ok+=1
    say(" copy@%#x values also stub-self-referential: %d/%d"%(dp,ok,len(inside)))
json.dump({"iat_va":IAT_VA,"iat_sz":IAT_SZ,"copies":[hex(x) for x in pos],
           "dup_spans":[[hex(rd[1]+p),hex(rd[1]+p+d),d,l] for d,p,l in runs],
           "ff25_stub_sites":sum(stub.values()),"ff25_slots":len(stub),"ff15_sites":calli,
           "selfref_slots":matched,"entries":len(ents)}, open("_r255_r17/m1.json","w"), indent=1)
say("DONE")
