import struct, pefile, json, collections, random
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
rows=[]
for V in VT:
    col=dw(V-4); voff=dw(col+4); chd=dw(col+0x10); n=dw(chd+8); arr=dw(chd+0xC)
    bcds=[]
    for i in range(n):
        b=dw(arr+4*i); td=dw(b)
        bcds.append(dict(td=cstr(td+8) if td else None,mdisp=sdw(b+8),ncb=dw(b+4)))
    rows.append(dict(V=V,col=col,voff=voff,n=n,slots=slots(V),bcds=bcds,md=[x["mdisp"] for x in bcds]))
nz=[r for r in rows if r["voff"]!=0]; z=[r for r in rows if r["voff"]==0]
print("A. voff==0 tables %d ; voff!=0 tables %d"%(len(z),len(nz)))
print("B. voff all multiples of 4?", all(r["voff"]%4==0 for r in rows), " distinct voff:",sorted(set(r["voff"] for r in rows)))
print()
print("== C. negative controls restricted to the 260 nonzero-voff tables (meaningful subset) ==")
def frac(pred,grp): return "%d/%d = %.2f%%"%(sum(1 for r in grp if pred(r)),len(grp),100.0*sum(1 for r in grp if pred(r))/len(grp))
print("  voff in own md           :",frac(lambda r:r["voff"] in r["md"],nz))
print("  voff+4 in own md         :",frac(lambda r:(r["voff"]+4) in r["md"],nz))
print("  voff-4 in own md         :",frac(lambda r:(r["voff"]-4) in r["md"],nz))
random.seed(11); allv=sorted(set(r["voff"] for r in rows if r["voff"]))
print("  random voff from pool    :",frac(lambda r:random.choice(allv) in r["md"],nz))
print("  own md max only          :",frac(lambda r:max(r["md"])==r["voff"],nz))
print("  own md min only          :",frac(lambda r:min(r["md"])==r["voff"],nz))
print("  ANY nonzero md, not voff :",frac(lambda r:any(m!=0 for m in r["md"]),z),"(zero-voff group: any nonzero mdisp?)")
print()
print("== D. unique match? ==")
amb=[r for r in rows if sum(1 for m in r["md"] if m==r["voff"])>1]
print("  tables with >1 BCD matching voff:",len(amb),"of",len(rows))
print("  zero-voff group with >1 zero:",sum(1 for r in z if r["md"].count(0)>1))
print("  nonzero group with >1 match:",sum(1 for r in nz if r["md"].count(r["voff"])>1))
print()
print("== E. matched base must itself own a voff==0 primary table? ==")
primary=set()
for r in z:
    for b in r["bcds"]:
        if b["mdisp"]==0: primary.add(b["td"])
matched=collections.Counter(); matched_rows=0; allprim=0
for r in nz:
    tg=[b["td"] for i,b in enumerate(r["bcds"]) if b["mdisp"]==r["voff"] and i>0]
    matched_rows+=1
    if tg and all(t in primary for t in tg): allprim+=1
    for t in tg: matched[t]+=1
print("  nonzero tables:",matched_rows,"| all matched-base TDs are voff==0 primary-table classes:",allprim)
print("  matched base TD distribution:",matched.most_common(8))
print()
print("== F. trio: is VINoticeSink a primary class with a voff==0 table? ==")
for r in z:
    for b in r["bcds"]:
        if b["td"]==".?AVINoticeSink@@": pass
vin=[r for r in rows if any(b["td"]==".?AVINoticeSink@@" and b["mdisp"]==0 and i==0 for i,b in enumerate(r["bcds"]))]
print("  VINoticeSink primary tables:",[(hex(r["V"]),r["slots"]) for r in vin])
print()
print("== G. distribution of match position (base index) for nonzero, self excluded ==")
c=collections.Counter()
for r in nz:
    ii=[i for i,b in enumerate(r["bcds"]) if b["mdisp"]==r["voff"]]
    c[tuple(ii)]+=1
print("  top:",c.most_common(8))
print("  NO self-match (index 0 excluded entirely):",sum(1 for r in nz if 0 not in [i for i,b in enumerate(r["bcds"]) if b["mdisp"]==r["voff"]]))
json.dump({"nz":len(nz),"z":len(z),"amb":len(amb),"allprim":allprim,
  "trio":[[hex(r["V"]),r["slots"],r["voff"]] for r in rows if r["V"] in (0x7e195c,0x7edfac,0x7f108c)]},
  open("_r255_r17/m8.json","w"),indent=1)
print("DONE")
