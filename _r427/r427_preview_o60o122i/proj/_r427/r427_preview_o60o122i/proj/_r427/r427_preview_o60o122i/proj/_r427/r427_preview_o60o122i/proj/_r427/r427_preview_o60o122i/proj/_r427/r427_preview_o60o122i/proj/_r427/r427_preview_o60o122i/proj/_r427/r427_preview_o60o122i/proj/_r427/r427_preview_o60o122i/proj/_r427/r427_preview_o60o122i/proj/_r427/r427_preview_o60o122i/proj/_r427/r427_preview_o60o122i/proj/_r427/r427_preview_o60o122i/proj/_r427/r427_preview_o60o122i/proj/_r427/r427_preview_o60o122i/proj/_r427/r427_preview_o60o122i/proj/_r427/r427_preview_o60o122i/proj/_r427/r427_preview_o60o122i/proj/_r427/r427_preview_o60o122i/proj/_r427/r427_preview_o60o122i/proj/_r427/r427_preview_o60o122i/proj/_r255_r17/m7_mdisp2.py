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
        b=dw(arr+4*i)                      # <-- 解引用：BCD 指针
        td=dw(b); mdisp=sdw(b+8); pdisp=sdw(b+0xC); vdisp=sdw(b+0x10); ncb=dw(b+4)
        bcds.append(dict(td=cstr(td+8) if td else None,mdisp=mdisp,pdisp=pdisp,vdisp=vdisp,ncb=ncb,bcd=b))
    rows.append(dict(V=V,col=col,voff=voff,n=n,slots=slots(V),bcds=bcds,md=[x["mdisp"] for x in bcds]))
print("tables:",len(rows))
print("== T1: COL+4 == one of own CHD mdisp ? ==")
ok=[r for r in rows if r["voff"] in r["md"]]
bad=[r for r in rows if r["voff"] not in r["md"]]
print("  satisfied %d / %d ; violations %d"%(len(ok),len(rows),len(bad)))
for r in bad[:6]: print("   V=%#x voff=%d nBase=%d md=%s"%(r["V"],r["voff"],r["n"],r["md"][:8]))
print()
print("== T2 controls ==")
print("  voff+4 in own md:",sum(1 for r in rows if (r["voff"]+4) in r["md"]))
print("  voff-4 in own md:",sum(1 for r in rows if (r["voff"]-4) in r["md"]))
random.seed(7)
miss=0
for r in rows:
    o=random.choice(rows)
    if o["voff"] not in r["md"]: miss+=1
print("  random other class's voff in own md: mismatch %d/%d = %.2f%%"%(miss,len(rows),100.0*miss/len(rows)))
print("  own BCD[0].mdisp always 0?", sum(1 for r in rows if r["bcds"][0]["mdisp"]==0),"/",len(rows))
print("  pdisp always -1?", sum(1 for r in rows if all(b["pdisp"]==-1 for b in r["bcds"])),"/",len(rows))
print()
print("== T3: for voff!=0, which BCD index matches? ==")
nz=[r for r in rows if r["voff"]!=0]
print("  voff!=0 tables:",len(nz))
c=collections.Counter()
for r in nz:
    ii=tuple(i for i,b in enumerate(r["bcds"]) if b["mdisp"]==r["voff"])
    c[ii]+=1
for k,v in c.most_common(12): print("   BCD idx %s -> %d"%(k,v))
print("  matched BCD TD names (top):")
names=collections.Counter()
for r in nz:
    for i,b in enumerate(r["bcds"]):
        if b["mdisp"]==r["voff"]: names[b["td"]]+=1
for k,v in names.most_common(12): print("   %-38s %d"%(k,v))
print()
print("== T4 trio detail ==")
for r in rows:
    if r["V"] in (0x7e195c,0x7edfac,0x7f108c):
        print("  V=%#x slots=%d voff=%d nBase=%d"%(r["V"],r["slots"],r["voff"],r["n"]))
        for i,b in enumerate(r["bcds"]):
            mark="  <== MATCH" if b["mdisp"]==r["voff"] else ""
            print("    [%2d] %-32s ncb=%d mdisp=%d%s"%(i,b["td"],b["ncb"],b["mdisp"],mark))
json.dump([{k:v for k,v in r.items() if k!="bcds"} | {"bcdnames":[b["td"] for b in r["bcds"]]} for r in rows], open("_r255_r17/m7.json","w"))
print("DONE")
