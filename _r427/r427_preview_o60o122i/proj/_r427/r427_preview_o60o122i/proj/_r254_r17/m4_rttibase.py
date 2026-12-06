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
            if 0<=d<rs and d+4<=len(data): return pr+d
    return None
def dw(va):
    o=off(va); return None if o is None else struct.unpack("<I",data[o:o+4])[0]
def cstr(va,mx=220):
    o=off(va)
    if o is None: return None
    e=data.find(b"\0",o,o+mx)
    return data[o:e].decode("ascii","replace") if e>0 else None
def typedesc_name(td):
    if td is None or secname(td) not in (".data",".rdata"): return None
    nm=cstr(td+8)
    return nm if nm and nm.startswith(".?A") else None
text=[s for s in secs if s[0]==".text"][0]; TV,TVSZ=text[1],text[2]
def is_text(va): return TV<=va<TV+TVSZ
ext=json.load(open("_r253_r17/m/extent.json")); VT=sorted(int(k,16) for k in ext["lawA"])

# --- parse COL + class hierarchy descriptor for one table V
def parse(V):
    col=dw(V-4)
    rec=dict(V=V,col=col)
    rec["sig"]=dw(col); rec["off"]=dw(col+4); rec["cd"]=dw(col+8)
    td=dw(col+0xC); cd=dw(col+0x10)
    rec["td"]=td; rec["clsdesc"]=cd; rec["name"]=typedesc_name(td)
    if cd is None or secname(cd) not in (".data",".rdata"):
        rec["cd_ok"]=False; return rec
    rec["cd_ok"]=True
    rec["cd_sig"]=dw(cd); rec["cd_attr"]=dw(cd+4); rec["nbase"]=dw(cd+8); rec["basearr"]=dw(cd+0xC)
    bases=[]
    if rec["basearr"] and secname(rec["basearr"]) in (".data",".rdata") and (rec["nbase"] or 0)<=64:
        for i in range(rec["nbase"] or 0):
            bcd=dw(rec["basearr"]+4*i)
            if bcd is None or secname(bcd) not in (".data",".rdata"): bases.append(None); continue
            btd=dw(bcd)
            nm=typedesc_name(btd)
            ncont=dw(bcd+4)
            # PMD: three dwords at +8 (mdisp,pdisp,vdisp) in VC6; new MSVC has 2 dwords (mdisp, pdisp) + vbtable ptr
            pmd=(dw(bcd+8),dw(bcd+0xC),dw(bcd+0x10))
            attr=dw(bcd+0x14); bcd2=dw(bcd+0x18)
            bases.append(dict(nm=nm,ncont=ncont,pmd=pmd,attr=attr,clsdesc2=bcd2))
    rec["bases"]=bases
    return rec

recs=[parse(V) for V in VT]
ok=[r for r in recs if r["name"]]
print("[1] name ok %d/%d ; cd_ok %d"%(len(ok),len(recs),sum(1 for r in recs if r.get("cd_ok"))))
print("[2] cd_sig dist:",dict(collections.Counter(r["cd_sig"] for r in ok)))
print("[3] nbase dist:",sorted(collections.Counter(r["nbase"] for r in ok).items())[:12])
# validate base descriptor layout: first base should be self and ncont=0? print one example
ex=ok[0]
print("[4] example:",hex(ex["V"]),ex["name"],"nbase",ex["nbase"],"cd",hex(ex["clsdesc"]))
for i,b in enumerate(ex["bases"]):
    print("     base%d"%i,b)
# count how many have first base == own name
same=sum(1 for r in ok if r["bases"] and r["bases"][0] and r["bases"][0]["nm"]==r["name"])
print("[5] tables whose base[0]==self: %d/%d"%(same,len(ok)))
json.dump([[hex(r["V"]),r["name"],r["nbase"],[ (b["nm"],b["ncont"]) if b else None for b in r["bases"]]] for r in ok][:20],open("_r254_r17/m4_sample.json","w"),indent=1)
