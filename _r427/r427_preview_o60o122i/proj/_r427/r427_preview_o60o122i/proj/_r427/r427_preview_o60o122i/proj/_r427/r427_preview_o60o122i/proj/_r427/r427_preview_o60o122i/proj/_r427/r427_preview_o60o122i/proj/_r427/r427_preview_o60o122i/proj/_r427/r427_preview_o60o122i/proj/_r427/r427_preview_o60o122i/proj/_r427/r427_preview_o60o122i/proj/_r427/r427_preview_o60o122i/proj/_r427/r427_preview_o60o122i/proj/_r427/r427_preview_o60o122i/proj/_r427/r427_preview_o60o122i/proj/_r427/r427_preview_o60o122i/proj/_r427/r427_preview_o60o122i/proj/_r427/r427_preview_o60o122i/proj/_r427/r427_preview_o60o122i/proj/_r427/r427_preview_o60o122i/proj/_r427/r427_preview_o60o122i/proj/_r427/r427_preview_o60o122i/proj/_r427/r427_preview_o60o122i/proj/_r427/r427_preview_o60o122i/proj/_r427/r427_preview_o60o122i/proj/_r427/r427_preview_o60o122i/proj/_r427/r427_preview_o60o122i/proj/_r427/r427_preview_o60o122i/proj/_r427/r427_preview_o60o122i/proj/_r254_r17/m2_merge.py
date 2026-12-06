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
text=[s for s in secs if s[0]==".text"][0]; TV,TVSZ=text[1],text[2]
def is_text(va): return TV<=va<TV+TVSZ
rd=[s for s in secs if s[0]==".rdata"][0]
rpr,rrs=rd[3],rd[4]; RV=rd[1]

def colvalid(colva):
    sig=dw(colva); td=dw(colva+0xC)
    if sig is None or td is None: return None
    if sig!=0: return None
    if secname(td) not in (".data",".rdata"): return None
    nm=cstr(td+8)
    if not (nm and nm.startswith(".?A")): return None
    return nm

# independent COL enumeration: scan .rdata dwords that point to valid COL struct
COLS={}
for i in range(0,rrs-4,4):
    p=RV+i
    col=dw(p)
    if col is None: continue
    nm=colvalid(col)
    if nm: COLS[p]=nm
print("[B] positions in .rdata whose dword points at a valid COL: %d"%len(COLS))
COLADDR=set(dw(p) for p in COLS)
print("[B2] distinct COL structs referenced: %d"%len(COLADDR))
# vtable = position p in COLS where p+4 is .text (slot0)
VT={}
for p,nm in COLS.items():
    if is_text(dw(p+4)): VT[p+4]=nm
print("[B3] tables (p+4 with p in COLS, slot0 .text): %d"%len(VT))
ext=json.load(open("_r253_r17/m/extent.json")); V253=set(int(k,16) for k in ext["lawA"])
print("[B4] equal to R253 lawA set: %s  symdiff=%d"%(set(VT)==V253, len(set(VT)^V253)))
print("[B5] R253-only:",[hex(x) for x in sorted(V253-set(VT))][:10]," mine-only:",[hex(x) for x in sorted(set(VT)-V253)][:10])
# orphan COLs: valid COL structs whose address is not referenced from any COLS position
ref_starts=set(dw(p) for p in COLS)
orphan=[c for c in COLADDR if c not in ref_starts]
print("[B6] valid COL structs=  referenced=  ; need separate scan")
