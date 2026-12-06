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
def cstr(va,mx=220):
    o=off(va)
    if o is None: return None
    e=data.find(b"\0",o,o+mx)
    return data[o:e].decode("ascii","replace") if e>0 else None
def tdn(td):
    if td is None or secname(td) not in (".data",".rdata"): return None
    nm=cstr(td+8); return nm if nm and nm.startswith(".?A") else None
text=[s for s in secs if s[0]==".text"][0]; TV,TVSZ=text[1],text[2]
ext=json.load(open("_r253_r17/m/extent.json")); VT=sorted(int(k,16) for k in ext["lawA"])
VS=set(VT)
for v in (0x7e195c,0x7e1964,0x7edfac,0x7edfb4):
    col=dw(v-4)
    print("V=0x%06x COLpos=0x%06x COL=0x%06x dwords:"%(v,v-4,col),[hex(dw(col+4*i) or 0) for i in range(8)])
    print("        prev 6 dwords before V:",[hex(dw(v-4-4*i) or 0) for i in range(1,7)])
    print("        slot0=0x%x ; next 3 after slot0: %s ; TD=%s"%(dw(v),[hex(dw(v+4*i) or 0) for i in range(1,4)],tdn(dw(col+0xC))))
# how many tables have voff that is not 0 and not in small set
ALL={}
for V in VT:
    col=dw(V-4); ALL[V]=(dw(col+4),tdn(dw(col+0xC)))
odd={V:x for V,x in ALL.items() if x[0] not in (0,4,8,12)}
print("[1] tables with voff not in {0,4,8,12}: %d"%len(odd))
for V,(vo,nm) in sorted(odd.items()): print("    V=0x%06x voff=%-6d %s COL=0x%x"%(V,vo,nm,dw(V-4)))
# do these COLs have signature/other fields unusual?
print("[2] for each odd COL: col+0,+8,+0xC,+0x10 =",
      [(hex(V),hex(dw(dw(V-4))),hex(dw(dw(V-4)+8) or 0)) for V in list(odd)[:6]])
# sanity: is dw(col+4) actually the NEXT dword of the COL or of a neighbouring struct?
