import struct, pefile, json
P="ra2bench/gamemd.exe"; data=open(P,"rb").read()
pe=pefile.PE(P, fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b"\0").decode(errors="replace"), base+s.VirtualAddress, s.Misc_VirtualSize or s.SizeOfRawData, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
def off(va):
    for n,v,vs,pr,rs in secs:
        if v<=va<v+vs:
            d=va-v
            if 0<=d<rs: return pr+d
    return None
def raw(va,n=32):
    o=off(va); return data[o:o+n].hex() if o is not None else None
def dw(va):
    o=off(va); return None if o is None else struct.unpack("<I",data[o:o+4])[0]
def cstr(va,mx=220):
    o=off(va)
    if o is None: return None
    e=data.find(b"\0",o,o+mx)
    return data[o:e].decode("ascii","replace") if e>0 else None
for V in (0x7e195c,0x7edfac,0x7f108c,0x7e2250,0x7ea7f4,0x7e7e8c):
    col=dw(V-4)
    print("V=0x%06x COL=0x%06x COLraw=%s"%(V,col,raw(col,32)))
    print("   fields: sig=%d off4=%d off8=%d td=0x%x chd=0x%x"%(
        dw(col),dw(col+4),dw(col+8),dw(col+0xC),dw(col+0x10)))
    cd=dw(col+0x10)
    print("   chd raw:",raw(cd,20),"nbase=",dw(cd+8),"basearr=0x%x"%dw(cd+0xC))
    print("   name:",cstr(dw(col+0xC)+8)," TDraw:",raw(dw(col+0xC),24))
