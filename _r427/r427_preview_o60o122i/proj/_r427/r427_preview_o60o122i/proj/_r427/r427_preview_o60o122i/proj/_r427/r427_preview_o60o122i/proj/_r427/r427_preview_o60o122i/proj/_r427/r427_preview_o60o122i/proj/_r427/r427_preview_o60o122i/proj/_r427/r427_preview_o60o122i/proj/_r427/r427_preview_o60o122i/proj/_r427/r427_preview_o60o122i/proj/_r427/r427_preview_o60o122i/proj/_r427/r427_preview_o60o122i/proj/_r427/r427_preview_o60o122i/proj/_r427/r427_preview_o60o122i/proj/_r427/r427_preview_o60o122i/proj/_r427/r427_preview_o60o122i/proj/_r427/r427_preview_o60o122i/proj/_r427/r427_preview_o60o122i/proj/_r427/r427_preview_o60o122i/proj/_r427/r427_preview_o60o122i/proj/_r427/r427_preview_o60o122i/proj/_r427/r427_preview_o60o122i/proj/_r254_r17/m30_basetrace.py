import struct, pefile, json, collections
from capstone import *
P="ra2bench/gamemd.exe"; data=open(P,"rb").read()
pe=pefile.PE(P, fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b"\0").decode(errors="replace"), base+s.VirtualAddress, s.Misc_VirtualSize or s.SizeOfRawData, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
def off(va):
    for n,v,vs,pr,rs in secs:
        if v<=va<v+vs:
            d=va-v
            if 0<=d<rs: return pr+d
    return None
md=Cs(CS_ARCH_X86,CS_MODE_32)
def dump(va,n):
    o=off(va); r=[]
    for a,sz,m,op in md.disasm_lite(data[o:o+n],va):
        r.append("0x%06x %-20s %s"%(a,data[off(a):off(a)+sz].hex(),m+(" "+op if op else "")))
    return r
print("=== trace esi before 0x41409e (AircraftClass voff=4) ===")
for l in dump(0x414040,100): print("  ",l)
