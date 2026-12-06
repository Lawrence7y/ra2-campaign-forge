import struct, pefile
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
def dump(va,n=90):
    o=off(va)
    for a,sz,m,op in md.disasm_lite(data[o:o+n],va):
        print("  0x%06x  %-24s %s"%(a,data[off(a):off(a)+sz].hex(),m+(" "+op if op else "")))
# find function start before 0x62b760: scan back from 0x62b740
print("=== ParticleClass ctor region (aligned from 0x62b6f0) ===")
dump(0x62b6f0,120)
