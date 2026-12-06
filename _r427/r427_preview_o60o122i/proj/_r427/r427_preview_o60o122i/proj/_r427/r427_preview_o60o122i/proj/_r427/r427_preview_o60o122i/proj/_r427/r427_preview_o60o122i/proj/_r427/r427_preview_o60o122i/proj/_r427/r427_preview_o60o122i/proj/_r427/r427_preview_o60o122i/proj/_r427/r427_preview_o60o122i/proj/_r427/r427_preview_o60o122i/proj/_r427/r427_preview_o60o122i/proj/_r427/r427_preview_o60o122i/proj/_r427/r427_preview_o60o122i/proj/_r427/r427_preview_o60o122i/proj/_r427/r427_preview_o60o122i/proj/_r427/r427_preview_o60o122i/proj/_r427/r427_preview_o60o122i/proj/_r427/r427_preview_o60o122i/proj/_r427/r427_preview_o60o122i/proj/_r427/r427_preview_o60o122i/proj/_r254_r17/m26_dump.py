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
def dump(va,n=70):
    o=off(va); out=[]
    for a,sz,m,op in md.disasm_lite(data[o:o+n],va):
        out.append("0x%06x  %-22s %s"%(a,(data[off(a):off(a)+sz]).hex(),m+(" "+op if op else "")))
    return out
print("=== ctor of .?AVUnitClass@@-family at 0x727ff0.. ===")
for l in dump(0x727ff0,60): print("   ",l)
print()
print("=== another class (TeamClass) 0x6e8b20 ===")
for l in dump(0x6e8b20,50): print("   ",l)
print()
print("=== ParticleClass primary store area 0x62b760 ===")
for l in dump(0x62b760,50): print("   ",l)
