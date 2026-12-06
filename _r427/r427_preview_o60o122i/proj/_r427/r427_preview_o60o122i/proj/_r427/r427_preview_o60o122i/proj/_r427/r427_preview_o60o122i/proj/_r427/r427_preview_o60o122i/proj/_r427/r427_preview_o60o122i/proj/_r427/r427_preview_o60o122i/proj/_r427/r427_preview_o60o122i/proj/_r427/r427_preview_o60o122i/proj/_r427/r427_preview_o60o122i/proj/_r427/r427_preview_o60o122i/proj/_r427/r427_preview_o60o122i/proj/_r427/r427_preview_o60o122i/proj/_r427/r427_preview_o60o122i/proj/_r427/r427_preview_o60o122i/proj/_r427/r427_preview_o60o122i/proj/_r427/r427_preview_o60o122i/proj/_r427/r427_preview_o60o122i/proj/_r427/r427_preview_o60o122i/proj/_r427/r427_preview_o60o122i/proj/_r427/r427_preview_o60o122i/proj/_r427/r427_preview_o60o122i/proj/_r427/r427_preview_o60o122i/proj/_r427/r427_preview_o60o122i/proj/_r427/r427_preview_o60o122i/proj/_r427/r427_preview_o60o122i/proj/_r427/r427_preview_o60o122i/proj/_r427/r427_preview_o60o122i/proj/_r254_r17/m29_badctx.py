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
def dump(va,n):
    o=off(va)
    for a,sz,m,op in md.disasm_lite(data[o:o+n],va):
        print("  0x%06x  %-22s %s"%(a,data[off(a):off(a)+sz].hex(),m+(" "+op if op else "")))
print("=== AircraftClass voff=4 mismatches @0x414090, @0x41b4e0 ===")
dump(0x41408a,28); print()
dump(0x41b4dc,28); print()
print("=== AircraftTypeClass @0x41c900 ===")
dump(0x41c8fa,32); print()
print("=== INoticeSource/Sink @0x410170 ===")
dump(0x41016a,40)
