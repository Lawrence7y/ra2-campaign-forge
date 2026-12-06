# c_probe.py -- R277 C: exact instruction dump of accessor bodies (0x10025a00-0x10025b40 family)
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
p="ra2bench/XYR.dll"
pe=pefile.PE(p); d=open(p,'rb').read(); ib=pe.OPTIONAL_HEADER.ImageBase
secs={s.Name.rstrip(b'\0').decode():s for s in pe.sections}
def vaoff(va):
    for s in pe.sections:
        b=ib+s.VirtualAddress
        if b<=va<b+min(s.Misc_VirtualSize,s.SizeOfRawData): return s.PointerToRawData+(va-b)
    return None
def code(a,b):
    o=vaoff(a); print("\n--- %08x .. %08x ---"%(a,b))
    for i in md.disasm(d[o:o+(b-a)],a): print("  %08x: %-7s %s"%(i.address,i.mnemonic,i.op_str))
H=[(0x10025a00,0x10025a80),(0x10025b30,0x10025b80),(0x10025b80,0x10025c80)]
for a,b in H: code(a,b)
# rdata around 0x1003f3c8 and 0x1003f3e8
def roff(va):
    s=pe.sections[1]; return s.PointerToRawData+(va-(ib+s.VirtualAddress))
for va,n in ((0x1003f3c8,0x60),):
    print("\n.rdata @%08x: %s"%(va,d[roff(va):roff(va)+n].hex()))
    print("  strings:", [x for x in d[roff(va):roff(va)+n].split(b'\0') if x])
