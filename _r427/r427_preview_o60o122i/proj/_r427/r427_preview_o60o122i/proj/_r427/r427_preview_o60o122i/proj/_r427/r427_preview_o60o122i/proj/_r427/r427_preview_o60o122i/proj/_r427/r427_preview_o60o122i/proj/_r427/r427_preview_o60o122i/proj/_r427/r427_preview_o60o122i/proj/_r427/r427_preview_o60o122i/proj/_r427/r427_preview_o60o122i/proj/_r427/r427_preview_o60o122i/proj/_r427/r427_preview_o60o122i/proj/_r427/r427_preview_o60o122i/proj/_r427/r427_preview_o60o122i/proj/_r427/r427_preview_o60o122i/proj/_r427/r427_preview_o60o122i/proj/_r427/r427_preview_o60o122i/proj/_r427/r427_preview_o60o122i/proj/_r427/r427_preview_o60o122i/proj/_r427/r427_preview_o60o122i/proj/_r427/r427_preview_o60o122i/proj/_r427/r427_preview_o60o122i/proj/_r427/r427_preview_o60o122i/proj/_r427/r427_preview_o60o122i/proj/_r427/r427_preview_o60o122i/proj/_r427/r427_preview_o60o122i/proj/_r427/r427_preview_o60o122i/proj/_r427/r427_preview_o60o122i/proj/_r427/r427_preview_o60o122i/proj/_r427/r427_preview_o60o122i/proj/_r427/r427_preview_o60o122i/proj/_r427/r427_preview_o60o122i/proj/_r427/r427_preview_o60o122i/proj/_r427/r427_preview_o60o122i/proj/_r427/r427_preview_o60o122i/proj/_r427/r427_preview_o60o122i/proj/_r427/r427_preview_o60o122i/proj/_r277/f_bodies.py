# f_bodies.py -- R277 F: remaining bodies: 0x10025b30 walk-init, 0x1000bb99 caller fn, 0x100253e0
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
p="ra2bench/XYR.dll"; pe=pefile.PE(p); d=open(p,'rb').read(); ib=pe.OPTIONAL_HEADER.ImageBase
def vaoff(va):
    for s in pe.sections:
        b=ib+s.VirtualAddress
        if b<=va<b+min(s.Misc_VirtualSize,s.SizeOfRawData): return s.PointerToRawData+(va-b)
def code(a,b,tag=''):
    o=vaoff(a); print("\n--- %08x..%08x %s ---"%(a,b,tag))
    for i in md.disasm(d[o:o+(b-a)],a): print("   %08x: %-7s %s"%(i.address,i.mnemonic,i.op_str))
code(0x10025b7d,0x10025c80,"walk-init body")
# caller: find fn start of 0x1000bb99 by padding walk
o=vaoff(0x1000bb99)
i=0x1000bb99
while d[vaoff(i)-1]==0xCC: i-=1
print("\ncaller func start = %08x"%i)
code(i,0x1000bb99+8,"caller tail")
code(0x100253e0,0x10025480,"helper 0x100253e0")
