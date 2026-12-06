# e_find.py -- R277 E: finish section-finder body + caller body
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
p="ra2bench/XYR.dll"; pe=pefile.PE(p); d=open(p,'rb').read(); ib=pe.OPTIONAL_HEADER.ImageBase
def vaoff(va):
    for s in pe.sections:
        b=ib+s.VirtualAddress
        if b<=va<b+min(s.Misc_VirtualSize,s.SizeOfRawData): return s.PointerToRawData+(va-b)
def code(a,b):
    o=vaoff(a); print("\n--- %08x..%08x ---"%(a,b))
    for i in md.disasm(d[o:o+(b-a)],a): print("   %08x: %-7s %s"%(i.address,i.mnemonic,i.op_str))
code(0x100259c0,0x10025b30)
code(0x1000bb60,0x1000bbe0)
# .detour string + neighbours in .rdata for both dlls
for q in ("ra2bench/XYR.dll","ra2bench/xwis.dll"):
    pe=pefile.PE(q); d2=open(q,'rb').read(); ib2=pe.OPTIONAL_HEADER.ImageBase
    i=d2.find(b'.detour'); 
    for s in pe.sections:
        b=ib2+s.VirtualAddress
        if s.PointerToRawData<=i<s.PointerToRawData+s.SizeOfRawData:
            print("\n%s: '.detour' file %06x -> VA %08x sec %s"%(q,i,b+(i-s.PointerToRawData),s.Name.rstrip(b'\0')))
    print("   ctx bytes:",d2[i-0x28:i+0x28].hex())
    print("   ctx str:",[x for x in d2[i-0x28:i+0x28].split(b'\0') if x])
