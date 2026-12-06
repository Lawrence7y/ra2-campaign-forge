# b2_chain.py -- R277 B2: disassemble the driver functions that reach the .detour string and the tag accessor
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def ctx(p, ranges):
    pe=pefile.PE(p,fast_load=True); d=open(p,'rb').read(); ib=pe.OPTIONAL_HEADER.ImageBase
    secs=[(s.Name.rstrip(b'\0').decode('latin1'), ib+s.VirtualAddress, s.Misc_VirtualSize,
           s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
    def vao(va):
        for nm,b,vsz,raw,rsz in secs:
            if b<=va<b+min(vsz,rsz): return raw+(va-b)
        return None
    print("#"*78); print("MODULE",p)
    for s,e in ranges:
        o=vao(s); print("\n-- %08x .. %08x --"%(s,e))
        for ins in md.disasm(d[o:o+(e-s)], s):
            print("   %08x: %-7s %s"%(ins.address,ins.mnemonic,ins.op_str))
ctx("ra2bench/XYR.dll", [(0x100259e0,0x10025a80),(0x10025f60,0x10026060),(0x10025910,0x100259c0)])
