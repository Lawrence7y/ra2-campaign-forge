# u_crt.py -- R277 U: CRT _DllMainCRTStartup 到 user DllMain 的调用点，闭合可达链
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
p="ra2bench/XYR.dll"; pe=pefile.PE(p); d=open(p,'rb').read(); ib=pe.OPTIONAL_HEADER.ImageBase
def vao(va):
    for s in pe.sections:
        bv=ib+s.VirtualAddress
        if bv<=va<bv+min(s.Misc_VirtualSize,s.SizeOfRawData): return s.PointerToRawData+(va-bv)
for i in md.disasm(d[vao(0x1002acc8):vao(0x1002acc8)+0x140],0x1002acc8):
    print("   %08x: %-8s %s"%(i.address,i.mnemonic,i.op_str))
