import pefile
from capstone import *
d=open('ra2bench/XYR.dll','rb').read(); pe=pefile.PE(data=d,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
o=pe.get_offset_from_rva(0x46d18-2)
print('bytes at 0x10046d18:',d[o:o+0x20].hex(' '))
md=Cs(CS_ARCH_X86,CS_MODE_32)
# what function is 0x100024e0? disasm start
def dis(va,n,lim=80):
    oo=pe.get_offset_from_rva(va-ib); c=0
    print('--- %#x ---'%va)
    for i in md.disasm(d[oo:oo+n],va):
        print('  %#010x %-20s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str)); c+=1
        if c>=lim: break
dis(0x100024e0,0x100)
