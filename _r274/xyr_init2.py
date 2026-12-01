import pefile,struct
from capstone import *
d=open('ra2bench/XYR.dll','rb').read(); pe=pefile.PE(data=d,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
def off(va): return pe.get_offset_from_rva(va-ib)
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
def dis(va,n,lim=200):
    o=off(va); c=0
    print('--- %#x ---'%va)
    for i in md.disasm(d[o:o+n],va):
        print('  %#010x %-22s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str)); c+=1
        if c>=lim: break
dis(0x1002bc76,0x140)
print()
print('=== array at 0x1003f27c..0x1003f294 ===')
o=off(0x1003f27c)
for k in range((0x1003f294-0x1003f27c)//4):
    v=struct.unpack_from('<I',d,o+4*k)[0]
    print('  [%d] %#x'%(k,v))
