import pefile,struct
from capstone import *
e=open('ra2bench/XYR.dll','rb').read(); pe=pefile.PE(data=e,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
txt=pe.sections[0]; seg=e[txt.PointerToRawData:txt.PointerToRawData+txt.SizeOfRawData]; tva=ib+txt.VirtualAddress
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
def dis(va,n,lim=400):
    c=0
    for i in md.disasm(seg[va-tva:va-tva+n], va):
        print('   %#010x %-24s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str)); c+=1
        if c>=lim: break
print('=== function 0x100253f0 full (caller of Dtr parse) ===')
dis(0x100253f0,0x2c0)
