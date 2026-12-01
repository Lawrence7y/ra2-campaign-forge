import pefile,struct
from capstone import *
e=open('ra2bench/XYR.dll','rb').read(); pe=pefile.PE(data=e,fast_load=False)
tva=0x10001000; seg=e[pe.sections[0].PointerToRawData:pe.sections[0].PointerToRawData+pe.sections[0].SizeOfRawData]
md=Cs(CS_ARCH_X86,CS_MODE_32)
c=0
for i in md.disasm(seg[0x10025d03-tva:0x10025f60-tva], 0x10025d03):
    print('   %#010x %-26s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str)); c+=1
    if c>150: break
