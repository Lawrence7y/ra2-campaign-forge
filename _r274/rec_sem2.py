import pefile,struct
from capstone import *
d=open('ra2bench/XYR.dll','rb').read(); pe=pefile.PE(data=d,fast_load=False)
seg=d[pe.sections[0].PointerToRawData:pe.sections[0].PointerToRawData+pe.sections[0].SizeOfRawData]
md=Cs(CS_ARCH_X86,CS_MODE_32)
print('=== idempotency check at 0x10026000 head: rec[0]==0x678 && rec[0]<=size ===')
c=0
for i in md.disasm(seg[0x10026000-0x10001000:0x10026000-0x10001000+0x35],0x10026000):
    print('   %#010x %-22s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str)); c+=1
print()
print('=== second block 0x100260b0..0x100260cd: memcpy(dst=[rec+0x14], src=rec+0x5c, n=[rec+8]) ===')
c=0
for i in md.disasm(seg[0x100260b0-0x10001000:0x100260b0-0x10001000+0x25],0x100260b0):
    print('   %#010x %-22s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str)); c+=1
print()
print('=== third optional block 0x100260cd..0x10026111 ([rec+0x18] guard, dst=[rec+0xc], src=rec+0x664) ===')
c=0
for i in md.disasm(seg[0x100260cd-0x10001000:0x100260cd-0x10001000+0x48],0x100260cd):
    print('   %#010x %-22s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str)); c+=1
