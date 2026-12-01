import pefile,struct
from capstone import *
e=open('ra2bench/XYR.dll','rb').read(); pe=pefile.PE(data=e,fast_load=False)
seg=e[pe.sections[0].PointerToRawData:pe.sections[0].PointerToRawData+pe.sections[0].SizeOfRawData]
md=Cs(CS_ARCH_X86,CS_MODE_32); TVA=0x10001000
def off(va): return va-TVA
print('=== 0x10025a80 vs 0x10025a82: which is the cmp start? ===')
for i in md.disasm(seg[off(0x10025a7d):off(0x10025a93)],0x10025a7d):
    print('   %#010x %-20s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print()
print('=== so the "writer" list must be filtered by opcode 0x81 (cmp) only ===')
for site,rva in ((0x10025a80,0x25a80),(0x10025cfa,0x25cfa)):
    o=off(site)
    print('  site %#x bytes %s'%(site,seg[o:o+8].hex(' ')))
print()
print('=== 0x1002ad4d second call site context (DllMain reason==1 rollback) ===')
for i in md.disasm(seg[off(0x1002ad3f):off(0x1002ad60)],0x1002ad3f):
    print('   %#010x %-20s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
