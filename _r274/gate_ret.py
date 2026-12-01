import pefile,struct
from capstone import *
d=open('ra2bench/XYR.dll','rb').read(); pe=pefile.PE(data=d,fast_load=False)
seg=d[pe.sections[0].PointerToRawData:pe.sections[0].PointerToRawData+pe.sections[0].SizeOfRawData]
md=Cs(CS_ARCH_X86,CS_MODE_32)
print('=== gate 0x1002ab33 tail (0x1002abc1..0x1002aca5) ===')
c=0
for i in md.disasm(seg[0x1002abc1-0x10001000:0x1002aca5-0x10001000],0x1002abc1):
    print('   %#010x %-24s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str)); c+=1
    if c>40: break
print()
print('=== 3 unexplained aligned hits ===')
for h in (0x711b94,0x7823cc,0x7ab790):
    o=h-0x401000
    print('  VA %#x bytes %s'%(h,seg[o-6:o+10].hex(' ')))
    for i in md.disasm(seg[o-0x20:o+0x10],h-0x20):
        print('     %#x %-16s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
