import pefile,struct
from capstone import *
d=open('ra2bench/gamemd.exe','rb').read(); pe=pefile.PE(data=d,fast_load=False)
txt=pe.sections[0]; raw=txt.PointerToRawData; va=0x401000
print('raw',hex(raw),'rsz',hex(txt.SizeOfRawData),'vsz',hex(txt.Misc_VirtualSize),'len',len(d))
seg=d[raw:raw+txt.SizeOfRawData]
md=Cs(CS_ARCH_X86,CS_MODE_32)
for h in (0x711b94,0x7823cc,0x7ab790):
    o=h-va
    print('VA %#x off %#x bytes %s'%(h,o,seg[o-8:o+12].hex(' ')))
    for i in md.disasm(seg[o-0x18:o+8],h-0x18):
        print('   %#x %-16s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
    print()
