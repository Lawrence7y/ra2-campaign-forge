import pefile,struct
from capstone import *
d=open('ra2bench/gamemd.exe','rb').read(); pe=pefile.PE(data=d,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
txt=pe.sections[0]; va=ib+txt.VirtualAddress; raw=txt.PointerToRawData; rsz=txt.SizeOfRawData
print('text VA',hex(va),'raw',hex(raw),'rsz',hex(rsz),'vsz',hex(txt.Misc_VirtualSize))
seg=d[raw:raw+rsz]
a=0x60aea4
o=a-va
print('bytes at target:',seg[o-24:o+24].hex(' '))
md=Cs(CS_ARCH_X86,CS_MODE_32)
# decode from a known-good alignment: start of section
insns=list(md.disasm(seg[o-32:o+32], a-32))
for i in insns: print('  %#x %-20s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
