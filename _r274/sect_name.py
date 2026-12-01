import pefile,struct
e=open('ra2bench/XYR.dll','rb').read(); pe=pefile.PE(data=e,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
def cstr(va):
    o=pe.get_offset_from_rva(va-ib); i=e.index(b'\0',o); return e[o:i]
for va in (0x1003f3e8,0x1003f3c8,0x1003f278,0x1003f294,0x1003f27c,0x1003f3b8):
    print('%#010x %r'%(va,cstr(va)))
print()
print('=== 0x1002b680 (strcmp-like used at 0x10025a34) ===')
from capstone import *
txt=pe.sections[0]; seg=e[txt.PointerToRawData:txt.PointerToRawData+txt.SizeOfRawData]; tva=ib+txt.VirtualAddress
md=Cs(CS_ARCH_X86,CS_MODE_32)
c=0
for i in md.disasm(seg[0x1002b680-tva:0x1002b680-tva+0x90], 0x1002b680):
    print('   %#010x %-20s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str)); c+=1
    if c>25: break
print()
print('=== .detour section name in gamemd (RVA 0x793000 raw) ===')
d=open('ra2bench/gamemd.exe','rb').read(); p2=pefile.PE(data=d,fast_load=False)
for s in p2.sections: print('  ',s.Name, hex(s.VirtualAddress))
