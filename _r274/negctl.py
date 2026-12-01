import pefile,struct
from capstone import *
sig=bytes.fromhex('ffa3d72e39338d4a805cd498153fc28f')
for p in ('ra2bench/XYR.dll','ra2bench/xwis.dll','ra2bench/gamemd.exe','ra2bench/game.exe','ra2bench/ddraw.dll','ra2bench/Blowfish.dll','ra2bench/Wolapi.dll'):
    b=open(p,'rb').read()
    print('%-24s size=%-8d sig=%d  detourName=%d  Dtr=%d'%(p,len(b),b.count(sig),b.count(b'.detour'),b.count(b'\x44\x74\x72\x00')))
print()
d=open('ra2bench/XYR.dll','rb').read(); pe=pefile.PE(data=d,fast_load=False)
seg=d[pe.sections[0].PointerToRawData:pe.sections[0].PointerToRawData+pe.sections[0].SizeOfRawData]
md=Cs(CS_ARCH_X86,CS_MODE_32)
print('=== je 0x1002adc7 target body ===')
for i in md.disasm(seg[0x1002adc7-0x10001000:0x1002adc7-0x10001000+0x40],0x1002adc7):
    print('   %#010x %-20s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
