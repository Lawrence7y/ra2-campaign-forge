import re,json,struct,pefile,bisect
EXE='ra2bench/gamemd.exe'
pe=pefile.PE(EXE,fast_load=True)
IB=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),IB+s.VirtualAddress,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
print('sections:')
for nm,va,vs,pr,rs in secs:
    print('  %-8s VA %08x VS %08x (end %08x) rawptr %08x rawsize %08x => bss %s'%(nm,va,vs,va+vs,pr,rs,'YES' if vs>rs else 'no'))
def pe_data(va):
    return pe.get_data(va-IB)
for va in (0x87e190,0x87e1a8,0x87e1a0,0x87e288,0x87e1b0,0x87e1740 if 0 else 0x7e1740,0xabefd0,0xabefc4):
    try: d=pe_data(va); print('  %08x -> %s'%(va,d.hex()))
    except Exception as e: print('  %08x ERR %s'%(va,e))
