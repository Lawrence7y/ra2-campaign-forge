import struct,sys,re
sys.path.insert(0,'_r275')
from common import B
p=0x497040
e=struct.unpack_from('<I',B,p+0x3c)[0]
h=p+e
print('e_lfanew',hex(e),'hdr@',hex(h),B[h:h+0x40].hex(' '))
print('dwords from hdr:',[hex(struct.unpack_from('<I',B,h+4*i)[0]) for i in range(10)])
# hypothesis: sig clobbered; machine@+4, numsec@+6, sizeopt@+0x14
mach,nsec=struct.unpack_from('<HH',B,h+4); sizeopt=struct.unpack_from('<H',B,h+0x14)[0]
print('if this were a clobbered PE: Machine=0x%04x (expect 0x014c) NumSections=%d SizeOfOptionalHeader=0x%x'%(mach,nsec,sizeopt))
# where would sections start
so=h+0x18+sizeopt
print('section table @',hex(so),B[so:so+0x50].hex(' '))
# .detour header dword +0x20..0x2f
print('.detour hdr dwords 0x10..0x2c:',[hex(struct.unpack_from('<I',B,0x497000+4*i)[0]) for i in range(4,12)])
for x in (0x40f0e0,0x3e1000,0x793000):
    print('  dword 0x%x as fileoff -> bytes %s'%(x,B[x:x+8].hex(' ')))
print('section table of HOST:')
import pefile
pe=pefile.PE('ra2bench/gamemd.exe',fast_load=True)
for s in pe.sections:
    print('  %-8s VA %08x vsize %08x raw %08x rsize %08x ch %08x'%(s.Name.decode().rstrip('\0'),
      s.VirtualAddress+0x400000,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData,s.Characteristics))
