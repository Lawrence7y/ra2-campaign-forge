import struct,sys,re,collections
sys.path.insert(0,'_r275')
from common import B
raw=0x497000; va=0xb93000
seg=B[raw:raw+0x2718]
print('search PE\\0\\0 in .detour:',[hex(raw+i) for i in range(len(seg)-4) if seg[i:i+4]==b'PE\0\0'])
print('search MZ in .detour:',[hex(raw+i) for i in range(len(seg)-2) if seg[i:i+2]==b'MZ'])
hdr=seg[:0x40]
print('header dwords:',[(hex(4*i),hex(struct.unpack_from('<I',hdr,4*i)[0])) for i in range(16)])
# candidate: the payload IS the host PE's own header replicated? compare with host DOS header
print('host DOS[0:0x40]:',B[0:0x40].hex(' '))
print('detour payload[0:0x40]:',seg[0x40:0x80].hex(' '))
# find all ascii in payload
strs=[(raw+0x40+m.start(),m.group().decode('latin1')) for m in re.finditer(rb'[ -~]{5,}',seg[0x40:])]
print('ascii strings:',len(strs))
for a,s in strs[:40]: print('   %06x %s'%(a,s))
