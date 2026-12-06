import sys
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
# print the exact 8 dwords at each of the first few COL addresses
ks = sorted(COLS)[:4]
for p in ks:
    print('COL p=%s td=%s chd=%s' % (hex(p), hex(COLS[p]['td']), hex(COLS[p]['chd'])))
    print('   dwords@[p..p+0x20]:', [hex(rd32(p + 4*i)) for i in range(9)])
# the 205-case: first COL with nonzero +0x14
for p in sorted(COLS):
    if rd32(p + 0x14):
        print('205-case p=%s td=%s chd=%s' % (hex(p), hex(COLS[p]['td']), hex(COLS[p]['chd'])))
        print('   dwords@[p-0x8..p+0x28]:', [hex(rd32(p - 8 + 4*i)) for i in range(15)])
        print('   CHD dwords:', [hex(rd32(COLS[p]['chd'] + 4*i)) for i in range(4)])
        print('   BCA contents:', [hex(rd32(COLS[p]['bca'] + 4*i)) for i in range(COLS[p]['num'])])
        break
