"""R244 m33: three printed witnesses that COL+0x14 is not a field of COL."""
import sys, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
bca_owner = {}
for c in COLS.values(): bca_owner.setdefault(c['bca'], c['td'])
n = 0
for c in sorted(COLS.values(), key=lambda x: x['p']):
    q = c['p'] + 0x14
    if q in bca_owner:
        print('WITNESS %d' % (n + 1))
        print('  COL      p=%s  dwords[0..4] = %s' % (hex(c['p']),
              [hex(rd32(c['p'] + 4*i)) for i in range(5)]))
        print('  COL+0x14 = %s  <- this is the pBaseClassArray of class %s (%s), not a COL field'
              % (hex(q), nm(bca_owner[q]), hex(bca_owner[q])))
        print('  its CHD  = %s ; BCA slot values = %s'
              % (hex([x['chd'] for x in COLS.values() if x['td'] == bca_owner[q]][0]),
                 [hex(rd32(q + 4*i)) for i in range(4)]))
        n += 1
        if n == 3: break
print('\ncount of COLs whose +0x14 is the start of some class BCA array: %d / 1214'
      % sum(1 for c in COLS.values() if c['p'] + 0x14 in bca_owner))
