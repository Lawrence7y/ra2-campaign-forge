# -*- coding: utf-8 -*-
"""R276 lead: decide the true base of descriptor [rec+0x10]/[rec+0x14] block.
Test VA-base vs RVA-base for 0x40f0e0, and structure of the block."""
import sys, struct, collections
sys.path.insert(0, '_r275')
from common import B, sec_of, dw

IB = 0x400000
REC_OFF = 0x497000  # FILE OFFSET, read raw
D = [struct.unpack_from('<I', B, REC_OFF + 4 * i)[0] for i in range(16)]
OUT = []
OUT.append('D ' + ' '.join('%x' % x if x is not None else '?' for x in D))

for tag, base in (('RVA-base(0x80f0e0)', IB + D[4]), ('VA-base(0x40f0e0)', D[4]),
                  ('IATblock RVA(0x7e1000)', IB + D[8]), ('IATblock VA(0x3e1000)', D[8])):
    nm, o = sec_of(base)
    OUT.append('%-22s -> 0x%x sec=%s off=%s' % (tag, base, nm, hex(o) if o is not None else None))

blk = IB + D[4]
n = D[5] // 4
assert n < 0x4000, n
vals = [dw(blk + 4 * i) for i in range(n)]
OUT.append('block 0x%x dwords=%d' % (blk, n))


def cls(v):
    if v is None:
        return 'unreadable'
    if v == 0:
        return 'zero'
    if 0x401000 <= v < 0x7df38d:
        return 'text'
    if 0x7e1000 <= v < 0x7e1074 + 0x30000:
        return 'rdata'
    if 0x3e1000 <= v < 0x3e1608:
        return 'IATrva'
    if 0x793000 <= v < 0x793760:
        return 'ilt'
    return 'other'


OUT.append('class counts %s' % (dict(collections.Counter(cls(v) for v in vals)),))
pairs = collections.Counter((cls(vals[i]), cls(vals[i + 1])) for i in range(n - 1))
OUT.append('adjacent pairs %s' % (pairs.most_common(10),))
idxs = [i for i, v in enumerate(vals) if cls(v) == 'IATrva']
OUT.append('IAT-slot indices %s' % idxs)
OUT.append('consecutive diffs %s' % [idxs[i + 1] - idxs[i] for i in range(len(idxs) - 1)])

# is the block a 5-dword-stride record array? dump first 8 records
st = 5
OUT.append('--- first 8 records at stride %d ---' % st)
for k in range(8):
    row = vals[k * st:(k + 1) * st]
    OUT.append('  rec%d: %s  classes=%s' % (k, [hex(x) if x is not None else None for x in row],
                                           [cls(x) for x in row]))

# For every text-tagged dword, does it point at an instruction boundary? (cheap check:
# byte before target in {c3,90,cc,eb,..} or target equals a known immediate-loaded addr)
# Instead: check whether the 2 dwords after a text dword look like (rdata ptr, zero) consistently.
c2 = collections.Counter()
for i in range(n - 2):
    if cls(vals[i]) == 'text':
        c2[(cls(vals[i + 1]), cls(vals[i + 2]))] += 1
OUT.append('pattern after text dword: %s' % (c2.most_common(8),))

# how many distinct text values
tv = [v for v in vals if cls(v) == 'text']
OUT.append('text-tagged %d distinct %d min 0x%x max 0x%x' % (len(tv), len(set(tv)), min(tv), max(tv)))
rv = [v for v in vals if cls(v) == 'rdata']
OUT.append('rdata-tagged %d distinct %d min 0x%x max 0x%x' % (len(rv), len(set(rv)), min(rv), max(rv)) if rv else 'rdata none')
same = sum(1 for i in range(n - 1) if vals[i] is not None and vals[i] == vals[i + 1] and vals[i] != 0)
OUT.append('adjacent equal nonzero pairs %d' % same)
open('_r276/lead_descbase.txt', 'w').write('\n'.join(OUT) + '\n')
print('\n'.join(OUT))
