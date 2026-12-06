"""R244 m30: DECISIVE test of the COL record size (5 vs 6 dwords).
Two structures cannot share a dword. Count, for each candidate COL size S in {0x14, 0x18}:
   O1 how many (COL, BCA-array) word-intervals overlap
   O2 how many (COL, CHD) intervals overlap
   O3 how many (COL, COL) intervals overlap
The correct S must produce ZERO overlaps of all three kinds.
"""
import sys, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib

cols = list(COLS.values())
bca = sorted(set((c['bca'], c['bca'] + 4 * c['num']) for c in cols))
chd = sorted(set((c['chd'], c['chd'] + 0x10) for c in cols))
colp = sorted(c['p'] for c in cols)
import bisect
def overlaps(ival, starts):
    """count intervals in `ival` (list of (a,b)) that contain any start in `starts`"""
    n = 0
    for a, b in ival:
        i = bisect.bisect_left(starts, a)
        while i < len(starts) and starts[i] < b:
            n += 1; i += 1
    return n

for S in (0x14, 0x18):
    ci = [(p, p + S) for p in colp]
    o_bca = overlaps(ci, [b for b, e in bca])
    o_chd = overlaps(ci, [c for c, e in chd])
    o_col = sum(1 for i in range(len(ci)) for j in range(i + 1, len(ci)) if ci[j][0] < ci[i][1])
    print('S=0x%x : COL-vs-BCA-start overlaps=%d ; COL-vs-CHD overlaps=%d ; COL-vs-COL overlaps=%d'
          % (S, o_bca, o_chd, o_col))

S = 0x14
ci = sorted((p, p + S) for p in colp)
bad = [(hex(a), hex(p)) for a, p in ci if any(b <= a < e for b, e in bca)]
print('\nS=0x14 offending COLs (their span contains a BCA start): %d %s' % (len(bad), bad[:5]))

# where does the BCA array of a 205-case class sit relative to the COL?
print('\nBCA layout for 6 sample classes:')
for c in cols[:3] + [c for c in cols if rd32(c['p'] + 0x14)][:3]:
    print('  %-46s COL=%s CHD=%s(%s) BCA=%s[%d]'
          % (nm(c['td']), hex(c['p']), hex(c['chd']),
             'before COL' if c['chd'] < c['p'] else 'after', hex(c['bca']), c['num']))
# distance census
d = collections.Counter()
for c in cols:
    d[c['p'] - c['chd']] += 1
print('\nCOL - CHD distance histogram:', dict(sorted(d.items())))
d2 = collections.Counter()
for c in cols:
    d2[c['bca'] - c['chd']] += 1
print('BCA - CHD distance histogram:', dict(sorted(d2.items())))
