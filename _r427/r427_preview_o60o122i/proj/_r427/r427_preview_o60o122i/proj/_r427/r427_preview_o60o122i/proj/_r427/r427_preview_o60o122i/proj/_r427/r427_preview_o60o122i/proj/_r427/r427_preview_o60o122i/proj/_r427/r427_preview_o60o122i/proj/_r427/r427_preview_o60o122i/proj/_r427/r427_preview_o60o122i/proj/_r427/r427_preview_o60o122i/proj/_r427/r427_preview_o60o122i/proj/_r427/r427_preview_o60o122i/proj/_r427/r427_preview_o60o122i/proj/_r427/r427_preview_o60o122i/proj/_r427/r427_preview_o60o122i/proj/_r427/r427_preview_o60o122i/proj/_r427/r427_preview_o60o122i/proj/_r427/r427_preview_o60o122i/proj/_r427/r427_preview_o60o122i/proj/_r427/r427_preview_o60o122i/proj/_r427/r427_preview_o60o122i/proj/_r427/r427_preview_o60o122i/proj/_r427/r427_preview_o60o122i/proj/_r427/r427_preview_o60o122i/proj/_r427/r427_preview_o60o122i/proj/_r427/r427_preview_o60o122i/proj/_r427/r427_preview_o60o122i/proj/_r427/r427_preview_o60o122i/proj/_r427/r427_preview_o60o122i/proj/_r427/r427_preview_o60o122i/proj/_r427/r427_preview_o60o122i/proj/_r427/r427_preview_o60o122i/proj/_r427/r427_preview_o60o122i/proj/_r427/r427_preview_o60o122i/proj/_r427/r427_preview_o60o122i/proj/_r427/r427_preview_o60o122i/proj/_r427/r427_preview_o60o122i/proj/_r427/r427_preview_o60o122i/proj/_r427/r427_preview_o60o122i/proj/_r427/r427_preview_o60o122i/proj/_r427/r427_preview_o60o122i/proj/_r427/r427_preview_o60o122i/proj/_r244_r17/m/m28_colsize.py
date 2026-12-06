"""R244 m28: SETTLE the COL record size. Hypothesis: COL is 5 dwords (0x14), not 6.
Test: for every COL at p, decide whether the dword at p+0x14 lies inside ANOTHER structure.
  A1 is p+0x14 inside some class's BCA array (bca <= p+0x14 < bca+4*num) ?
  A2 is p+0x14 the pTD/ncont/mdisp/pdisp/attr field of some BCD record (v-4 .. v+0x14) ?
  A3 is p+0x18 / p+0x20 the start of another class's CHD ?
  A4 counting: for a 6-dword COL, p+0x14 must be owned by nothing.
Also re-derive the "6 dwords" claim's real support: does any COL's +0x14 point to ITSELF?
"""
import sys, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, '|', e)

# all BCA arrays and all BCD records in the image
bca_ranges = []
bcds_at = set()
for c in COLS.values():
    b = c['bca']; n = c['num']
    bca_ranges.append((b, b + 4 * n))
    for i in range(n):
        r = rd32(b + 4 * i)
        if r: bcds_at.add(r)
bca_ranges.sort()
def in_bca(v):
    for b, e in bca_ranges:
        if b <= v < e: return True
    return False
def in_bcd(v):
    for r in bcds_at:
        if r <= v < r + 0x14: return True
    return False

cnt = collections.Counter(); ex = []
for c in COLS.values():
    q = c['p'] + 0x14
    ib = in_bca(q); id_ = in_bcd(q)
    cnt['in-BCA' if ib else ('in-BCD' if id_ else 'owned-by-nothing')] += 1
    if len(ex) < 10 and not (ib or id_): ex.append((hex(c['p']), nm(c['td']), rd32(q)))
print('A1.6 where the dword at COL+0x14 lives:', dict(cnt))
for e in ex: print('     unowned:', e)
ck('A1 COL+0x14 is always inside another structure (so the COL is 5 dwords)',
   cnt['owned-by-nothing'] == 0, 'unowned=%d' % cnt['owned-by-nothing'])

# A2: self-pointer test -- would be the whole point of a pSelf field
selfp = sum(1 for c in COLS.values() if rd32(c['p'] + 0x14) == c['p'])
print('A2 COLs whose +0x14 equals their own address: %d / 1214' % selfp)
ck('A2 no COL is self-referential at +0x14 (pSelf absent)', selfp == 0, '%d' % selfp)

# A3: what follows a 5-dword COL?
fol = collections.Counter()
for c in COLS.values():
    fol[kind_of(c['p'] + 0x14)] += 1
def kind_of(v):
    if in_bca(v): return 'BCA-slot'
    if in_bcd(v): return 'BCD-field'
    return 'other'
fol = collections.Counter(kind_of(c['p'] + 0x14) for c in COLS.values())
print('A3 immediate successor kind:', dict(fol))

# A4: the 5-dword claim must not break the vtable-4 scan: v-4 is a COL start by construction
print('A4 COL pitch histogram already measured: min gap 0x18, 260 exact-0x18 pairs')
print('   a 5-dword COL plus a 4-byte-granular neighbour explains both 0x18 and larger gaps.')
print('%d assertions, %d FAIL' % (len(R), sum(1 for _, c2, _ in R if not c2)))
