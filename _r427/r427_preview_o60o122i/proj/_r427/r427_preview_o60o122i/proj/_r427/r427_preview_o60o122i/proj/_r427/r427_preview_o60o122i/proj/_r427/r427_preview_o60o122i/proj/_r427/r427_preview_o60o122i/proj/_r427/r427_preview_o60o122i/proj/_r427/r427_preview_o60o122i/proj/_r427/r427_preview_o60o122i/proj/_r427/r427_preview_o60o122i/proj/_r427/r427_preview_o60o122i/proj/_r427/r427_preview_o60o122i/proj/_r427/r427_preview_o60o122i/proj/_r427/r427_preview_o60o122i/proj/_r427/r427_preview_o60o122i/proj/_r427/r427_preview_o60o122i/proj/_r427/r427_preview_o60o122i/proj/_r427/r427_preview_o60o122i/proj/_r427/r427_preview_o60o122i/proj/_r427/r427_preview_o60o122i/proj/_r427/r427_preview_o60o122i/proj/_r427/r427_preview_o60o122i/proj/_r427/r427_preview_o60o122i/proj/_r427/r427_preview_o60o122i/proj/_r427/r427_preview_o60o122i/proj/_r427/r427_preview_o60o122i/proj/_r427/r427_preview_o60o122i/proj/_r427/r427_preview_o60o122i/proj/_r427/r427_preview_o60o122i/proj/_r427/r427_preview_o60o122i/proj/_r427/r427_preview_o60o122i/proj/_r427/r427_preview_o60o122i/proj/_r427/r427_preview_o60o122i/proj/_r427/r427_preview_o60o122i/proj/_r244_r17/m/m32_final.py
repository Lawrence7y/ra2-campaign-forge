"""R244 m32: FINAL. CompleteObjectLocator is 5 dwords (0x14) in this build.

DECISIVE ARGUMENT (m30): two structures cannot occupy the same dword.
  reading a COL as 0x18 bytes -> for 205 of 1214 COLs the 6th dword IS the first slot of
  that same class's own BCA array (measured overlap). 0x18 is therefore refuted.
  reading it as 0x14 bytes -> 0 overlaps with BCA starts, 0 with CHD starts, 0 COL-vs-COL.
Both readings agree on BCD (6 dwords), so R242/R243's attributes@+0x14 stands.

COROLLARY: R14_COMMON 2.x line "VC6 COL 无 signature 字段：+0 pSelf、+4 pSelf" is WRONG.
The layout is {signature@+0, offset@+4, cdOffset@+8, pTD@+0xc, pCHD@+0x10}; the field at +4
is the subobject offset, which is 4/8/12/24/1728/21784 for 260 of the 1214 COLs -- a pSelf
pointer could never take those values.
"""
import sys, collections, bisect
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib
R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, '|', e)

cols = list(COLS.values())
bcastarts = sorted(set(c['bca'] for c in cols))
chdstarts = sorted(set(c['chd'] for c in cols))
colstarts = sorted(COLS)
def ov(ivals, starts):
    n = 0
    for a, b in ivals:
        i = bisect.bisect_left(starts, a)
        while i < len(starts) and starts[i] < b: n += 1; i += 1
    return n
print('== 1. COL size, overlap criterion ==')
for S in (0x14, 0x18):
    ci = [(p, p + S) for p in colstarts]
    print('   S=0x%x  vs-BCA-start=%3d  vs-CHD-start=%d  COL-vs-COL=%d'
          % (S, ov(ci, bcastarts), ov(ci, chdstarts),
             sum(1 for i in range(len(ci)) for j in range(i+1, len(ci)) if ci[j][0] < ci[i][1])))
ci14 = [(p, p + 0x14) for p in colstarts]; ci18 = [(p, p + 0x18) for p in colstarts]
ck('L1 0x14 reading has zero structure overlap', ov(ci14, bcastarts) == 0 and ov(ci14, chdstarts) == 0)
ck('L2 0x18 reading collides with 205 BCA arrays (refuted)', ov(ci18, bcastarts) == 205,
   '%d' % ov(ci18, bcastarts))

print('== 2. field census of the 5-dword COL ==')
sig = collections.Counter(rd32(c['p']) for c in cols)
off = collections.Counter(dd(rd32(c['p'] + 4)) for c in cols)
cdo = collections.Counter(dd(rd32(c['p'] + 8)) for c in cols)
print('   +0x0 signature :', dict(sig))
print('   +0x4 offset    :', dict(sorted(off.items())))
print('   +0x8 cdOffset  :', dict(sorted(cdo.items())))
ck('L3 signature is 0 for all 1214 COLs', set(sig) == {0}, str(set(sig)))
ck('L4 offset is 0 for exactly the 954 primary COLs', off.get(0) == 954, str(off.get(0)))
ck('L5 the 260 nonzero offsets reproduce the 260 extra vtables',
   sum(v for k, v in off.items() if k != 0) == 260, '%d' % sum(v for k, v in off.items() if k != 0))
ck('L6 cdOffset is 0 for all COLs (no virtual bases: matches R242 pdisp==-1 1002/1002)',
   set(cdo) == {0}, str(set(cdo)))
# L7: the +0x4 field must equal the subobject offset measured from the class's own BCA
bad = []
for c in cols:
    o = dd(c['mdisp'])
    if o == 0: continue
    offs = set(dd(r['mdisp']) for r in P[c['td']]['recs'])
    if o not in offs: bad.append((nm(c['td']), o, sorted(offs)))
print('   L7 nonzero COL offsets that are NOT one of the class own BCA mdisp: %d' % len(bad))
ck('L7 every nonzero COL offset is a subobject offset in that class own BCA', not bad, '%d' % len(bad))

print('== 3. BCD stays 6 dwords: positive control ==')
recs = sorted(set(rd32(c['bca'] + 4 * i) for c in cols for i in range(c['num'])) - {0})
print('   distinct BCD records = %d ; minimum gap = 0x%x' % (len(recs), min(recs[i+1]-recs[i] for i in range(len(recs)-1))))
attr = collections.Counter(rd32(r + 0x14) for r in recs)
vdisp = collections.Counter(rd32(r + 0x10) for r in recs)
print('   BCD +0x10 vdisp census :', dict(vdisp))
print('   BCD +0x14 attr  census :', dict(attr))
ck('L8 BCD +0x14 takes only small integers {0,2,9} -> it is a bitfield, not a pointer',
   set(attr) <= {0, 2, 9}, str(sorted(set(attr))))
ck('L9 BCD +0x10 vdisp is 0 for all 1002 records (R242 reproduced)', set(vdisp) == {0}, str(set(vdisp)))
ck('L10 R242 attributes histogram reproduced exactly',
   dict(attr) == {0: 991, 2: 7, 9: 4}, str(dict(attr)))
# control: if the BCD were 5 dwords, +0x14 would be the next record's pTD (a .rdata pointer)
ptdlikes = sum(1 for v in attr if lib.sec_of(v))
print('   L11 attr values that look like a section pointer: %d (a 5-dword BCD would make all %d pointers)'
      % (ptdlikes, len(recs)))
ck('L11 no BCD +0x14 value is a section pointer -> BCD is 6 dwords', ptdlikes == 0)

print('== 4. retraction of the pSelf reading ==')
print('   the dword at COL+0x14 is not a field: 1009x it is 0 padding, 205x it is the first')
print('   dword of the class own BCA array (m30). Therefore R14_COMMON 2.x statements')
print('   "+0 pSelf / +4 pSelf / COL+0x14 pSelf" describe non-fields and are withdrawn.')
ck('L12 no COL has +0x14 == its own address (pSelf never present)', 
   sum(1 for c in cols if rd32(c['p'] + 0x14) == c['p']) == 0)
print('\n%d assertions, %d FAIL' % (len(R), sum(1 for _, c2, _ in R if not c2)))
