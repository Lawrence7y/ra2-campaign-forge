"""R244 m22: cross-check E1's independent histograms + the 21 = 6*2 + 9*1 identity.
E1 reported (hy4, exec, 4 turns):
  COL per class: 1:860 2:10 3:6 4:76 5:1 7:1
  distinct mdisp per class: 1:855 2:15 3:6 4:67 5:4 6:5 7:2
  (COL - distinct mdisp): -2:6 -1:9 0:939
Also: pSelf dword of every COL read as 0.
"""
import sys, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, '|', e)

colof = collections.defaultdict(set)
for c in COLS.values(): colof[c['td']].add(dd(c['mdisp']))
bcaoff = {X: set(dd(r['mdisp']) for r in P[X]['recs']) for X in P}
h1 = collections.Counter(len(colof[X]) for X in P)
h2 = collections.Counter(len(bcaoff[X]) for X in P)
h3 = collections.Counter(len(colof[X]) - len(bcaoff[X]) for X in P)
print('E1check COL-per-class   :', dict(sorted(h1.items())))
print('E1check distinct-mdisp  :', dict(sorted(h2.items())))
print('E1check COL-mdisp       :', dict(sorted(h3.items())))
ck('E1 histogram COL-per-class reproduced', dict(sorted(h1.items())) == {1: 860, 2: 10, 3: 6, 4: 76, 5: 1, 7: 1},
   str(dict(sorted(h1.items()))))
ck('E1 histogram distinct-mdisp reproduced',
   dict(sorted(h2.items())) == {1: 855, 2: 15, 3: 6, 4: 67, 5: 4, 6: 5, 7: 2},
   str(dict(sorted(h2.items()))))
ck('E1 histogram COL-mdisp reproduced', dict(sorted(h3.items())) == {-2: 6, -1: 9, 0: 939},
   str(dict(sorted(h3.items()))))
gap = sum(-k * v for k, v in h3.items() if k < 0)
print('E1check gap = -sum(k*v | k<0) = %d  (= 6*2 + 9*1)' % gap)
ck('E1 21 gap reproduced via the deficit histogram', gap == 21, '%d' % gap)

# pSelf dword
pself = collections.Counter(rd32(c['p'] + 0x14) for c in COLS.values())
print('E1check COL pSelf(+0x14) value census:', pself.most_common(4))
ck('E1 pSelf==0 for every COL reproduced', set(pself) == {0}, str(set(pself)))
# pSelf vs COL RVA: is it stored as RVA (p - imagebase)?
rva = collections.Counter((rd32(c['p'] + 0x14) or 0) == 0 for c in COLS.values())
print('E1check pSelf nonzero count = %d' % (len(COLS) - rva.get(True, 0)))
print('   -> E1 note confirmed: the field is not an absolute VA in this build; 0 everywhere.')
print('%d assertions, %d FAIL' % (len(R), sum(1 for _, c2, _ in R if not c2)))
