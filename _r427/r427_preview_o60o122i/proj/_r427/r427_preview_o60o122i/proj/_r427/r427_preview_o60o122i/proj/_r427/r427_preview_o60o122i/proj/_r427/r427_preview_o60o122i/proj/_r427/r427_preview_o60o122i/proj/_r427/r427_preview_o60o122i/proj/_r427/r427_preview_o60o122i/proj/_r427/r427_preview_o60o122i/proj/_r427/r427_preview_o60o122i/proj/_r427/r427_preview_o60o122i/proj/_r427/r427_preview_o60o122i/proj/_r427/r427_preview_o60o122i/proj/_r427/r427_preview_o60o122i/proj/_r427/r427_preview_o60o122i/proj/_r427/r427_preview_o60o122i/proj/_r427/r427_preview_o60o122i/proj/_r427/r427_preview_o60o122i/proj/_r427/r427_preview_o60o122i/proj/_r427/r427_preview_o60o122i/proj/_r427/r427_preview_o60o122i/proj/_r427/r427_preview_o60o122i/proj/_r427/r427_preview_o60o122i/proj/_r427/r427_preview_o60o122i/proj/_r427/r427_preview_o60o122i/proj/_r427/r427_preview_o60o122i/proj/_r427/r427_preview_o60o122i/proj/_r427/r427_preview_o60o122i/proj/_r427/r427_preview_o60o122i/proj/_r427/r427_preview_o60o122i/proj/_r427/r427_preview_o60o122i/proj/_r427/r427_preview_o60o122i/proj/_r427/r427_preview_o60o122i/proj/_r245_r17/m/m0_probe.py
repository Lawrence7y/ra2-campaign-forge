import sys, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
colof = collections.defaultdict(set)
for c in COLS.values(): colof[c['td']].add(dd(c['mdisp']))
bcaoff = {X: set(dd(r['mdisp']) for r in P[X]['recs']) for X in P}
sub = []
for X in P:
    a, b = colof[X], bcaoff[X]
    if a != b:
        sub.append((X, P[X]['name'], sorted(a), sorted(b)))
print('classes with COL-set != mdisp-set: %d' % len(sub))
tot = 0
for X, n, a, b in sorted(sub, key=lambda t: t[1]):
    gap = sorted(set(b) - set(a))
    tot += len(gap)
    print('%-45s td=0x%08x  |COL|=%d |mdisp|=%d  MISSING=%s  EXTRA=%s'
          % (n[:45], X, len(a), len(b), gap, sorted(set(a)-set(b))))
print('total missing = %d  total extra = %d' % (tot, sum(len(set(v[2])-set(v[3])) for v in sub)))
# superclass structure of each
print()
for X, n, a, b in sorted(sub, key=lambda t: t[1]):
    gap = sorted(set(b)-set(a))
    recs = P[X]['recs']
    mine = set()
    for r in recs:
        if r['ptd'] in CLASS and r['ptd'] != X: mine.add(r['ptd'])
    print('== %s (td 0x%08x) num=%d attr=%d' % (n, X, P[X]['num'], P[X]['attr']))
    for g in gap:
        host = [(hex(r['ptd']), nm(r['ptd']), r['attr'], r['ncont'], r['i']) for r in recs if dd(r['mdisp'])==g]
        print('   missing off %d -> slots %s' % (g, host))
