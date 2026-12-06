import sys, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
colof = collections.defaultdict(set)
for c in COLS.values(): colof[c['td']].add(dd(c['mdisp']))
nocoltypes=set()
for X in P:
    for r in P[X]['recs']:
        if r['ptd'] and r['ptd'] not in CLASS: nocoltypes.add(r['ptd'])
print('no-own-unit types: %d' % len(nocoltypes))
# which no-unit type sits at offset 4 in the 91 classes
em = collections.Counter(); nz = collections.Counter()
for X in P:
    for r in P[X]['recs']:
        if r['ptd'] in nocoltypes:
            o = dd(r['mdisp'])
            (em if o in colof[X] else nz)[nm(r['ptd'])] += 1
print('\n-- emitting positions by type (top) --')
for k,v in em.most_common(12): print('   %-50s %d' % (k[:50], v))
print('\n-- non-emitting positions by type --')
for k,v in nz.most_common(12): print('   %-50s %d' % (k[:50], v))
print('\n-- example: AbstractClass BCA --')
X = [t for t in P if P[t]['name']=='.?AVAbstractClass@@'][0]
print('observed COL offsets:', sorted(colof[X]))
for r in P[X]['recs']:
    print('  slot %2d mdisp=%4d pTD=0x%08x %-46s ncont=%d attr=%d %s'
          % (r['i'], dd(r['mdisp']), r['ptd'], nm(r['ptd'])[:46], r['ncont'], r['attr'],
             'CLASS' if r['ptd'] in CLASS else 'no-unit'))
# per-type offset histogram for emitting no-unit types
print('\n-- emitting no-unit types: at which offsets do they emit --')
d = collections.defaultdict(collections.Counter)
for X in P:
    for r in P[X]['recs']:
        if r['ptd'] in nocoltypes:
            d[nm(r['ptd'])][(dd(r['mdisp']), dd(r['mdisp']) in colof[X])] += 1
for k in sorted(d, key=lambda k: -sum(d[k].values())):
    print('   %-46s %s' % (k[:46], dict(sorted(d[k].items()))))
