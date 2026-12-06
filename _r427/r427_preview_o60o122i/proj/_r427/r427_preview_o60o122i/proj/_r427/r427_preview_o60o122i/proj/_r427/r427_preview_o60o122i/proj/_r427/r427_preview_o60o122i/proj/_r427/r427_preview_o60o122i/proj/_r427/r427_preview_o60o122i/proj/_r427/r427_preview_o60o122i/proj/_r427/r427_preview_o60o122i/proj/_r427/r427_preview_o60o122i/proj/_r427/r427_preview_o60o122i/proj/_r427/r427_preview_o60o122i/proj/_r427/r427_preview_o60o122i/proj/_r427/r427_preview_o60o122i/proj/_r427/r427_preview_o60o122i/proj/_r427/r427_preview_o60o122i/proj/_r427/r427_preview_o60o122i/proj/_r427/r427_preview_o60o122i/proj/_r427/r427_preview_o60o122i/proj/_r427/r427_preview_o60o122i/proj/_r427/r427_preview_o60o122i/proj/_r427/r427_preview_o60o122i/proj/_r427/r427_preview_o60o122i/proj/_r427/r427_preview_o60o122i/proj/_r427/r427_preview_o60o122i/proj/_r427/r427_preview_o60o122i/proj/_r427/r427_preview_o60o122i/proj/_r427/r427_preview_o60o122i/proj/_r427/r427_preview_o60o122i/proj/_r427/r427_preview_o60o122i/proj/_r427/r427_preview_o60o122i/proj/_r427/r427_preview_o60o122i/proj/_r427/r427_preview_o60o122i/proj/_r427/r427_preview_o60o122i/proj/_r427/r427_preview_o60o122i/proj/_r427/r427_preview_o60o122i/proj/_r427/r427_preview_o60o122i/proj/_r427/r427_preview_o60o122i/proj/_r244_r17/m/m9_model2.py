"""R244 m9: correct model. Each COL is (pTypeDescriptor, offset). Hypothesis:
   COL(T, o) exists  <=>  T appears as a BCA record pTD at mdisp o in at least one host class,
   with the extra (T, 0) primary COL for every class T.
Test both directions against the 1214 measured COLs.
"""
import sys, collections, time
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
t0 = time.time()
R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, '|', e)

COLset = set((c['td'], dd(c['mdisp'])) for c in COLS.values())
print('Q1 measured COL (pTD,offset) pairs = %d ; distinct pTD = %d' %
      (len(COLset), len(set(t for t, _ in COLset))))

used = set()
for X in P:
    for r in P[X]['recs']:
        if r['ptd']: used.add((r['ptd'], dd(r['mdisp'])))
print('Q2 (pTD,offset) pairs used in some BCA = %d' % len(used))

pred = set(used) | set((t, 0) for t in P)
print('Q3 predicted COL pairs = %d  (used %d + primaries 954)' % (len(pred), len(used)))
extra = pred - COLset      # predicted but no COL
miss = COLset - pred       # COL but not predicted
print('Q3b predicted-without-COL = %d ; COL-without-prediction = %d' % (len(extra), len(miss)))
for x in sorted(miss)[:20]: print('     COL-ONLY  %-56s off=%d' % (nm(x[0]), x[1]))
for x in sorted(extra)[:20]: print('     PRED-ONLY %-56s off=%d' % (nm(x[0]), x[1]))
ck('Q3 COL set == used pairs + primaries', COLset == pred, 'extra=%d miss=%d' % (len(extra), len(miss)))

# Q4: exactly the mixin (non-polymorphic) types are predicted but have no COL
mixins = set(nm(r['ptd']) for X in P for r in P[X]['recs'] if r['ptd'] and r['ptd'] not in set(t for t,_ in COLset))
print('Q4 pTDs with no COL at all: %d -> %s' % (len(mixins), sorted(mixins)))
ponly = collections.Counter(nm(t) for t, _ in extra)
print('Q4b predicted-without-COL grouped by pTD:', ponly.most_common())

# Q5: is a vtable emitted exactly for every COL?  (1:1 by construction of the scan)
nvt = collections.Counter()
for c, vs in VTS.items(): nvt[len(vs)] += 1
print('Q5 vtables-per-COL histogram:', dict(nvt))
ck('Q5 exactly one vtable per COL', set(nvt) == {1}, dict(nvt))

# Q6: how many BCA records can a single shared vtable subobject carry (the 1375 number)
shared = collections.Counter()
for X in P:
    vt = {dd(e['off']): e['ptd'] for e in CLP2.get(X, [])}
    for r in P[X]['recs']:
        o = dd(r['mdisp'])
        if o in vt and vt[o] != r['ptd']: shared[(dd(r['mdisp']), nm(vt[o]))] += 1
print('Q6 vtable-owner slot counts, top 10:', shared.most_common(10))
print('Q7 COL offset histogram (top 12):', collections.Counter(o for _, o in COLset).most_common(12))
print('elapsed %.1fs' % (time.time()-t0))
print('\n%d assertions, %d FAIL' % (len(R), sum(1 for _, c2, _ in R if not c2)))
