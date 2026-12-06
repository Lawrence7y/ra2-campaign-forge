"""R245 m5: treat 'does base type Y contribute a vptr' as a 2-colouring of the 34 no-unit types.
A COL exists at object offset o  <=>  some polymorphic subobject sits at o (class itself at 0).
Own-unit classes are all polymorphic (they carry CHD). For the 34 no-unit types the colour is
UNKNOWN from RTTI, so we fit it and report the degrees of freedom."""
import sys, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'), t, '|', e)

nodef = set()
for X in P:
    for r in P[X]['recs']:
        if r['ptd'] and r['ptd'] not in CLASS: nodef.add(r['ptd'])
print('no-own-unit types: %d' % len(nodef))
colof = collections.defaultdict(set)
for c in COLS.values(): colof[c['td']].add(dd(c['mdisp']))

pos = collections.defaultdict(set)     # type -> set of (offset, class) it occupies
offhist = collections.defaultdict(collections.Counter)
for X in P:
    for r in P[X]['recs']:
        if r['ptd'] in nodef:
            o = dd(r['mdisp']); pos[r['ptd']].add((o, X)); offhist[r['ptd']][o] += 1
forced_neg = set(); forced_pos = set(); free = set()
for t in nodef:
    ins = [o for o, X in pos[t] if o in colof[X]]
    out = [o for o, X in pos[t] if o not in colof[X]]
    if out and not ins: forced_neg.add(t)
    elif ins and not out: forced_pos.add(t)
    elif out and ins: forced_pos.add(t)      # mixed => inconsistent colouring, flagged below
    else: free.add(t)
mixed = [t for t in nodef if len([1 for o,X in pos[t] if o in colof[X]]) and
                              len([1 for o,X in pos[t] if o not in colof[X]])]
print('colour fit: forced_neg=%d forced_pos=%d free(only offset 0)=%d mixed=%d'
      % (len(forced_neg), len(forced_pos), len(free), len(mixed)))
ck('C1 no mixed type -> the 2-colouring is consistent', not mixed, str([nm(t) for t in mixed][:4]))
print('  FORCED NEG (never contributes a vptr):')
for t in sorted(forced_neg, key=nm):
    print('     %-52s slots=%2d offsets=%s' % (nm(t)[:52], len(pos[t]), sorted(set(o for o,_ in pos[t]))))
print('  FREE (only ever at offset 0, where a COL is guaranteed): %d types'
      % len(free))
print('     ' + ', '.join(sorted(nm(t).replace('.?A','').replace('@@','') for t in free)))

# the law: colof[X] == {0} u {md(r) : r in BCA(X), r.pTD in CLASS u forced_pos}
poly = CLASS | forced_pos
bad = []
for X in P:
    pred = {0} | set(dd(r['mdisp']) for r in P[X]['recs'] if r['ptd'] in poly)
    if pred != colof[X]: bad.append((P[X]['name'], sorted(pred), sorted(colof[X])))
print('\nLaw L: classes with prediction != observed: %d' % len(bad))
for b in bad[:8]: print('   ', b)
ck('C2 the 2-colouring law reproduces every locator offset set exactly', not bad, '%d' % len(bad))
ck('C3 sum |predicted| == 1214', sum(len({0}|set(dd(r['mdisp']) for r in P[X]['recs'] if r['ptd'] in poly)) for X in P) == 1214,
   '%d' % sum(len({0}|set(dd(r['mdisp']) for r in P[X]['recs'] if r['ptd'] in poly)) for X in P))
# control: drop forced_pos (i.e. assume interfaces never contribute) -> how many classes break
bad2 = [X for X in P if ({0}|set(dd(r['mdisp']) for r in P[X]['recs'] if r['ptd'] in CLASS)) != colof[X]]
print('X1 control: pretending every interface is non-polymorphic breaks %d/954 classes' % len(bad2))
ck('X1 control breaks exactly 91 classes', len(bad2) == 91, '%d' % len(bad2))
# control: assume ALL no-unit types are polymorphic
bad3 = [X for X in P if ({0}|set(dd(r['mdisp']) for r in P[X]['recs'])) != colof[X]]
print('X2 control: pretending every no-unit type is polymorphic breaks %d/954 classes' % len(bad3))
ck('X2 control breaks exactly 15 classes', len(bad3) == 15, '%d' % len(bad3))
ck('X2 broken set is the 15 strict-subset classes', set(bad3) == set(X for X in P if
   set(dd(r['mdisp']) for r in P[X]['recs']) != colof[X]), '%d' % len(bad3))
# free types: does the law constrain them at all?
print('\nDOF statement: %d of 34 no-unit types are unconstrained (only at offset 0); '
      'the law is a fit with %d negatives forced by 0 positive evidence.'
      % (len(free), len(forced_neg)))
print('%d assertions, %d FAIL' % (len(R), sum(1 for _,c,_ in R if not c)))
