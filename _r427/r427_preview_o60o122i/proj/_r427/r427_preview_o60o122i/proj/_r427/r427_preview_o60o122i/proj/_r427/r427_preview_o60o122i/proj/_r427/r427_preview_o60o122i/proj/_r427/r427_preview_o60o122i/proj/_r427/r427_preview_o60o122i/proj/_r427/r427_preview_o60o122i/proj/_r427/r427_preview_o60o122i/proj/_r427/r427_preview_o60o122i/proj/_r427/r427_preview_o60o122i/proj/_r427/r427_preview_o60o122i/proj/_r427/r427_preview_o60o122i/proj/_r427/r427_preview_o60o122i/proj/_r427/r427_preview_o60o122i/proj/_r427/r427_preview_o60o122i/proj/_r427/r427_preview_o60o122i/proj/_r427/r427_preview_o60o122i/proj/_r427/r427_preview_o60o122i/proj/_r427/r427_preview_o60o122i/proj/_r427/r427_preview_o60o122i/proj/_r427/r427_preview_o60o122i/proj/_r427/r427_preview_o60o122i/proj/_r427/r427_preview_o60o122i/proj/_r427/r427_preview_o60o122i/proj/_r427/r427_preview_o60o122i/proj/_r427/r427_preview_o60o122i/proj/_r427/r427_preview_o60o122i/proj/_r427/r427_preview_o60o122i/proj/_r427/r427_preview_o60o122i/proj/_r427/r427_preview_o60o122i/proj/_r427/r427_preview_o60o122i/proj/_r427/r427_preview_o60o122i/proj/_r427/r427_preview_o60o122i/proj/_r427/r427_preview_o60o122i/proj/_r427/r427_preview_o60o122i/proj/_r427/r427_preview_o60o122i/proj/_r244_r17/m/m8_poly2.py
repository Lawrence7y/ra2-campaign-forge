"""R244 m8: correct the polymorphic definition. m7 N0/N1 failed because `poly` was wrongly
defined as "has a COL with mdisp==0" (that is just "is a class"). Correct definition:
   polymorphic(T) := T appears as pTypeDescriptor of SOME COL, at ANY offset.
VC6 emits one COL per (class, offset-at-which-it-is-used-as-a-base), so a class used only as
a secondary base has only mdisp!=0 COLs. Retest the predictive model with this definition.
"""
import sys, collections, time
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
t0 = time.time()
R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, '|', e)

allcol = list(COLS.values())
poly = set(c['td'] for c in allcol)
coloffs = collections.defaultdict(set)
for c in allcol: coloffs[c['td']].add(dd(c['mdisp']))
print('P1 COLs=%d ; distinct pTypeDescriptors=%d ; classes=%d' % (len(allcol), len(poly), len(P)))
print('P1b COL offset histogram:', collections.Counter(dd(c['mdisp']) for c in allcol).most_common(8))
print('P1c pTDs with a COL at mdisp==0: %d ; only at !=0: %d' %
      (len([t for t in poly if 0 in coloffs[t]]), len([t for t in poly if 0 not in coloffs[t]])))
ck('P1 every pTD with mdisp==0 COL is a class', all(t in P for t in poly if 0 in coloffs[t]))
ck('P1b #pTD-with-only-nonzero-COL == 260', sum(1 for t in poly if 0 not in coloffs[t]) == len(allcol) - len(P),
   '%d vs %d' % (sum(1 for t in poly if 0 not in coloffs[t]), len(allcol) - len(P)))

# realised
realised = {}
for t in P:
    for e in CLP2.get(t, []):
        realised[(t, dd(e['off']))] = e['ptd']
print('P2 realised positions = %d' % len(realised))
bad = [(P[t]['name'], o, nm(p)) for (t, o), p in realised.items() if p not in poly]
print('P2b realised vtables on non-polymorphic pTD: %d %s' % (len(bad), bad[:5]))
ck('P2 every realised vtable sits on a pTD that owns a COL', len(bad) == 0, 'bad=%d' % len(bad))

# predicted: (X,o) realised iff some record at o is polymorphic
pred = set()
for t in P:
    for o in set(dd(r['mdisp']) for r in P[t]['recs']):
        if any(r['ptd'] in poly for r in P[t]['recs'] if dd(r['mdisp']) == o):
            pred.add((t, o))
print('P3 predicted = %d ; realised-only = %d ; predicted-only = %d'
      % (len(pred), len(realised - pred), len(pred - realised)))
for x in list(pred - realised)[:12]: print('     PREDICTED-ONLY', P[x[0]]['name'], x[1],
      [(nm(r['ptd']), r['ncont']) for r in P[x[0]]['recs'] if dd(r['mdisp']) == x[1]])
ck('P3 predicted vfptr positions == realised', pred == realised,
   'p-only=%d r-only=%d' % (len(pred - realised), len(realised - pred)))

# P4: winner rule. At a realised (X,o) with several polymorphic records, which wins?
win = collections.Counter(); wbad = []
for (t, o), p in realised.items():
    cand = [r for r in P[t]['recs'] if dd(r['mdisp']) == o and r['ptd'] in poly]
    if len(cand) == 1:
        win['unique'] += 1
        if cand[0]['ptd'] != p: wbad.append(('unique-mismatch', P[t]['name'], o, nm(p), nm(cand[0]['ptd'])))
        continue
    top = max(r['ncont'] for r in cand)
    tied = [r for r in cand if r['ncont'] == top]
    if top == 0 and len(cand) > 1 and p in [r['ptd'] for r in cand]:
        win['ncont-all-zero-but-included'] += 1
    if len(tied) == 1 and tied[0]['ptd'] == p: win['ncont-max'] += 1
    elif p == t: win['self'] += 1
    else:
        win['other'] += 1
        if len(wbad) < 12: wbad.append(('no-rule', P[t]['name'], o, nm(p),
                                        [(nm(r['ptd']), r['ncont']) for r in cand]))
print('P4 winner rule:', dict(win))
for b in wbad: print('     ', b)
print('P5 remaining no-vtable slots (2615-1214-1375=%d)' % (2615 - 1214 - 1375))
nvt = []
for t in P:
    vt = {dd(e['off']) for e in CLP2.get(t, [])}
    for r in P[t]['recs']:
        if dd(r['mdisp']) not in vt: nvt.append((P[t]['name'], dd(r['mdisp']), nm(r['ptd']), r['ncont'], r['ptd'] in poly))
print('P5 slots with no vtable at their offset = %d' % len(nvt))
for x in nvt[:30]: print('     ', x)
print('P6 are all of them non-polymorphic? %s' % all(not x[4] for x in nvt))
ck('P6 no-vtable slots are exactly the non-polymorphic records', all(not x[4] for x in nvt) and len(nvt) == 26,
   '%d' % len(nvt))
print('elapsed %.1fs' % (time.time()-t0))
print('\n%d assertions, %d FAIL' % (len(R), sum(1 for _, c2, _ in R if not c2)))
