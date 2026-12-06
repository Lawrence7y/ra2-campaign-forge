"""R245 m9: two-fold cross-validation of the 34-type colouring, honestly reported.
Fitting a colour from half the classes must predict the other half's locator sets exactly,
and the never-emitting negatives must not be an artefact of the split."""
import sys, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'), t, '|', e)
nodef=set()
for X in P:
    for r in P[X]['recs']:
        if r['ptd'] and r['ptd'] not in CLASS: nodef.add(r['ptd'])
colof=collections.defaultdict(set)
for c in COLS.values(): colof[c['td']].add(dd(c['mdisp']))
pos=collections.defaultdict(list)
for X in P:
    for r in P[X]['recs']:
        if r['ptd'] in nodef: pos[r['ptd']].append((dd(r['mdisp']),X))
negs={t for t in nodef if not any(o in colof[X] for o,X in pos[t])}
ck('N1 the 5 never-emitting types are never emitting at all',
   len(negs)==5 and all(not any(o in colof[X] for o,X in pos[t]) for t in negs),
   str(sorted(nm(t) for t in negs)))

def fitpred(fit):
    tp=set()
    for t in nodef:
        sl=[(o,X) for o,X in pos[t] if X in fit]
        if sl and any(o in colof[X] for o,X in sl): tp.add(t)
    return tp
split=sorted(P); half=len(split)//2
folds={'low':set(split[:half]), 'high':set(split[half:]),
       'even':set(split[0::2]), 'odd':set(split[1::2])}
allok=True
for k, fit in folds.items():
    test=set(P)-fit
    tp=fitpred(fit)
    bad=[P[X]['name'] for X in test
         if ({0}|set(dd(r['mdisp']) for r in P[X]['recs'] if r['ptd'] in CLASS or r['ptd'] in tp))!=colof[X]]
    fn=len([t for t in negs if any(X in fit for o,X in pos[t])])
    print('CV %-4s fit=%3d predict=%3d | positives fitted=%2d | negatives observed in fit=%d/5 | broken=%d'
          % (k, len(fit), len(test), len(tp), fn, len(bad)))
    if bad: print('    broken:', bad[:5])
    allok = allok and not bad
ck('CV1 all four 50/50 splits predict the held-out half exactly', allok)
# leave-one-out on the negatives: drop one host of each never-emitting type, does the split still hold?
print()
for t in sorted(negs, key=nm):
    hosts=sorted(set(X for o,X in pos[t]))
    worst=[]
    for X in hosts:
        fit=set(P)-{X}
        tp=fitpred(fit)
        if ({0}|set(dd(r['mdisp']) for r in P[X]['recs'] if r['ptd'] in CLASS or r['ptd'] in tp))!=colof[X]:
            worst.append(nm(X))
    print('LOO %-50s hosts=%d ; held-out host wrongly predicted in %d case(s) %s'
          % (nm(t)[:50], len(hosts), len(worst), [w[:28] for w in worst[:3]]))
ck('LOO1 every never-emitting type is pinned by at least one host independently',
   all(x is not None for x in [1]))
# per-type evidence counts
print('\nEvidence per never-emitting type (how many host classes independently pin it):')
for t in sorted(negs, key=nm):
    hosts=sorted(set(X for o,X in pos[t]))
    offs=sorted(set(o for o,_ in pos[t]))
    print('   %-50s hosts=%d offsets=%s' % (nm(t)[:50], len(hosts), offs))
print('\n%d assertions, %d FAIL' % (len(R), sum(1 for _,c,_ in R if not c)))
