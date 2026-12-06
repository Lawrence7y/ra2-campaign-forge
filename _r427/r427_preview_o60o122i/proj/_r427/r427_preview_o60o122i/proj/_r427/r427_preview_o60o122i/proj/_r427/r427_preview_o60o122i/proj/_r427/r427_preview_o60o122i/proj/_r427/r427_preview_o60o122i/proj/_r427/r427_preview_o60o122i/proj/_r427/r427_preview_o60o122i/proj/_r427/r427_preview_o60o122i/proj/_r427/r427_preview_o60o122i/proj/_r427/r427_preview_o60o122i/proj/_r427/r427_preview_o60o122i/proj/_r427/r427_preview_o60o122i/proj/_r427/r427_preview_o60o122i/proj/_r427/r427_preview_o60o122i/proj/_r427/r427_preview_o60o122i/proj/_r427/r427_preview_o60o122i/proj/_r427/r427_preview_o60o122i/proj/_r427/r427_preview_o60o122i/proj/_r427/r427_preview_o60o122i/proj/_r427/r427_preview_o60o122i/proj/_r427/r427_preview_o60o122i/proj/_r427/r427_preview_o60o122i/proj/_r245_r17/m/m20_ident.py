"""R245 m20: identifiability of the 34-interface colouring (audit #R245-A1 conclusion-3 objection).
For each colouring candidate, count law violations. Report which types are individually
identifiable (flipping it alone changes the violation count) and which are not."""
import sys, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'), t, '|', e)
colof=collections.defaultdict(set)
for c in COLS.values(): colof[c['td']].add(dd(c['mdisp']))
nodef=set()
for X in P:
    for r in P[X]['recs']:
        if r['ptd'] and r['ptd'] not in CLASS: nodef.add(r['ptd'])
pos=collections.defaultdict(list)
for X in P:
    for r in P[X]['recs']:
        if r['ptd'] in nodef: pos[r['ptd']].append((dd(r['mdisp']),X))
negs={t for t in nodef if not any(o in colof[X] for o,X in pos[t])}
emis=nodef-negs
triv={t for t in emis if all(o==0 for o,X in pos[t])}
nz=emis-triv
base=CLASS|emis
def viol(poly):
    return sum(1 for X in P
               if ({0}|set(dd(r['mdisp']) for r in P[X]['recs'] if r['ptd'] in poly))!=colof[X])
ck('I0 the fitted colouring has 0 violations', viol(base)==0, '%d'%viol(base))
print('\nI1 flip ONE type at a time (34 candidates):')
rows=[]
for t in sorted(nodef, key=nm):
    v=viol((base-{t}) | ({t} if t in negs else set()))
    rows.append((nm(t), t in negs, v))
    print('   %-52s %-6s flip -> %d violations' % (nm(t)[:52], 'NEG' if t in negs else 'POS', v))
ident=[r for r in rows if r[2]>0]
print('\nI2 individually identifiable types: %d / 34' % len(ident))
for r in ident: print('     %-52s flip -> %d' % (r[0][:52], r[2]))
ck('I2 the 5 negatives are each individually identifiable (flip one -> >0 violations)',
   all(v>0 for n,isneg,v in rows if isneg), '%d/%d'%(sum(1 for n,i,v in rows if i and v>0), 5))
ck('I3 no offset-0-only positive is individually identifiable (they are free parameters)',
   all(v==0 for n,i,v in rows if not i and any(True for t in triv if nm(t)==n)))
ck('I4 the 9 non-zero positives are NOT individually identifiable (audit objection upheld: '
   'flipping any single one gives 0 violations)',
   all(v==0 for n,i,v in rows if not i and any(t in nz and nm(t)==n for t in nz)),
   '%d of 9 with flip>0' % sum(1 for n,i,v in rows if not i and any(t in nz and nm(t)==n for t in nz) and v>0))
print('\nI5 identifiability census: %d of 34 individually identifiable (all 5 negatives); '
      'the 9 positives and the 20 offset-0-only types are individually free' % len(ident))
ck('I5 exactly 5 of 34 are individually identifiable; 29 are free', len(ident)==5, '%d'%len(ident))
ck('I5b the positives are constrained only JOINTLY (m20 I7: joint removal -> 91 violations)',
   viol(CLASS|triv)==91)
# mass flip of the free ones
free=triv
ck('I6 flipping all 20 free parameters together gives 0 violations (they are unconstrained)',
   viol((base-free))==0, '%d'%viol((base-free)))
# remove all 9 non-zero positives
ck('I7 removing all 9 non-zero positives gives 91 violations (the audit figure)',
   viol(CLASS|triv)==91, '%d'%viol(CLASS|triv))
print('\n%d assertions, %d FAIL' % (len(R), sum(1 for _,c,_ in R if not c)))
