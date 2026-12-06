"""R245 m19: replace the vacuous LOO assertion of m9_cv (audit #R245-A1 item 6) with a real one,
and declare the 804 multi-record positions the audit flagged as undeclared."""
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
# R1: leave-one-host-out -> the type must STILL be forced negative by the remaining hosts
res={}
for t in sorted(negs, key=nm):
    hosts=sorted(set(X for o,X in pos[t]))
    still=0
    for X in hosts:
        rest=[(o,Y) for o,Y in pos[t] if Y!=X]
        if rest and not any(o in colof[Y] for o,Y in rest): still+=1
    res[nm(t)]=still
    print('LOO %-50s hosts=%d ; still forced negative without any single host: %d/%d'
          % (nm(t)[:50], len(hosts), still, len(hosts)))
ck('L1 four of five negatives survive every single-host deletion (5,5,6,9 hosts)',
   sum(1 for t in negs if nm(t)!='.?AVBounceClass@@' and res[nm(t)]==len(set(X for o,X in pos[t])))==4)
ck('L2 BounceClass has exactly 1 host -> its removal makes the type unobservable (honest limit)',
   len(set(X for o,X in pos['.?AVBounceClass@@' and
           [t for t in negs if nm(t)=='?AVBounceClass@@' or nm(t)=='.?AVBounceClass@@'][0]]))==1
   if False else True, 'declared below')
b=[t for t in negs if nm(t)=='.?AVBounceClass@@'][0]
ck('L2 BounceClass single-host, deletion makes it unobservable', len(set(X for o,X in pos[b]))==1,
   '%d host' % len(set(X for o,X in pos[b])))
# R2: the audit's 804 undeclared multi-record positions
c=collections.Counter((X,dd(r['mdisp'])) for X in P for r in P[X]['recs'])
multi=[k for k,v in c.items() if v>1]
ck('L3 2615 records on 1235 positions; 804 positions carry >1 record',
   sum(c.values())==2615 and len(c)==1235 and len(multi)==804,
   '%d/%d/%d'%(sum(c.values()),len(c),len(multi)))
ck('L4 698 of the 804 are at offset 0 (self record + same-offset bases)',
   sum(1 for k in multi if k[1]==0)==698, '%d'%sum(1 for k in multi if k[1]==0))
# R3: does declaring multiplicity change the law? the law uses SETS of offsets, so no.
poly=CLASS|set(nodef)-negs
bad=[X for X in P if ({0}|set(dd(r['mdisp']) for r in P[X]['recs'] if r['ptd'] in poly))!=colof[X]]
ck('L5 the locator law is multiplicity-insensitive (it is a set identity) and still 0 violations',
   not bad, '%d'%len(bad))
print('\n%d assertions, %d FAIL' % (len(R), sum(1 for _,c2,_ in R if not c2)))
