"""R248 m18 (main): the sharing prediction.  A BCD object carries ONE mdisp field, so if MSVC shares
one object across k arrays, the base must sit at the SAME offset in all k hosts.  Prediction:
sharing concentrates on offset-0 objects (trivially consistent).  The 13 shared objects with
nonzero mdisp are the falsifiable exceptions -- list them and check whether anything contradicts."""
import sys, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'),t,'|',e)
hosts_of=collections.defaultdict(list)
for td in P:
    for r in P[td]['recs']: hosts_of[r['rec']].append((td,r['i'],r['ptd'],r['mdisp'],r['ncont']))
shared={k:v for k,v in hosts_of.items() if len(v)>1}
print('shared objects %d ; slot occurrences %d'%(len(shared),sum(len(h) for h in shared.values())))
zero=[v for v,h in shared.items() if (h[0][3] or 0)==0]
nonzero={v:h for v,h in shared.items() if (h[0][3] or 0)!=0}
print('shared with mdisp 0: %d (%.1f%%) ; with mdisp!=0: %d'%(len(zero),100*len(zero)/len(shared),len(nonzero)))
ck('P1 sharing concentrates on offset-0 records (trivially consistent)',len(zero)>0.9*len(shared),'%d/%d'%(len(zero),len(shared)))
print('\nthe %d nonzero-mdisp shared objects (each must sit at that SAME offset in all its hosts):'%len(nonzero))
for v,h in sorted(nonzero.items(), key=lambda kv:-len(kv[1])):
    tds={nm(x[2]) for x in h}
    print('  obj %08x mdisp=%d ncont=%d refs=%d  pTD=%s  hosts=%s'
          %(v,h[0][3],h[0][4],len(h),[nm(x[2]) for x in h][0],
            [nm(x[0])[:26]+'@i%d'%x[1] for x in h][:12]))
# consistency check available: the same base class has other (unshared) objects in other hosts with
# DIFFERENT mdisp -> proves mdisp is NOT a class-level constant, it is per-object.
byT=collections.defaultdict(set)
for td in P:
    for r in P[td]['recs']: byT[r['ptd']].add(r['mdisp'] or 0)
multi=[(nm(t),sorted(s)) for t,s in byT.items() if len(s)>1]
print('\nclasses whose records carry MORE THAN ONE mdisp value across hosts: %d'%len(multi))
print('examples:',multi[:10])
ck('P2 mdisp is a per-record value, not a class constant',len(multi)>0,'%d classes with >1 offset'%len(multi))
print('SUMMARY %d checks / %d FAIL'%(len(R),sum(1 for _,c,_ in R if not c)))
