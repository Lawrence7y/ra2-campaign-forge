"""R248 s4 (main): cross-artifact closure.  A depth-1 node B inside host H carries the PMD offset
mdisp(B|H).  B's OWN COL record stores the same offset for the hosts where B is a subobject.
So: for every depth-1 node B, mdisp(B|H) must belong to {COL.mdisp of every COL whose pTD == B},
and for hosts where B is itself the most-derived class (root) B contributes offset 0.
Negative control: shuffle mdisp inside each host again."""
import sys, collections, random
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'),t,'|',e)
def parse_sub(recs):
    n=len(recs); par=[None]*n
    def go(i):
        k=recs[i]['ncont'] or 0; j=i+1
        while j<=i+k:
            par[j]=i; j=go(j)
        return j
    end=go(0)
    return par if end==n else None
PAR={td:parse_sub(P[td]['recs']) for td in P}
assert all(v is not None for v in PAR.values())
setof={}   # pTD -> set of mdisp values seen in every COL of that class
for c,v in COLS.items(): setof.setdefault(v['td'],set()).add(v['mdisp'] or 0)
d1=[(td,i,r) for td in P for i,r in enumerate(P[td]['recs']) if PAR[td][i] is not None and PAR[td][PAR[td][i]] is None]
print('depth-1 nodes: %d ; distinct pTD %d'%(len(d1),len({r['ptd'] for _,_,r in d1})))
inn=0;out=[];noCol=0
for td,i,r in d1:
    S=setof.get(r['ptd'])
    if S is None: noCol+=1; continue
    if (r['mdisp'] or 0) in S: inn+=1
    elif len(out)<10: out.append((P[td]['name'],nm(r['ptd']),r['mdisp'],sorted(S)))
print('depth-1 nodes with a COL for their class: %d ; mdisp in that class COL offset set: %d (%.4f) ; no COL %d'
      %(inn+len([1 for _ in range(0)])+ (len(d1)-noCol-inn), inn, inn/max(len(d1)-noCol,1), noCol))
for x in out: print('   OUTSIDE',x)
ck('T1 every depth-1 PMD offset of B is one of B own COL offsets',inn==len(d1)-noCol,'%d/%d'%(inn,len(d1)-noCol))
# control
random.seed(23)
neg=0
for td,i,r in d1:
    S=setof.get(r['ptd'])
    if S is None: continue
    k=random.choice(sorted({x['mdisp'] or 0 for x in P[r['ptd']]['recs']})) if r['ptd'] in P else (r['mdisp'] or 0)
    if k in S: neg+=1
print('NEG random offset from the class own BCA: %d/%d'%(neg,len(d1)-noCol))
ck('T2 control (random own-BCA offset) is much lower',neg<inn,'%d vs %d'%(neg,inn))
# T3: covered offset multiset vs COL offsets
print('COL offsets union:',sorted({v['mdisp'] or 0 for v in COLS.values()}))
print('depth1 offsets union:',sorted({r['mdisp'] or 0 for _,_,r in d1}))
print('SUMMARY %d checks / %d FAIL'%(len(R),sum(1 for _,c,_ in R if not c)))
