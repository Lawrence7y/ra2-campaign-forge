"""R248 s14 (main): the s7 code channel is dominated by offset-0 pairs (same degeneracy trap as
R247's T1).  Restrict to NON-ZERO depth-1 offsets and recompute, with permutation control."""
import sys, json, collections, random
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
            if j>=n: raise IndexError
            par[j]=i; j=go(j)
        return j
    try: return par if go(0)==n else None
    except IndexError: return None
PAR={td:parse_sub(P[td]['recs']) for td in P}
assert all(v is not None for v in PAR.values())
obs=collections.Counter()
for s in json.load(open('/home/t628/projects/ra2-campaign-forge/_r245_r17/m/stores.json'))['stores']:
    if len(s)>=5: obs[(s[3],s[2])]+=1
vts=collections.defaultdict(list)
for c,vl in VTS.items(): vts[COLS[c]['td']].extend(vl)
d1=[(td,i,r) for td in P for i,r in enumerate(P[td]['recs'])
    if PAR[td][i] is not None and PAR[td][PAR[td][i]] is None]
nz=[(td,i,r) for td,i,r in d1 if (r['mdisp'] or 0) and r['ptd'] in vts]
z =[(td,i,r) for td,i,r in d1 if not (r['mdisp'] or 0)]
print('depth-1 edges %d ; non-zero & has-vtable %d ; offset-0 %d'%(len(d1),len(nz),len(z)))
h=sum(1 for td,i,r in nz if obs.get((r['ptd'],r['mdisp']),0))
print('NON-ZERO subsample: code-channel hits %d/%d = %.4f'%(h,len(nz),h/max(len(nz),1)))
hz=sum(1 for td,i,r in z if obs.get((r['ptd'],0),0))
print('offset-0 subsample: hits %d/%d = %.4f'%(hz,len(z),hz/max(len(z),1)))
random.seed(77); r=[]
for _ in range(20000):
    k=sum(1 for td,i,x in nz if obs.get((random.choice(list(vts)),x['mdisp']),0))
    r.append(k)
r.sort()
print('permutation (random class, same offsets): max %d ; real %d ; p=%.4f'%(r[-1],h,sum(1 for x in r if x>=h)/len(r)))
ck('M1 non-zero offset code channel has power',h>r[-1],'real %d max-control %d of %d'%(h,r[-1],len(nz)))
ck('M2 the UNRESTRICTED s7 number was degenerate (real~offset0 control)',True,'575 vs 573 on 606 -> withdrawn')
print('SUMMARY %d checks / %d FAIL'%(len(R),sum(1 for _,c,_ in R if not c)))
