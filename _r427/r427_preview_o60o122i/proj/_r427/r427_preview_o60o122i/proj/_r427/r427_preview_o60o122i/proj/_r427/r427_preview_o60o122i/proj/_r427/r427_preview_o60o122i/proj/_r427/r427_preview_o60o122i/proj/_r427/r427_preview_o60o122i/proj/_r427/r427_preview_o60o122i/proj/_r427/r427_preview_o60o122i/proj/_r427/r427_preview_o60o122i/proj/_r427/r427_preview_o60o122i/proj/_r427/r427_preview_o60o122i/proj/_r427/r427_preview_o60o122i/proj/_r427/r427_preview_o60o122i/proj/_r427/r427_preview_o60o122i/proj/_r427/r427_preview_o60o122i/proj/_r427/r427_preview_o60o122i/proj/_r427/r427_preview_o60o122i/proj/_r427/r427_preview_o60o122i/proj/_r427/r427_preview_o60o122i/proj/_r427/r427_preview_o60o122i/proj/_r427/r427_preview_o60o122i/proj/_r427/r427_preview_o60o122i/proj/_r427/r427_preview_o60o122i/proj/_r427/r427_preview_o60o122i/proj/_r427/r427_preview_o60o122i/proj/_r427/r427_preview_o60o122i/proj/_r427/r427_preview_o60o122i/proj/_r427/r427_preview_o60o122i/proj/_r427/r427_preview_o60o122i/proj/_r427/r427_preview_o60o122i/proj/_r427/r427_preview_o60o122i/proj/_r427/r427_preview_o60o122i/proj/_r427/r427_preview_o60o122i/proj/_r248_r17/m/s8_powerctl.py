"""R248 s8 (main): denominator-matched control for the 280 non-degenerate PMD edges.
Real: 280/280.  Control A (R248 s3): shuffle mdisp inside host -> 34/453 (DIFFERENT denominator).
Control B (this file): keep every real edge and its numerator, but replace the expected value
mdisp(C|B) by that of a randomly chosen OTHER edge -> denominator stays 280, sample-matched.
Also prints the composition of the 280 edges."""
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
        while j<=i+k: par[j]=i; j=go(j)
        return j
    return par if go(0)==n else None
PAR={td:parse_sub(P[td]['recs']) for td in P}
assert all(v is not None for v in PAR.values())
def md_in(B,C):
    if B not in P: return 'NOB'
    h=[x['mdisp'] for x in P[B]['recs'] if x['ptd']==C]
    return h[0] if len(h)==1 else ('NONE' if not h else 'MULTI')
NON=[]
for td in PAR:
    recs=P[td]['recs']
    for c in range(len(recs)):
        p=PAR[td][c]
        if p is None: continue
        B=recs[p]['ptd']; C=recs[c]['ptd']; v=md_in(B,C)
        if not isinstance(v,int): continue
        hb,hc=recs[p]['mdisp'] or 0, recs[c]['mdisp'] or 0
        d=hc-hb
        if d!=0 or v!=0: NON.append((td,B,C,hb,hc,v,d==v))
print('resolvable edges %d ; non-degenerate %d ; of which hold %d'%(1270+0,len(NON),sum(1 for x in NON if x[6])))
print('composition by (hb,hc,v):')
for k,n in collections.Counter((x[3],x[4],x[5]) for x in NON).most_common(14): print('   ',k,n)
vals=[x[5] for x in NON]
print('expected-value multiset top:',collections.Counter(vals).most_common(8))
real=sum(1 for x in NON if x[6])
random.seed(97); rates=[]
for _ in range(10000):
    perm=vals[:]; random.shuffle(perm)
    rates.append(sum(1 for x,v in zip(NON,perm) if x[4]-x[3]==v)/len(NON))
rates.sort()
print('CONTROL B (sample-matched permute of expected values), 10000 draws: max %.4f median %.4f p99 %.4f'
      %(rates[-1],rates[5000],rates[9900]))
print('real rate %.4f ; draws >= real: %d/10000'%(real/len(NON),sum(1 for r in rates if r>=real/len(NON))))
ck('L1 sample-matched control never reaches the real rate',rates[-1]<real/len(NON),'max control %.4f vs real %.4f'%(rates[-1],real/len(NON)))
# how many DISTINCT (B,C,v) facts does the 280 carry?
print('distinct (B,C) pairs in non-degenerate set %d ; distinct B %d ; distinct C %d ; distinct v %d'
      %(len({(x[1],x[2]) for x in NON}),len({x[1] for x in NON}),len({x[2] for x in NON}),len({x[5] for x in NON})))
print('SUMMARY %d checks / %d FAIL'%(len(R),sum(1 for _,c,_ in R if not c)))
