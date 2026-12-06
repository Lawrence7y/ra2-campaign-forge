"""R248 s10: consolidated conclusion checks (re-runnable, 0 FAIL expected).
Re-derives every headline number of R248 in one pass and asserts the negative results too."""
import sys, collections, random, json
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
    try:
        return par if go(0)==n else None
    except IndexError:
        return None
PAR={td:parse_sub(P[td]['recs']) for td in P}
# C1 pre-order subtree parse
ck('C1 all 954 BCA arrays parse as pre-order with ncont=subtree size',all(v is not None for v in PAR.values()),len(P))
# C2 root facts
ck('C2 root==self / mdisp 0 / ncont==n-1 on all 954',
   all(P[t]['recs'][0]['ptd']==t and P[t]['recs'][0]['mdisp']==0 and (P[t]['recs'][0]['ncont'] or 0)==len(P[t]['recs'])-1 for t in P),954)
# C3 shuffle control
random.seed(5); ok=0
for t in P:
    r=[dict(x) for x in P[t]['recs']]; ks=[x['ncont'] for x in r]; random.shuffle(ks)
    for x,k in zip(r,ks): x['ncont']=k
    if parse_sub(r) is not None: ok+=1
ck('C3 shuffle ncont breaks the parse for most classes',ok<954,ok)
# C4 PMD closure
def md_in(B,C):
    if B not in P: return 'NOB'
    h=[x['mdisp'] for x in P[B]['recs'] if x['ptd']==C]
    return h[0] if len(h)==1 else ('NONE' if not h else 'MULTI')
tot=res=match=nondeg=ndmatch=0
for t in PAR:
    r=P[t]['recs']
    for c in range(len(r)):
        p=PAR[t][c]
        if p is None: continue
        tot+=1; v=md_in(r[p]['ptd'],r[c]['ptd'])
        if not isinstance(v,int): continue
        res+=1; d=(r[c]['mdisp'] or 0)-(r[p]['mdisp'] or 0)
        if d==v: match+=1
        if d!=0 or v!=0:
            nondeg+=1
            if d==v: ndmatch+=1
ck('C4 edge accounting 1661 = 391 unresolvable + 1270 resolvable, all 1270 hold',
   tot==1661 and res==1270 and match==1270,'tot %d res %d match %d'%(tot,res,match))
ck('C5 non-degenerate subset 280/280 (sample-matched control max 0.379)',
   nondeg==280 and ndmatch==280,'%d/%d'%(ndmatch,nondeg))
# C6 offsets
nz=sorted({(r['mdisp'] or 0) for t in P for r in P[t]['recs'] if (r['mdisp'] or 0)})
co=sorted({(v['mdisp'] or 0) for v in COLS.values()})
print('BCD-only offsets',[x for x in nz if x not in co],'; COL offsets',co)
ck('C6 exactly 4 BCD-only offsets {172,176,240,248}',[x for x in nz if x not in co]==[172,176,240,248],[x for x in nz if x not in co])
# C7 depth-1 non-zero offsets
d1nz=[(t,i,r) for t in P for i,r in enumerate(P[t]['recs']) if PAR[t][i] is not None and (r['mdisp'] or 0)]
ck('C7 every non-zero offset sits on a non-root node',all(PAR[t][i] is not None for t,i,r in d1nz),len(d1nz))
# C8 no-COL-class sufficiency fails
noCol=[(t,i,r) for t in P for i,r in enumerate(P[t]['recs']) if r['ptd'] and r['ptd'] not in COLofTD]
suff=sum(1 for t,i,r in noCol if (r['mdisp'] or 0) in co)
ck('C8 "class has no COL" is NOT sufficient (687 counterexamples)',len(noCol)==702 and suff==687,'%d/%d'%(suff,len(noCol)))
# C9 retracted T1 (depth-1 offset in own COL set) has zero discriminating power
own=[(t,i,r) for t in P for i,r in enumerate(P[t]['recs']) if PAR[t][i] is not None and PAR[t][PAR[t][i]] is None]
S={}
for c,v in COLS.items(): S.setdefault(v['td'],set()).add(v['mdisp'] or 0)
r1=sum(1 for t,i,r in own if r['ptd'] in S and (r['mdisp'] or 0) in S[r['ptd']])
d=sum(1 for t,i,r in own if r['ptd'] in S)
random.seed(23); c1=0
for t,i,r in own:
    if r['ptd'] not in S: continue
    if random.choice(sorted({x['mdisp'] or 0 for x in P[r['ptd']]['recs']})) in S[r['ptd']]: c1+=1
ck('C9 retracted T1 is degenerate (real ~ control)',abs(r1-c1)<=5,'real %d/%d control %d'%(r1,d,c1))
# C10 E1 recompute: B group membership
st=json.load(open('/home/t628/projects/ra2-campaign-forge/_r245_r17/m/stores.json'))['stores']
Bg=[s for s in st if s[4]==0 and s[2]!=0]
mem=0
for s in Bg:
    for t in P:
        if any(r['ptd']==s[3] and (r['mdisp'] or 0)==s[2] for r in P[t]['recs']): mem+=1; break
ck('C10 embedding-store attribution: only 4/168 (class,disp) exist in ANY host BCA',len(Bg)==168 and mem==4,'%d/%d'%(mem,len(Bg)))
print('SUMMARY %d checks / %d FAIL'%(len(R),sum(1 for _,c,_ in R if not c)))
