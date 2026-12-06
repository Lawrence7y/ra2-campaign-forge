"""R247-A1 supplement 2: C2 proper joint test, C6 effective sample size, C8 circularity, C9 target detail."""
import sys, math, random, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib
def Q(*a): print(' '.join(str(x) for x in a))
def slots(v):
    n=0
    while n<8192:
        t=rd32(v+4*n)
        if t is None or lib.sec_of(t)!='.text': break
        n+=1
    return n
colof=collections.defaultdict(set)
for p,c in COLS.items(): colof[c['td']].add(dd(c['mdisp']))
pos=collections.defaultdict(list)
for X in P:
    for r in P[X]['recs']:
        if r['ptd']: pos[(X,dd(r['mdisp']))].append(r)
obs={k for k in pos if k[1] in colof[k[0]]}; gap=set(pos)-obs
def tg(k):
    c=[r for r in pos[k] if dd(r['mdisp'])==k[1]]
    if len(c)>1:
        top=max(r['ncont'] for r in c); c=[r for r in c if r['ncont']==top]
    return c[0]['ptd'] if len(c)==1 else None
TGT={k:tg(k) for k in pos}
def vt_of(X,m):
    for p in P[X]['cols']:
        if dd(COLS[p]['mdisp'])==m:
            vs=VTS.get(p,[]); return vs[0] if len(vs)==1 else None
def primvt(T): return vt_of(T,0) if T in P else None
cls_pos=[k for k in obs if k[1]!=0 and TGT[k] in CLASS]
Q('S9 the 159 class-target positions by (offset,target):')
for (m,t),c in sorted(collections.Counter((k[1],nm(TGT[k])) for k in cls_pos).items()):
    Q('   m=%-6d target=%-26s n=%-3d target-primary-slots=%s' % (m,t,c,slots(primvt([x for x in cls_pos if nm(TGT[x])==t][0][1]*0+0) or 0) if False else ''))
for (m,t),c in sorted(collections.Counter((k[1],nm(TGT[k])[:26]) for k in cls_pos).items()):
    tt=[TGT[k] for k in cls_pos if nm(TGT[k])[:26]==t and k[1]==m][0]
    Q('   m=%-6d target=%-26s n=%-3d slots(V(T,0))=%d' % (m,t,c,slots(primvt(tt))))
Q('S10 distinct base classes actually exercised by the C6 slot test: %d (so the 159/159 is 159 observations of %d binary facts)'
  % (len({TGT[k] for k in cls_pos}),len({(TGT[k],slots(primvt(TGT[k]))) for k in cls_pos})))

# ---- C2: proper joint test (permutation over the 3-way label assignment) ----
nodef=sorted({r['ptd'] for X in P for r in P[X]['recs'] if r['ptd'] and r['ptd'] not in CLASS})
NEG={0x84a860,0x84a838,0x817ab8,0x817ad8,0x845e30}
h2={}
for p,c in COLS.items():
    m=dd(c['mdisp'])
    if m!=0:
        cd=pick(bcds(c),m)
        if len(cd)==1: h2[(c['td'],m)]=cd[0]['td']
OWN={t for t in h2.values() if t not in CLASS}
kind=lambda t:'V' if (nm(t) or '').startswith('.?AV') else 'U' if (nm(t) or '').startswith('.?AU') else '?'
lab=lambda t:'NEG' if t in NEG else 'OWN' if t in OWN else 'IN'
obs_tab={(g,k):0 for g in ('NEG','OWN','IN') for k in ('V','U')}
for t in nodef: obs_tab[(lab(t),kind(t))]+=1
Q('S11 3x2 table: %s' % {('%s/%s'%k):v for k,v in obs_tab.items()})
# exact joint probability of "NEG all V AND OWN all U" under random assignment of the 34 names to groups with fixed marginals
# permute kind among the 34 (10 V, 24 U) keeping group membership fixed
G=[lab(t) for t in nodef]; K=[kind(t) for t in nodef]
cnt=0; TOT=0; hit_ext=0
rnd=random.Random(7)
idx=list(range(len(G))); xs=[]; hit5=0; hit8=0
for _ in range(200000):
    rnd.shuffle(idx)
    kk={'NEG':[],'OWN':[],'IN':[]}
    for i,j in enumerate(idx): kk[G[i]].append(K[j])
    a=sum(1 for v in kk['NEG'] if v=='V'); b=sum(1 for v in kk['OWN'] if v=='U')
    hit5+=(a==5); hit8+=(b==8)
    if a==5 and b==8: hit_ext+=1
    TOT+=1
Q('S12 permutation (200k): P(NEG all V)=%.4f  P(OWN all U)=%.4f  P(both)=%.5f ;; observed both=%s'
  % (hit5/TOT,hit8/TOT,hit_ext/TOT,(obs_tab[('NEG','V')]==5 and obs_tab[('OWN','U')]==8)))
Q('S13 product of the two one-sided hypergeometrics = %.3e is NOT a valid joint p (dependence); permutation joint p above is the honest number')
# ---- C8 circularity ----
Q('S14 OWN is DEFINED as {pick-target of a nonzero COL position} -> for the %d OWN-target positions the clause "target is a class" is replaced by "target in OWN", i.e. COL presence is assumed; only the 159 class-target and the 21 gap positions are non-circular'
  % len([k for k in obs if k[1]!=0 and TGT[k] not in CLASS]))
Q('S15 non-circular content: class-target positions without COL=%d ; gap positions that are not all-NEG=%d ; positions with IUnknown record but no COL=%d'
  % (sum(1 for k in pos if k[1]!=0 and TGT[k] in CLASS and k not in obs),
     sum(1 for k in gap if not all(r['ptd'] in NEG for r in pos[k])),
     sum(1 for k,v in pos.items() if any(r['ptd']==0x816b70 for r in v) and k not in obs)))
Q('S16 IUnknown clause non-circular value: positions with IUnknown record and nonzero offset=%d, all of which are the OWN/unit positions=%d'
  % (sum(1 for k,v in pos.items() if k[1]!=0 and any(r['ptd']==0x816b70 for r in v)),
     sum(1 for k,v in pos.items() if k[1]!=0 and any(r['ptd']==0x816b70 for r in v) and TGT[k] not in CLASS)))
# ---- C6 rival control summary + the equivalence-class point ----
riv=0; rm=0; uniq=0
for k in cls_pos:
    X,m=k; mine=slots(vt_of(X,m)); seen=set()
    for r in P[X]['recs']:
        T2=r['ptd']
        if T2==TGT[k] or T2 not in CLASS or dd(r['mdisp'])==m or T2 in seen: continue
        seen.add(T2); riv+=1
        v0=primvt(T2)
        if v0 and slots(v0)==mine: rm+=1
    if not any(primvt(T2) and slots(primvt(T2))==mine for T2 in seen): uniq+=1
Q('S17 rival-class slot-match %d/%d=%.3f ;; positions with NO matching rival=%d/%d' % (rm,riv,rm/riv,uniq,len(cls_pos)))
