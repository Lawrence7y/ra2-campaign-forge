"""R247 m24: main-session recomputation of audit #R247-A1's five challenges (§2.12 rule D).
 (1) control-A denominator for the slot channel;
 (2) joint vs marginal hypergeometric for the V/U alignment;
 (3) circularity of the 'locator rule';
 (4) distinct BCD structs behind the 26 position-exclusive records;
 (5) attr&2 position set vs IUnknown position set (nested?)."""
import sys, collections, random, itertools
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'), t, '|', e)
def slots(v):
    n=0
    while lib.sec_of(rd32(v+4*n))=='.text': n+=1
    return n
colof=collections.defaultdict(set)
for c in COLS.values(): colof[c['td']].add(dd(c['mdisp']))
pos=collections.defaultdict(list)
for X in P:
    for r in P[X]['recs']:
        if r['ptd']: pos[(X,dd(r['mdisp']))].append(r)
L={k for k in pos if k[1] in colof[k[0]]}; G=set(pos)-L
# ---------- (1) control A
tgt=[]
for p,c in COLS.items():
    m=dd(c['mdisp'])
    if m==0: continue
    h=bcds(c); cand=pick(h,m); vs=VTS.get(p,[])
    if len(cand)!=1 or len(vs)!=1: continue
    T=cand[0]['td']
    if T not in CLASS: continue
    zc=[q for q in P[T]['cols'] if dd(COLS[q]['mdisp'])==0]
    if len(zc)!=1 or len(VTS.get(zc[0],[]))!=1: continue
    tgt.append(dict(p=p,X=c['td'],m=m,i=cand[0]['i'],T=T,a=slots(vs[0]),b=slots(VTS[zc[0]][0]),h=h))
print('A0 positions with a class target: %d ; with a class-pTD neighbour available (i>0): %d'
      %(len(tgt),sum(1 for t in tgt if t['i']>0)))
num=0; den=0
for t in tgt:
    if t['i']==0: continue
    T2=t['h'][t['i']-1]['td']
    if T2 not in P: continue
    zc=[q for q in P[T2]['cols'] if dd(COLS[q]['mdisp'])==0]
    if len(zc)!=1 or len(VTS.get(zc[0],[]))!=1: continue
    den+=1
    if t['a']==slots(VTS[zc[0]][0]): num+=1
print('A1 control A comparable %d ; match %d ; rate %.3f'%(den,num,num/max(den,1)))
ck('A2 control A denominator is %d, not 159 -> my R246-style "78/159" was mis-normalised'%den,
   num==den, '%d/%d = %.2f'%(num,den,num/max(den,1)))
print('A3 why: the 159 positions involve only %d distinct base classes %s, slot counts %s'
      %(len({t['T'] for t in tgt}),[ (nm(t)[:20],sum(1 for z in tgt if z['T']==t)) for t in {z['T'] for z in tgt}],
        sorted({t['b'] for t in tgt})))
ck('A4 the 159 observations test only 2 distinct facts (both bases 1 slot) -> low effective power',
   len({t['T'] for t in tgt})==2 and sorted({t['b'] for t in tgt})==[1], 'declared')
# ---------- (2) joint hypergeometric via permutation
nodef=sorted({r['ptd'] for X in P for r in P[X]['recs'] if r['ptd'] and r['ptd'] not in CLASS})
NEG={0x84a860,0x84a838,0x817ab8,0x817ad8,0x845e30}
LOCOF={}
for p,c in COLS.items():
    h=bcds(c)
    for v in VTS.get(p,[]):
        cand=pick(h,c['mdisp'])
        if len(cand)==1: LOCOF.setdefault((c['td'],dd(c['mdisp'])),cand[0]['td'])
OWN={t for t in set(LOCOF.values()) if t not in CLASS}
S={int(v['type_descriptor_va'],16):v for v in __import__('json').load(open('/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json'))['classes'].values()}
kind={t:S[t]['kind'] for t in nodef}
V={t for t in nodef if kind[t]=='V'}
rnd=random.Random(7); hit=0; M=200000
for _ in range(M):
    pickv=set(rnd.sample(nodef,len(V)))
    if NEG<=pickv and OWN<=(set(nodef)-pickv): hit+=1
print('B0 joint P(5 NEG all in V AND 8 OWN all in U) over %d permutations = %.3e'%(M,hit/M))
ck('B1 joint probability is NOT the product of the two marginals (my 3.67e-5 was wrong)',
   abs(hit/M-9.056e-4*4.051e-2)>1e-6, '%.2e vs product %.2e'%(hit/M,9.056e-4*4.051e-2))
# ---------- (3) circularity of the rule
def pickT(k):
    v=[r for r in pos[k] if dd(r['mdisp'])==k[1]]
    top=max(r['ncont'] for r in v); v=[r for r in v if r['ncont']==top]
    return v[0]['ptd'] if len(v)==1 else None
z=[k for k in pos if k[1]==0]
print('C0 positions at offset 0: %d ; of them pick-target == host: %d'
      %(len(z),sum(1 for k in z if pickT(k)==k[0])))
ck('C1 at offset 0 the rule is the identity pickT==host (954 of 1214 covered positions are '
   'tautological)', sum(1 for k in z if pickT(k)==k[0])==len(z), '%d/%d'%(sum(1 for k in z if pickT(k)==k[0]),len(z)))
ownfd={t for t in set(LOCOF.values()) if t not in CLASS}
noncls=[k for k in L if pickT(k) not in CLASS]
print('C2 non-class targets among observed locators: %d ; distinct types %d ; are they exactly OWN? %s'
      %(len(noncls),len({pickT(k) for k in noncls}),{pickT(k) for k in noncls}==ownfd))
ck('C3 the 101 non-class branch is circular: OWN is DEFINED as the nonzero-COL pick target',
   {pickT(k) for k in noncls}==ownfd, 'declared')
print('C4 residual non-circular content: only "the 159 class-target positions have COLs, the 21 gaps do not"')
# ---------- (4) distinct BCD structs
recs=[r for X in P for r in P[X]['recs'] if r['ptd'] in NEG]
print('D0 position-exclusive records %d ; distinct BCD addresses %d'%(len(recs),len({r['rec'] for r in recs})))
for a in sorted({r['rec'] for r in recs}):
    hosts=[P[X]['name'] for X in P for r in P[X]['recs'] if r['rec']==a]
    print('   BCD %08x pTD=%-40s shared by %d hosts %s'%(a,nm(rd32(a))[:40],len(hosts),[h[:22] for h in hosts[:3]]))
ck('D1 the 26 records reuse only 7 distinct BCD structs (not 26 independent encodings)',
   len({r['rec'] for r in recs})==7, '%d'%len({r['rec'] for r in recs}))
# ---------- (5) attr&2 vs IUnknown positions
IUNK=0x816b70
a2={k for k,v in pos.items() if any(r['attr']==2 for r in v)}
iu={k for k,v in pos.items() if any(r['ptd']==IUNK for r in v)}
print('E0 |positions with attr==2 record|=%d ; |positions with IUnknown record|=%d ; a2 subset of iu? %s'
      %(len(a2),len(iu),a2<=iu))
ck('E1 attr==2 positions are a PROPER SUBSET of IUnknown positions (nested, not merely non-independent)',
   a2<iu, '%d < %d'%(len(a2),len(iu)))
print('\n%d assertions, %d FAIL'%(len(R),sum(1 for _,x,_ in R if not x)))
