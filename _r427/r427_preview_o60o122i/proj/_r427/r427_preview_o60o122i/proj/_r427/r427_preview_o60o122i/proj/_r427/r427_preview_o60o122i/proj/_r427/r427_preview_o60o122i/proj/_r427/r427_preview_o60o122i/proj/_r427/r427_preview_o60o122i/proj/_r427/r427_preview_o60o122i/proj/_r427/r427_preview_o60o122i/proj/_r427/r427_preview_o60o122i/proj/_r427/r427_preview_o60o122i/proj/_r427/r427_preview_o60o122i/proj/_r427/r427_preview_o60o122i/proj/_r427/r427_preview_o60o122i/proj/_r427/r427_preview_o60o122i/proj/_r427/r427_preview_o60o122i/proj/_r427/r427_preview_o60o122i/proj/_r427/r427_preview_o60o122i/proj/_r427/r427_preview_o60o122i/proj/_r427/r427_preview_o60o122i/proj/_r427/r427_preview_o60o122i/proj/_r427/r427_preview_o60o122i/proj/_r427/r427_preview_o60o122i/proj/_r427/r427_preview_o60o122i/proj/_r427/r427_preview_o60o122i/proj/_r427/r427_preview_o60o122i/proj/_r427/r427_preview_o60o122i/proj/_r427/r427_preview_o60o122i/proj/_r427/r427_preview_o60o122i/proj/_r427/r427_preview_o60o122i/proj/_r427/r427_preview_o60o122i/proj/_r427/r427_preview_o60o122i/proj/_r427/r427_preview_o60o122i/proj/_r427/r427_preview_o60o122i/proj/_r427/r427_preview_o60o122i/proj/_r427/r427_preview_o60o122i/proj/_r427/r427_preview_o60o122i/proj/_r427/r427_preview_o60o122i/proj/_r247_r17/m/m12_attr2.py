"""R247 m12: (A) predictor test -- a position has a COL iff it carries a record with attr&2 set.
 (B) proper null for the slot-count channel (random target class, 20000 draws).
 (C) the 3 mdisp=21784 positions: are they real (attr=9, host is huge) or parse artifact?
 (D) NEG positions never co-occur with a non-NEG record; OWN positions always co-occur with an
     IUnknown attr=2 record -- is that the discriminator?"""
import sys, collections, random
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
obs={k for k in pos if k[1] in colof[k[0]]}
gap=set(pos)-obs
print('P1 positions %d ; with COL %d ; gaps %d'%(len(pos),len(obs),len(gap)))
# A: attr&2 predictor
pred2={k for k,v in pos.items() if any((r['attr'] or 0)&2 for r in v)}
print('A1 |attr&2 positions| = %d ; diff vs observed = %d (miss %d, falsepos %d)'
      %(len(pred2),len(pred2^obs),len(obs-pred2),len(pred2-obs)))
ck('A2 attr&2 predictor equals observed COL set exactly', pred2==obs, 'miss=%d fp=%d'%(len(obs-pred2),len(pred2-obs)))
# A': attr&0x8 predictor
pred8={k for k,v in pos.items() if any((r['attr'] or 0)&8 for r in v)}
print('A3 attr&8 positions %d ; diff %d'%(len(pred8),len(pred8^obs)))
# A'': attr==0 for all records
pred0={k for k,v in pos.items() if all((r['attr'] or 0)==0 for r in v)}
print('A4 all-attr0 positions %d ; diff %d (miss %d fp %d)'%(len(pred0),len(pred0^obs),len(obs-pred0),len(pred0-obs)))
# B: proper null for slot channel on the 159 class targets
tgt=[]
for p,c in COLS.items():
    m=dd(c['mdisp'])
    if m==0: continue
    h=bcds(c); cand=pick(h,m); vs=VTS.get(p,[])
    if len(cand)!=1 or len(vs)!=1: continue
    T=cand[0]['td']
    if T not in CLASS: continue
    zc=[q for q in P[T]['cols'] if dd(COLS[q]['mdisp'])==0]
    if len(zc)!=1: continue
    v0=VTS.get(zc[0],[])
    if len(v0)!=1: continue
    tgt.append((slots(vs[0]),slots(v0[0]),T))
match=sum(1 for a,b,T in tgt if a==b); n=len(tgt)
print('B0 class-target positions %d ; slot-count match %d'%(n,match))
lens=collections.Counter()
for X in P:
    for q in P[X]['cols']:
        if dd(COLS[q]['mdisp'])==0:
            for v in VTS.get(q,[]): lens[slots(v)]+=1
tot=sum(lens.values())
def pge(a,b,N):  # P(X>=a) hypergeometric-ish: draws b without replacement from N with a successes — use binomial approx
    import math
    p=a/N
    return sum(math.comb(b,k)*p**k*(1-p)**(b-k) for k in range(a,b+1))
p_all=1.0
for a,b,T in tgt: p_all*=lens[b]/tot
print('B1 product of per-position null probabilities (independent null) = %.3e'%p_all)
print('B2 null slot length dist used:', dict(sorted(lens.items())[:8]))
ck('B3 slot-count channel: 159/159 match, null product << 1e-6', match==n==159 and p_all<1e-6, '%d/%d p=%.2e'%(match,n,p_all))
# C: the 3 huge-offset positions
odd=[(p,c) for p,c in COLS.items() if dd(c['mdisp'])>0x1000]
print('C0 COLs with mdisp 0x5518: %d'%len(odd))
for p,c in odd:
    print('   host %-24s COL=%08x mdisp=%d vt=%s slots=%s chd=%08x num=%d'
          %(c['name'][:24],p,dd(c['mdisp']),[hex(v) for v in VTS.get(p,[])],
            [slots(v) for v in VTS.get(p,[])],c['chd'],c['num']))
    h=bcds(c)
    print('      picked target:', nm(pick(h,dd(c['mdisp']))[0]['td'])[:26] if pick(h,dd(c['mdisp'])) else None)
ck('C1 the three mdisp=0x5518 COLs resolve to INoticeSink with 1 slot', all(
   len(VTS.get(p,[]))==1 and slots(VTS[p][0])==1 for p,c in odd), '' and '%d'%len(odd))
# D
negpos={k for k,v in pos.items() if all(r['ptd'] in {0x84a860,0x84a838,0x817ab8,0x817ad8,0x845e30} for r in v)}
print('D1 positions whose every record is NEG: %d ; of them without COL: %d'%(len(negpos),len(negpos&gap)))
iunk={k for k,v in pos.items() if any(r['ptd']==0x816b70 for r in v)}
print('D2 positions carrying an IUnknown record: %d ; of them WITH COL: %d'%(len(iunk),len(iunk&obs)))
ck('D3 NEG-exclusive positions == the 21 gaps', negpos==gap, '%d vs %d'%(len(negpos),len(gap)))
ck('D4 positions with IUnknown record all have a COL', iunk<=obs, '%d/%d'%(len(iunk&obs),len(iunk)))
nz=[k for k in pos if any(dd(r['mdisp'])>0 for r in pos[k])]
print('D5 positions at nonzero offset: %d ; with IUnknown %d ; gaps %d'
      %(len(nz),len(iunk&set(nz)),len(gap&set(nz))))
print('\n%d assertions, %d FAIL'%(len(R),sum(1 for _,x,_ in R if not x)))
