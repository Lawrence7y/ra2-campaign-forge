"""R247 m4: DECISIVE law candidate --  a COL/locator is emitted at (host X, offset m) iff the
max-ncont record among X's BCA records at offset m has ncont >= 1.  Type identity irrelevant.
Predicts 1214 positions with locator and the 21 gaps, out of 1235 positions total.
Controls: (a) reverse direction -- no position with max ncont>=1 lacks a locator;
(b) split-half / leave-out on the 5 NEG records carrying ncont==1;
(c) permutation of ncont values across positions (destroy the alignment) -> law must break."""
import sys, collections, random, math
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'), t, '|', e)
colof=collections.defaultdict(set)
for c in COLS.values(): colof[c['td']].add(dd(c['mdisp']))
# positions: every (host, offset) mentioned in the host's BCA
pos=collections.defaultdict(list)
for X in P:
    for r in P[X]['recs']:
        if r['ptd']: pos[(X,dd(r['mdisp']))].append(r)
print('P0 distinct (host,offset) positions from BCA records: %d ; hosts %d ; positions with COL: %d'
      %(len(pos), len(P), sum(1 for X in P for m in colof[X])))
print('P0 universe of (host,offset) with COL: %d ; union %d'
      %(sum(len(colof[X]) for X in P), len(set(pos)|{(X,m) for X in P for m in colof[X]})))
uni=set(pos)|{(X,m) for X in P for m in colof[X]}
extra=uni-set(pos)
print('P1 positions that have a COL but NO BCA record at that offset: %d %s'
      %(len(extra), [(P[X]['name'],m) for X,m in list(extra)[:5]]))
posall={k:v for k,v in pos.items()}
mx={k:max(r['ncont'] for r in v) for k,v in posall.items()}
# law
pred1={k for k,v in mx.items() if v>=1}
obs={k for k in uni if k[1] in colof[k[0]]}
print('Q1 |pred maxncont>=1| = %d ; |observed COL| = %d ; symmetric diff = %d'
      %(len(pred1), len(obs), len(pred1^obs)))
ck('Q2 LAW holds exactly: predicted set == observed COL set', pred1==obs,
   'miss=%d falsepos=%d'%(len(obs-pred1), len(pred1-obs)))
ck('Q3 21 gaps are exactly the max-ncont==0 positions',
   len(uni-pred1)==21 and all(mx.get(k,0)==0 for k in (uni-pred1)),
   '%d gaps'%len(uni-pred1))
# controls
rnd=random.Random(1234)
vals=[mx[k] for k in sorted(mx)]
keys=sorted(mx)
mx2=dict(mx); rnd.shuffle(vals)
for k,v in zip(keys,vals): mx2[k]=v
pred2={k for k,v in mx2.items() if v>=1}
print('C1 permutation control: |pred|=%d ; symmetric diff vs observed=%d'%(len(pred2),len(pred2^obs)))
ck('C2 permuted ncont destroys the law (diff > 50)', len(pred2^obs)>50, '%d'%len(pred2^obs))
# does the law use ncont only of the argmax record? check "ncont of slot-0 record" version
s0={}
for k,v in posall.items():
    vv=sorted(v,key=lambda r:r['i']); s0[k]=vv[0]['ncont']
pred3={k for k,v in s0.items() if v>=1}
ck('C3 slimmer law: ncont of the FIRST BCA-slot record at that offset >=1 -> same set',
   pred3==pred1, 'diff=%d'%len(pred3^pred1))
# leave-out on NEG records with ncont==1
NEG={0x84a860,0x84a838,0x817ab8,0x817ad8,0x845e30}
negn1=[(k,r) for k,v in posall.items() for r in v if r['ptd'] in NEG and r['ncont']>=1]
print('D1 NEG records with ncont>=1: %d at positions %s'
      %(len(negn1), [(P[k[0]]['name'][:26],k[1],nm(r['ptd'])[:22]) for k,r in negn1]))
# for each such position: which record supplies the max?
for k,r in negn1:
    v=sorted(posall[k],key=lambda z:z['i'])
    print('   pos %-30s m=%-4d ncont list %s ; pTD list %s'%(P[k[0]]['name'][:30],k[1],
        [z['ncont'] for z in v],[nm(z['ptd'])[:20] for z in v]))
ck('D2 at those 5 positions the max-ncont record is a NON-class type -> still no locator',
   all(mx[k]==1 and all((z['ptd'] not in CLASS) for z in posall[k]) for k,_ in negn1),
   '%d positions'%len(negn1))
print('\n%d assertions, %d FAIL'%(len(R),sum(1 for _,c,_ in R if not c)))
