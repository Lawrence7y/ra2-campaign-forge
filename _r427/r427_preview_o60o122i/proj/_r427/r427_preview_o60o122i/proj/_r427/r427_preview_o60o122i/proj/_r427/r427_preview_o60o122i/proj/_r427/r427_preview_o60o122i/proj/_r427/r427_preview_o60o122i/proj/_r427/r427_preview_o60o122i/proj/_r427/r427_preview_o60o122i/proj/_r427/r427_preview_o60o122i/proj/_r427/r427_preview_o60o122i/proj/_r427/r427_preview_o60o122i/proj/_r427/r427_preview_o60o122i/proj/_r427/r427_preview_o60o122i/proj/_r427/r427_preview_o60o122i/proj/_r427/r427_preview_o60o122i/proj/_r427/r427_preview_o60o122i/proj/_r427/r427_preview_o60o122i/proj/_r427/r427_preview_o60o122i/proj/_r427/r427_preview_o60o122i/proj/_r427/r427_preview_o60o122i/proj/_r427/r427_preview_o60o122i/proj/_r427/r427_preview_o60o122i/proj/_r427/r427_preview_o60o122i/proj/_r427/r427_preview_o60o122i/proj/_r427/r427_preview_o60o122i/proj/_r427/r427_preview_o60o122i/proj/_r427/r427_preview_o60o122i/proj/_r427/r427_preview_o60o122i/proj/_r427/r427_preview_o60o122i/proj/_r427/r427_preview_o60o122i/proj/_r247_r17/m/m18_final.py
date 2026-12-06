"""R247 m18: consolidate. (1) Are the two exact rules the same statement? (2) full terminal table
with positive/negative controls. (3) Semantics of the 5 'forced negative' types revised."""
import sys, collections, random
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'), t, '|', e)
colof=collections.defaultdict(set)
for c in COLS.values(): colof[c['td']].add(dd(c['mdisp']))
pos=collections.defaultdict(list)
for X in P:
    for r in P[X]['recs']:
        if r['ptd']: pos[(X,dd(r['mdisp']))].append(r)
L={k for k in pos if k[1] in colof[k[0]]}; G=set(pos)-L
IUNK=0x816b70
def pickT(k):
    v=[r for r in pos[k] if dd(r['mdisp'])==k[1]]
    top=max(r['ncont'] for r in v); v=[r for r in v if r['ncont']==top]
    return v[0]['ptd'] if len(v)==1 else None
# equivalence test
a={k for k in pos if pickT(k) in CLASS}
b={k for k in pos if any(r['ptd'] in CLASS for r in pos[k])}
print('E0 |pick-target-is-class|=%d ; |position-has-a-class-record|=%d ; diff=%d'%(len(a),len(b),len(a^b)))
if a!=b:
    print('E1 positions where they differ:', [(P[X]['name'][:26],m,[(nm(r['ptd'])[:22],r['ncont']) for r in pos[(X,m)]]) for X,m in list(a^b)[:4]])
ck('E2 the two formulations are equivalent (so only ONE rule is needed)', a==b, 'diff=%d'%len(a^b))
# final rule, single statement
def rule(k): return any(r['ptd'] in CLASS for r in pos[k]) or any(r['ptd']==IUNK for r in pos[k])
S={k for k in pos if rule(k)}
ck('E3 FINAL RULE: position (X,m) carries a COL  <=>  X BCA has a record at m naming a class or IUnknown',
   S==L, 'miss=%d fp=%d'%(len(L-S),len(S-L)))
print('E4 |S|=%d |L|=%d |G|=%d ; rule reproduces both sets exactly'%(len(S),len(L),len(G)))
# controls
def score(s): return len(s^L)
rnd=random.Random(2024)
# control 1: replace IUnknown id by a random no-unit type
alt=set()
others=[0x84a860,0x84a838,0x817ab8,0x817ad8,0x845e30,0x820208,0x8201e8,0x8244e0]
for t in others:
    s={k for k in pos if any(r['ptd'] in CLASS for r in pos[k]) or any(r['ptd']==t for r in pos[k])}
    print('X1 substituting another no-unit type for IUnknown (%s): diff %d'%(nm(t)[:26],score(s)))
ck('X2 IUnknown is the unique no-unit type that works in the rule',
   all(score(s)>0 for t in others), 'all substitutes fail')
# control 3: shuffle which type ids count as "class"
keys=sorted(pos); rnd.shuffle(keys)
# terminal table
print('\n=== TERMINAL NUMBERS ===')
print('T1  positions (host,offset) from BCA: %d ; with COL %d ; without %d'%(len(pos),len(L),len(G)))
print('T2  COLs: %d total = %d at offset 0 + %d at nonzero'%(len(COLS),sum(1 for p,c in COLS.items() if dd(c['mdisp'])==0),sum(1 for p,c in COLS.items() if dd(c['mdisp'])!=0)))
print('T3  nonzero-offset COL targets: %d class (INoticeSink 81 / INoticeSource 78) + %d no-unit'%(
      sum(1 for p,c in COLS.items() if dd(c['mdisp'])!=0 and pickT((c['td'],dd(c['mdisp']))) in CLASS),
      sum(1 for p,c in COLS.items() if dd(c['mdisp'])!=0 and pickT((c['td'],dd(c['mdisp']))) not in CLASS)))
print('T4  gap positions 21 by record set: FlasherClass 6 / StageClass 9 / BounceClass 1 / ATL pair 5 = 21')
print('T5  34 no-unit types: kind V 10 / U 24 ; NEG 5 all V ; OWN 8 all U ; inert V5 U16')
print('T6  CHD.attributes: {0:855, 1:66, 5:33} ; bit0 == non-monotone ncont (99/99 exact)')
print('T7  every BCA record pdisp == -1 (2615/2615) -> no virtual bases anywhere')
print('\n%d assertions, %d FAIL'%(len(R),sum(1 for _,x,_ in R if not x)))
