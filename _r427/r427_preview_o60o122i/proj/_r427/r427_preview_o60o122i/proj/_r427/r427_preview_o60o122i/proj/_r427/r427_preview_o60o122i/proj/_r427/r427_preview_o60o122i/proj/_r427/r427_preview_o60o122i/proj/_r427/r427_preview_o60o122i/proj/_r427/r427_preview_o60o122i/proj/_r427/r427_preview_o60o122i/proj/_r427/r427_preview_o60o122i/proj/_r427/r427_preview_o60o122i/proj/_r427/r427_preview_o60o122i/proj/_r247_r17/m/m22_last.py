"""R247 m22: last measurement -- exact characterisation of the 98 attr=0 IUnknown records,
then a frozen terminal table for the round."""
import sys, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'), t, '|', e)
IUNK=0x816b70
pos=collections.defaultdict(list)
for X in P:
    for r in P[X]['recs']:
        if r['ptd']: pos[(X,dd(r['mdisp']))].append(r)
colof=collections.defaultdict(set)
for c in COLS.values(): colof[c['td']].add(dd(c['mdisp']))
iu=[(k,r) for k,v in pos.items() for r in v if r['ptd']==IUNK]
a0=[(k,r) for k,r in iu if r['attr']==0]
print('Z0 IUnknown attr=0: %d ; their host nrec hist %s ; offsets %s'
      %(len(a0),dict(collections.Counter(P[k[0]]['num'] for k,r in a0)),
        dict(collections.Counter(k[1] for k,r in a0))))
a0set={k for k,r in a0}
pred={k for k,v in pos.items() if k[1]==0 and P[k[0]]['num']==3 and any(r['ptd']==IUNK for r in v)}
print('Z1 positions with offset 0, host nrec==3, an IUnknown record: %d ; diff vs attr=0 set %d'
      %(len(pred),len(pred^a0set)))
ck('Z2 attr==0 IUnknown <=> (offset 0 AND host has exactly 3 BCA records)', pred==a0set,
   'diff=%d'%len(pred^a0set))
# cross-check: hosts with nrec==3 that have a nonzero COL at 4?
h3={X for X in P if P[X]['num']==3}
print('Z3 hosts with exactly 3 records: %d ; their COL offset sets %s'
      %(len(h3), dict(collections.Counter(tuple(sorted(colof[X])) for X in h3))))
ck('Z4 every nrec==3 host has COLs exactly {0}', all(colof[X]=={0} for X in h3), '')
# and hosts with 4 records (the 91 offset-4 ones)
h4={X for X in P if P[X]['num']==4}
print('Z5 hosts with exactly 4 records: %d ; COL offset sets %s'
      %(len(h4), dict(collections.Counter(tuple(sorted(colof[X])) for X in h4))))
print('\n=== FROZEN TERMINAL TABLE ===')
print('N1 1214 COLs = 954 offset-0 + 260 nonzero (offsets %s)'%sorted({dd(c['mdisp']) for p,c in COLS.items() if dd(c['mdisp'])>0}))
print('N2 260 nonzero = 159 class-target (INoticeSink 81 + INoticeSource 78) + 101 no-unit-target')
print('N3 1235 positions - 1214 locators = 21 gaps: Flasher 6 + Stage 9 + Bounce 1 + ATL pair 5')
print('N4 rule: locator at (X,m) <=> X BCA has a record at m naming a class or IUnknown  (miss 0 fp 0)')
print('N5 5 "forced-negative" types: 26 BCD records, 0 COLs, 0 other pointers; misnamed -> rename "position-exclusive"')
print('N6 slot channel 159/159 vs controls 78/159 and 0/20000 random draws')
print('N7 CHD.attr {0:855,1:66,5:33}: bit0 == non-monotone ncont exactly 99/99')
print('N8 BCD.attr {0:2417,2:192,9:6}: attr=2 is NOT an independent channel (192 vs 290 IUnknown)')
print('N9 pdisp == -1 in 2615/2615 records -> no virtual bases')
print('\n%d assertions, %d FAIL'%(len(R),sum(1 for _,x,_ in R if not x)))
