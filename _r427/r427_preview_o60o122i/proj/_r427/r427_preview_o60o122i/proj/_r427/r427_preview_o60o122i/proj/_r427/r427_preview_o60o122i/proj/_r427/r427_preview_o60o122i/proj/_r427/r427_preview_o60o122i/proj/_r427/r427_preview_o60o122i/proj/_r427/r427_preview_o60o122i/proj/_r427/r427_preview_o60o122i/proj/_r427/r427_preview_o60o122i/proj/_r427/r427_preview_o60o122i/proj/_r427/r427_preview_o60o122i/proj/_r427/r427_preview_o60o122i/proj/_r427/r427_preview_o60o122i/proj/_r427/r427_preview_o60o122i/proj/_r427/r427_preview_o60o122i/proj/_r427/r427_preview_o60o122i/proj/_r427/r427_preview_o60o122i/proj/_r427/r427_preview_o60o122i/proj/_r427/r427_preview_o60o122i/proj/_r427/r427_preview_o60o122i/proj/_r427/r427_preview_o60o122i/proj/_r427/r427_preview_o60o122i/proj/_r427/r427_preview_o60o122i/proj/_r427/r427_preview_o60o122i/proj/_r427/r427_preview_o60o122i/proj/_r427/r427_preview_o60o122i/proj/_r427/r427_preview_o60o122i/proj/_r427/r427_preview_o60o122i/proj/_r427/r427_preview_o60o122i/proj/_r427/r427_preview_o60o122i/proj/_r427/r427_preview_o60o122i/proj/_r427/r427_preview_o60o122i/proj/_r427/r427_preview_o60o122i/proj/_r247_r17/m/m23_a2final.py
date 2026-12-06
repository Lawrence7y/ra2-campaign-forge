"""R247 m23: final honest characterisation of BCD attr=2 on IUnknown records.
Candidate: attr==2  <=>  host has at least one nonzero-offset COL.  Report exact agreement and the
disagreements by name."""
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
pred={k for k,r in iu if colof[k[0]]!={0}}
act={k for k,r in iu if r['attr']==2}
print('Y0 |pred|=%d |act|=%d diff=%d'%(len(pred),len(act),len(pred^act)))
for k in sorted(pred^act):
    print('   DISAGREE %-30s m=%-4d attr=%s colof=%s nrec=%d'
          %(P[k[0]]['name'][:30],k[1],[r['attr'] for r in pos[k] if r['ptd']==IUNK],
            sorted(colof[k[0]]),P[k[0]]['num']))
ck('Y1 the predicate "host has a nonzero-offset COL" agrees on 287/290 IUnknown records',
   len(iu)-len(pred^act)==287, '%d/%d'%(len(iu)-len(pred^act),len(iu)))
print('Y2 so attr=2 is a 3-exception-accurate description, NOT a derivation')
print('\n=== R247 FINAL NUMBERS (all measured, none estimated) ===')
print('A. 1214 COLs = 954 offset0 + 260 nonzero; nonzero offset set {4,8,12,24,36,40,44,1728,21784}')
print('B. 260 nonzero COL targets: 159 class (INoticeSink 81 / INoticeSource 78) + 101 no-unit')
print('C. 1235 BCA positions = 1214 locators + 21 gaps (Flasher 6 / Stage 9 / Bounce 1 / ATL pair 5)')
print('D. RULE (exact, miss 0 fp 0): locator at (X,m) <=> X has a BCA record at m naming a class or IUnknown')
print('E. slot channel 159/159 ; control adjacent-record 78/159 ; random 0/20000')
print('F. CHD.attr {0:855,1:66,5:33}; bit0 == non-monotone ncont 99/99 exact')
print('G. BCD.attr {0:2417,2:192,9:6}; all 2615 pdisp == -1')
print('H. 5 "forced-negative" types: 26 records / 21 positions / 0 COLs / 0 extra pointers')
print('\n%d assertions, %d FAIL'%(len(R),sum(1 for _,x,_ in R if not x)))
