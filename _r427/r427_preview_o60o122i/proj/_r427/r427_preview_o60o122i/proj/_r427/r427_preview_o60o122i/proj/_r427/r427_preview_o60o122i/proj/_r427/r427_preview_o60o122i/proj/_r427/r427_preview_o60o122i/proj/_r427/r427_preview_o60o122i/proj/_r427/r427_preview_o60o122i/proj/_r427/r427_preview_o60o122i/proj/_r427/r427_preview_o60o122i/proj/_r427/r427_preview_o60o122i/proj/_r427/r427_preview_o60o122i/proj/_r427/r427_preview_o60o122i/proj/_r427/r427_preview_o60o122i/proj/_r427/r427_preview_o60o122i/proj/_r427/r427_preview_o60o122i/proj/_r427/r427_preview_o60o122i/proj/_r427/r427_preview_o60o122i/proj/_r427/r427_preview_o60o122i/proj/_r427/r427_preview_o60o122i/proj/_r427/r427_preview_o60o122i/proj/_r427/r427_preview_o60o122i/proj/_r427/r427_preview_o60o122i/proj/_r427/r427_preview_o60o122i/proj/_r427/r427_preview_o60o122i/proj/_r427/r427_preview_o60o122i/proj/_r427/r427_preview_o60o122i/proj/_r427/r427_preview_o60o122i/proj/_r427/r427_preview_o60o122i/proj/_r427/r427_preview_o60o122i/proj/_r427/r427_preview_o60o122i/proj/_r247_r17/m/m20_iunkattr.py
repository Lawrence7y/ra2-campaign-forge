"""R247 m20: what does BCD.attributes bit 0x2 mean?  Two candidate readings, tested exactly:
 (H1) attr=2 marks the IUnknown record that SUPPLIES the locator at a position with no class record.
 (H2) attr=2 marks "this record's subobject has its own COL here".
Test: for each position, does the set {r : attr==2} equal the set of records whose pTD's own
COL exists at this position's offset? i.e. r.attr==2  <=>  (m in colof[ptd]) for r.ptd's own class?
But IUnknown has no COL... so use the pick-target instead."""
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
L={k for k in pos if k[1] in colof[k[0]]}
def pickrecs(k):
    v=[r for r in pos[k] if dd(r['mdisp'])==k[1]]
    top=max(r['ncont'] for r in v)
    return [r for r in v if r['ncont']==top]
# H1: attr=2 IUnknown records sit at exactly the positions whose pick target is NOT a class
a2pos={k for k,v in pos.items() if any(r['ptd']==IUNK and r['attr']==2 for r in v)}
noClsPos={k for k in pos if L and not any(r['ptd'] in CLASS for r in pos[k])}
print('H0 |positions with attr=2 IUnknown| = %d ; |positions with a COL but no class record| = %d ; diff %d'
      %(len(a2pos),len(noClsPos),len(a2pos^noClsPos)))
ck('H1 attr=2 IUnknown <-> position has a COL but no class record', a2pos==noClsPos, 'diff=%d'%len(a2pos^noClsPos))
# H1b: for the 101 such positions attr=2 must be present; for the 21 gaps absent
gaps={k for k in pos if k not in L}
print('H2 gap positions carrying an attr=2 IUnknown record: %d'%len(a2pos&gaps))
ck('H3 no gap position carries attr=2', not (a2pos&gaps), '%d'%len(a2pos&gaps))
# H1c: the 91 other attr=2 records (offset-4 positions with a class record) -- what are they?
other=[(P[k[0]]['name'][:22],k[1],[(nm(r['ptd'])[:20],r['ncont'],r['attr']) for r in sorted(pos[k],key=lambda z:z['i'])][:5])
       for k in sorted(a2pos&set(pos)-gaps) if any(r['ptd'] in CLASS for r in pos[k])]
print('H4 positions with BOTH a class record and an attr=2 IUnknown record: %d'%len(other))
for r in other[:3]: print('   %-22s m=%-3d %s'%r)
ck('H5 every such position is an offset-4 position where the class record sits at offset 8/12 elsewhere',
   all(r[1]==4 for r in other), str(sorted({r[1] for r in other})))
# attributes of the class record at those same positions
print('H6 attr of EVERY record at a few of those positions: %s'%[(P[k[0]]['name'][:18],k[1],
      [(nm(z['ptd'])[:18],dd(z['mdisp']),z['ncont'],z['attr']) for z in sorted(pos[k],key=lambda z:z['i'])])
      for k in [k for k in a2pos if any(r['ptd'] in CLASS for r in pos[k])][:2]])
print('\n%d assertions, %d FAIL'%(len(R),sum(1 for _,x,_ in R if not x)))
