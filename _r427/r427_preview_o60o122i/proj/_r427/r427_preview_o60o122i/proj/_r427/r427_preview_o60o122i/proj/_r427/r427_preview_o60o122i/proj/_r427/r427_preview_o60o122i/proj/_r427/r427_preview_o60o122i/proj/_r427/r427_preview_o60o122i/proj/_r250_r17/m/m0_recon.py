"""R250 m0 recon: pick the richest classes' primary vtables and check whether a
code-side dispatch pattern (mov reg,[obj+D] ... call [reg+K]) actually exists in
their methods.  Question for R250: are the object offsets D that appear in real
dispatch sites explained by the class's own BCA mdisp census (independent of RTTI)?
This recon only measures feasibility: how many (D,K) pairs per selected method."""
import sys, collections, time, bisect
R='/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0,R+'/_r244_r17/m')
from m1_common import *
import lib
print('P classes', len(P), 'VTS cols', len(VTS), 'COLS', len(COLS))
# group each class's vtables by mdisp offset with runlen
CLV = collections.defaultdict(list)   # td -> [(off, va, runlen)]
for c, vs in VTS.items():
    td = COLS[c]['td']; off = COLS[c]['mdisp']
    for v in vs:
        n=0
        while lib.sec_of(rd32(v+4*n))=='.text': n+=1
        CLV[td].append((off, v, n))
tot = sum(len(v) for v in CLV.values())
print('classes with vtables', len(CLV), 'vtables', tot)
rich = sorted(CLV.items(), key=lambda kv: -sum(x[2] for x in kv[1]))[:8]
for td, L in rich:
    print('%-28s slots=%3d vtables=%2d offs=%s' % (nm(td)[:28], sum(x[2] for x in L), len(L), sorted(x[0] for x in L)))
# choose one class, dump its primary vtable slot targets
td0 = rich[0][0]
print('\n== class', nm(td0))
L0 = sorted(CLV[td0])
prim = [x for x in L0 if x[0]==0]
print('primary vtables', [(hex(v),n) for o,v,n in prim])
if not prim: sys.exit('no primary')
v0, n0 = prim[0][1], prim[0][2]
tgt = [rd32(v0+4*i) for i in range(min(n0,12))]
print('first 12 slots', [hex(t) for t in tgt])
mdisp_census = collections.Counter((r['mdisp'] or 0) for r in P[td0]['recs'])
print('mdisp census', dict(sorted(mdisp_census.items())))
