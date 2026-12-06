"""R247 m19: BaseClassDescriptor.attributes census. Observed value set + per-value structure.
Deliberately does NOT assert MSVC bit names (unverified); reports what the bytes support."""
import sys, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'), t, '|', e)
IUNK=0x816b70
colof=collections.defaultdict(set)
for c in COLS.values(): colof[c['td']].add(dd(c['mdisp']))
recs=[(X,r) for X in P for r in P[X]['recs'] if r['ptd']]
print('G0 BCA records total %d'%len(recs))
h=collections.Counter(r['attr'] for X,r in recs)
print('G1 BCD.attributes histogram: %s'%dict(sorted(h.items())))
ck('G2 observed attribute values are exactly {0,2,9}', set(h)=={0,2,9}, str(dict(sorted(h.items()))))
for v in sorted(h):
    sub=[(X,r) for X,r in recs if r['attr']==v]
    m0=sum(1 for X,r in sub if dd(r['mdisp'])==0)
    cls=sum(1 for X,r in sub if r['ptd'] in CLASS)
    iu=sum(1 for X,r in sub if r['ptd']==IUNK)
    cov=sum(1 for X,r in sub if dd(r['mdisp']) in colof[X])
    print('G3 attr=%-2d n=%-4d offset0=%-4d pTD-is-class=%-4d pTD-is-IUnknown=%-3d position-has-COL=%d'
          %(v,len(sub),m0,cls,iu,cov))
    print('     sample: %s'%[(P[X]['name'][:20],dd(r['mdisp']),nm(r['ptd'])[:22]) for X,r in sub[:3]])
# attr=2 <-> IUnknown?
a2={(X,id(r)) for X,r in recs if r['attr']==2}
iu={(X,id(r)) for X,r in recs if r['ptd']==IUNK}
print('G4 |attr==2| = %d ; |pTD==IUnknown| = %d ; symmetric diff = %d'%(len(a2),len(iu),len(a2^iu)))
ck('G5 attr==2 selects MORE records than pTD==IUnknown (so "attr&2 marks IUnknown" is false)',
   a2!=iu, 'diff=%d'%len(a2^iu))
print('G6 attr==2 but not IUnknown: %s'%[(P[X]['name'][:22],dd(r['mdisp']),nm(r['ptd'])[:22])
      for X,r in recs if r['attr']==2 and r['ptd']!=IUNK][:5])
print('G7 IUnknown but attr!=2: %s'%[(P[X]['name'][:22],dd(r['mdisp']),r['attr'])
      for X,r in recs if r['ptd']==IUNK and r['attr']!=2][:5])
print('G8 count IUnknown&attr!=2: %d ; their attr values %s'
      %(sum(1 for X,r in recs if r['ptd']==IUNK and r['attr']!=2),
        collections.Counter(r['attr'] for X,r in recs if r['ptd']==IUNK)))
# attr=9 records
a9=[(X,r) for X,r in recs if r['attr']==9]
print('G9 attr=9 records: %d'%len(a9))
for X,r in a9:
    print('   %-28s m=%-6d pTD=%-30s hasCOL=%s ncont=%d'%(P[X]['name'][:28],dd(r['mdisp']),
          nm(r['ptd'])[:30],dd(r['mdisp']) in colof[X],r['ncont']))
ck('G10 all 6 attr=9 records have ncont==0', all(r['ncont']==0 for X,r in a9), '%d'%len(a9))
# is attr always 0 at offset 0 for class-type records?
z=[(X,r) for X,r in recs if dd(r['mdisp'])==0]
print('G11 offset-0 records: %d ; attr histogram %s'%(len(z),dict(collections.Counter(r['attr'] for X,r in z))))
ck('G12 no offset-0 record carries attr!=0 except the attr=9 ones',
   set(r['attr'] for X,r in z)<={0,9}, str(set(r['attr'] for X,r in z)))
print('\n%d assertions, %d FAIL'%(len(R),sum(1 for _,x,_ in R if not x)))
