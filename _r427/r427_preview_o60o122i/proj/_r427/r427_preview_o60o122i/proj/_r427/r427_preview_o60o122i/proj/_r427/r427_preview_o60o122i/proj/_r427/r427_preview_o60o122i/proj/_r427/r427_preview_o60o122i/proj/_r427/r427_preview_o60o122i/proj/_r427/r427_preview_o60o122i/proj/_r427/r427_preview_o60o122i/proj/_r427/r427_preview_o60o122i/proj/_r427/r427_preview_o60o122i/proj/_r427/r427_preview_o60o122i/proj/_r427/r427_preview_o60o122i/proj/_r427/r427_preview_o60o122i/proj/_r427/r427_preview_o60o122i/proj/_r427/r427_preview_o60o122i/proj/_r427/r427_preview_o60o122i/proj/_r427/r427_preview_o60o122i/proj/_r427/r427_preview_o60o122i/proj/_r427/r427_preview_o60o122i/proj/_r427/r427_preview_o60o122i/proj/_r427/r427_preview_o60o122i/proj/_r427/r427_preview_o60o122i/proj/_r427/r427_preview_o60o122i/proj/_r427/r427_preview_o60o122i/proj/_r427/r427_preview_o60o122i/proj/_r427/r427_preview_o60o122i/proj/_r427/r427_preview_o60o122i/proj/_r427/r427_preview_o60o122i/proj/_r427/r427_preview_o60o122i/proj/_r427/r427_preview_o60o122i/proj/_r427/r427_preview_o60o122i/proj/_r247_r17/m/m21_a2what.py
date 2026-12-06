"""R247 m21: what separates the 192 attr=2 IUnknown records from the 98 attr=0 ones?
Exhaustive predicate search over cheap structural features; report exact agreement counts."""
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
print('I0 IUnknown records: %d over %d positions'%(len(iu),len({k for k,_ in iu})))
def rate(name, pred):
    hit=sum(1 for k,r in iu if pred(k,r)==(r['attr']==2))
    print('%-70s agrees %3d/%3d'%(name,hit,len(iu)))
    return hit
r1=rate('host CHD bit0 set', lambda k,r: bool(rd32(P[k[0]]['chd']+4)&1))
r2=rate('host CHD bit2 (ambiguous) set', lambda k,r: bool(rd32(P[k[0]]['chd']+4)&4))
r3=rate('position offset > 0', lambda k,r: k[1]>0)
r4=rate('position has a class record', lambda k,r: any(z['ptd'] in CLASS for z in pos[k]))
r5=rate('host has any nonzero-offset COL', lambda k,r: any(m>0 for m in colof[k[0]]))
r6=rate('record is the only IUnknown at a position whose pick-target is a class',
        lambda k,r: (len([z for z in pos[k] if z['ptd']==IUNK])==1) and any(z['ptd'] in CLASS for z in pos[k]))
# combined
r7=rate('offset>0 OR host CHD bit2', lambda k,r: k[1]>0 or bool(rd32(P[k[0]]['chd']+4)&4))
r8=rate('offset>0 OR remote-ambiguous', lambda k,r: k[1]>0 or bool(rd32(P[k[0]]['chd']+4)&4))
ck('K1 no single cheap feature explains attr==2 (best agreement 192/290)', max(r1,r2,r3,r4,r5)<290, 'n/a')
# what about: position is at offset 0 AND the class record that owns slot i=0 is the host itself...
r9=rate('host CHD bit2 and offset==0', lambda k,r: k[1]==0 and bool(rd32(P[k[0]]['chd']+4)&4))
r10=rate('host CHD bit2 and offset==0 OR offset>0',
         lambda k,r: (k[1]==0 and bool(rd32(P[k[0]]['chd']+4)&4)) or k[1]>0)
# count breakdown
tab=collections.Counter((r['attr'], k[1]==0, bool(rd32(P[k[0]]['chd']+4)&4)) for k,r in iu)
print('K2 (attr, offset==0, hostAmbiguous) counts:', dict(sorted(tab.items())))
# the ambiguous-33 classes: do they all have a nonzero COL? how many IUnknown records each?
amb={X for X in P if rd32(P[X]['chd']+4)&4}
print('K3 ambiguous classes %d ; their IUnknown records %d (attr dist %s)'
      %(len(amb), sum(1 for k,r in iu if k[0] in amb), collections.Counter(r['attr'] for k,r in iu if k[0] in amb)))
nonamb=[k for k,r in iu if k[0] not in amb]
print('K4 non-ambiguous hosts: %d IUnknown records (attr dist %s)'
      %(len(nonamb), collections.Counter(r['attr'] for k,r in iu if k[0] not in amb)))
# precise: is attr==2 <=> (host ambiguous) OR (offset>0)?
both=[(k,r) for k,r in iu if (bool(rd32(P[k[0]]['chd']+4)&4) or k[1]>0)!=(r['attr']==2)]
print('K5 disagreements: %d'%len(both))
for k,r in both[:6]:
    print('   %-24s m=%-4d attr=%d hostCHD=%d nrec=%d'%(P[k[0]]['name'][:24],k[1],r['attr'],
          rd32(P[k[0]]['chd']+4),len(pos[k])))
ck('K6 attr==2 on IUnknown <=> (host CHD ambiguous bit) OR (position offset>0)',
   not both, '%d disagreements'%len(both))
print('\n%d assertions, %d FAIL'%(len(R),sum(1 for _,x,_ in R if not x)))
