"""R248 s1: landscape of BCA 'ncont' (member embedding) records -- main-session baseline.
Read-only re-use of R244 parse. Prints: ncont distribution over all recs, over classes, and
how many ncont!=0 targets are classes (in P), how many have their own COL/vtable."""
import sys, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'),t,'|',e)
allrec=[(td, r) for td in P for r in P[td]['recs']]
print('classes',len(P),'total BCA recs',len(allrec))
print('ncont hist (all recs):',sorted(collections.Counter(r['ncont'] for _,r in allrec).items())[:12])
nz=[(td,r) for td,r in allrec if r['ncont']]
print('ncont!=0 recs',len(nz))
print('ncont!=0 distinct values',sorted(collections.Counter(r['ncont'] for _,r in nz).items()))
print('their hosts distinct',len({td for td,_ in nz}),'targets distinct',len({r['ptd'] for _,r in nz}))
tgt=collections.Counter(r['ptd'] for _,r in nz)
print('top targets:',[(nm(t),c) for t,c in tgt.most_common(6)])
cls_tgt={t for t in tgt if t in P}
print('nz targets that are classes(in P):',len(cls_tgt),'of',len(tgt))
# do those targets have their own COL / vtable?
vt_of_td={}
for c,vl in VTS.items(): vt_of_td.setdefault(COLS[c]['td'],[]).extend(vl)
print('nz targets with own COL:',sum(1 for t in tgt if t in COLofTD),
      '; with own vtable:',sum(1 for t in tgt if t in vt_of_td))
# offsets used by nz recs
print('nz mdisp distinct:',sorted({r['mdisp'] for _,r in nz})[:20],'...count',len({r['mdisp'] for _,r in nz}))
print('nz attr hist:',sorted(collections.Counter(r['attr'] for _,r in nz).items()))
# per-host multiplicity of nz
mult=collections.Counter()
for td,_ in nz: mult[td]+=1
print('hosts-by-count:',sorted(collections.Counter(mult.values()).items()))
ck('nz rec count printed',True,'%d'%len(nz))
import json
json.dump(dict(nz=[[td,r['i'],r['rec'],r['ptd'],r['ncont'],r['mdisp'],r['pdisp'],r['attr']] for td,r in nz]),
          open('/home/t628/projects/ra2-campaign-forge/_r248_r17/m/nz.json','w'))
