"""R245 m16: reconcile R245's symbols.json decomposition with R238's archived numbers
(88 mismatched pairs = 82 at mdisp 0 + 6 at mdisp 4)."""
import sys, json, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'), t, '|', e)
J=json.load(open('/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json'))['classes']
ENT={int(v['type_descriptor_va'],16):v for v in J.values()}
VTOF={}
for p,vs in VTS.items():
    for v in vs: VTOF.setdefault(v,[]).append(p)
rows=[]
for X in P:
    e=ENT[X]; cv=int(e['col_va'],16); vt=int(e['vtable_va'],16)
    vtc=VTOF[vt][0]; off0=[p for p in P[X]['cols'] if dd(COLS[p]['mdisp'])==0][0]
    rows.append(dict(X=X,name=nm(X),cv=cv,vt=vt,vtc=vtc,off0=off0,
                     cvoff=dd(COLS[cv]['mdisp']),vtcoff=dd(COLS[vtc]['mdisp'])))
mism=[r for r in rows if r['cv']!=r['vtc']]
ck('Q1 88 pairs where col_va and vtable_va denote different COLs', len(mism)==88, '%d'%len(mism))
h=collections.Counter(r['vtcoff'] for r in mism)
ck('Q2 of those 88, the vtable COL offset is {0:82, 4:6} (matches R238)', dict(h)=={0:82,4:6}, str(dict(h)))
four=[r for r in mism if r['vtcoff']==4]
ck('Q3 the 6 at offset 4 are all concrete <X>LocomotionClass',
   len(four)==6 and all(r['name'].endswith('LocomotionClass@@') for r in four),
   str([r['name'] for r in four]))
mp=[r for r in rows if r['cv']!=r['off0']]
ck('Q4 94 classes where col_va is not the offset-0 COL', len(mp)==94, '%d'%len(mp))
ck('Q5 of those 94, 82 still record the offset-0 vtable', sum(1 for r in mp if r['vtc']==r['off0'])==82,
   '%d'%sum(1 for r in mp if r['vtc']==r['off0']))
ex=[r for r in rows if r['vtc']!=r['off0']]
ck('Q6 12 classes record a non-offset-0 vtable (all 12 Locomotion)', len(ex)==12 and
   all(r['name'].endswith('LocomotionClass@@') for r in ex), '%d'%len(ex))
ck('Q7 6 of those 12 also have col_va == that vtable COL (so no mismatch there)',
   sum(1 for r in ex if r['cv']==r['vtc'])==6, '%d'%sum(1 for r in ex if r['cv']==r['vtc']))
ck('Q8 88 = 94 - 6 (mismatch set = min!=primary minus the 6 self-consistent Locomotion)',
   set(r['X'] for r in mism)==set(r['X'] for r in mp)-set(r['X'] for r in ex if r['cv']==r['vtc']))
ck('Q9 recorded col offsets of the 88 are all non-zero', all(r['cvoff']!=0 for r in mism))
print('   histogram:', dict(sorted(collections.Counter(r['cvoff'] for r in mism).items())))
print('\n%d assertions, %d FAIL' % (len(R), sum(1 for _,c,_ in R if not c)))
