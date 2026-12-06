"""R245 m14: clean decomposition of out/reverse/symbols.json indexing (no print-comma bugs)."""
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
ck('K1 every vtable bound to exactly one COL', all(len(v)==1 for v in VTOF.values()),
   str(sum(1 for v in VTOF.values() if len(v)>1)))
cls=[dict(X=X, name=nm(X), cols=P[X]['cols'],
          off0=[p for p in P[X]['cols'] if dd(COLS[p]['mdisp'])==0][0]) for X in P]
for r in cls:
    e=ENT[r['X']]; r['cv']=int(e['col_va'],16); r['vt']=int(e['vtable_va'],16)
    r['vtcol']=VTOF[r['vt']][0] if r['vt'] in VTOF else None
    r['mincol']=min(r['cols'])
ck('K2 col_va == min(COL address) 954/954', sum(1 for r in cls if r['cv']==r['mincol'])==954,
   '%d'%sum(1 for r in cls if r['cv']==r['mincol']))
ck('K3 col_va == offset-0 COL only 860/954', sum(1 for r in cls if r['cv']==r['off0'])==860,
   '%d'%sum(1 for r in cls if r['cv']==r['off0']))
ck('K4 vtable_va is bound to SOME COL of the same class 954/954',
   sum(1 for r in cls if r['vtcol'] in r['cols'])==954,
   '%d'%sum(1 for r in cls if r['vtcol'] in r['cols']))
ck('K5 vtable_va is bound to col_va exactly when col_va is the min COL 866/954',
   sum(1 for r in cls if r['vtcol']==r['cv'])==866, '%d'%sum(1 for r in cls if r['vtcol']==r['cv']))
# rule for vtable: is it the vtable of the offset-0 COL?
c0=[r for r in cls if r['vtcol']==r['off0']]
print('K6 vtable_va == vtable of offset-0 COL: %d/954' % len(c0))
odd=[r for r in cls if r['vtcol']!=r['off0']]
print('K7 exceptions (%d):' % len(odd))
for r in odd:
    print('   %-34s off0=%08x off0vt=%s  vtcol=%08x off=%d  min=%08x cv=%08x equal_cv=%s'
          % (r['name'][:34], r['off0'], [hex(v) for v in VTS.get(r['off0'],[])],
             r['vtcol'], dd(COLS[r['vtcol']]['mdisp']), r['mincol'], r['cv'], r['cv']==r['vtcol']))
ck('K8 the exceptions are exactly the 12 Locomotion classes, each picking the offset-4 COL',
   len(odd)==12 and all('Locomotion' in r['name'] for r in odd)
   and all(dd(COLS[r['vtcol']]['mdisp'])==4 for r in odd), '%d'%len(odd))
locom=[X for X in P if P[X]['name'].endswith('LocomotionClass@@')]
ck('K8b the 12 exceptions are exactly the 12 concrete <X>LocomotionClass (23 names contain '
   'Locomotion but 11 are TClassFactory<...> templates)',
   len(locom)==12 and set(locom)=={r['X'] for r in odd}, '%d'%len(locom))
ck('K9 their recorded vtable belongs to a DIFFERENT COL of the same class (a second vtable run)',
   all(r['vtcol'] in r['cols'] and r['vtcol']!=r['off0'] for r in odd))
print('   => symbols.json = (min COL address, vtable of a COL it chooses separately);')
print('      88 entries pair a col_va and a vtable_va that denote different COLs.')
bad=[r for r in cls if r['vtcol']!=r['cv']]
ck('K10 88 entries have col_va and vtable_va on different COLs', len(bad)==88, '%d'%len(bad))
print('   their recorded COL offsets:', dict(sorted(collections.Counter(dd(COLS[r['cv']]['mdisp']) for r in bad).items())))
print('\n%d assertions, %d FAIL' % (len(R), sum(1 for _,x,_ in R if not x)))
