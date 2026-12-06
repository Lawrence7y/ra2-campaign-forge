"""R245 m13: decompose the out/reverse/symbols.json indexing rule exactly.
Claim: col_va = min(address of the class's COLs); vtable_va = vtable bound to the
offset-0 (primary) COL. The two fields then denote different COLs in 94 classes."""
import sys, json, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'), t, '|', e)
J=json.load(open('/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json'))['classes']
ENT={int(v['type_descriptor_va'],16):v for v in J.values()}
ck('D1 988 entries; every own-unit class indexed by its TD', set(ENT)>=set(P) and len(ENT)==988,
   '%d/%d'%(len(ENT),len(P)))
cmin=cprim=vprim=vmin=0
for X in P:
    e=ENT[X]; cv=int(e['col_va'],16); vtx=int(e['vtable_va'],16)
    ps=P[X]['cols']; off0=[p for p in ps if dd(COLS[p]['mdisp'])==0][0]
    cmin += (cv==min(ps)); cprim += (cv==off0)
    vprim += (VTS.get(off0)==[vtx]); vmin += (VTS.get(cv)==[vtx])
ck('D2 col_va == min(COL address) in 954/954', cmin==954, '%d'%cmin)
ck('D3 vtable_va == vtable of the offset-0 COL in 954/954', vprim==954, '%d'%vprim)
ck('D4 col_va == offset-0 COL in only 860/954', cprim==860, '%d'%cprim)
ck('D5 vtable_va == vtable of the recorded col_va in only 866/954', vmin==866, '%d'%vmin)
bothe=False
for X in P:
    e=ENT[X]; cv=int(e['col_va'],16); vtx=int(e['vtable_va'],16)
    off0=[p for p in P[X]['cols'] if dd(COLS[p]['mdisp'])==0][0]
    if (cv==off0) != (VTS.get(cv)==[vtx]): bothe=True; print('   non-coincident case', nm(X))
ck('D6 the two artefacts coincide exactly (cmin!=cprim <=> vmin!=vprim)', not bothe)
# so classified: entries that are internally inconsistent
incons=[X for X in P if int(ENT[X]['col_va'],16)!=[p for p in P[X]['cols'] if dd(COLS[p]['mdisp'])==0][0]]
ck('D7 94 entries pair col_va and vtable_va from two different COLs', len(incons)==94, '%d'%len(incons))
mdisp=collections.Counter(dd(COLS[int(ENT[X]['col_va'],16)]['mdisp']) for X in incons)
print('   recorded (min) COL offsets among those 94:', dict(sorted(mdisp.items())))
print('   all are non-zero:', all(k!=0 for k in mdisp))
# consequence for downstream consumers
print('\nD8 consequence: a consumer that reads symbols.json col_va and follows COL->pCHD still gets')
print('   the right class (pCHD is the same for every COL of a class):',
      all(COLS[int(ENT[X]['col_va'],16)]['chd']==P[X]['chd'] for X in P))
print('   but a consumer that pairs (col_va, vtable_va) has 94 mismatched pairs.')
print('\n%d assertions, %d FAIL' % (len(R), sum(1 for _,x,_ in R if not x)))
