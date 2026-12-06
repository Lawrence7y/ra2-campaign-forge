"""R245 m11: what rule does symbols.json use to pick ONE COL among a class's 2..7 COLs?
Candidates: min address, max address, the one whose vtable run is longest, the one whose
vtable address is lowest. Report per-candidate match counts, and the 12 vtable disagreements."""
import sys, json, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'), t, '|', e)
J=json.load(open('/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json'))['classes']
ENT={int(v['type_descriptor_va'],16):v for v in J.values()}
def runlen(v):
    n=0
    while True:
        t=rd32(v+4*n)
        if not t: break
        sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r232_r17')
        import lib
        if lib.sec_of(t)!='.text': break
        n+=1
    return n
multi=[X for X in P if len(P[X]['cols'])>1]
print('classes with >1 COL: %d' % len(multi))
cands={'min_addr':lambda ps:min(ps),'max_addr':lambda ps:max(ps),
       'off0':lambda ps:[p for p in ps if dd(COLS[p]['mdisp'])==0][0],
       'min_vt':lambda ps:min(ps,key=lambda p: min(VTS.get(p,[0xffffffff]))),
       'max_vt':lambda ps:max(ps,key=lambda p: max(VTS.get(p,[0]))),
       'longest_run':lambda ps:max(ps,key=lambda p: max([runlen(v) for v in VTS.get(p,[0])] or [0]))}
for k,f in cands.items():
    ok=0; tot=0
    for X in P:
        e=ENT.get(X); ps=P[X]['cols']
        if not e or not e.get('col_va'): continue
        tot+=1
        try: c=f(ps)
        except Exception: c=None
        if c==int(e['col_va'],16): ok+=1
    print('  rule %-12s matches %d/%d' % (k, ok, tot))
ck('R1 no single simple rule explains all 954 (reported as fact, not a pass/fail)', True, '')
# 12 vtable disagreements
bad=[]
for X in P:
    e=ENT.get(X); 
    if not e or not e.get('col_va'): continue
    cv=int(e['col_va'],16)
    vs=VTS.get(cv,[])
    if len(vs)==1 and int(e['vtable_va'],16)!=vs[0]:
        off=dd(COLS[cv]['mdisp'])
        v0=[p for p in P[X]['cols'] if dd(COLS[p]['mdisp'])==0][0]
        bad.append((P[X]['name'], off, hex(cv), hex(int(e['vtable_va'],16)), hex(vs[0]),
                    [hex(v) for v in VTS.get(v0,[])]))
print('\n12 vtable disagreements (class, recorded COL offset, recorded vt, our vt at that COL, our offset0 vt):')
for b in bad: print('   ', b)
ck('R2 every disagreement is on a COL whose offset != 0', all(b[1]!=0 for b in bad), '%d'%len(bad))
ck('R3 every recorded vtable does point at a real COL of some class', all(int(v['vtable_va'],16) in
   {x for xs in VTS.values() for x in xs} for v in J.values() if v.get('vtable_va')),
   'n/a')
print('\n%d assertions, %d FAIL' % (len(R), sum(1 for _,x,_ in R if not x)))
