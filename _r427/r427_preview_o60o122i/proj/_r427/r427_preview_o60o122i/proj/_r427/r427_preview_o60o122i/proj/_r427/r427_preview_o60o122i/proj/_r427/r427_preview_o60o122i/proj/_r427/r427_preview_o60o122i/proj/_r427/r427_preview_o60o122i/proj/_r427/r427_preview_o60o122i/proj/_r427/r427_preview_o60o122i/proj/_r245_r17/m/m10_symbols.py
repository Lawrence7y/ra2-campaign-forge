"""R245 m10: cross-artifact check against out/reverse/symbols.json (988 entries, produced by an
independent earlier pipeline). Does it agree with the RTTI reconstruction on
 (i) the 988-pTD universe, (ii) the 34 no-own-unit split, (iii) which COL is recorded?"""
import sys, json, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'), t, '|', e)
J=json.load(open('/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json'))
c=J['classes']
nodef=set()
for X in P:
    for r in P[X]['recs']:
        if r['ptd'] and r['ptd'] not in CLASS: nodef.add(r['ptd'])
ck('S1 988 class entries in symbols.json', len(c)==988, '%d'%len(c))
T=set(int(v['type_descriptor_va'],16) for v in c.values())
ck('S2 pTD universe equals symbols.json TD set (988)', T==(set(P)|nodef), '%d/%d'%(len(T),len(set(P)|nodef)))
nv=set(int(v['type_descriptor_va'],16) for v in c.values() if not v.get('vtable_va'))
ck('S3 the 34 entries without vtable_va equal our 34 no-own-unit TDs', nv==nodef, '%d/%d'%(len(nv),len(nodef)))
nc=set(int(v['type_descriptor_va'],16) for v in c.values() if not v.get('col_va'))
ck('S4 the 34 entries without col_va equal them too', nc==nodef, '%d'%len(nc))
kv={int(v['type_descriptor_va'],16):v.get('kind') for v in c.values()}
ck('S5 kind census V/V 962 + U 26', collections.Counter(kv.values())=={'V':962,'U':26},
   str(dict(collections.Counter(kv.values()))))
ck('S6 kind of our 34: 24 U + 10 V', collections.Counter(kv[t] for t in nodef)=={'U':24,'V':10},
   str(dict(collections.Counter(kv[t] for t in nodef))))
tu=[v for v in c.values() if v.get('kind')=='U' and v.get('col_va')]
print('S7 kind=U entries that do carry a COL: %s' % [(v['name'],v['col_va']) for v in tu])
ck('S7 exactly 2 kind=U entries carry a COL', len(tu)==2, '%d'%len(tu))
# which COL does symbols.json record for multi-COL classes?
match0=0; matchany=0; tot=0; mis=[]
for X in P:
    colof=sorted(P[X]['cols'], key=lambda p: dd(COLS[p]['mdisp']))
    ent=[v for v in c.values() if int(v['type_descriptor_va'],16)==X]
    if not ent: continue
    cv=ent[0].get('col_va')
    if not cv: continue
    tot+=1; cv=int(cv,16)
    if cv in colof: matchany+=1
    zc=[p for p in colof if dd(COLS[p]['mdisp'])==0]
    if zc and cv==zc[0]: match0+=1
    else: mis.append((P[X]['name'], hex(cv), [hex(p) for p in colof][:3]))
print('S8 own-unit classes with a recorded col: %d ; recorded col is one of the class COLs: %d ; is the offset-0 COL: %d'
      % (tot, matchany, match0))
ck('S8 every recorded col_va is one of that class real COLs', matchany==tot, '%d/%d'%(matchany,tot))
ck('S9 the recorded col is the offset-0 (primary) COL', match0==tot, '%d/%d'%(match0,tot))
print('   mismatches:', mis[:3])
ck('S10 954 own-unit classes all present', tot==954, '%d'%tot)
# vtable_va agreement
vtm=0; vtbad=[]
for X in P:
    zc=[p for p in P[X]['cols'] if dd(COLS[p]['mdisp'])==0]
    ent=[v for v in c.values() if int(v['type_descriptor_va'],16)==X]
    if not zc or not ent: continue
    vs=VTS.get(zc[0],[])
    if len(vs)!=1: continue
    if int(ent[0]['vtable_va'],16)==vs[0]: vtm+=1
    else: vtbad.append((P[X]['name'], hex(int(ent[0]['vtable_va'],16)), hex(vs[0])))
ck('S11 recorded vtable_va equals our offset-0 vtable wherever unique', not vtbad,
   '%d ok / %d bad'%(vtm,len(vtbad)))
print('   sample mismatches:', vtbad[:5])
# the 2 U-with-COL TDs: are they real COLs / in P?
for v in tu:
    td=int(v['type_descriptor_va'],16); cv=int(v['col_va'],16)
    print('U7 %-22s td=%08x col=%08x inCOLS=%s inP=%s' % (v['name'], td, cv, cv in COLS, td in P))
print('\n%d assertions, %d FAIL' % (len(R), sum(1 for _,x,_ in R if not x)))
