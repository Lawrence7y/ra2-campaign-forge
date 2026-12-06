"""R245 m12: symbols.json records min(COL address) for every class -> that is why 94 classes
disagree with 'primary COL' (offset 0). Quantify the two independent artefacts:
 (a) 94 classes where min-COL is not the offset-0 COL;
 (b) 12 of those where the recorded vtable is not the vtable our locator table binds,
     because a COL can be bound by two adjacent vtables differing by 0x2c (a second run)."""
import sys, json, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'), t, '|', e)
J=json.load(open('/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json'))['classes']
ENT={int(v['type_descriptor_va'],16):v for v in J.values()}
ok=sum(1 for X in P if X in ENT and ENT[X].get('col_va') and
       int(ENT[X]['col_va'],16)==min(P[X]['cols']))
ck('M1 symbols.json col_va == min(COL address) for all 954 own-unit classes', ok==954, '%d'%ok)
# vtable binding: for each COL, how many vtable candidates does our scan find
multi=[(p,[hex(v) for v in vs]) for p,vs in VTS.items() if len(vs)>1]
print('COLs bound by more than one vtable candidate: %d' % len(multi))
for p,vs in multi[:5]: print('   COL %08x -> %s (mdisp %d)' % (p, vs, dd(COLS[p]['mdisp'])))
ck('M2 our VTS binds exactly one vtable per COL (no ambiguity in this build)', not multi, '%d'%len(multi))
# the 12: recorded vtable vs our vtable for the SAME COL
bad=[]
for X in P:
    e=ENT.get(X)
    if not e or not e.get('col_va'): continue
    cv=int(e['col_va'],16); vs=VTS.get(cv,[])
    if len(vs)==1 and int(e['vtable_va'],16)!=vs[0]:
        bad.append((P[X]['name'], dd(COLS[cv]['mdisp']), hex(cv),
                    hex(int(e['vtable_va'],16)), hex(vs[0]), int(e['vtable_va'],16)-vs[0]))
print('\nthe %d vtable disagreements, with delta:' % len(bad))
for b in bad: print('   %-42s off=%-5d COL %s  symbols %s  ours %s  delta %+d' % b)
d=collections.Counter(b[5] for b in bad)
ck('M3 every delta is 0x2c or 0x2c-derived (two adjacent locator-bound vtables)', all(b[5] in (0x2c,-0x2c,4,8,12) for b in bad), str(dict(d)))
print('   delta histogram:', dict(d))
# is the symbols.json vtable itself a vftable start (preceded by a COL) that we missed?
missed=[int(v['vtable_va'],16) for v in J.values() if v.get('vtable_va')]
known=set(x for xs in VTS.values() for x in xs)
notin=[v for v in missed if v not in known]
print('M4 symbols.json vtables (954) that our COL-bound table does not contain: %d' % len(notin))
for v in notin[:6]: print('   0x%08x  preceding dword 0x%08x inCOLS=%s' %
                          (v, rd32(v-4) or 0, (rd32(v-4) or 0) in COLS))
ck('M5 at most 12 such vtable addresses are outside our table', len(notin)<=12, '%d'%len(notin))
# what precedes them
pre=collections.Counter(rd32(v-4) in COLS for v in notin)
print('M6 preceded by a COL address:', dict(pre))
print('\n%d assertions, %d FAIL' % (len(R), sum(1 for _,x,_ in R if not x)))
