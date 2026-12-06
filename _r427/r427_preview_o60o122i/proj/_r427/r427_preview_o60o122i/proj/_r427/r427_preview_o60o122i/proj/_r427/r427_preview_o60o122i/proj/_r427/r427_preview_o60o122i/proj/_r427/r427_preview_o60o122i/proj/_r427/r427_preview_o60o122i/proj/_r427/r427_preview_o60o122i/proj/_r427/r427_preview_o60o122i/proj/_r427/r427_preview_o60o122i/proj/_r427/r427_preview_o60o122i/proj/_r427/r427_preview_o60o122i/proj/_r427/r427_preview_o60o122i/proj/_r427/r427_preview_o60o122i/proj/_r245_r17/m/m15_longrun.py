"""R245 m15: re-derive the R238 symbols.json selection rule (longest .text run over all COLs of
the TD) and report whether it reproduces vtable_va 954/954, or disagrees."""
import sys, json, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'), t, '|', e)
def runlen(v):
    n=0
    while True:
        t=rd32(v+4*n)
        if not t or lib.sec_of(t)!='.text': break
        n+=1
    return n
J=json.load(open('/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json'))['classes']
ENT={int(v['type_descriptor_va'],16):v for v in J.values()}
ok=0; tot=0; bad=[]
for X in P:
    e=ENT.get(X)
    if not e or not e.get('vtable_va'): continue
    tot+=1
    cands=[]
    for p in P[X]['cols']:
        for v in VTS.get(p,[]): cands.append((runlen(v), -v, v, p))
    if not cands: bad.append((nm(X),'no candidate')); continue
    cands.sort(reverse=True)
    best=cands[0]
    tie=[c for c in cands if c[0]==best[0]]
    if best[2]==int(e['vtable_va'],16): ok+=1
    else: bad.append((nm(X)[:36], hex(best[2]), e['vtable_va'], best[0], len(tie)))
ck('LR1 longest-run rule reproduces vtable_va for 954/954', ok==954 and tot==954, '%d/%d'%(ok,tot))
print('   failures %d: %s' % (len(bad), bad[:6]))
ck('LR2 col_va == min(COL address) for 954/954',
   sum(1 for X in P if ENT[X].get('col_va') and int(ENT[X]['col_va'],16)==min(P[X]['cols']))==954)
# ties?
ties=0
for X in P:
    e=ENT.get(X)
    if not e or not e.get('vtable_va'): continue
    cands=[(runlen(v), v, p) for p in P[X]['cols'] for v in VTS.get(p,[])]
    m=max(c[0] for c in cands)
    if sum(1 for c in cands if c[0]==m)>1: ties+=1
ck('LR3 zero ties at the maximum run length', ties==0, '%d'%ties)
print('%d assertions, %d FAIL' % (len(R), sum(1 for _,c,_ in R if not c)))
