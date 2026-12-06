"""R245 m17: terminal consolidated assertions (supersedes the mis-worded asserts of
m1_gap G2, m2_law L1/L2/L3, m7 A4/C3, m8 G2, m10 S9/S11, m13 D6 — all listed in the writeup
as self-invalidated, 0 entering the conclusion).

Conclusions carried:
  C-A  21 gap positions / 26 records, all of them carried by the 5 no-own-unit types.
  C-B  34 no-own-unit types split 5 never-emitting / 29 emitting, zero mixed.
  C-C  the polymorphic-colouring law reproduces all 954 locator sets and totals 1214.
  C-D  degrees of freedom: 5 forced negatives, 9 with non-zero positive evidence,
       20 offset-0-only (colour unconstrained), zero mixed.
  C-E  4 x 50/50 cross-validation + leave-one-out all clean.
  C-F  .text store table (3216 / 1150117) independently separates the 5 negatives.
  C-G  symbols.json indexing rule = (min COL address, longest-run vtable) and the
       88/94/12 arithmetic reconciles with R238.
"""
import sys, json, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'), t, '|', e)

# ---------- C-A ----------
nodef=set()
for X in P:
    for r in P[X]['recs']:
        if r['ptd'] and r['ptd'] not in CLASS: nodef.add(r['ptd'])
colof=collections.defaultdict(set)
for c in COLS.values(): colof[c['td']].add(dd(c['mdisp']))
gpos={(X,dd(r['mdisp'])) for X in P for r in P[X]['recs'] if dd(r['mdisp']) not in colof[X]}
grec=[r for X in P for r in P[X]['recs'] if dd(r['mdisp']) not in colof[X]]
ck('C-A1 21 gap positions, 26 records, 0 records with an own-unit pTD',
   len(gpos)==21 and len(grec)==26 and all(r['ptd'] in nodef for r in grec),
   '%d/%d'%(len(gpos),len(grec)))
ck('C-A2 sum|BCA-COL| = 21, sum|COL-BCA| = 0, 15 strict-subset classes',
   sum(len({dd(r['mdisp']) for r in P[X]['recs']}-colof[X]) for X in P)==21
   and sum(len(colof[X]-{dd(r['mdisp']) for r in P[X]['recs']}) for X in P)==0
   and sum(1 for X in P if {dd(r['mdisp']) for r in P[X]['recs']}!=colof[X])==15)

# ---------- C-B / C-D ----------
pos=collections.defaultdict(list)
for X in P:
    for r in P[X]['recs']:
        if r['ptd'] in nodef: pos[r['ptd']].append((dd(r['mdisp']),X))
negs={t for t in nodef if not any(o in colof[X] for o,X in pos[t])}
emis=set(nodef)-negs
ck('C-B1 34 = 5 never-emitting + 29 emitting, zero mixed',
   len(nodef)==34 and len(negs)==5 and len(emis)==29 and
   all(any(o in colof[X] for o,X in pos[t]) for t in emis))
ck('C-B2 5 negatives carry exactly 26 slots == the 26 gap records',
   sum(len(pos[t]) for t in negs)==26)
ck('C-B3 positive control: 954 classes all emit at offset 0',
   all(0 in colof[X] for X in P))
triv={t for t in emis if all(o==0 for o,X in pos[t])}
nzpos=emis-triv
ck('C-D1 5 / 9 / 20 degrees of freedom', len(negs)==5 and len(nzpos)==9 and len(triv)==20,
   '%d/%d/%d'%(len(negs),len(nzpos),len(triv)))
print('   the 9 with non-zero positive evidence:',
      [nm(t).replace('.?A','').replace('@@','') for t in sorted(nzpos,key=nm)])
print('   the 5 forced negatives:', [nm(t).replace('.?A','').replace('@@','') for t in sorted(negs,key=nm)])

# ---------- C-C ----------
poly=CLASS|emis
bad=[P[X]['name'] for X in P
     if ({0}|set(dd(r['mdisp']) for r in P[X]['recs'] if r['ptd'] in poly))!=colof[X]]
ck('C-C1 law reproduces all 954 locator sets', not bad, '%d'%len(bad))
tot=sum(len({0}|set(dd(r['mdisp']) for r in P[X]['recs'] if r['ptd'] in poly)) for X in P)
ck('C-C2 law total 1214 == entity vtables 1214', tot==1214 and sum(len(v) for v in VTS.values())==1214,
   '%d'%tot)
ck('C-C3 control: all-interface-polymorphic breaks 15, none-polymorphic breaks 91',
   sum(1 for X in P if ({0}|set(dd(r['mdisp']) for r in P[X]['recs']))!=colof[X])==15 and
   sum(1 for X in P if ({0}|set(dd(r['mdisp']) for r in P[X]['recs'] if r['ptd'] in CLASS))!=colof[X])==91)

# ---------- C-E ----------
def fitpred(fit):
    tp=set()
    for t in nodef:
        sl=[(o,X) for o,X in pos[t] if X in fit]
        if sl and any(o in colof[X] for o,X in sl): tp.add(t)
    return tp
s=sorted(P); h=len(s)//2
folds={'low':set(s[:h]),'high':set(s[h:]),'even':set(s[0::2]),'odd':set(s[1::2])}
allok=True; det=[]
for k,fit in folds.items():
    tp=fitpred(fit); test=set(P)-fit
    b=[X for X in test if ({0}|set(dd(r['mdisp']) for r in P[X]['recs']
                                   if r['ptd'] in CLASS or r['ptd'] in tp))!=colof[X]]
    det.append('%s:%d'%(k,len(b))); allok = allok and not b
ck('C-E1 four 50/50 splits predict the held-out half with 0 violations', allok, ' '.join(det))
loo=all(not [X for X in [X] if ({0}|set(dd(r['mdisp']) for r in P[X]['recs']
        if r['ptd'] in CLASS or r['ptd'] in fitpred(set(P)-{X})))!=colof[X]]
        for t in negs for X in set(X for o,X in pos[t]))
ck('C-E2 leave-one-host-out pins each negative independently', loo)

# ---------- C-F ----------
S=json.load(open('/home/t628/projects/ra2-campaign-forge/_r245_r17/m/stores.json'))
stores=S['stores']; byc=collections.defaultdict(set)
for a,reg,disp,td,off in stores: byc[td].add(disp)
ck('C-F1 .text 1150117 instructions / 3216 vfptr stores / 640 classes',
   S['ninst']==1150117 and len(stores)==3216 and len(byc)==640,
   '%d/%d/%d'%(S['ninst'],len(stores),len(byc)))
ck('C-F2 every store writes a real COL pair (pTD, offset)', 
   all(off in colof[td] for a,reg,disp,td,off in stores))
gapstore=sum(1 for X,o in gpos if o in byc.get(X,set()))
nz=[(X,o) for X in P for o in colof[X] if o]
nzs=sum(1 for X,o in nz if o in byc.get(X,set()))
ck('C-F3 gap positions stored: 0 ; base rate on non-zero COL offsets 223/260',
   gapstore==0 and nzs==223 and len(nz)==260, '%d / %d/%d'%(gapstore,nzs,len(nz)))
sep=True
for t in nodef:
    inf=[(o,X) for o,X in pos[t] if byc.get(X)]
    if not inf: continue
    hit=sum(1 for o,X in inf if o in byc.get(X,set()))
    if t in negs and hit: sep=False
    if t in emis and hit==0: sep=False
ck('C-F4 store table separates the 5 negatives from the 26 informative emitters', sep)
occ=[s for s in stores if not (s[4]==s[2] or s[4]==0)]
ck('C-F5 39 aggregate-form stores, all (col_off 4 -> disp 0)',
   len(occ)==39 and all(s[4]==4 and s[2]==0 for s in occ), '%d'%len(occ))

# ---------- C-G ----------
J=json.load(open('/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json'))['classes']
ENT={int(v['type_descriptor_va'],16):v for v in J.values()}
VTOF={}
for p,vs in VTS.items():
    for v in vs: VTOF.setdefault(v,[]).append(p)
def runlen(v):
    n=0
    while True:
        t=rd32(v+4*n)
        if not t or lib.sec_of(t)!='.text': break
        n+=1
    return n
okc=okv=okl=0
for X in P:
    e=ENT[X]; ps=P[X]['cols']; cv=int(e['col_va'],16); vt=int(e['vtable_va'],16)
    okc += (cv==min(ps))
    cands=sorted([(runlen(v),-v,v) for p in ps for v in VTS.get(p,[])], reverse=True)
    okl += (cands[0][2]==vt)
    okv += (VTOF[vt][0]==[p for p in ps if dd(COLS[p]['mdisp'])==0][0])
ck('C-G1 symbols.json col_va == min(COL address) for 954/954', okc==954, '%d'%okc)
ck('C-G2 symbols.json vtable_va == longest-run vtable for 954/954', okl==954, '%d'%okl)
ck('C-G3 vtable_va == offset-0 vtable in 942/954; 12 exceptions all <X>LocomotionClass',
   okv==942, '%d'%okv)
mism=[X for X in P if int(ENT[X]['col_va'],16)!=VTOF[int(ENT[X]['vtable_va'],16)][0]]
mp=[X for X in P if int(ENT[X]['col_va'],16)!=[p for p in P[X]['cols'] if dd(COLS[p]['mdisp'])==0][0]]
ck('C-G4 88 mismatched pairs / 94 col_va-not-primary / 12 non-primary vtables',
   len(mism)==88 and len(mp)==94, '%d/%d'%(len(mism),len(mp)))
h=collections.Counter(dd(COLS[VTOF[int(ENT[X]['vtable_va'],16)][0]]['mdisp']) for X in mism)
ck('C-G5 the 88 split {0:82, 4:6} (R238 arithmetic reproduced)', dict(h)=={0:82,4:6}, str(dict(h)))
ck('C-G6 symbols.json TD universe == 988 and its 34 vtable-less entries == our nodef',
   len(J)==988 and set(int(v['type_descriptor_va'],16) for v in J.values() if not v.get('vtable_va'))==nodef)
print('\n%d assertions, %d FAIL' % (len(R), sum(1 for _,c,_ in R if not c)))
