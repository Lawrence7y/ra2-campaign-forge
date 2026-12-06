"""R245 m7: (A) own re-derivation of the 21 gaps / 26 records / 5 never-emitting types
(independent of E1), (B) the polymorphic-2-colouring law with an honest DOF census,
(C) .text vfptr-store discrimination between the 5 never-emitting types and the 29 emitters."""
import sys, json, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'), t, '|', e)

# ---------- A ----------
nodef=set()
for X in P:
    for r in P[X]['recs']:
        if r['ptd'] and r['ptd'] not in CLASS: nodef.add(r['ptd'])
ck('A1 34 no-own-unit pTDs', len(nodef)==34, '%d'%len(nodef))
colof=collections.defaultdict(set)
for c in COLS.values(): colof[c['td']].add(dd(c['mdisp']))
bcaoff={X:set(dd(r['mdisp']) for r in P[X]['recs']) for X in P}
sub=[X for X in P if bcaoff[X]!=colof[X]]
ck('A2 15 strict-subset classes', len(sub)==15, '%d'%len(sub))
gmiss=sum(len(bcaoff[X]-colof[X]) for X in P); gext=sum(len(colof[X]-bcaoff[X]) for X in P)
ck('A3 sum|BCA-COL| = 21 and sum|COL-BCA| = 0', gmiss==21 and gext==0, '%d/%d'%(gmiss,gext))
gaps=[(X,dd(r['mdisp'])) for X in P for r in P[X]['recs'] if dd(r['mdisp']) not in colof[X]]
recs_at=[r for X in P for r in P[X]['recs'] if dd(r['mdisp']) not in colof[X]]
ck('A4 21 gap positions carrying 26 records', len(gaps)==21 and len(recs_at)==26,
   '%d/%d'%(len(gaps),len(recs_at)))
ck('A5 all 26 gap records have a no-own-unit pTD', all(r['ptd'] in nodef for r in recs_at),
   '%d'%sum(1 for r in recs_at if r['ptd'] in nodef))
negs=[t for t in nodef if not any(dd(r['mdisp']) in colof[X] for X in P for r in P[X]['recs']
                                  if r['ptd']==t)]
ck('A6 exactly 5 never-emitting types', len(negs)==5, str(sorted(nm(t) for t in negs)))
ck('A7 their slots are exactly the 26 gap records',
   sum(1 for X in P for r in P[X]['recs'] if r['ptd'] in negs)==26,
   '%d'%sum(1 for X in P for r in P[X]['recs'] if r['ptd'] in negs))
n0=sum(1 for X in P for r in P[X]['recs'] if r['ptd'] in nodef and dd(r['mdisp'])==0)
n0e=sum(1 for X in P for r in P[X]['recs'] if r['ptd'] in nodef and dd(r['mdisp'])==0
        and dd(r['mdisp']) in colof[X])
ck('A8 positive control: all %d offset-0 no-unit slots emit'%n0, n0==n0e==474, '%d/%d'%(n0,n0e))

# ---------- B ----------
pos=collections.defaultdict(list)
for X in P:
    for r in P[X]['recs']:
        if r['ptd'] in nodef: pos[r['ptd']].append((dd(r['mdisp']),X))
hard_neg=[t for t in nodef if all(o not in colof[X] for o,X in pos[t]) and pos[t]]
trivial=[t for t in nodef if pos[t] and all(o==0 for o,X in pos[t])]
real_pos=[t for t in nodef if pos[t] and not trivial.__contains__(t) and t not in hard_neg]
unused=[t for t in nodef if not pos[t]]
print('\nB0 DOF: hard-neg %d / non-zero-positive %d / offset0-only %d / never in any BCA %d'
      % (len(hard_neg), len(real_pos), len(trivial), len(unused)))
print('   non-zero-positive (real evidence):',
      sorted(nm(t) for t in real_pos))
ck('B1 34 = 5 + 22 + 2 + 5 arithmetic', len(hard_neg)+len(real_pos)+len(trivial)+len(unused)==34,
   '%d+%d+%d+%d'%(len(hard_neg),len(real_pos),len(trivial),len(unused)))
poly=CLASS|set(real_pos)|set(trivial)
bad=[(P[X]['name'],sorted(colof[X])) for X in P
     if ({0}|set(dd(r['mdisp']) for r in P[X]['recs'] if r['ptd'] in poly))!=colof[X]]
ck('B2 law: predicted locator set == observed for all 954 classes', not bad, '%d'%len(bad))
tot=sum(len({0}|set(dd(r['mdisp']) for r in P[X]['recs'] if r['ptd'] in poly)) for X in P)
ck('B3 law total == 1214 entity vtables', tot==1214, '%d'%tot)
bad_all=[X for X in P if ({0}|set(dd(r['mdisp']) for r in P[X]['recs']))!=colof[X]]
bad_none=[X for X in P if ({0}|set(dd(r['mdisp']) for r in P[X]['recs'] if r['ptd'] in CLASS))!=colof[X]]
ck('X1 control all-polymorphic breaks 15', len(bad_all)==15, '%d'%len(bad_all))
ck('X2 control no-interface-polymorphic breaks 91', len(bad_none)==91, '%d'%len(bad_none))

# ---------- C ----------
S=json.load(open('/home/t628/projects/ra2-campaign-forge/_r245_r17/m/stores.json'))
stores=S['stores']
print('\nC0 store table: instructions %d ; vfptr stores %d' % (S['ninst'], len(stores)))
ck('C1 3216 stores / 1150117 instructions reproduced', len(stores)==3216 and S['ninst']==1150117,
   '%d/%d'%(len(stores),S['ninst']))
byc=collections.defaultdict(set)
for a,reg,disp,td,off in stores: byc[td].add(disp)
ck('C2 stores only write real COL offsets (R244 law)',
   all(off in colof[td] for a,reg,disp,td,off in stores),
   '%d viol'%sum(1 for a,reg,disp,td,off in stores if off not in colof[td]))
ck('C3 store disp == the COL offset of that vtable',
   all(disp==off or disp==0 for a,reg,disp,td,off in stores),
   '%d odd'%sum(1 for a,reg,disp,td,off in stores if not(disp==off or disp==0)))
ck('C4 every stored class is an own-unit class', set(byc)<=CLASS, '%d'%len(set(byc)-CLASS))
# discrimination: gap slots vs emitting slots
gapstore=0
for X,o in set(gaps):
    if o in byc.get(X,set()): gapstore+=1
print('C5 of the 21 gap (class,offset) positions, those with a vfptr store: %d' % gapstore)
ck('C5 zero gap positions have a vfptr store', gapstore==0, '%d'%gapstore)
cov=sum(1 for X in P for o in colof[X] if o in byc.get(X,set()))
print('C6 base rate: COL positions (%d) with a store: %d (%.1f%%)'
      % (sum(len(colof[X]) for X in P), cov, 100.0*cov/sum(len(colof[X]) for X in P)))
nz=sum(1 for X in P for o in colof[X] if o and o in byc.get(X,set()))
nzn=sum(1 for X in P for o in colof[X] if o)
print('C7 restricted to NON-ZERO COL offsets (%d positions): %d have a store (%.1f%%)'
      % (nzn, nz, 100.0*nz/max(nzn,1)))
import math
p=nz/float(max(nzn,1))
print('    under that base rate, P(0 of 21 gap positions stored) ~ %.3g' % ((1-p)**21))
ck('C8 gap positions are absent from the store table despite a %.0f%% base rate' % (100*p),
   gapstore==0 and p>0.5, '%.3f'%p)
# per-type: store rate at the type's offsets restricted to hosts that have any store
print('\nC9 per no-unit type: slots whose (host,offset) has a vfptr store')
for t in sorted(nodef, key=lambda t: (t in negs, nm(t))):
    sl=pos[t]
    if not sl: print('   %-50s no BCA slot' % nm(t)[:50]); continue
    hit=sum(1 for o,X in sl if o in byc.get(X,set()))
    hh=[X for o,X in sl if byc.get(X)]
    print('   %-50s slots=%2d storable-hosts=%2d stored=%2d  %s'
          % (nm(t)[:50], len(sl), len(set(hh)), hit, 'NEVER' if t in negs else ''))
print('%d assertions, %d FAIL' % (len(R), sum(1 for _,c,_ in R if not c)))
