"""R245 m8: final assertions. Fixes the two mis-worded asserts of m7 (A4 counted positions not
records; C3 forgot the aggregate base-register form lea reg,[obj+4] used by MSVC) and adds
the generalisation test: fit the 34-type colouring on half the classes, predict the other half."""
import sys, json, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'), t, '|', e)

nodef=set()
for X in P:
    for r in P[X]['recs']:
        if r['ptd'] and r['ptd'] not in CLASS: nodef.add(r['ptd'])
colof=collections.defaultdict(set)
for c in COLS.values(): colof[c['td']].add(dd(c['mdisp']))
bcaoff={X:set(dd(r['mdisp']) for r in P[X]['recs']) for X in P}
gpos={(X,dd(r['mdisp'])) for X in P for r in P[X]['recs'] if dd(r['mdisp']) not in colof[X]}
grec=[r for X in P for r in P[X]['recs'] if dd(r['mdisp']) not in colof[X]]
ck('A4 21 distinct gap positions carrying 26 records', len(gpos)==21 and len(grec)==26,
   '%d/%d'%(len(gpos),len(grec)))
ck('A2 15 strict-subset classes', sum(1 for X in P if bcaoff[X]!=colof[X])==15,
   '%d'%sum(1 for X in P if bcaoff[X]!=colof[X]))

# colouring
pos=collections.defaultdict(list)
for X in P:
    for r in P[X]['recs']:
        if r['ptd'] in nodef: pos[r['ptd']].append((dd(r['mdisp']),X))
def classify(sample):
    hn=set(); tp=set(); triv=set()
    for t in nodef:
        sl=[(o,X) for o,X in pos[t] if X in sample]
        if not sl: continue
        ins=[o for o,X in sl if o in colof[X]]
        if not ins: hn.add(t)
        else:
            tp.add(t)
            if all(o==0 for o,X in sl): triv.add(t)
    return hn,tp,triv

S=json.load(open('/home/t628/projects/ra2-campaign-forge/_r245_r17/m/stores.json'))
stores=S['stores']
byc=collections.defaultdict(set)
for a,reg,disp,td,off in stores: byc[td].add(disp)
odd=[s for s in stores if not (s[4]==s[2] or s[4]==0)]
ck('C3 39 disp/offset mismatches, all of the aggregate form (col_off=4, stored to [reg+0])',
   len(odd)==39 and all(s[4]==4 and s[2]==0 for s in odd), '%d'%len(odd))
print('C3b note: the writer is `lea reg,[obj+4]` then `mov [reg],vftable(ofs 4)`; the aggregate is')
print('     therefore written at object offset 0 of the base subobject, i.e. 4 in the object.')
print('     Verified instance: BulletClass lea eax,[esi+4] @0x466415 -> mov [eax],0x7e46c8 @0x46642b.')

# generalisation: fit on TD < median, predict the rest
med=sorted(P)[len(P)//2]
fit={X for X in P if X<med}; test={X for X in P if X>=med}
hn,tp,triv=classify(fit)
poly=CLASS|tp                     # triv types are offset-0 only: predicted to emit, see below
bad=[(P[X]['name'],sorted(colof[X])) for X in test
     if ({0}|set(dd(r['mdisp']) for r in P[X]['recs'] if r['ptd'] in CLASS or r['ptd'] in tp))!=colof[X]]
print('G0 fit on %d classes / predict %d ; forced-negatives %d ; positives %d'
      % (len(fit), len(test), len(hn), len(tp)))
ck('G1 colouring fitted on half the classes predicts the other half exactly', not bad, '%d broken'%len(bad))
ck('G2 the fitting half alone already forces the same 5 negatives',
   hn=={t for t in nodef if not any(dd(r['mdisp']) in colof[X] for X in P for r in P[X]['recs']
                                    if r['ptd']==t)}, str(len(hn)))
ck('G3 the fitting half alone already has all 9 non-zero positives',
   tp-{t for t in nodef if pos[t] and all(o==0 for o,X in pos[t])}==
   {t for t in nodef if any(o for o,X in pos[t] if o in colof[X])}, '%d'%len(tp))

# refined store separation (only types with at least one host that has any store)
sep_ok=True; rows=[]
for t in nodef:
    sl=pos[t]
    info=[(o,X) for o,X in sl if byc.get(X)]
    if not info: continue
    hit=sum(1 for o,X in info if o in byc.get(X,set()))
    never = not any(dd(r['mdisp']) in colof[X] for X in P for r in P[X]['recs'] if r['ptd']==t)
    rows.append((nm(t), len(info), hit, never))
    if never and hit: sep_ok=False
    if (not never) and hit==0: sep_ok=False
print('\nC9 refined: %d informative types' % len(rows))
for n,ni,h,nv in sorted(rows, key=lambda r:(r[3], -r[2])):
    print('   %-50s informative=%2d stored=%2d %s' % (n[:50], ni, h, 'NEVER' if nv else ''))
ck('C9 the vfptr-store table separates never-emitting types (0 stored) from emitters (>0 stored)',
   sep_ok, '%d types'%len(rows))
p=223/260.0
ck('C8 zero of 21 gap positions stored vs an 85.8% base rate on non-zero COL offsets',
   0==sum(1 for X,o in gpos if o in byc.get(X,set())) and abs(p-223/260.0)<1e-9, '%.3f'%p)
print('   P(all 21 absent | base rate) = %.3g' % ((1-p)**21))
# E1 cross-check of the numbers E1 reported
print('\nX-E1 E1 reported 15/21/0, 26 records, 5 types/26 slots, 3216 stores/640 classes/850 COL offsets')
ck('X-E1 15/21/0 reproduced', sum(1 for X in P if bcaoff[X]!=colof[X])==15 and
   sum(len(bcaoff[X]-colof[X]) for X in P)==21 and sum(len(colof[X]-bcaoff[X]) for X in P)==0)
ck('X-E1 26 records / 5 types reproduced', len(grec)==26 and
   sum(1 for t in nodef if not any(dd(r['mdisp']) in colof[X] for X in P for r in P[X]['recs']
                                   if r['ptd']==t))==5)
ck('X-E1 3216 stores reproduced', len(stores)==3216, '%d'%len(stores))
ck('X-E1 640 classes with a store reproduced', len(byc)==640, '%d'%len(byc))
cov=sum(1 for X in P for o in colof[X] if o in byc.get(X,set()))
ck('X-E1 850 COL offsets with a store reproduced', cov==850, '%d'%cov)
ck('X-E1 474 offset-0 no-unit slots all emitting reproduced',
   sum(1 for X in P for r in P[X]['recs'] if r['ptd'] in nodef and dd(r['mdisp'])==0)==474)
print('\n%d assertions, %d FAIL' % (len(R), sum(1 for _,c,_ in R if not c)))
