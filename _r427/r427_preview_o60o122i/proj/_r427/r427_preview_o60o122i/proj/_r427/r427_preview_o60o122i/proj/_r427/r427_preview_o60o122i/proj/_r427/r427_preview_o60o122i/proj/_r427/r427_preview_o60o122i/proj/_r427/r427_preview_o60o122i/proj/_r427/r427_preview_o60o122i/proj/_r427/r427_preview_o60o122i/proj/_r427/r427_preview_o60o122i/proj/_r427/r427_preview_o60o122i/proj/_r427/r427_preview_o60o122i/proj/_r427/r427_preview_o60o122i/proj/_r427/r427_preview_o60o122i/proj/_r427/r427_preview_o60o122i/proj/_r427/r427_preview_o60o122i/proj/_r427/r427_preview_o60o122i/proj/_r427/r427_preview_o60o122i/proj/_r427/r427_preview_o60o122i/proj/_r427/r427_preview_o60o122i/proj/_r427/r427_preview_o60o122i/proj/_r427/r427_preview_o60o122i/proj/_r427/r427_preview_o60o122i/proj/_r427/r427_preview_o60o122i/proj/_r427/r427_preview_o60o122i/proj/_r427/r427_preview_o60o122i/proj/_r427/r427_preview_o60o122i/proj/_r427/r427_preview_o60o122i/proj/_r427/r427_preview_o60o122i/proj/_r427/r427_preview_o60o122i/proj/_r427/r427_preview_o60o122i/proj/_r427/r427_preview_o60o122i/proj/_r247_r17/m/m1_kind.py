"""R247 m1: cross-artifact check -- does the mangled-name type kind (V=class / U=struct)
align with our RTTI 3-way split of the 34 no-own-unit types (5 forced-negative / 8 owner / 21 inert)?
Also slot-position structure per type (m==0 vs m>0) because R246 found 20 'emit' types only at 0."""
import sys, json, collections, math
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'), t, '|', e)

S=json.load(open('/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json'))['classes']
SYM={int(v['type_descriptor_va'],16):v for v in S.values()}

# --- rebuild the model of R246 m12 (identical definitions)
colof=collections.defaultdict(set)
for c in COLS.values(): colof[c['td']].add(dd(c['mdisp']))
LOCOF={}
for p,c in COLS.items():
    h=bcds(c)
    for v in VTS.get(p,[]):
        cand=pick(h,c['mdisp'])
        if len(cand)==1: LOCOF.setdefault((c['td'],dd(c['mdisp'])),cand[0]['td'])
slot=collections.defaultdict(list)
for X in P:
    for r in P[X]['recs']:
        if r['ptd'] and r['ptd'] not in CLASS: slot[r['ptd']].append((X,dd(r['mdisp'])))
NEG={0x84a860,0x84a838,0x817ab8,0x817ad8,0x845e30}
OWN={t for t in slot if t in set(LOCOF.values())}
ALL34=set(slot)
def pred(poly): return {X:{0}|{dd(r['mdisp']) for r in P[X]['recs'] if r['ptd'] in poly} for X in P}
base=pred(set(CLASS)|OWN)
ck('K0 fitted prediction reproduces observed colof for all 954 hosts',
   all(base[X]==colof[X] for X in P), '%d/%d'%(sum(1 for X in P if base[X]==colof[X]),len(P)))
sens={}
for t in ALL34:
    alt=(set(CLASS)|(OWN-{t})) if t in OWN else (set(CLASS)|(OWN|{t}))
    p=pred(alt); sens[t]=sum(1 for X in P if p[X]!=base[X])
rel={t for t in ALL34 if sens[t]}; inert=ALL34-rel
ck('K1 relevant = 13 = NEG|OWN', rel==(NEG|OWN) and len(rel)==13, '%d'%len(rel))
ck('K2 inert = 21', len(inert)==21, '%d'%len(inert))

# --- kind from symbols.json
def kind(t): return SYM[t]['kind'] if t in SYM else '?'
ck('K3 all 34 present in symbols.json', all(t in SYM for t in ALL34), '%d/34'%sum(1 for t in ALL34 if t in SYM))
hist=collections.Counter(kind(t) for t in ALL34)
print('K4 kind over the 34:', dict(hist))
ck('K4 kind over 34 = U:24 V:10', hist=={'U':24,'V':10}, str(dict(hist)))
tab=collections.Counter((('NEG' if t in NEG else 'OWN' if t in OWN else 'INERT'),kind(t)) for t in ALL34)
print('K5 3-way x kind table:', dict(tab))
ck('K6 all 5 forced-negatives are kind=V', all(kind(t)=='V' for t in NEG), str(sorted((nm(t)[:24],kind(t)) for t in NEG)))
ck('K7 all 8 OWN are kind=U', all(kind(t)=='U' for t in OWN), str(sorted((nm(t)[:24],kind(t)) for t in OWN)))
# exact probabilities under random assignment of labels among the 34
def hyp(a,b,n,N):  # P(X>=a) for drawing b items of which a are in the marked group
    return sum(math.comb(n,k)*math.comb(N-n,b-k) for k in range(a,b+1))/math.comb(N,b)
pN=hyp(5,5,10,34); pO=hyp(8,8,24,34)
print('K8 P(all 5 NEG land in the 10 V) = %.3e ; P(all 8 OWN land in the 24 U) = %.3e ; product %.3e'%(pN,pO,pN*pO))
ck('K8 both alignments are individually < 1e-2', pN<1e-2 and pO<1e-2, '%.3e / %.3e'%(pN,pO))

# --- position structure per type (m==0 vs m>0), and kind of the host-side facts
rows=[]
for t in sorted(ALL34, key=lambda z:(kind(z), nm(z))):
    ms=[m for X,m in slot[t]]
    z=sum(1 for m in ms if m==0); nz=len(ms)-z
    own=sum(1 for X,m in slot[t] if LOCOF.get((X,m))==t)
    lab='NEG' if t in NEG else 'OWN' if t in OWN else 'INERT'
    rows.append((lab,kind(t),nm(t),len(ms),z,nz,own,sens[t]))
print('K9 per-type: label kind name slots@0 slots>0 ownedloc sens')
for r in rows: print('   %-5s %s %-34s %3d %3d %3d %3d %4d'%r)
v_only0=[r for r in rows if r[5]==0]
ck('K10 types with NO nonzero-offset slot = %d (all of them are inert)'%len(v_only0),
   all(r[0]=='INERT' for r in v_only0), '%d'%len(v_only0))
# within the 21 inert: split by kind
inert_rows=[r for r in rows if r[0]=='INERT']
print('K11 inert by kind:', collections.Counter(r[1] for r in inert_rows),
      '; inert with nonzero slots:', [(r[1],r[2][:30],r[5]) for r in inert_rows if r[5]])
# host-side: does the type appear at m>0 in a host where the offset is in colof?
cov=0; unc=0
for t in ALL34:
    for X,m in slot[t]:
        if m==0: continue
        if m in colof[X]: cov+=1
        else: unc+=1
print('K12 nonzero-offset slots: covered by a host COL %d ; uncovered %d'%(cov,unc))
ck('K13 every nonzero-offset slot of NEG is uncovered and every one of OWN is covered',
   all(m not in colof[X] for t in NEG for X,m in slot[t] if m!=0) and
   all(m in colof[X] for t in OWN for X,m in slot[t] if m!=0), 'cov=%d unc=%d'%(cov,unc))
print('\n%d assertions, %d FAIL'%(len(R), sum(1 for _,c,_ in R if not c)))
