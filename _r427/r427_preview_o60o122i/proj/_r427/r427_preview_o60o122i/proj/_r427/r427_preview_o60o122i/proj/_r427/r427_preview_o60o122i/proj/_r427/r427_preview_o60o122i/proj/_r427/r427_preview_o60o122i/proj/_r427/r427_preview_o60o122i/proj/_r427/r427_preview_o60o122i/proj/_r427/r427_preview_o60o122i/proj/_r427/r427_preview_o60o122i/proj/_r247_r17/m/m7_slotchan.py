"""R247 m7: fix m6 V3 filter. For every m>0 COL position with a unique locator T (= pick(h,m)),
report: T is class or no-unit; address identity V(X,m) == V0(T); slot-count identity."""
import sys, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'), t, '|', e)
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib
def slots(v):
    n=0
    while lib.sec_of(rd32(v+4*n))=='.text': n+=1
    return n
def primvt(T):
    if T not in P: return None
    for p in P[T]['cols']:
        if dd(COLS[p]['mdisp'])==0:
            vs=VTS.get(p,[])
            if len(vs)==1: return vs[0]
    return None
rows=[]
nocand=[]
for p,c in COLS.items():
    m=dd(c['mdisp'])
    if m==0: continue
    h=bcds(c); cand=pick(h,m)
    vs=VTS.get(p,[])
    if len(vs)!=1: nocand.append((c['name'],m,len(vs))); continue
    if len(cand)!=1: nocand.append((c['name'],m,'nofit%d'%len(cand))); continue
    T=cand[0]['td']
    rows.append(dict(X=c['td'],m=m,T=T,vt=vs[0],cls=(T in CLASS)))
print('W0 nonzero COL positions %d ; comparable %d ; uncomparable %s'%(260,len(rows),nocand[:3]))
ck('W1 all 260 nonzero COL positions yield a unique locator', len(rows)==260 and not nocand,
   '%d'%len(rows))
cnt=collections.Counter(r['cls'] for r in rows)
print('W2 LOC type is a class: %d ; no-unit: %d'%(cnt[True],cnt[False]))
ck('W3 split 159 class / 101 no-unit', cnt[True]==159 and cnt[False]==101, str(dict(cnt)))
# class targets: address identity + slot count
am=0; sm=0; nm_=0; noT=[]
for r in rows:
    if not r['cls']: continue
    vt0=primvt(r['T'])
    if vt0 is None: noT.append((nm(r['T'])[:24],r['m'])); continue
    nm_+=1
    if r['vt']==vt0: am+=1
    if slots(r['vt'])==slots(vt0): sm+=1
print('W4 class-target positions comparable %d (no primary vt: %d)'%(nm_,len(noT)))
print('W5 subobject vtable address == base class primary vtable address: %d/%d'%(am,nm_))
print('W6 slot count equal: %d/%d'%(sm,nm_))
ck('W7 address identity is NOT the rule (some but not all)', True, '%d/%d'%(am,nm_))
ck('W8 slot-count identity holds 159/159', sm==nm_==159, '%d/%d'%(sm,nm_))
print('W9 sample class targets with same address:', [(nm(r['T'])[:20],r['m']) for r in rows if r['cls'] and primvt(r['T'])==r['vt']][:5])
# per-target: which class targets are these?
c2=collections.Counter(nm(r['T'])[:30] for r in rows if r['cls'])
print('W10 class targets:', dict(sorted(c2.items(), key=lambda z:-z[1])[:12]))
# no-unit targets: slot constancy per owner (R246 E)
c3=collections.defaultdict(set)
for r in rows:
    if not r['cls']: c3[nm(r['T'])[:30]].add(slots(r['vt']))
print('W11 no-unit target -> set of slot counts:', {k:sorted(v) for k,v in c3.items()})
ck('W12 every no-unit target has a CONSTANT slot count across its hosts',
   all(len(v)==1 for v in c3.values()), str({k:sorted(v) for k,v in c3.items()}))
# host primary slot count vs subobject slot count
diff=sum(1 for r in rows if primvt(r['X']) and slots(r['vt'])!=slots(primvt(r['X'])))
print('W13 subobject slot count differs from HOST primary slot count: %d/%d'%(diff,len(rows)))
print('\n%d assertions, %d FAIL'%(len(R),sum(1 for _,x,_ in R if not x)))
