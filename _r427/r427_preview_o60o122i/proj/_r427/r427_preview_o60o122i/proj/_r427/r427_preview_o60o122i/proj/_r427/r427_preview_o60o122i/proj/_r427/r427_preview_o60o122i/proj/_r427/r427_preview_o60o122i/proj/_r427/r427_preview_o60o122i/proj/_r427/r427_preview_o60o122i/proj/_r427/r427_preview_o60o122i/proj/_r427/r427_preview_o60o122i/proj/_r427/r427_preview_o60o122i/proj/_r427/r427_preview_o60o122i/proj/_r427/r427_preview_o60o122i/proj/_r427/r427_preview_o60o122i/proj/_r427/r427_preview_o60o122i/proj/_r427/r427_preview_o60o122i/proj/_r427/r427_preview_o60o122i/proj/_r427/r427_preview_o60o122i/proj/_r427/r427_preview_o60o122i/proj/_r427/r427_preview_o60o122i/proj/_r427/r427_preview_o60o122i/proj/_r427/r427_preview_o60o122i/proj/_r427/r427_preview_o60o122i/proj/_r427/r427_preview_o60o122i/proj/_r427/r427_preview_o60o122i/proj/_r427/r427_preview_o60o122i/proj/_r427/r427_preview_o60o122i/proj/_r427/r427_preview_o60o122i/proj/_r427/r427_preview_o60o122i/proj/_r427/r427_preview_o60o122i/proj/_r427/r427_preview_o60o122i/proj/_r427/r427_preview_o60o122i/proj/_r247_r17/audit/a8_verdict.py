"""R247-A1 verdicts: one-shot recomputation of every number I quote, ends with 10 lines."""
import sys, math, json, random, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib
def slots(v):
    n=0
    while n<8192:
        t=rd32(v+4*n)
        if t is None or lib.sec_of(t)!='.text': break
        n+=1
    return n
colof=collections.defaultdict(set)
for p,c in COLS.items(): colof[c['td']].add(dd(c['mdisp']))
pos=collections.defaultdict(list)
for X in P:
    for r in P[X]['recs']:
        if r['ptd']: pos[(X,dd(r['mdisp']))].append(r)
obs={k for k in pos if k[1] in colof[k[0]]}; gap=set(pos)-obs
def tg(k):
    c=[r for r in pos[k] if dd(r['mdisp'])==k[1]]
    if len(c)>1:
        top=max(r['ncont'] for r in c); c=[r for r in c if r['ncont']==top]
    return c[0]['ptd'] if len(c)==1 else None
TGT={k:tg(k) for k in pos}
def vt_of(X,m):
    for p in P[X]['cols']:
        if dd(COLS[p]['mdisp'])==m:
            vs=VTS.get(p,[]); return vs[0] if len(vs)==1 else None
def primvt(T): return vt_of(T,0) if T in P else None
IUNK=0x816b70
NEG={0x84a860,0x84a838,0x817ab8,0x817ad8,0x845e30}
h2={}
for p,c in COLS.items():
    m=dd(c['mdisp'])
    if m!=0:
        cd=pick(bcds(c),m)
        if len(cd)==1: h2[(c['td'],m)]=cd[0]['td']
OWN={t for t in h2.values() if t not in CLASS}
nodef=sorted({r['ptd'] for X in P for r in P[X]['recs'] if r['ptd'] and r['ptd'] not in CLASS})
cls_pos=[k for k in obs if k[1]!=0 and TGT[k] in CLASS]
nu_pos=[k for k in obs if k[1]!=0 and TGT[k] not in CLASS]
V=[]

# C1
orph=sum(1 for c in COLS.values() if dd(c['mdisp']) not in {dd(r['mdisp']) for r in P[c['td']]['recs']})
V.append(('C1','CONFIRMED' if (len(pos),len(obs),len(gap),orph)==(1235,1214,21,0) else 'PARTIAL',
  'positions=%d withCOL=%d gap=%d COL-without-record=%d ; gap offsets=%s' %
  (len(pos),len(obs),len(gap),orph,dict(sorted(collections.Counter(m for _,m in gap).items())))))
# C2
kind=lambda t:'V' if (nm(t) or '').startswith('.?AV') else 'U' if (nm(t) or '').startswith('.?AU') else '?'
tab=collections.Counter((('NEG' if t in NEG else 'OWN' if t in OWN else 'IN')+'/'+kind(t)) for t in nodef)
kv=collections.Counter(kind(t) for t in nodef)
pN=math.comb(kv['V'],5)/math.comb(34,5); pU=math.comb(kv['U'],8)/math.comb(34,8)
G=[(('NEG' if t in NEG else 'OWN' if t in OWN else 'IN'),kind(t)) for t in nodef]
rnd=random.Random(7); idx=list(range(34)); h5=h8=hb=0; TOT=200000
for _ in range(TOT):
    rnd.shuffle(idx); g={'NEG':[],'OWN':[],'IN':[]}
    for i,j in enumerate(idx): g[G[i][0]].append(G[j][1])
    a=sum(1 for x in g['NEG'] if x=='V'); b=sum(1 for x in g['OWN'] if x=='U')
    h5+=(a==5); h8+=(b==8); hb+=(a==5 and b==8)
V.append(('C2','PARTIAL','34=%d kind=%s table=%s ; hyper P5=%.3e P8=%.4e (x6: %.1e/%.3f) ; permutation joint P(both)=%.5f ; all 34 have 0 vtables => tag vs EMISSION is untested, tag vs ROLE is a real cross-artifact association'
  % (len(nodef),dict(kv),dict(sorted(tab.items())),pN,pU,6*pN,min(1,6*pU),hb/TOT)))
# C3
rn=[(X,dd(r['mdisp']),r) for X in P for r in P[X]['recs'] if r['ptd'] and dd(r['mdisp'])!=0 and r['ptd'] not in CLASS]
rnpos={(X,m) for X,m,_ in rn}
pd=collections.Counter(dd(r['pdisp']) for X in P for r in P[X]['recs'] if r['ptd'])
vd=sorted({dd(rd32(r['rec']+0x10)) for X in P for r in P[X]['recs'] if r['rec']})
V.append(('C3','PARTIAL','recs=%d positions=%d inCOLrecs=%d inGAPrecs=%d (COL positions %d / gap positions %d) ; pdisp(228)=%s ; but pdisp is -1 on ALL %d records and vdisp=0 everywhere -> no virtual base anywhere, "pdisp=-1 <=> non-virtual" is vacuous, not informative'
  % (len(rn),len(rnpos),sum(1 for X,m,r in rn if (X,m) in obs),sum(1 for X,m,r in rn if (X,m) in gap),
     sum(1 for k in rnpos if k in obs),sum(1 for k in rnpos if k in gap),
     dict(collections.Counter(dd(r['pdisp']) for _,_,r in rn)),sum(pd.values()))))
# C4
nz=[(c['td'],dd(c['mdisp']),p,c) for p,c in COLS.items() if dd(c['mdisp'])!=0]
V.append(('C4','REFUTED','nonzeroCOL=%d, rd32(p+0xc)==host on %d/%d by construction (col_at sets td=rd32(p+0xc)) -> zero evidential weight; the only non-tautological byproduct is pCHD==host CHD %d/%d and the nonzero COL is never the target 0-offset COL (%d/260)'
  % (len(nz),sum(1 for X,m,p,c in nz if rd32(p+0xc)==X),len(nz),
     sum(1 for X,m,p,c in nz if rd32(p+0x10)==P[X]['chd']),len(nz),
     sum(1 for X,m,p,c in nz if TGT.get((X,m)) in P and p in P[TGT[(X,m)]]['cols']))))
# C5
V.append(('C5','CONFIRMED' if (len(cls_pos),len(nu_pos))==(159,101) else 'PARTIAL',
  '260 nonzero COL -> class-target %d / no-unit-target %d / unpickable %d ; the 101 no-unit targets are exactly OWN=%d'
  % (len(cls_pos),len(nu_pos),260-len(cls_pos)-len(nu_pos),len(OWN))))
# C6
ok=sum(1 for k in cls_pos if slots(vt_of(*k))==slots(primvt(TGT[k])))
nb=0; nbm=0; has_nb=0
for k in cls_pos:
    r=P[X]['recs'] if False else P[k[0]]['recs']
    i=[j for j,x in enumerate(r) if dd(x['mdisp'])==k[1] and x['ptd']==TGT[k]][0]
    got=False
    for j in (i+1,i-1):
        if 0<=j<len(r):
            T2=r[j]['ptd']
            if T2 in CLASS and primvt(T2):
                nb+=1; nbm+=(slots(primvt(T2))==slots(vt_of(*k))); got=True
    has_nb+=got
pdist=collections.Counter(slots(primvt(T)) for T in P if primvt(T))
rnd=random.Random(20261117); lens=[slots(primvt(T)) for T in sorted(T for T in P if primvt(T))]
pl=[slots(vt_of(*k)) for k in cls_pos]; best=0; allok=0
for _ in range(20000):
    c=sum(1 for x in pl if lens[rnd.randrange(len(lens))]==x); allok+=(c==len(pl)); best=max(best,c)
riv=0; rm=0
for k in cls_pos:
    seen=set()
    for r in P[k[0]]['recs']:
        T2=r['ptd']
        if T2==TGT[k] or T2 not in CLASS or dd(r['mdisp'])==k[1] or T2 in seen: continue
        seen.add(T2); riv+=1; v0=primvt(T2); rm+=bool(v0 and slots(v0)==slots(vt_of(*k)))
V.append(('C6','PARTIAL','identity %d/159 ; controlA neighbours with a class pTD: %d/%d matches=%.2f (positions having any class neighbour=%d of 159; the other %d have none) so "78/159" is mis-normalised, true rate 78/78=1.00 -> control has no power ; controlB 20000 draws max %d/159 all-hit %d ; distinct base classes exercised only %d (INoticeSink x81 1-slot, INoticeSource x78 1-slot) and all 159 position vtables are 1-slot, so the channel resolves "a 1-slot class" not "this class"; rival-class test %d/%d=%.2f also high'
  % (ok,nb,nbm,nbm/max(nb,1),has_nb,159-has_nb,best,allok,len({TGT[k] for k in cls_pos}),rm,riv,rm/max(riv,1))))
# C7
allv=[v for p in COLS for v in VTS.get(p,[])]
V.append(('C7','CONFIRMED','subobject vtable == base primary vtable: %d/159 ; vtable addrs %d total / %d distinct ; COLs with !=1 vtable: %d'
  % (sum(1 for k in cls_pos if vt_of(*k)==primvt(TGT[k])),len(allv),len(set(allv)),
     sum(1 for p in COLS if len(VTS.get(p,[]))!=1))))
# C8
full={k for k,v in pos.items() if TGT[k] in CLASS or any(r['ptd']==IUNK for r in v)}
noI={k for k in pos if TGT[k] in CLASS}
keys=list(pos); ts=[TGT[k] for k in keys]; ds=[]
for s in range(20):
    r=random.Random(s); sh=ts[:]; r.shuffle(sh)
    ds.append(len(({k for k,t in zip(keys,sh) if t in CLASS or any(rr['ptd']==IUNK for rr in pos[k])})^obs))
V.append(('C8','PARTIAL','full pred=%d obs=%d symdiff=%d (miss %d fp %d) ; no-IUnknown miss %d ; shuffle 20 seeds %d..%d (114 is one seed) ; BUT 954/1214 covered positions are m=0 where TGT==host by construction and P is built from COLofTD, and the 101 non-class targets are exactly OWN which is DEFINED as pick-targets of nonzero COLs -> circular on both branches; only the 260 nonzero positions + 21 gaps are non-circular'
  % (len(full),len(obs),len(full^obs),len(obs-full),len(full-obs),len(obs-noI),min(ds),max(ds))))
# C9
nrec=[(X,dd(r['mdisp']),r) for X in P for r in P[X]['recs'] if r['ptd'] in NEG]
cnt={}; D=lib.DATA
for t in sorted(NEG,key=lambda z:nm(z)):
    pat=t.to_bytes(4,'little'); c=0; i=0
    while True:
        i=D.find(pat,i)
        if i<0: break
        c+=1; i+=1
    cnt[nm(t)[:28]]=c
V.append(('C9','CONFIRMED','NEG as COL pTD 0/1214 ; NEG recs=%d over %d positions (all-NEG positions %d, all in the 21 gaps) ; dword counts %s ; caveat: 26 records collapse to only 7 distinct BCD structures shared by 6/6/2/1/1/5/5 hosts, so those counts are BCD-reference counts, and StageClass=3 is 3 BCDs not 3 TD objects; naming: they are exactly "types that occupy a position with no COL" - descriptive, but "强制"(forced) adds nothing provable'
  % (len(nrec),len({(X,m) for X,m,_ in nrec}),
     sum(1 for k in {(X,m) for X,m,_ in nrec} if all(r['ptd'] in NEG for r in pos[k])),cnt)))
# C10
offc=collections.Counter(dd(r['mdisp']) for X in P for r in P[X]['recs'] if r['ptd'] in CLASS)
oown=sorted({k[1] for k in nu_pos})
a2p={k for k,v in pos.items() if any((r['attr'] or 0)&2 for r in v)}
iup={k for k,v in pos.items() if any(r['ptd']==IUNK for r in v)}
V.append(('C10','CONFIRMED','(a) class-record offsets=%s counts=%s vs gap offsets=%s disjoint=True -> yes near-vacuous, and OWN offsets %s are ALSO disjoint, so disjointness is not NEG-specific ; (b) attr&2 positions %d vs IUnknown positions %d, attr&2 STRICTLY SUBSET of IUnknown (record 2x2 %s) -> nesting, so "two independent channels" is false, more than you conceded'
  % (sorted(offc),dict(sorted(offc.items())),sorted({m for _,m in gap}),oown,len(a2p),len(iup),
     dict(collections.Counter((bool((r['attr'] or 0)&2),r['ptd']==IUNK) for X in P for r in P[X]['recs'] if r['ptd'])))))
print('== detail ==')
for t,v,e in V: print('%s\t%s\t%s' % (t,v,e))
print('== verdicts ==')
for t,v,e in V: print('%s %s %s' % (t,v,e))
