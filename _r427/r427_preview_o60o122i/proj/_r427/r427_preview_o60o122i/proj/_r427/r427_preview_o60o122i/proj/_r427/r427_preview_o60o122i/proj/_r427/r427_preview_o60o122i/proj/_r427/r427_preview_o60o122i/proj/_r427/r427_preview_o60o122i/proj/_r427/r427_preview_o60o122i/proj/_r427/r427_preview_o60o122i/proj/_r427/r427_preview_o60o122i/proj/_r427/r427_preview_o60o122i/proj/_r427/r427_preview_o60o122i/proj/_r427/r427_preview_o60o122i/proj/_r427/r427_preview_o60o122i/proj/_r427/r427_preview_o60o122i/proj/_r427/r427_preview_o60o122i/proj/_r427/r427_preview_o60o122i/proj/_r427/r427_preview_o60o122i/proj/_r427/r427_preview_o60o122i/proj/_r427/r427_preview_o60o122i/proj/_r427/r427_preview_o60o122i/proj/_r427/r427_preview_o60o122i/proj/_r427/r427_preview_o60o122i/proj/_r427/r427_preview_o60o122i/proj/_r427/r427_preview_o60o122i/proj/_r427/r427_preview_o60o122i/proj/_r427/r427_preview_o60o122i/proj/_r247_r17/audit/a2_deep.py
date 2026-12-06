"""R247-A1 second pass: fix offset-0 target, deep-dive C3/C6-neighbour/C8/C2-kind/C10b."""
import sys, math, json, random, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib
def P_(*a): print(*a)
def slots(v):
    n=0
    while n<4096:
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
NEG={0x84a860,0x84a838,0x817ab8,0x817ad8,0x845e30}
IUNK=0x816b70
# ---------- C8 recomputed with offset-0 targets ----------
pred={k for k,v in pos.items() if (TGT[k] in CLASS) or any(r['ptd']==IUNK for r in v)}
noI={k for k in pos if TGT[k] in CLASS}
P_('C8 |pred|=%d |obs|=%d symdiff=%d miss=%d fp=%d' % (len(pred),len(obs),len(pred^obs),len(obs-pred),len(pred-obs)))
P_('C8 no-IUnknown |pred|=%d diff=%d miss=%d' % (len(noI),len(noI^obs),len(obs-noI)))
P_('C8 breakdown: |class-target pos|=%d (of which m=0: %d, m>0: %d) ; |IUnknown pos|=%d ; overlap of clauses=%d'
  % (len(noI),sum(1 for k in noI if k[1]==0),sum(1 for k in noI if k[1]!=0),
     sum(1 for v in pos.values() if any(r['ptd']==IUNK for r in v)),
     sum(1 for k in noI if any(r['ptd']==IUNK for r in pos[k]))))
ds=[]
keys=list(pos); ts=[TGT[k] for k in keys]
for seed in range(20):
    r=random.Random(seed); sh=ts[:]; r.shuffle(sh)
    ds.append(len(({k for k,t in zip(keys,sh) if (t in CLASS) or any(rr['ptd']==IUNK for rr in pos[k])})^obs))
P_('C8 shuffle-target control (20 seeds): min=%d med=%d max=%d' % (min(ds),sorted(ds)[10],max(ds)))
P_('C8 class-target clause alone is exactly the m>0-covered set? %s' %
  ({(k) for k in noI if k[1]!=0} == {k for k in obs if k[1]!=0}))
# ---------- C3 per record vs per position ----------
rn=[(X,dd(r['mdisp']),r) for X in P for r in P[X]['recs'] if r['ptd'] and dd(r['mdisp'])!=0 and r['ptd'] not in CLASS]
P_('C3 records=%d positions=%d ; records in COL-positions=%d records in gaps=%d'
  % (len(rn),len({(X,m) for X,m,_ in rn}),sum(1 for X,m,r in rn if (X,m) in obs),sum(1 for X,m,r in rn if (X,m) in gap)))
P_('C3 pdisp values over these %d: %s ; over all %d BCA recs: %s'
  % (len(rn),dict(collections.Counter(dd(r['pdisp']) for _,_,r in rn)),
     sum(1 for X in P for r in P[X]['recs'] if r['ptd']),
     dict(collections.Counter(dd(r['pdisp']) for X in P for r in P[X]['recs'] if r['ptd']))))
P_('C3 distinct pdisp across the whole image: %s ;; vdisp distinct: %s ;; so pdisp=-1 cannot separate virtual/non-virtual'
  % (sorted({dd(r['pdisp']) for X in P for r in P[X]['recs'] if r['ptd']}),
     sorted({dd(rd32(r['rec']+0x10)) for X in P for r in P[X]['recs'] if r['rec']})[:8]))
# ---------- C6 neighbour control, with denominators ----------
def vt_of(X,m):
    for p in P[X]['cols']:
        if dd(COLS[p]['mdisp'])==m:
            vs=VTS.get(p,[]); return vs[0] if len(vs)==1 else None
def primvt(T): return vt_of(T,0) if T in P else None
cls_pos=[k for k in obs if k[1]!=0 and TGT[k] in CLASS]
P_('C6 class-target positions=%d' % len(cls_pos))
hit=0; avail=0; miss_examples=[]
for X,m in cls_pos:
    recs=P[X]['recs']; ci=[i for i,r in enumerate(recs) if dd(r['mdisp'])==m and r['ptd']==TGT[(X,m)]][0]
    for j in (ci+1,ci-1):
        if not (0<=j<len(recs)): continue
        T2=recs[j]['ptd']
        if T2 not in CLASS: continue
        avail+=1; v=vt_of(X,m); v0=primvt(T2)
        if v and v0 and slots(v)==slots(v0): hit+=1
        elif len(miss_examples)<3: miss_examples.append((nm(X)[:18],m,dd(recs[j]['mdisp']),nm(T2)[:18]))
P_('C6 controlA (either neighbour index, class pTD only): matched=%d of avail=%d -> %.3f ; of all 159 -> %.3f'
  % (hit,avail,hit/max(avail,1),hit/len(cls_pos)))
# what are those neighbours? print the BCD of 6 sample hosts
for X,m in cls_pos[:6]:
    P_('   host %-24s recs=%s' % (nm(X)[:24],
      [(dd(r['mdisp']),nm(r['ptd'])[:16],r['ncont']) for r in P[X]['recs']]))
# how many of the 159 have competing records at the SAME offset (tie) -> real discrimination test
tie=[k for k in cls_pos if sum(1 for r in pos[k] if dd(r['mdisp'])==k[1])>1]
dis=0; tot_los=0
for k in tie:
    c=[r for r in pos[k] if dd(r['mdisp'])==k[1] and r['ptd']!=TGT[k]]
    for r in c:
        tot_los+=1
        T2=r['ptd']
        if T2 in CLASS and primvt(T2) and primvt(TGT[k]) and slots(primvt(T2))==slots(primvt(TGT[k])): dis+=1
P_('C6 same-offset competing records: positions=%d losers=%d of which slot-count also matches=%d'
  % (len(tie),tot_los,dis))
# distribution of the 159 target slot counts vs global
pdist=collections.Counter(slots(primvt(T)) for T in P if primvt(T))
s159=collections.Counter(slots(vt_of(X,m)) for X,m in cls_pos)
P_('C6 slot-count of the 159 positions: %s ;; global class primary-vt histogram share for same values: %s'
  % (dict(sorted(s159.items())),
     {'%d'%k:('%.3f'%(v/sum(pdist.values()))) for k,v in sorted(pdist.items())}))
nov=sum(1 for X,m in cls_pos if slots(vt_of(X,m)) in (1,2,3))
P_('C6 positions whose slot count is a "cheap" value (<=3 slots): %d/%d ; random-match max was 18' % (nov,len(cls_pos)))
# ---------- C2 kind independence ----------
S=json.load(open('/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json'))['classes']
SYM={int(v['type_descriptor_va'],16):v for v in S.values()}
nodef=sorted({r['ptd'] for X in P for r in P[X]['recs'] if r['ptd'] and r['ptd'] not in CLASS})
h2={}
for p,c in COLS.items():
    m=dd(c['mdisp'])
    if m!=0:
        cand=pick(bcds(c),m)
        if len(cand)==1: h2[(c['td'],m)]=cand[0]['td']
OWN={t for t in h2.values() if t not in CLASS}
kind=lambda t: 'V' if (nm(t) or '').startswith('.?AV') else 'U' if (nm(t) or '').startswith('.?AU') else '?'
P_('C2 34 no-unit x (label, kind, has_vtable_va, has_col_va):')
for t in sorted(nodef,key=lambda z:(('NEG' if z in NEG else 'OWN' if z in OWN else 'IN'),kind(z),nm(z))):
    v=SYM.get(t)
    P_('   %-5s %s %-30s vt=%s col=%s nvf=%s' % ('NEG' if t in NEG else 'OWN' if t in OWN else 'IN'
      ,kind(t),nm(t)[:30], bool(v and v.get('vtable_va')), bool(v and v.get('col_va')), (v or {}).get('vfunc_count')))
# is kind == has_vtable over the whole symbols.json?
P_('C2 whole-image: kind=V & no vt: %d ; kind=U & vt: %d'
  % (sum(1 for t,v in SYM.items() if v['kind']=='V' and not v.get('vtable_va')),
     sum(1 for t,v in SYM.items() if v['kind']=='U' and v.get('vtable_va'))))
# for the 5 NEG: symbols.json col_va points where? does rd32(col_va+0xc) equal its TD?
bad=[]
for t in sorted(NEG):
    v=SYM.get(t); 
    if not v or not v.get('col_va'): P_('C2 NEG %s has no col_va in symbols.json' % nm(t)[:24]); continue
    cp=int(v['col_va'],16); pt=rd32(cp+0xc)
    bad.append((nm(t)[:24],v['col_va'],'pTD=%s'%(hex(pt) if pt else pt),'name@pTD=%s'%(nm(pt)[:20] if pt else None),'m=%s'%dd(rd32(cp+4))))
for b in bad: P_('C2 NEG symbols.json col_va probe: %s' % (b,))
# ---------- C10b crosstab ----------
recs=[(X,dd(r['mdisp']),r) for X in P for r in P[X]['recs'] if r['ptd']]
P_('C10b record 2x2 (attr&2, isIUnknown): %s'
  % dict(collections.Counter((bool((r['attr'] or 0)&2), r['ptd']==IUNK) for _,_,r in recs)))
P_('C10b IUnknown records by offset==0 / >0: %s ; attr&2 among them: %s'
  % (dict(collections.Counter(m==0 for _,m,r in recs if r['ptd']==IUNK)),
     dict(collections.Counter((m==0,bool((r['attr'] or 0)&2)) for _,m,r in recs if r['ptd']==IUNK))))
a2p={k for k,v in pos.items() if any((r['attr'] or 0)&2 for r in v)}
iup={k for k,v in pos.items() if any(r['ptd']==IUNK for r in v)}
P_('C10b positions attr&2=%d IUnknown=%d ;; attr&2 subset of IUnknown=%s ;; extra attr&2-only=%d'
  % (len(a2p),len(iup),a2p<=iup,len(a2p-iup)))
P_('C10b attr&2 positions at m>0: %d ; IUnknown positions at m>0: %d' % (sum(1 for k in a2p if k[1]!=0),sum(1 for k in iup if k[1]!=0)))
