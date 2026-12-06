"""R247-A1 independent audit. Own metrics; reuses only the prelude (COLS/P/VTS/CLASS/bcds/pick/rd32/nm/dd) + lib for sections.
No disasm, no detail=True, streaming dword scan."""
import sys, math, json, random, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib

V=[]
def say(*a):
    s=' '.join(str(x) for x in a); print(s); V.append(s)

def slots(v):
    n=0
    while n<4096:
        t=rd32(v+4*n)
        if t is None or lib.sec_of(t)!='.text': break
        n+=1
    return n

# ---------- my own position universe ----------
colof=collections.defaultdict(set)
for p,c in COLS.items(): colof[c['td']].add(dd(c['mdisp']))
pos=collections.defaultdict(list)
for X in P:
    for r in P[X]['recs']:
        if r['ptd']: pos[(X,dd(r['mdisp']))].append(r)
say('A0 |COLS|=%d |P|=%d |CLASS|=%d positions=%d vtable addrs=%d'
    % (len(COLS),len(P),len(CLASS),len(pos),sum(len(v) for v in VTS.values())))

# ===== C1 =====
obs={k for k in pos if k[1] in colof[k[0]]}
gap=set(pos)-obs
say('C1 positions=%d withCOL=%d gap=%d' % (len(pos),len(obs),len(gap)))
orph=[(nm(c['td']),dd(c['mdisp'])) for c in COLS.values() if dd(c['mdisp']) not in
      {dd(r['mdisp']) for r in P[c['td']]['recs']}]
say('C1 col-but-no-record-at-that-offset = %d %s' % (len(orph),orph[:4]))
gapoffs=collections.Counter(m for X,m in gap)
say('C1 gap offsets: %s' % dict(sorted(gapoffs.items())))

# ===== C2 =====
nodef=sorted({r['ptd'] for X in P for r in P[X]['recs'] if r['ptd'] and r['ptd'] not in CLASS})
NEG={0x84a860,0x84a838,0x817ab8,0x817ad8,0x845e30}
# OWN = no-unit target that owns >=1 nonzero COL position
h_pick={}
for p,c in COLS.items():
    m=dd(c['mdisp'])
    if m==0: continue
    cand=pick(bcds(c),m)
    if len(cand)==1: h_pick[(c['td'],m)]=cand[0]['td']
OWN={t for t in h_pick.values() if t not in CLASS}
kind=lambda t: ('V' if (nm(t) or '').startswith('.?AV') else 'U' if (nm(t) or '').startswith('.?AU') else '?')
say('C2 no-unit types=%d  NEG=%d OWN=%d INERT=%d' % (len(nodef),len(NEG),len(OWN),len(nodef)-len(NEG)-len(OWN)))
tab=collections.Counter((( 'NEG' if t in NEG else 'OWN' if t in OWN else 'INERT'),kind(t)) for t in nodef)
say('C2 3way x kind: %s' % dict(sorted(tab.items())))
kv=collections.Counter(kind(t) for t in nodef)
say('C2 kind totals: %s' % dict(kv))
nV,nU=kv['V'],kv['U']
pN=math.comb(nV,5)/math.comb(34,5); pU=math.comb(nU,8)/math.comb(34,8)
say('C2 hyper P(5 NEG all in %d V)=%.4e  P(8 OWN all in %d U)=%.4e  Bonferroni x6 -> %.2e / %.3f'
    % (nV,pN,nU,pU,6*pN,min(1,6*pU)))
# Fisher two-sided 5/10 V-emit vs 8/24 U-emit
def fisher(a,b,c,d):
    n=a+b+c+d; r1=a+b; r2=c+d; c1=a+c
    def h(x): return math.comb(r1,x)*math.comb(r2,c1-x)/math.comb(n,c1)
    p0=h(a); return sum(h(x) for x in range(0,min(r1,c1)+1) if h(x)<=p0*(1+1e-9))
say('C2 Fisher two-sided (V 5/10 emit vs U 8/24 emit) p=%.3f ; V-rate %.2f U-rate %.2f base %.2f'
    % (fisher(5,5,8,16),5/10,8/24,13/34))
# is kind an independent signal at all? use symbols.json over all 988
S=json.load(open('/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json'))['classes']
SYM={int(v['type_descriptor_va'],16):v for v in S.values()}
kk=collections.Counter()
for td,v in SYM.items():
    kk[(v['kind'], bool(v.get('vtable_va')), bool(v.get('col_va')))]+=1
say('C2 symbols.json kind x (has vtable_va, has col_va): %s' % dict(sorted(kk.items())))
allU=[t for t in SYM if SYM[t]['kind']=='U']; 
say('C2 symbols.json: U total=%d with vtable=%d ;; V total=%d with vtable=%d'
    % (len(allU),sum(1 for t in allU if SYM[t].get('vtable_va')),
       len(SYM)-len(allU),sum(1 for t in SYM if SYM[t]['kind']=='V' and SYM[t].get('vtable_va'))))
mism=[t for t in nodef if t in SYM and SYM[t]['kind']!=kind(t)]
say('C2 kind(mangled-tag) vs symbols.json kind mismatches on the 34: %d %s' % (len(mism),[(nm(t)[:20],kind(t),SYM[t]['kind']) for t in mism]))

# ===== C3 =====
rec_nonzero=[(X,dd(r['mdisp']),r) for X in P for r in P[X]['recs'] if r['ptd'] and dd(r['mdisp'])!=0 and r['ptd'] not in CLASS]
p3={(X,m) for X,m,r in rec_nonzero}
say('C3 records=%d positions=%d withCOL=%d gap=%d' % (len(rec_nonzero),len(p3),
    len(p3&obs),len(p3-obs)))
pd=collections.Counter(dd(r['pdisp']) for _,_,r in rec_nonzero)
say('C3 pdisp over those 228: %s' % dict(pd))
pdall=collections.Counter(dd(r['pdisp']) for X in P for r in P[X]['recs'] if r['ptd'])
say('C3 pdisp over ALL %d BCA records: %s' % (sum(pdall.values()),dict(pdall)))
pdc=collections.Counter(dd(r['pdisp']) for X in P for r in P[X]['recs'] if r['ptd'] in CLASS)
say('C3 pdisp over class-targeted records: %s' % dict(pdc))

# ===== C4 =====
nz=[(c['td'],dd(c['mdisp']),p,c) for p,c in COLS.items() if dd(c['mdisp'])!=0]
say('C4 nonzero COLs=%d ;; pTD==host on all: %d' % (len(nz),sum(1 for X,m,p,c in nz if rd32(p+0xc)==X)))
chds=collections.defaultdict(set); 
for p,c in COLS.items(): chds[c['td']].add(rd32(p+0x10))
say('C4 classes whose COLs disagree on pCHD: %d' % sum(1 for t,s in chds.items() if len(s)>1))
same=[1 for X,m,p,c in nz if rd32(p+0x10)==P[X]['chd']]
say('C4 nonzero COL pCHD == host CHD: %d/%d ;; col pTD==host is TRUE BY CONSTRUCTION of col_at(rd32(p+0xc))' % (len(same),len(nz)))
# independent-ish test: nonzero COL address vs the base target's own 0-offset COL address
sameaddr=0; colsX0={}
for X in P:
    for p in P[X]['cols']:
        if dd(COLS[p]['mdisp'])==0: colsX0[X]=p
for X,m,p,c in nz:
    T=h_pick.get((X,m))
    if T in colsX0: sameaddr += (p==colsX0[T])
say('C4 nonzero COL address == base target 0-offset COL address: %d (distinct objects => own locator)' % sameaddr)

# ===== C5 =====
tgt=collections.Counter()
for X,m,p,c in nz:
    T=h_pick.get((X,m)); tgt['class' if T in CLASS else ('nounit' if T else 'none')]+=1
say('C5 nonzero COL target split: %s ;; unpickable=%d' % (dict(tgt),
    sum(1 for X,m,p,c in nz if (X,m) not in h_pick)))
cls_pos=[(X,m) for X,m,p,c in nz if h_pick.get((X,m)) in CLASS]
say('C5 comparable class-target positions=%d ;; their COLs each have exactly 1 vtable: %d'
    % (len(cls_pos),sum(1 for X,m,p,c in nz if h_pick.get((X,m)) in CLASS and len(VTS.get(p,[]))==1)))

# ===== C6 =====
def vt_of(X,m):
    for p in P[X]['cols']:
        if dd(COLS[p]['mdisp'])==m:
            vs=VTS.get(p,[]); return vs[0] if len(vs)==1 else None
    return None
def primvt(T):
    v=vt_of(T,0); return v
pairs=[(X,m,h_pick[(X,m)]) for X,m in cls_pos]
ok=sum(1 for X,m,T in pairs if vt_of(X,m) and primvt(T) and slots(vt_of(X,m))==slots(primvt(T)))
say('C6 slot-count identity  len(V(X,m))==len(V(T,0)): %d/%d' % (ok,len(pairs)))
# distribution of primary slot counts -> null collision probability
pc=collections.Counter(slots(primvt(T)) for T in P if primvt(T))
tot=sum(pc.values()); null_p=sum((v/tot)**2 for v in pc.values())
say('C6 primary-vtable slot-count histogram (top): %s ;; N(classes with primary vt)=%d ;; null P(two classes equal)=%.4f'
    % (dict(sorted(pc.items())[:8]),tot,null_p))
say('C6 implied evidence under that null: 159/159 -> log10 ~ %.0f bits' % (159*math.log10(1/max(null_p,1e-9))))
# control A: adjacent BCD record in the SAME host as target
def ctl_adj(step):
    hit=0; tot_=0
    for X,m,T in pairs:
        recs=P[X]['recs']
        # the picked record index
        ci=[i for i,r in enumerate(recs) if dd(r['mdisp'])==m and r['ptd']==T]
        if not ci: continue
        j=ci[0]+step
        if not (0<=j<len(recs)): continue
        T2=recs[j]['ptd']
        if T2 not in CLASS: continue
        vt=vt_of(X,m); v0=primvt(T2)
        if not vt or not v0: continue
        tot_+=1; hit += (slots(vt)==slots(v0))
    return hit,tot_
for st in (+1,-1):
    a,b=ctl_adj(st); say('C6 controlA(step %+d, adjacent index, class target only): %d/%d = %.3f' % (st,a,b,a/max(b,1)))
# control A': adjacent DISTINCT-OFFSET record
hit=0;tot_=0
for X,m,T in pairs:
    recs=P[X]['recs']; T2=None
    for r in recs:
        if dd(r['mdisp'])!=m and r['ptd'] in CLASS: T2=r['ptd']; break
    if T2 is None: continue
    vt=vt_of(X,m); v0=primvt(T2)
    if not vt or not v0: continue
    tot_+=1; hit+=(slots(vt)==slots(v0))
say('C6 controlA2 (first class record at a different offset in host): %d/%d = %.3f' % (hit,tot_,hit/max(tot_,1)))
# control B: random class target per position
cl=sorted(T for T in P if primvt(T))
rnd=random.Random(20261117); best=0; allok=0; TR=20000
lens=[slots(primvt(T)) for T in cl]
poslens=[slots(vt_of(X,m)) for X,m,T in pairs]
lensset=collections.Counter(lens)
for _ in range(TR):
    c=0
    for pl in poslens:
        r=lens[rnd.randrange(len(lens))]
        if r==pl: c+=1
    if c==len(poslens): allok+=1
    best=max(best,c)
say('C6 controlB %d random draws: max matches %d/%d ; all-159 hits %d' % (TR,best,len(poslens),allok))

# ===== C7 =====
add=sum(1 for X,m,T in pairs if vt_of(X,m)==primvt(T))
say('C7 subobject vtable addr == base primary vtable addr: %d/%d' % (add,len(pairs)))
allv=[v for p in COLS for v in VTS.get(p,[])]
say('C7 vtable addrs total=%d distinct=%d ;; COLs with >1 vtable=%d ;; COLs with 0 vtable=%d'
    % (len(allv),len(set(allv)),sum(1 for p in COLS if len(VTS.get(p,[]))>1),
       sum(1 for p in COLS if not VTS.get(p,[]))))
dup=[k for k,v in collections.Counter(allv).items() if v>1]
say('C7 duplicated vtable addrs: %d %s' % (len(dup),[hex(x) for x in dup[:5]]))

# ===== C8 =====
IUNK=0x816b70
def pred(f_t, f_i):
    s=set()
    for k,v in pos.items():
        T=h_pick.get(k)
        if (T in CLASS) or any(r['ptd']==IUNK for r in v): s.add(k)
    return s
full={k for k,v in pos.items() if h_pick.get(k) in CLASS or any(r['ptd']==IUNK for r in v)}
say('C8 full rule: |pred|=%d |obs|=%d symdiff=%d miss=%d fp=%d' % (len(full),len(obs),len(full^obs),len(obs-full),len(full-obs)))
noI={k for k in pos if h_pick.get(k) in CLASS}
say('C8 drop IUnknown: |pred|=%d diff=%d miss=%d fp=%d' % (len(noI),len(noI^obs),len(obs-noI),len(noI-obs)))
keys=list(pos); ts=[h_pick.get(k) for k in keys]
ds=[]
for seed in range(20):
    r=random.Random(seed); sh=ts[:]; r.shuffle(sh)
    p={k for k,t in zip(keys,sh) if (t in CLASS) or any(rr['ptd']==IUNK for rr in pos[k])}
    ds.append(len(p^obs))
say('C8 shuffle control over 20 seeds: min=%d median=%d max=%d' % (min(ds),sorted(ds)[10],max(ds)))
nk={k for k,v in pos.items() if any(r['ptd']==IUNK for r in v)}
say('C8 positions with IUnknown record=%d ;; of them withCOL=%d ;; nonzero-offset IUnknown positions=%d'
    % (len(nk),len(nk&obs),sum(1 for X,m in nk if m!=0)))

# ===== C9 =====
say('C9 NEG TDs appearing as COL pTypeDescriptor: %d' % sum(1 for c in COLS.values() if c['td'] in NEG))
nrec=[(X,dd(r['mdisp']),r['ptd']) for X in P for r in P[X]['recs'] if r['ptd'] in NEG]
npos={(X,m) for X,m,t in nrec}
say('C9 NEG records=%d positions=%d ;; positions whose EVERY record is NEG=%d ;; all NEG positions are gaps=%s'
    % (len(nrec),len(npos),sum(1 for k in npos if all(r['ptd'] in NEG for r in pos[k])),npos<=gap))
say('C9 NEG per-type counts: %s' % dict(collections.Counter(nm(t)[:24] for X,m,t in nrec)))
# my own dword scan
def va_of_off(f):
    for n_,sva,vs,raw,rs,b0 in lib.SECS:
        if raw<=f<raw+rs: return b0+(f-raw),n_
    return None,None
D=lib.DATA
for t in sorted(NEG)+[0x816b70]:
    pat=t.to_bytes(4,'little'); hits=[]; i=0
    while True:
        i=D.find(pat,i)
        if i<0: break
        hits.append(i); i+=1
    loc=[va_of_off(h) for h in hits]
    say('C9 %-26s dword count=%d at %s' % (nm(t)[:26],len(hits),[(hex(v) if v else None,s) for v,s in loc]))

# ===== C10 =====
off_cls=collections.Counter(dd(r['mdisp']) for X in P for r in P[X]['recs'] if r['ptd'] in CLASS)
say('C10a offsets used by CLASS-targeted records: %s' % dict(sorted(off_cls.items())))
alloffs=collections.Counter(m for X,m in pos)
say('C10a distinct offsets over all positions=%d ; offsets>0: %s' % (len(alloffs),
    dict(sorted((k,v) for k,v in alloffs.items() if k!=0))))
say('C10a gap offsets %s vs class-record offsets %s -> disjoint=%s'
    % (sorted(gapoffs), sorted(off_cls), not (set(gapoffs)&set(off_cls))))
a2={k for k,v in pos.items() if any((r['attr'] or 0)&2 for r in v)}
say('C10b positions with any attr&2 record=%d ;; with IUnknown record=%d ;; equal=%s ;; symdiff=%d'
    % (len(a2),len(nk),a2==nk,len(a2^nk)))
r_a2=sum(1 for X in P for r in P[X]['recs'] if r['ptd'] and (r['attr'] or 0)&2)
r_iu=sum(1 for X in P for r in P[X]['recs'] if r['ptd']==IUNK)
say('C10b record level: attr&2=%d IUnknown=%d ;; 2x2 %s'
    % (r_a2,r_iu,dict(collections.Counter((bool((r['attr'] or 0)&2), r['ptd']==IUNK) for X in P for r in P[X]['recs'] if r['ptd']))))
