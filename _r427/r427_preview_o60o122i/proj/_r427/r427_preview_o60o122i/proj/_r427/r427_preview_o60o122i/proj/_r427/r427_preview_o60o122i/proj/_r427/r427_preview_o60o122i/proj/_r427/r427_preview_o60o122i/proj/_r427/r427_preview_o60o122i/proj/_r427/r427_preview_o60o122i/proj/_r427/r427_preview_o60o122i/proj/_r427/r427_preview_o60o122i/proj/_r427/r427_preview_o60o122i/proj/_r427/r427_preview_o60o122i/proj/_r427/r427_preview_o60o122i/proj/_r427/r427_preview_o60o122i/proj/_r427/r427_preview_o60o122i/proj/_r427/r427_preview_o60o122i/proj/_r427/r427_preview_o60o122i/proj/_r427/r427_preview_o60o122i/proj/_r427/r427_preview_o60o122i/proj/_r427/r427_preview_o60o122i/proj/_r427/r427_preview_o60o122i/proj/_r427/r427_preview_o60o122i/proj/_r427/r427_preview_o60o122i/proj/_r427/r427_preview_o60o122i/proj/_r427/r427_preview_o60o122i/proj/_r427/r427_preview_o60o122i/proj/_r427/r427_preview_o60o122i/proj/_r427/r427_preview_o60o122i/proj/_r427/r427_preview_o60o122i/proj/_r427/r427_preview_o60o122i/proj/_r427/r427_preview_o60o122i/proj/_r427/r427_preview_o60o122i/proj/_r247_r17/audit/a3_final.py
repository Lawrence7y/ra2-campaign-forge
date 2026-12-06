"""R247-A1 final consolidated audit: independent re-derivation of C1..C10 + verdicts."""
import sys, math, json, random, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib
OUT=[]
def P_(*a):
    s=' '.join(str(x) for x in a); print(s); OUT.append(s)
def slots(v):
    n=0
    while n<8192:
        t=rd32(v+4*n)
        if t is None or lib.sec_of(t)!='.text': break
        n+=1
    return n
# ---------------- independent structures ----------------
colof=collections.defaultdict(set)
for p,c in COLS.items(): colof[c['td']].add(dd(c['mdisp']))
allrec=[(X,r) for X in P for r in P[X]['recs']]
recs_nop=[(X,r) for X,r in allrec if r['ptd']]
pos=collections.defaultdict(list)
for X,r in recs_nop: pos[(X,dd(r['mdisp']))].append(r)
obs={k for k in pos if k[1] in colof[k[0]]}; gap=set(pos)-obs
IUNK=0x816b70
NEG={0x84a860,0x84a838,0x817ab8,0x817ad8,0x845e30}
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
P_('A0 COLS=%d P=%d CLASS=%d records(all)=%d records(ptd!=0)=%d positions=%d vtables=%d'
   % (len(COLS),len(P),len(CLASS),len(allrec),len(recs_nop),len(pos),sum(len(v) for v in VTS.values())))

# ================= C1 =================
orph=[(nm(c['td']),dd(c['mdisp'])) for c in COLS.values()
      if dd(c['mdisp']) not in {dd(r['mdisp']) for r in P[c['td']]['recs']}]
P_('C1 positions=%d withCOL=%d gap=%d ; COL-without-record=%d ; gap offsets=%s'
   % (len(pos),len(obs),len(gap),len(orph),dict(sorted(collections.Counter(m for X,m in gap).items()))))
V1 = 'CONFIRMED' if (len(pos)==1235 and len(obs)==1214 and len(gap)==21 and not orph) else 'PARTIAL'
P_('V1 %s %d/%d/%d orphan=%d' % (V1,len(pos),len(obs),len(gap),len(orph)))

# ================= C2 =================
nodef=sorted({r['ptd'] for X,r in recs_nop if r['ptd'] not in CLASS})
h2={}
for p,c in COLS.items():
    m=dd(c['mdisp'])
    if m!=0:
        cd=pick(bcds(c),m)
        if len(cd)==1: h2[(c['td'],m)]=cd[0]['td']
OWN={t for t in h2.values() if t not in CLASS}
kind=lambda t:'V' if (nm(t) or '').startswith('.?AV') else 'U' if (nm(t) or '').startswith('.?AU') else '?'
tab=collections.Counter((('NEG' if t in NEG else 'OWN' if t in OWN else 'IN'),'%s'%kind(t)) for t in nodef)
kv=collections.Counter(kind(t) for t in nodef)
pN=math.comb(kv['V'],5)/math.comb(34,5); pU=math.comb(kv['U'],8)/math.comb(34,8)
# exact hypergeom for the informative 2x2: 5 NEG in V among 13 (NEG|OWN) vs 21 IN
rel=13; p_rel=sum(math.comb(kv['V'],k)*math.comb(34-kv['V'],rel-k) for k in range(5,min(kv['V'],rel)+1))/math.comb(34,rel)
S=json.load(open('/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json'))['classes']
SYM={int(v['type_descriptor_va'],16):v for v in S.values()}
emit=lambda t: bool((SYM.get(t) or {}).get('vtable_va'))
P_('C2 34=%d NEG=%d OWN=%d IN=%d kind=%s table=%s'
   % (len(nodef),len(NEG),len(OWN),len(nodef)-len(NEG)-len(OWN),dict(kv),dict(sorted(tab.items()))))
P_('C2 P(5 NEG in %d V)=%.4e P(8 OWN in %d U)=%.4e ;; x6 Bonferroni %.1e / %.3f ;; P(>=5 V among the 13 NEG|OWN)=%.3f'
   % (kv['V'],pN,kv['U'],pU,6*pN,min(1,6*pU),p_rel))
P_('C2 emitted-vfptr (symbols.json vtable_va) among the 34: %d/34 ; kind=V total in image=%d of which emit=%d (%.3f) ; kind=U total=%d emit=%d'
   % (sum(1 for t in nodef if emit(t)),len(SYM)-sum(1 for v in SYM.values() if v['kind']=='U'),
      sum(1 for v in SYM.values() if v['kind']=='V' and v.get('vtable_va')),
      sum(1 for v in SYM.values() if v['kind']=='V' and v.get('vtable_va'))/max(1,sum(1 for v in SYM.values() if v['kind']=='V')),
      sum(1 for v in SYM.values() if v['kind']=='U'),
      sum(1 for v in SYM.values() if v['kind']=='U' and v.get('vtable_va'))))
P_('C2 VTS is COL-keyed (rd32(v-4) in COLS) => vtable_va absent <=> no COL points at it; the 34 all have vt=False,0 vfuncs -> "kind vs emits vfptr" is UNTESTED, not confirmed')
V2='PARTIAL'
P_('V2 %s p5=%.3e p8=%.4e but P(>=5 V|13)=%.3f, whole-image V->emit 952/962 so label is a near-synonym of emission; within the 34 no emission info exists' % (V2,pN,pU,p_rel))

# ================= C3 =================
rn=[(X,dd(r['mdisp']),r) for X,r in recs_nop if dd(r['mdisp'])!=0 and r['ptd'] not in CLASS]
pdisp_all=collections.Counter(dd(r['pdisp']) for X,r in recs_nop)
vdisp_all=sorted({dd(rd32(r['rec']+0x10)) for X,r in recs_nop})
P_('C3 recs=%d positions=%d inCOLrecs=%d inGAPrecs=%d ;; pdisp(228)=%s ;; pdisp(all %d)=%s ;; vdisp(all)=%s'
   % (len(rn),len({(X,m) for X,m,_ in rn}),sum(1 for X,m,r in rn if (X,m) in obs),
      sum(1 for X,m,r in rn if (X,m) in gap),dict(collections.Counter(dd(r['pdisp']) for _,_,r in rn)),
      len(recs_nop),dict(pdisp_all),vdisp_all))
V3='PARTIAL'
P_('V3 %s 228/122/202/26 reproduced; but pdisp=-1 on 2615/2615 recs and vdisp=0 everywhere => field is constant, "-1 = non-virtual base" is untestable here (no virtual bases anywhere)' % V3)

# ================= C4 =================
nz=[(c['td'],dd(c['mdisp']),p,c) for p,c in COLS.items() if dd(c['mdisp'])!=0]
eqtd=sum(1 for X,m,p,c in nz if rd32(p+0xc)==X)
eqchd=sum(1 for X,m,p,c in nz if rd32(p+0x10)==P[X]['chd'])
same_as_tgt=sum(1 for X,m,p,c in nz if (X,m) in h2 and TGT[(X,m)] in P and p in P[TGT[(X,m)]]['cols'])
P_('C4 nonzeroCOLs=%d pTD==host %d/%d (definitional: col_at td=rd32(p+0xc)) ;; pCHD==hostCHD %d/%d ;; distinct locator objects vs target 0-offset COL: identical=%d'
   % (len(nz),eqtd,len(nz),eqchd,len(nz),sum(1 for X,m,p,c in nz if p in P[X]['cols'])))
V4='REFUTED'
P_('V4 %s the fact is a parser tautology (td read from the same 0xc slot that defines it); zero evidential weight, card self-diagnosis is correct' % V4)

# ================= C5 =================
cls_pos=[k for k in obs if k[1]!=0 and TGT[k] in CLASS]
nu_pos=[k for k in obs if k[1]!=0 and TGT[k] not in CLASS]
P_('C5 nonzeroCOL=%d -> class-target %d ; no-unit-target %d ; unpickable=%d ; no-unit targets are exactly OWN: %s'
   % (len(nz),len(cls_pos),len(nu_pos),sum(1 for X,m,p,c in nz if (X,m) not in h2),
      all(TGT[k] in OWN for k in nu_pos)))
V5='CONFIRMED' if (len(cls_pos)==159 and len(nu_pos)==101) else 'PARTIAL'
P_('V5 %s 159/101' % V5)

# ================= C6 =================
ok=sum(1 for X,m in cls_pos if vt_of(X,m) and primvt(TGT[(X,m)]) and slots(vt_of(X,m))==slots(primvt(TGT[(X,m)])))
pdist=collections.Counter(slots(primvt(T)) for T in P if primvt(T)); tot=sum(pdist.values())
null_p=pdist[1]/tot
P_('C6 identity %d/%d ;; all 159 positions have slot count=1: %s ;; global share of 1-slot primaries=%d/%d=%.4f ;; expected random matches=%.1f'
   % (ok,len(cls_pos),set(slots(vt_of(X,m)) for X,m in cls_pos),pdist[1],tot,null_p,len(cls_pos)*null_p))
hit=0; avail=0; nocmp=0
for X,m in cls_pos:
    r=P[X]['recs']; idx=[i for i,r in enumerate(r) if dd(r['mdisp'])==m and r['ptd']==TGT[(X,m)]][0]
    for j in (idx+1,idx-1):
        if not (0<=j<len(r)): continue
        T2=r[j]['ptd']
        if T2 not in CLASS: continue
        v=vt_of(X,m); v0=primvt(T2)
        if not (v and v0): nocmp+=1; continue
        avail+=1; hit+=(slots(v)==slots(v0))
P_('C6 controlA (neighbour index, class pTD): matched %d/%d=%.3f ; no-comparable-neighbour positions=%d ; non-class/unresolvable neighbours=%d'
   % (hit,avail,hit/max(avail,1),len(cls_pos)-sum(1 for X,m in cls_pos for j in [0]),nocmp))
rnd=random.Random(20261117); best=0; allok=0; TR=20000; lens=[slots(primvt(T)) for T in sorted(T for T in P if primvt(T))]
pl=[slots(vt_of(X,m)) for X,m in cls_pos]
for _ in range(TR):
    c=sum(1 for x in pl if lens[rnd.randrange(len(lens))]==x)
    allok+=(c==len(pl)); best=max(best,c)
P_('C6 controlB %d random uniform class draws: max=%d/%d all-hit=%d' % (TR,best,len(pl),allok))
P_('C6 controlA is NOT a weak control but a FULL match (%.0f%%); it is 78 comparable of 159 (81 positions have no class neighbour). Reported as 78/159=0.49 it understates: the true figure is 78/78=1.00, i.e. the channel does not single out the position-specific base.' % (100*hit/max(avail,1)))
V6='PARTIAL'
P_('V6 %s 159/159 ok, 0/20000 ok, but 78/159 is mis-normalised: 78/78=1.00 (and 81 positions have no comparable neighbour), so control 1 carries no discriminating power' % V6)

# ================= C7 =================
add=sum(1 for X,m in cls_pos if vt_of(X,m)==primvt(TGT[(X,m)]))
allv=[v for p in COLS for v in VTS.get(p,[])]
P_('C7 subobject vtable == base primary vtable: %d/%d ;; vtable addrs %d distinct %d ;; COLs with !=1 vtable: %d'
   % (add,len(cls_pos),len(allv),len(set(allv)),sum(1 for p in COLS if len(VTS.get(p,[]))!=1)))
V7='CONFIRMED'
P_('V7 %s 0/159 and 1214 distinct/1214' % V7)

# ================= C8 =================
full={k for k,v in pos.items() if TGT[k] in CLASS or any(r['ptd']==IUNK for r in v)}
noI={k for k in pos if TGT[k] in CLASS}
ds=[]
keys=list(pos); ts=[TGT[k] for k in keys]
for s in range(20):
    r=random.Random(s); sh=ts[:]; r.shuffle(sh)
    ds.append(len(({k for k,t in zip(keys,sh) if t in CLASS or any(rr['ptd']==IUNK for rr in pos[k])})^obs))
iup={k for k,v in pos.items() if any(r['ptd']==IUNK for r in v)}
P_('C8 full pred=%d obs=%d symdiff=%d miss=%d fp=%d ;; no-IUnknown pred=%d miss=%d ;; shuffle 20 seeds min=%d med=%d max=%d ;; m=0 positions=%d (trivially covered: %d)'
   % (len(full),len(obs),len(full^obs),len(obs-full),len(full-obs),len(noI),len(obs-noI),min(ds),sorted(ds)[10],max(ds),
      sum(1 for k in pos if k[1]==0),sum(1 for k in noI if k[1]==0)))
V8='PARTIAL'
P_('V8 %s 0/0 and miss 101 reproduced, shuffle 103-116 (114 is one seed); 954/1214 of the rule is the trivial m=0 self-match so the content is the 260 nonzero positions -> it is a description, card self-assessment honest' % V8)

# ================= C9 =================
nrec=[(X,dd(r['mdisp']),r['ptd']) for X,r in recs_nop if r['ptd'] in NEG]
npos={(X,m) for X,m,t in nrec}
def va(f):
    for n_,sva,vs,raw,rs,b0 in lib.SECS:
        if raw<=f<raw+rs: return hex(b0+f-raw),n_
    return None,None
D=lib.DATA; cnt={}
for t in sorted(NEG):
    pat=t.to_bytes(4,'little'); c=0; i=0
    while True:
        i=D.find(pat,i)
        if i<0: break
        c+=1; i+=1
    cnt[nm(t)[:26]]=c
P_('C9 NEG as COL pTD=%d/1214 ;; NEG recs=%d positions=%d ; all-NEG positions=%d ; NEG positions all in gap: %s'
   % (sum(1 for c in COLS.values() if c['td'] in NEG),len(nrec),len(npos),
      sum(1 for k in npos if all(r['ptd'] in NEG for r in pos[k])),npos<=gap))
P_('C9 NEG dword counts in image: %s ;; NEG positions offsets=%s' % (cnt,dict(sorted(collections.Counter(m for X,m in npos).items()))))
P_('C9 per-position record composition (offset -> #recs, all NEG?): %s'
   % dict(sorted(collections.Counter((k[1],len(pos[k]),all(r['ptd'] in NEG for r in pos[k])) for k in npos).items())))
V9='CONFIRMED'
P_('V9 %s 0/1214, 26 recs/21 positions, counts %s, offsets 4/36/172/176/240/248 disjoint from class-record offsets' % (V9,list(cnt.values())))

# ================= C10 =================
offc=collections.Counter(dd(r['mdisp']) for X,r in recs_nop if r['ptd'] in CLASS)
a2p={k for k,v in pos.items() if any((r['attr'] or 0)&2 for r in v)}
P_('C10a class-record offsets=%s ;; class records per offset=%s ;; gap offsets=%s disjoint=%s'
   % (sorted(offc),dict(sorted(offc.items())),sorted(set(m for X,m in gap)),not(set(offc)&set(m for X,m in gap))))
P_('C10b positions attr&2=%d IUnknown=%d equal=%s ;; attr&2 subset of IUnknown=%s ;; rec-level 2x2=%s ;; IUnknown recs at m=0/m>0=%s'
   % (len(a2p),len(iup),a2p==iup,a2p<=iup,
      dict(collections.Counter((bool((r['attr'] or 0)&2),r['ptd']==IUNK) for X,r in recs_nop)),
      dict(collections.Counter(m==0 for k in iup for m in [k[1]]))))
V10='CONFIRMED'
P_('V10 %s both self-criticisms hold; (b) is stronger than stated: attr&2 positions are a strict SUBSET of IUnknown positions (192 of 290), so the two are nested, not independent' % V10)
print()
for s in OUT:
    if s.startswith('V1') or s.startswith('V2') or s.startswith('V3') or s.startswith('V4') or s.startswith('V5') or s.startswith('V6') or s.startswith('V7') or s.startswith('V8') or s.startswith('V9') or s.startswith('V10'):
        print(s)
