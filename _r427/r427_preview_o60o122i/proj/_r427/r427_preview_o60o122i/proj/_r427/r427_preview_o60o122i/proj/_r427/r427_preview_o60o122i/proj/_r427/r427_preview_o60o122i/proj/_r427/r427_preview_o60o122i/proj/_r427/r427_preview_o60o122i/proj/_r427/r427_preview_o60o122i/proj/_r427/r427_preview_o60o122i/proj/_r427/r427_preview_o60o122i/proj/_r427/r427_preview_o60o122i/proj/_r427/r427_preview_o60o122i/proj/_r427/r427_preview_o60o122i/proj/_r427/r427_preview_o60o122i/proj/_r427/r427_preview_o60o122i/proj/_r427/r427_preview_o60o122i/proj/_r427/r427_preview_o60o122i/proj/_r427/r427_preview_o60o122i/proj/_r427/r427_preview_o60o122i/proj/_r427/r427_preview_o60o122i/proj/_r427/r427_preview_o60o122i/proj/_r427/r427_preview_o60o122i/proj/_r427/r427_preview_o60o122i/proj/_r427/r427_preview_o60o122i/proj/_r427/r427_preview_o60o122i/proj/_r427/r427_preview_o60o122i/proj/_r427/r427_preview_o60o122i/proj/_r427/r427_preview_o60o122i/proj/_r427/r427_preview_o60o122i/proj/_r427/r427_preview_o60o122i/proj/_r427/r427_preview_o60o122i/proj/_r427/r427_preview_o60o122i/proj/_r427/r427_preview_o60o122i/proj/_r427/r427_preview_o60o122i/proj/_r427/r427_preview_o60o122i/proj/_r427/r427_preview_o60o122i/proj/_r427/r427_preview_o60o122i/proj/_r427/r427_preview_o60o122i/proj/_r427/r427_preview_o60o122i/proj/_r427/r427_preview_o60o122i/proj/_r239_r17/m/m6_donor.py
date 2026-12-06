"""R239 m6: which BCA entry donates the vtable (the real base), and the tie rule.
For each TD take entries with a different TD and a known primary vtable; score each by
identical-slot fraction over the common prefix. Report argmax multiplicity and the
rule that singles out the donor (largest runlen among mdisp==0? largest ncont?).
Controls:
  X1 reverse the argmax (pick argmin) -> match rate must collapse
  X2 shuffle BCA entry order -> the 'first entry wins' rule must stop matching
"""
import sys, collections, random
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r237_r17')
import lib
src = open('/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py').read().split("print('COL %d")[0]
g={'__name__':'x'}; exec(src,g)
COLS=g['COLS']; CL=g['CL']; rd32=g['rd32']
names={c['td']:c['name'] for c in COLS.values()}
COLofTD=collections.defaultdict(list)
for p,c in COLS.items(): COLofTD[c['td']].append(p)
P={}
for td,pv in COLofTD.items():
    v0=[p for p in pv if rd32(p+4)==0][0]
    chd=rd32(v0+0x10); num=rd32(chd+8); bca=rd32(chd+0xc)
    vts=[x for x in CL.get(td,[]) if x[0]==0]
    if not vts: continue
    ent=[]
    for i in range(num):
        b=rd32(bca+4*i)
        if not b: continue
        ent.append(dict(i=i, addr=b, td=rd32(b), ncont=rd32(b+4), mdisp=rd32(b+8), pdisp=rd32(b+0xc)))
    P[td]=dict(vt=vts[0][3], runlen=vts[0][2], bca=bca, num=num, cols=pv, ent=ent)
def slots(vt,n): return tuple(rd32(vt+4*k) for k in range(n))
def ident(a,b):
    if a not in P or b not in P: return None
    A=P[a];B=P[b];n=min(A['runlen'],B['runlen'])
    if n<=0: return None
    return sum(1 for x,y in zip(slots(A['vt'],n),slots(B['vt'],n)) if x==y)/n
noname=sum(1 for td,d in P.items() if len([e for e in d['ent'] if e['td']!=td])==0)
print('TDs %d ; TDs with no other-TD entry %d' % (len(P), noname))
rows=[]
for td,d in P.items():
    cands=[e for e in d['ent'] if e['td']!=td and e['td'] in P]
    if not cands: continue
    sc=[(ident(td,e['td']), e) for e in cands]
    sc=[(v,e) for v,e in sc if v is not None]
    if not sc: continue
    mx=max(v for v,_ in sc); top=[e for v,e in sc if v==mx]
    rows.append(dict(td=td, mx=mx, top=top, allsc=sc, n=len(cands)))
print('scorable TDs %d' % len(rows))
print('argmax multiplicity histogram:', dict(sorted(collections.Counter(len(r['top']) for r in rows).items())))
print('argmax value histogram:', dict(sorted(collections.Counter(round(r['mx'],2) for r in rows).items())))
one=[r for r in rows if len(r['top'])==1]
print('unique argmax %d ; of those mx==1.0: %d' % (len(one), sum(1 for r in one if r['mx']==1.0)))
# for ties: does a rule single out one?
def rule(r):
    t=r['top']
    # prefer mdisp==0
    m0=[e for e in t if e['mdisp']==0]
    pick=m0 or t
    pick=sorted(pick, key=lambda e: (-e['ncont'], e['i']))
    return pick[0]
ties=[r for r in rows if len(r['top'])>1]
print('tie TDs %d ; sample:' % len(ties))
for r in ties[:8]:
    print('   %-34s mx=%.2f top=%s' % (names[r['td']][:34], r['mx'],
          [(names.get(e['td'],'?')[:20], e['mdisp'], e['ncont'], round([v for v,e2 in r['allsc'] if e2 is e][0],2)) for e in r['top']]))
# X1 argmin
x1=0
for r in rows:
    mn=min(v for v,_ in r['allsc'])
    if mn==r['mx'] and r['mx']==1.0: x1+=1
print('X1 argmin also 1.0 (separability check): %d/%d' % (x1, len(rows)))
# distribution of the NON-max scores
oth=[]
for r in rows:
    if len(r['allsc'])<2: continue
    oth.append(sorted((v for v,_ in r['allsc']), reverse=True)[1])
if oth:
    print('runner-up score: mean %.3f  max %.3f  histogram %s' % (sum(oth)/len(oth), max(oth),
          dict(sorted(collections.Counter(round(v,1) for v in oth).items()))))
print('SUMMARY done')
