"""R239 m17: m16's T3 was dead because the local alias R (results list) shadowed the
rd32 helper inside the generator expression. Fixed here.
Question: is the vtable donor the unique BCA entry with mdisp==0 (other than self)?
Checks
  D1 for all 954, the number of non-self BCA entries with mdisp==0 is reported
  D2 for those with exactly 1, that entry's TD vtable shares a prefix with Y (report fraction)
  D3 for those with >1, list them (these are the true multiple-inheritance / ambiguous ones)
  D4 for those with 0, list them
Controls X1 argmax-by-identity agrees with mdisp==0 in the D2 population
"""
import sys, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r237_r17')
import lib
src=open('/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py').read().split("print('COL %d")[0]
g={'__name__':'x'}; exec(src,g)
_RD=g['rd32']; COLS=g['COLS']; CL=g['CL']
names={c['td']:c['name'] for c in COLS.values()}
COLofTD=collections.defaultdict(list)
for p,c in COLS.items(): COLofTD[c['td']].append(p)
def D(va):
    return _RD(va)
P={}
for td,pv in COLofTD.items():
    v0=[p for p in pv if D(p+4)==0][0]
    chd=D(v0+0x10); num=D(chd+8); bca=D(chd+0xc)
    vts=[x for x in CL.get(td,[]) if x[0]==0]
    if not vts: continue
    ent=[]
    for i in range(num):
        b=D(bca+4*i)
        if not b: continue
        ent.append((D(b), D(b+8)))
    P[td]=dict(vt=vts[0][3],runlen=vts[0][2],ent=ent,bca=bca,num=num)
def slots(vt,n): return tuple(D(vt+4*k) for k in range(n))
def identf(a,b):
    if a not in P or b not in P: return None
    n=min(P[a]['runlen'],P[b]['runlen'])
    if n<=0: return None
    return sum(1 for x,y in zip(slots(P[a]['vt'],n),slots(P[b]['vt'],n)) if x==y)/n
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'),t,e)
cnt=collections.Counter(); one=[]; multi=[]; zero=[]
for td,d in P.items():
    m0=[e for e in d['ent'] if e[0]!=td and e[1]==0]
    cnt[len(m0)]+=1
    if len(m0)==1: one.append((td,m0[0]))
    elif len(m0)>1: multi.append((td,m0))
    else: zero.append(td)
print('D1 non-self mdisp==0 entry count histogram:', dict(sorted(cnt.items())))
print('D3 >1 such entries (%d):' % len(multi))
for td,m0 in multi[:12]:
    print('   %-40s %s' % (names[td][:40], [(names.get(t,'?')[:22],hex(t)) for t,_ in m0]))
print('D4 zero such entries (%d):' % len(zero))
for td in zero[:12]: print('   %-40s runlen=%d ents=%d' % (names[td][:40], P[td]['runlen'], len(P[td]['ent'])))
fr=[]
for td,(btd,md) in one:
    v=identf(td,btd)
    if v is not None: fr.append(v)
print('\nD2 single mdisp0 base: %d ; identity fraction mean %.4f  (1.0 pairs: %d)'
      % (len(one), sum(fr)/len(fr), sum(1 for v in fr if v==1.0)))
print('   identity fraction histogram:', dict(sorted(collections.Counter(round(v,1) for v in fr).items())))
ck('D1 one-or-more mdisp0 base for most', cnt[0]+cnt[1] >= 800, 'zero=%d one=%d multi=%d'%(cnt[0],cnt[1],sum(v for k,v in cnt.items() if k>1)))
ck('D2 identity fraction is well defined', len(fr)>400, '%d'%len(fr))
# X1 argmax agreement
agree=0; tot=0
for td,(btd,md) in one:
    cs=[(identf(td,e[0]),e[0]) for e in P[td]['ent'] if e[0]!=td and e[0] in P]
    cs=[(v,e) for v,e in cs if v is not None]
    if not cs: continue
    tot+=1
    mx=max(v for v,_ in cs)
    top=[e for v,e in cs if v==mx]
    if btd in top: agree+=1
print('X1 mdisp0 base is (one of) the identity argmax: %d/%d' % (agree, tot))
ck('X1 donor rule consistent', agree==tot, '%d/%d'%(agree,tot))
print('SUMMARY %d checks %d FAIL' % (len(R), sum(1 for t,o,e in R if not o)))
