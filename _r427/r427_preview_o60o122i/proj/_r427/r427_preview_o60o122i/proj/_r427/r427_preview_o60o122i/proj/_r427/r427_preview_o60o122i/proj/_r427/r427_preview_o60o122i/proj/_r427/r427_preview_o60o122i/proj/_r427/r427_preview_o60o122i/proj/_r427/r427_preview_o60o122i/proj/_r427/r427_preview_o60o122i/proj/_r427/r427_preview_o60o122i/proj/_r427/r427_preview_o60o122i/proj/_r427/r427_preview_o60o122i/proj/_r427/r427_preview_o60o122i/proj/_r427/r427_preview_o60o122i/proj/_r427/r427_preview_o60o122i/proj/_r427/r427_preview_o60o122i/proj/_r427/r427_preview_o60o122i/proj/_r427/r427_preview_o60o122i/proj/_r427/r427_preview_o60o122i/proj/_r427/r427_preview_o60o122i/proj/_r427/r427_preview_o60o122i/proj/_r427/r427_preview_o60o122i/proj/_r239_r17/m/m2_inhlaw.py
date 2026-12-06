"""R239 m2: does RTTI BCA[0] agree with the vtable BYTES? Independent cross-validation.
For each TD with a primary (mdisp 0) vtable and num bases m>=1, take base B = BCA[0]'s TD.
Compare Y.primary[k] with B.primary[k] for k < min(len). Report identical fraction.
Control X1: random non-base pairs -> distribution of the same statistic.
Control X2: pair (Y, BCA[last]) for m>=2 classes.
"""
import sys, collections, random
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r237_r17')
import lib
src = open('/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py').read().split("print('COL %d")[0]
g={'__name__':'x'}; exec(src,g)
COLS=g['COLS']; CL=g['CL']; rd32=g['rd32']; cstr_at=g['cstr_at']; sec_of=g['sec_of']
names={c['td']:c['name'] for c in COLS.values()}
COLofTD=collections.defaultdict(list)
for p,c in COLS.items(): COLofTD[c['td']].append(p)
prim={}   # td -> dict(col, chd, num, bca, vt, runlen)
for td,pv in COLofTD.items():
    v0=[p for p in pv if rd32(p+4)==0][0]
    chd=rd32(v0+0x10); num=rd32(chd+8); bca=rd32(chd+0xc)
    L=CL.get(td,[])
    vts=[x for x in L if x[0]==0]
    if not vts: continue
    prim[td]=dict(vt=vts[0][3], runlen=vts[0][2], num=num, bca=bca,
                  bases=[rd32(bca+4*i) for i in range(num)])
print('TDS primary vt %d   w/ >=1 base %d' % (len(prim), sum(1 for d in prim.values() if d['num']>=1)))
bcd2td={}
for td,d in prim.items():
    for b in d['bases']:
        if b: bcd2td[b]=rd32(b)
def slots(vt,n):
    return tuple(rd32(vt+4*k) for k in range(n))
stat=[]
nobase=[]
have=[]
for td,d in prim.items():
    if d['num']<1: nobase.append(td); continue
    b0=d['bases'][0]; btd=bcd2td.get(b0)
    if btd is None or btd not in prim: continue
    B=prim[btd]
    n=min(d['runlen'], B['runlen'])
    if n<=0: continue
    A1=slots(d['vt'],n); B1=slots(B['vt'],n)
    eq=sum(1 for a,b in zip(A1,B1) if a==b)
    have.append((names[td],names[btd],n,eq,d['runlen'],B['runlen']))
print('comparable Y/BCA0 pairs: %d' % len(have))
tot=sum(h[2] for h in have); eq=sum(h[3] for h in have)
print('slots compared %d  identical %d  = %.4f' % (tot,eq,eq/tot))
full=sum(1 for h in have if h[3]==h[2])
print('pairs with ALL slots identical: %d/%d' % (full,len(have)))
print('identical fraction histogram:',
      dict(sorted(collections.Counter(round(h[3]/h[2],1) for h in have).items())))
print('sample (Y, base, n, eq):')
for h in have[:10]: print('   %-38s %-34s n=%-3d eq=%-3d' % (h[0][:38],h[1][:34],h[2],h[3]))
# control X1 random pairs
rnd=random.Random(20261130); keys=list(prim)
ctrl=[]
for _ in range(len(have)*4):
    a=rnd.choice(keys); b=rnd.choice(keys)
    if a==b: continue
    A=prim[a]; B=prim[b]; n=min(A['runlen'],B['runlen'])
    if n<=0: continue
    A1=slots(A['vt'],n); B1=slots(B['vt'],n)
    ctrl.append(sum(1 for x,y in zip(A1,B1) if x==y)/n)
print()
print('X1 random-pair identical fraction: mean %.4f  nonzero pairs %d/%d  all-identical %d'
      % (sum(ctrl)/len(ctrl), sum(1 for c in ctrl if c>0), len(ctrl), sum(1 for c in ctrl if c==1.0)))
print('SUMMARY ok')
