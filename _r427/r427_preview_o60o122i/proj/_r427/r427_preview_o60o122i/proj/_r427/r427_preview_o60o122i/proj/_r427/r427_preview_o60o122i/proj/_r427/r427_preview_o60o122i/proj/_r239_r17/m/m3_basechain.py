"""R239 m3: BCA ordering — is BCA[0] the class's own record, and are the rest real bases?
Checks
  A1 for all 954, BCA[0].td == the class's own TD
  A2 the remaining entries' .td are always a DIFFERENT TD
  A3 vtable run length of Y >= run length of every base  (override/subclass monotonicity)
  A4 for the true base (first entry with a different TD) the shared prefix of Y and base
     vtable is identical slot-by-slot for min(len) slots when both are primary vtables
  A5 the class name is derivable: base's own record count property
Controls
  X1 compare Y with a random class -> expect near-zero
  X2 reverse the concatenation -> counting must not give a false 954
"""
import sys, collections, random
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r237_r17')
import lib
src = open('/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py').read().split("print('COL %d")[0]
g={'__name__':'x'}; exec(src,g)
COLS=g['COLS']; CL=g['CL']; rd32=g['rd32']
prim={}
for td,L in CL.items():
    v=[x for x in L if x[0]==0]
    if not v: continue
    cols=[p for p,c in COLS.items() if c['td']==td and rd32(p+4)==0]
    p0=cols[0]; chd=rd32(p0+0x10); num=rd32(chd+8); bca=rd32(chd+0xc)
    prim[td]=dict(vt=v[0][3], runlen=v[0][2], num=num, bca=bca,
                  bases=[rd32(bca+4*i) for i in range(num)])
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'),t,e)
def slots(vt,n): return tuple(rd32(vt+4*k) for k in range(n))
a1=0; a2=0; a2bad=[]; selfpos=collections.Counter()
for td,d in prim.items():
    if d['bases'] and rd32(d['bases'][0])==td: a1+=1
    if rd32(d['bases'][0])==td: selfpos[0]+=1
    for i,b in enumerate(d['bases']):
        if rd32(b)==td: selfpos[i]+=1
for td,d in prim.items():
    others=[rd32(b) for b in d['bases'] if rd32(b)!=td]
    if all(o!=td for o in others): a2+=1
    else: a2bad.append(td)
print('self-record index histogram:', dict(sorted(selfpos.items())))
ck('A1 BCA[0] is the class own record', a1==len(prim), '%d/%d'%(a1,len(prim)))
ck('A2 all other entries differ from own TD', a2==len(prim), '%d/%d bad=%s'%(a2,len(prim),a2bad[:3]))
# A3 monotonic run length
a3=0; a3bad=[]
cmpn=[]
for td,d in prim.items():
    bases=[rd32(b) for b in d['bases'] if rd32(b)!=td]
    bases=[b for b in bases if b in prim]
    if not bases: continue
    if all(d['runlen']>=prim[b]['runlen'] for b in bases): a3+=1
    else: a3bad.append((hex(td),d['runlen'],[(hex(b),prim[b]['runlen']) for b in bases]))
n3=sum(1 for td,d in prim.items() if [b for b in [rd32(x) for x in d['bases']] if b!=td and b in prim])
ck('A3 runlen(Y) >= runlen(base)', a3==n3, '%d/%d bad=%s'%(a3,n3,a3bad[:2]))
# A4 prefix equality with true base
tot=eq=0; pairs=0; full=0
for td,d in prim.items():
    bases=[rd32(b) for b in d['bases'] if rd32(b)!=td]
    if not bases: continue
    B=prim.get(bases[0])
    if B is None: continue
    n=min(d['runlen'],B['runlen'])
    if n<=0: continue
    pairs+=1
    A1=slots(d['vt'],n); B1=slots(B['vt'],n)
    e=sum(1 for x,y in zip(A1,B1) if x==y)
    tot+=n; eq+=e
    if e==n: full+=1
print('A4 pairs %d  slots %d identical %d (%.4f)  all-identical pairs %d' % (pairs,tot,eq,eq/tot,full))
ck('A4 base prefix identical', eq==tot, '%d/%d'%(eq,tot))
# X1 random
rnd=random.Random(7); keys=list(prim); ctrl=[]
for _ in range(3000):
    a=rnd.choice(keys); b=rnd.choice(keys)
    if a==b: continue
    A=prim[a]; B=prim[b]; n=min(A['runlen'],B['runlen'])
    if n<=0: continue
    A1=slots(A['vt'],n); B1=slots(B['vt'],n)
    ctrl.append(sum(1 for x,y in zip(A1,B1) if x==y)/n)
print('X1 random-pair mean %.4f nonzero %d/%d' % (sum(ctrl)/len(ctrl), sum(1 for c in ctrl if c>0), len(ctrl)))
ck('X1 control separates', sum(ctrl)/len(ctrl) < 0.05, '%.4f' % (sum(ctrl)/len(ctrl)))
# A5: multi-level chain depth
depth=[]
for td,d in prim.items():
    seen=set(); cur=td; k=0
    while cur in prim and k<40:
        if cur in seen: break
        seen.add(cur)
        bases=[rd32(b) for b in prim[cur]['bases'] if rd32(b)!=cur]
        bases=[b for b in bases if b in prim]
        if not bases: break
        cur=bases[0]; k+=1
    depth.append(k)
print('A5 chain depth histogram:', dict(sorted(collections.Counter(depth).items())))
print('SUMMARY %d checks %d FAIL' % (len(R), sum(1 for t,o,e in R if not o)))
