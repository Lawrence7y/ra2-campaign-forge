"""R247 m14: control denominators + tautology audit of every 'identity' claim I make."""
import sys, collections, random
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'), t, '|', e)
def slots(v):
    n=0
    while lib.sec_of(rd32(v+4*n))=='.text': n+=1
    return n
# 0) tautology audit: which of my 'identities' are definitional in the parser?
src=open('/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py').read()
ck('T0 col_at derives td from rd32(p+0xc) -> pTD==host is definitional',
   "td = rd32(p+0xc)" in src, 'grep of col_at')
ck('T1 COL list is built by scanning .rdata/.data for the 0x18-byte pattern -> its count 1214 is definitional too',
   "for p in range(lo+0x18, hi-0x18, 4)" in src, '')
# 1) slot channel with proper control denominators
tgt=[]
for p,c in COLS.items():
    m=dd(c['mdisp'])
    if m==0: continue
    h=bcds(c); cand=pick(h,m); vs=VTS.get(p,[])
    if len(cand)!=1 or len(vs)!=1: continue
    i0=cand[0]['i']; T=cand[0]['td']
    if T not in CLASS: continue
    zc=[q for q in P[T]['cols'] if dd(COLS[q]['mdisp'])==0]
    if len(zc)!=1 or len(VTS.get(zc[0],[]))!=1: continue
    tgt.append(dict(p=p,X=c['td'],m=m,i=i0,T=T,a=slots(vs[0]),b=slots(VTS[zc[0]][0]),h=h))
print('K0 class-target positions: %d'%len(tgt))
print('K1 match', sum(1 for t in tgt if t['a']==t['b']), '/', len(tgt))
# control A: previous BCD record at the same host (same denominator!)
cA=[t for t in tgt if t['i']>0]
mA=0
for t in cA:
    T2=t['h'][t['i']-1]['td']
    if T2 not in P: continue
    zc=[q for q in P[T2]['cols'] if dd(COLS[q]['mdisp'])==0]
    if len(zc)!=1 or len(VTS.get(zc[0],[]))!=1: continue
    if t['a']==slots(VTS[zc[0]][0]): mA+=1
print('K2 control A (preceding BCD record as target): %d match / %d comparable'%(mA,len(cA)))
# control B: random class target, 20000 draws
rnd=random.Random(4242); keys=sorted(P)
cell=collections.defaultdict(list)
for X in keys:
    zc=[q for q in P[X]['cols'] if dd(COLS[q]['mdisp'])==0]
    if len(zc)==1 and len(VTS.get(zc[0],[]))==1: cell[slots(VTS[zc[0]][0])].append(X)
allc=[X for v in cell.values() for X in v]
cnt=0; N=20000
for _ in range(N):
    ok=True
    for t in tgt:
        X=rnd.choice(allc)
        zc=[q for q in P[X]['cols'] if dd(COLS[q]['mdisp'])==0]
        if slots(VTS[zc[0]][0])!=t['a']: ok=False; break
    cnt+=ok
print('K3 control B: all-159-compatible random assignment succeeded in %d/%d draws'%(cnt,N))
ck('K4 control B rate is 0 (or negligible) => the real pairing carries information', cnt<=1, '%d/%d'%(cnt,N))
# control C: same interfaces-only subset (8 OWN) -- what is the per-position null?
sub=[t for t in tgt if t['T'] not in CLASS]
print('K5 the 159 class targets are concentrated in how many distinct classes? %d -> %s'
      %(len({t['T'] for t in tgt}), sorted((nm(t)[:22],sum(1 for z in tgt if z['T']==t)) for t in {z['T'] for z in tgt})))
# 2) discriminator: is the attr clause independent of the record set? (honesty check)
pos=collections.defaultdict(list)
for X in P:
    for r in P[X]['recs']:
        if r['ptd']: pos[(X,dd(r['mdisp']))].append(r)
iunk_pos={k for k,v in pos.items() if any(r['ptd']==0x816b70 for r in v)}
a2_pos={k for k,v in pos.items() if any((r['attr'] or 0)&2 for r in v)}
print('L6 positions with an IUnknown record %d ; with any attr&2 record %d ; equal? %s'
      %(len(iunk_pos),len(a2_pos),iunk_pos==a2_pos))
ck('L7 attr bit 0x2 marks exactly the IUnknown records -> the clause is NOT an independent channel',
   iunk_pos==a2_pos, '%d/%d'%(len(iunk_pos),len(a2_pos)))
# 3) 'NEG offsets beyond class offsets' - vacuity check
cls_offsets={dd(r['mdisp']) for X in P for r in P[X]['recs'] if r['ptd'] in CLASS}
print('L8 universe of class-record offsets in the whole image: %s'%sorted(cls_offsets))
ck('L9 that universe is {0,8,12,21784} => the NEG offsets {4,36,172,176,240,248} are outside it by construction '
   '(they never carry a class record) -> the claim is near-vacuous', cls_offsets=={0,8,12,21784}, str(sorted(cls_offsets)))
print('\n%d assertions, %d FAIL'%(len(R),sum(1 for _,x,_ in R if not x)))
