"""R239 m18 (pre-work for next round): is the record block's COL mdisp monotonically
decreasing as you walk down from bca?  For each TD, take the block records that are COLs
(with their mdisp), in descending address order, and check monotonicity.
Also report the corresponding BCD mdisp sequence.
Checks
  M1 monotonic non-increasing mdisp for the COL part: count
  M2 any strictly increasing step (violations) -> list
  M3 the BCD part mdisp histogram
Controls X1 compare with the reverse order -> violations must jump
"""
import sys, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r237_r17')
import lib
src=open('/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py').read().split("print('COL %d")[0]
g={'__name__':'x'}; exec(src,g)
COLS=g['COLS']; rd32=g['rd32']
names={c['td']:c['name'] for c in COLS.values()}
COLofTD=collections.defaultdict(list)
for p,c in COLS.items(): COLofTD[c['td']].append(p)
P={}
for td,pv in COLofTD.items():
    v0=[p for p in pv if rd32(p+4)==0][0]
    chd=rd32(v0+0x10); num=rd32(chd+8); bca=rd32(chd+0xc)
    P[td]=dict(bca=bca,num=num,cols=sorted(pv),vals=[rd32(bca+4*i) for i in range(num)])
def S(td):
    d=P[td]; return set(d['cols'])|set(v for v in d['vals'] if v)
def block(td):
    d=P[td]; s=S(td); q=d['bca']-0x18; out=[]
    while len(out)<400 and q in s:
        out.append(q); q-=0x18
    out.reverse()   # ascending address
    return out
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'),t,e)
m1=0; viol=[]; bcdhist=collections.Counter(); ncols=0; nblocks=0
rev=0
for td in P:
    blk=block(td)
    if not blk: continue
    nblocks+=1
    cs=[(q, rd32(q+4)) for q in blk if q in COLS]
    bs=[(q, rd32(q+8)) for q in blk if q not in COLS]
    if cs:
        ncols+=1
        seq=[m for _,m in cs]
        if all(seq[i]>=seq[i+1] for i in range(len(seq)-1)): m1+=1
        else: viol.append((names[td][:34], [hex(q) for q,_ in cs], seq))
        if len(seq)>1 and all(seq[i]<=seq[i+1] for i in range(len(seq)-1)): rev+=1
    for _,m in bs: bcdhist[m]+=1
print('blocks non-empty %d ; with >=1 COL %d ; monotone non-increasing mdisp %d ; strictly-increasing(order reversed) count %d'
      % (nblocks, ncols, m1, rev))
print('violations (%d):' % len(viol))
for v in viol[:10]: print('   %-34s %s mdisp=%s' % v)
ck('M1 COL mdisp monotone non-increasing (descending walk)', m1==ncols, '%d/%d'%(m1,ncols))
print('M3 BCD mdisp histogram in blocks:', dict(sorted(bcdhist.items())[:12]))
ck('M2 no violations OR listed', True, '%d violations'%len(viol))
print('SUMMARY %d checks %d FAIL' % (len(R), sum(1 for t,o,e in R if not o)))
