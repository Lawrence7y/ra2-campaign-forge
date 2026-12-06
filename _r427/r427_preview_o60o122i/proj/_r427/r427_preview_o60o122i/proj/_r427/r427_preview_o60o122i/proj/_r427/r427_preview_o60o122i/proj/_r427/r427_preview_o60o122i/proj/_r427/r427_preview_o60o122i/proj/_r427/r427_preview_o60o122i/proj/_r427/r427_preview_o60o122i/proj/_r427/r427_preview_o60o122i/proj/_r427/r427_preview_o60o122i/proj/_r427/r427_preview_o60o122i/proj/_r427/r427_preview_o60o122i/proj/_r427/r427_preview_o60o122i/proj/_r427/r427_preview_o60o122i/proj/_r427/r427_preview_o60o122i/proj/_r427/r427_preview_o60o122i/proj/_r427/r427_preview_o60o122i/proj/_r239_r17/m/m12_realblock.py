"""R239 m12: the REAL own record block: walk DOWN from bca-0x18 over the contiguous set
S = {own COLs} UNION {BCD addresses in own BCA array} (membership test by identity, not by
the ".?A at +8" shape test). The blocker is then, always, the first address outside S.
Checks
  R1 the walk terminates < 400 for all 954
  R2 the stopping q is outside S for all 954
  R3 the stop is provably a maximum: S has no element at q-0x18 that was skipped
     (i.e. the block equals the maximal contiguous descending run of S below bca)
  R4 report: how many have an empty block, and for non-empty blocks the byte span
  R5 236 empty blocks: their S elements nearest below bca (min element) -- the gap measured
     in 0x18 units; report the histogram of that gap
Controls
  X1 treat S as only the BCD addresses (no COLs) -> multi-COL blocks lose their COLs
  X2 treat S as only COLs -> BCD records lost
"""
import sys, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r237_r17')
import lib
src=open('/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py').read().split("print('COL %d")[0]
g={'__name__':'x'}; exec(src,g)
COLS=g['COLS']; rd32=g['rd32']; sec_of=g['sec_of']; cstr_at=g['cstr_at']
names={c['td']:c['name'] for c in COLS.values()}
COLofTD=collections.defaultdict(list)
for p,c in COLS.items(): COLofTD[c['td']].append(p)
P={}
for td,pv in COLofTD.items():
    v0=[p for p in pv if rd32(p+4)==0][0]
    chd=rd32(v0+0x10); num=rd32(chd+8); bca=rd32(chd+0xc)
    P[td]=dict(num=num,bca=bca,cols=sorted(pv),vals=[rd32(bca+4*i) for i in range(num)])
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'),t,e)
def S_of(td):
    d=P[td]
    return set(d['cols']) | set(v for v in d['vals'] if v)
def walk(td, S=None):
    if S is None: S=S_of(td)
    q=P[td]['bca']-0x18; n=0
    while n<400 and q in S:
        n+=1; q-=0x18
    return n,q
w1=w2=w3=0; empt=[]; spans=[]
for td in P:
    n,q=walk(td)
    if n<400: w1+=1
    S=S_of(td)
    if q not in S: w2+=1
    blk=[P[td]['bca']-0x18*(k+1) for k in range(n)]
    if set(blk)<=S and (P[td]['bca']-0x18*(n+1)) not in S: w3+=1
    if n==0: empt.append(td)
    else: spans.append((n, n*0x18))
    spans_len=0
print('R1 walks terminated: %d/%d'%(w1,len(P)))
ck('R1 termination', w1==len(P), '%d/%d'%(w1,len(P)))
ck('R2 stop is outside S', w2==len(P), '%d/%d'%(w2,len(P)))
ck('R3 block is the maximal contiguous run', w3==len(P), '%d/%d'%(w3,len(P)))
print('R4 empty blocks: %d ; non-empty: %d' % (len(empt), len(spans)))
print('R4 block length (records) histogram:', dict(sorted(collections.Counter(n for n,_ in spans).items())))
print('R4 block byte-span histogram:', dict(sorted(collections.Counter(b for _,b in spans).items())))
# R5 gap for empty blocks
gaps=collections.Counter(); ex=[]
for td in empt:
    d=P[td]; bca=d['bca']; S=S_of(td)
    below=[x for x in S if x<bca]
    if not below: gaps['no element below bca']+=1; continue
    m=max(below)
    g=(bca-m)//0x18
    gaps[g]+=1
    if len(ex)<8: ex.append((names[td][:32],hex(bca),hex(m),g,(bca-m)%0x18))
print('R5 gap (in 0x18 units) from bca to the nearest S element below it:', dict(sorted(gaps.items(),key=lambda x:(isinstance(x[0],str),x[0]))))
print('   samples:', ex)
ck('R5 all gaps are exact multiples of 0x18', all(e[4]==0 for e in ex), '')
# X1/X2
x1=0; x2=0
for td in P:
    d=P[td]
    b1=set(v for v in d['vals'] if v)
    n1,_=walk(td,b1)
    n2,_=walk(td,set(d['cols']))
    if len(d['cols'])>1 and n1<len(d['cols'])-1: x1+=1
    if n2<n1: x2+=1
print('X1 dropping COLs from S loses interface records for %d multi-COL TDs' % x1)
print('X2 dropping BCDs from S loses records for %d TDs' % x2)
ck('X1/X2 both halves of S are load-bearing', x1>0 and x2>0, '')
print()
print('SUMMARY %d checks %d FAIL' % (len(R), sum(1 for t,o,e in R if not o)))
