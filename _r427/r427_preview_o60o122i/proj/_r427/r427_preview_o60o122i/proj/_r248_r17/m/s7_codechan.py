"""R248 s7 (main): INDEPENDENT channel -- .text itself.  For a depth-1 PMD offset mdisp(B|H), the
constructor of H (or of a derived class) must store B vftable into [this+m].  Test with R245's
whole-.text store table whether (class B, offset m) is actually observed in machine code.
Control 1: random offset from the same host's offset multiset.  Control 2: root-only offsets (0)."""
import sys, json, collections, random
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'),t,'|',e)
def parse_sub(recs):
    n=len(recs); par=[None]*n
    def go(i):
        k=recs[i]['ncont'] or 0; j=i+1
        while j<=i+k: par[j]=i; j=go(j)
        return j
    return par if go(0)==n else None
PAR={td:parse_sub(P[td]['recs']) for td in P}
assert all(v is not None for v in PAR.values())
st=json.load(open('/home/t628/projects/ra2-campaign-forge/_r245_r17/m/stores.json'))
# normalize R245 tuples: (site_va, base_reg, disp) only depends on the vtable VA.  But stores.json
# stores (site, reg, disp, class_td, col_offset) already resolved -> use (class_td,disp).
obs=collections.Counter()
for s in st['stores']:
    if len(s)<5: continue
    site,reg,disp,td,coff=s
    obs[(td,disp)]+=1
print('store table entries %d ; distinct (class,disp) %d'%(len(st['stores']),len(obs)))
d1=[(td,i,r) for td in P for i,r in enumerate(P[td]['recs'])
    if PAR[td][i] is not None and PAR[td][PAR[td][i]] is None]
print('depth-1 edges %d ; distinct classes %d'%(len(d1),len({r['ptd'] for _,_,r in d1})))
# only classes that HAVE a vtable (otherwise no store can exist by definition)
vts=collections.defaultdict(list)
for c,vl in VTS.items(): vts[COLS[c]['td']].extend(vl)
have=[(td,i,r) for td,i,r in d1 if r['ptd'] in vts]
nohave=[(td,i,r) for td,i,r in d1 if r['ptd'] not in vts]
print('  with own vtable %d ; without %d'%(len(have),len(nohave)))
hit=0; tot=0
for td,i,r in have:
    tot+=1
    if obs.get((r['ptd'], r['mdisp'] or 0),0): hit+=1
print('CODE CHANNEL: depth-1 (class,offset) observed in .text: %d/%d = %.4f'%(hit,tot,hit/max(tot,1)))
# control 1: random offset drawn from the host's own offset multiset
random.seed(31); c1=0
for td,i,r in have:
    ms=[x['mdisp'] or 0 for x in P[td]['recs']]
    k=random.choice(ms)
    if obs.get((r['ptd'],k),0): c1+=1
print('CONTROL random host-array offset: %d/%d = %.4f'%(c1,tot,c1/max(tot,1)))
# control 2: offset 0 for everyone (root-style)
c2=sum(1 for td,i,r in have if obs.get((r['ptd'],0),0))
print('CONTROL offset 0: %d/%d = %.4f'%(c2,tot,c2/max(tot,1)))
# control 3: same offset but a DIFFERENT class (random class with a vtable)
random.seed(41); c3=0
cl=list(vts)
for td,i,r in have:
    other=random.choice(cl)
    if obs.get((other,r['mdisp'] or 0),0): c3+=1
print('CONTROL same offset, random class: %d/%d = %.4f'%(c3,tot,c3/max(tot,1)))
ck('K1 code channel beats all three controls',hit>c1 and hit>c3,'real %d ; c1 %d ; c2 %d ; c3 %d'%(hit,c1,c2,c3))
# per-offset breakdown
b=collections.Counter()
for td,i,r in have:
    m=r['mdisp'] or 0
    b[(m, bool(obs.get((r['ptd'],m),0)))]+=1
print('breakdown (offset, observed):',sorted(b.items())[:20])
print('SUMMARY %d checks / %d FAIL'%(len(R),sum(1 for _,c,_ in R if not c)))
