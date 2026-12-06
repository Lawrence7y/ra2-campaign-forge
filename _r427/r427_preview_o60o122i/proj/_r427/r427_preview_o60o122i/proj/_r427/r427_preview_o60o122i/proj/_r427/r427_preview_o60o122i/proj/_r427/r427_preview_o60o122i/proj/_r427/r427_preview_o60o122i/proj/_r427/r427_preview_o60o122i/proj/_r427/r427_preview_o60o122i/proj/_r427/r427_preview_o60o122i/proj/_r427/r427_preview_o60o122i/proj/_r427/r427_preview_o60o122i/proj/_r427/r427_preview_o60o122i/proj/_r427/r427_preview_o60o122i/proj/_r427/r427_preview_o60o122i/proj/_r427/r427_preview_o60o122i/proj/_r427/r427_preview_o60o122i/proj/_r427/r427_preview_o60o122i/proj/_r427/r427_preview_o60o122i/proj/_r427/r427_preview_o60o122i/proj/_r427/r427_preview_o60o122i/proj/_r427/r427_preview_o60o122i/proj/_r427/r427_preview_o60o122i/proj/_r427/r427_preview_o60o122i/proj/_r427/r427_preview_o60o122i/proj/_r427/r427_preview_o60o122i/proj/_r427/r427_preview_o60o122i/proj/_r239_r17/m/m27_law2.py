"""R240 m27: THE EMISSION LAW, derived not asserted.
Physical layout, read off .rdata: for a class, going DOWN in address the unit is
    [BCA 4*num][pad 4 or 8][CHD 0x10][COL 0x18][new BCD records 0x18 each]
where 'new' = bases whose BCD had not been emitted for any earlier class.
Checks
  E1 order classes by primary COL address; new_count = (next_bca - (primary+0x18))/0x18 >= 0
  E2 new_count == number of BCA bases not referenced by any earlier class's BCA
  E3 the records at primary+0x18 + 0x18*i for i<new_count are exactly those new bases (as a set of BCD addrs)
  E4 new_count summed == pool size (1002)
Controls
  X1 compute new_count assuming no dedup (== num always) -> must mismatch on most classes
"""
import sys, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r237_r17')
import lib
src=open('/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py').read().split("print('COL %d")[0]
g={'__name__':'x'}; exec(src,g)
COLS=g['COLS']; rd32=g['rd32']; cstr_at=g['cstr_at']; sec_of=g['sec_of']
COLofTD=collections.defaultdict(list)
for p,c in COLS.items(): COLofTD[c['td']].append(p)
P={}
for td,pv in COLofTD.items():
    v0=[p for p in pv if rd32(p+4)==0][0]
    chd=rd32(v0+0x10); num=rd32(chd+8); bca=rd32(chd+0xc)
    P[td]=dict(num=num,bca=bca,chd=chd,cols=sorted(pv),vals=[rd32(bca+4*i) for i in range(num)],name=COLS[v0]['name'],primary=v0)
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'),t,e)
order=sorted(P.items(), key=lambda kv: kv[1]['primary'])
n=len(order)
e1=0; negs=[]
newc={}
for i,(td,d) in enumerate(order):
    nxt = order[i+1][1]['bca'] if i+1<n else None
    if nxt is None: continue
    delta = nxt - (d['primary']+0x18)
    if delta>=0 and delta%0x18==0: e1+=1; newc[td]=delta//0x18
    else: negs.append((hex(td),hex(d['primary']),hex(nxt),delta))
print('E1 classes with a clean non-negative stride: %d/%d ; anomalous %d %s' % (e1,n-1,len(negs),negs[:4]))
ck('E1 no negative/unaligned deltas', len(negs)==0, '%d'%len(negs))
seen=set(); pred={}
for td,d in order:
    bases={v for v in d['vals'] if v}
    pred[td]=len(bases-seen)
    seen|=bases
mism=[(hex(td),newc.get(td),pred[td],P[td]['num']) for td,_ in order if newc.get(td)!=pred[td]]
print('E2 new_count vs predicted-new mismatches: %d %s' % (len(mism),mism[:6]))
ck('E2 new_count == count of not-yet-seen bases', len(mism)==0, '%d'%len(mism))
e3=0; bad3=[]
for td,d in order:
    k=newc.get(td)
    if k is None: continue
    recs={d['primary']+0x18+0x18*i for i in range(k)}
    bases={v for v in d['vals'] if v}
    if recs<=bases: e3+=1
    elif len(bad3)<4: bad3.append((hex(td),d['name'],k,len(bases),[hex(x) for x in sorted(recs-bases)][:3]))
print('E3 strided records are a subset of the class bases: %d/%d  bad=%s' % (e3,len(newc),bad3))
ck('E3 records land on the class own bases', e3==len(newc), '%d/%d'%(e3,len(newc)))
tot=sum(newc.values()); pool=set(v for td,d in P.items() for v in d['vals'] if v)
print('E4 sum(new_count)=%d  pool=%d' % (tot,len(pool)))
ck('E4 new records partition the pool', tot==len(pool), '%d vs %d'%(tot,len(pool)))
x1=sum(1 for td,d in P.items() if newc.get(td)==d['num'])
print('X1 classes where new_count == num (no dedup needed): %d/%d' % (x1,n))
ck('X1 dedup is load-bearing', x1<n//2, '%d/%d'%(x1,n))
h=collections.Counter(newc.values())
print('E4 new_count histogram:', dict(sorted(h.items())))
print('\nFAILS=%d / %d' % (sum(1 for t,c,e in R if not c), len(R)))
