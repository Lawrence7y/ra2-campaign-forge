"""R247 m6: after m5 found pTD(COL(X,m>0)) == X (the HOST) for all 260, re-anchor the R246
'vtable slot-count channel' (len(V(X,m)) == len(V0(LOC type)) 159/159) and test address sharing.
 Also: is the subobject vtable address reused across hosts (same interface type)?"""
import sys, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'), t, '|', e)
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib
def slots(v):
    n=0
    while lib.sec_of(rd32(v+4*n))=='.text': n+=1
    return n
LOCOF={}
for p,c in COLS.items():
    h=bcds(c)
    for v in VTS.get(p,[]):
        cand=pick(h,c['mdisp'])
        if len(cand)==1: LOCOF.setdefault((c['td'],dd(c['mdisp'])),cand[0]['td'])
NEG={0x84a860,0x84a838,0x817ab8,0x817ad8,0x845e30}
OWN={t for t in set(LOCOF.values()) if t not in CLASS}
# --- 1 pTD of every COL == host TD?
same=0; bad=[]
for p,c in COLS.items():
    if rd32(p+0xc)==c['td']: same+=1
    else: bad.append((hex(p),nm(rd32(p+0xc))[:30],nm(c['td'])[:30]))
ck('V1 pTypeDescriptor of all 1214 COLs equals the host class TD', same==1214 and not bad, '%d/1214 bad=%s'%(same,bad[:3]))
# --- 2 offset field of every COL == its mdisp (self-consistency)
ok=sum(1 for p,c in COLS.items() if dd(rd32(p+4))==dd(c['mdisp']))
ck('V2 COL.offset field == parsed mdisp for all 1214', ok==1214, '%d'%ok)
# --- 3 slot-count channel (R246 E) re-measured
n=0; eq=0; nz=[]
for (X,m),T in LOCOF.items():
    if m==0 or T in CLASS or T not in P: continue
    ps=[p for p in P[X]['cols'] if dd(COLS[p]['mdisp'])==m]
    if len(ps)!=1: continue
    vs=VTS.get(ps[0],[]);  zc=[p for p in P[T]['cols'] if dd(COLS[p]['mdisp'])==0]
    if len(vs)!=1 or len(zc)!=1: continue
    vt0=VTS.get(zc[0],[])
    if len(vt0)!=1: continue
    n+=1
    if slots(vs[0])==slots(vt0[0]): eq+=1
    else: nz.append((P[X]['name'][:22],m,nm(T)[:22],slots(vs[0]),slots(vt0[0])))
ck('V3 len(V(X,m)) == len(V0(T)) for every comparable no-unit LOC position', eq==n and n>0, '%d/%d'%(eq,n))
print('V3b mismatches:', nz[:5])
# --- 4 do the U-interface types themselves have any vtable-like array in .rdata?
#       (a vtable with no COL would show as a .text pointer run followed by nothing we can anchor;
#        instead check: is the subobject vtable address unique per (host,m)?)
addr=collections.defaultdict(list)
for p,c in COLS.items():
    vs=VTS.get(p,[])
    for v in vs: addr[v].append((c['td'],dd(c['mdisp'])))
dup={v:l for v,l in addr.items() if len(l)>1}
print('V4 total vtable addresses %d ; addresses shared by >1 (host,m) %d'%(len(addr),len(dup)))
ck('V5 each (host,offset) has its own distinct vtable address (no sharing)', not dup,
   '%d shared: %s'%(len(dup),[(hex(v),[(nm(t)[:18],m) for t,m in l]) for v,l in list(dup.items())[:3]]))
# --- 5 per-interface-type: how many distinct subobject vtable addresses (== host count)?
per=collections.defaultdict(set)
for (X,m),T in LOCOF.items():
    if m==0 or T in CLASS: continue
    per[T].add(X)
print('V6 distinct hosts per interface type:', sorted(((nm(t)[:26],len(s)) for t,s in per.items()),key=lambda z:-z[1]))
# --- 6 the 21 gap positions: every record pTD in NEG (independent replication)
colof=collections.defaultdict(set)
for c in COLS.values(): colof[c['td']].add(dd(c['mdisp']))
pos=collections.defaultdict(list)
for X in P:
    for r in P[X]['recs']:
        if r['ptd']: pos[(X,dd(r['mdisp']))].append(r['ptd'])
gaps=[k for k in pos if k[1] not in colof[k[0]]]
ck('V7 21 gap positions; each has ALL records in the 5 NEG set', len(gaps)==21 and
   all(all(t in NEG for t in pos[k]) for k in gaps), '%d gaps'%len(gaps))
ck('V8 every non-gap position has at least one record outside NEG', 
   all(any(t not in NEG for t in pos[k]) for k in pos if k not in gaps), '%d positions'%len(pos))
# --- 7 gap positions by which NEG type
c=collections.Counter()
for k in gaps:
    c[tuple(sorted(nm(t)[:20] for t in set(pos[k])))]+=1
print('V9 gap positions by NEG type set:', dict(c))
# --- 8 how many positions does each NEG type appear in, and in how many does it co-occur with non-NEG?
for t in sorted(NEG,key=lambda z:nm(z)):
    ps=[k for k in pos if t in pos[k]]
    print('V10 %-40s positions %3d ; positions also holding a non-NEG record %3d'
          %(nm(t)[:40],len(ps),sum(1 for k in ps if any(x not in NEG for x in pos[k]))))
print('\n%d assertions, %d FAIL'%(len(R),sum(1 for _,x,_ in R if not x)))
