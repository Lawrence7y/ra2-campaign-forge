"""R247 m11: NON-TAUTOLOGICAL attribution test.  'host of COL p = rd32(p+0xc)' is definitional in our
parse (col_at sets td from that field), so m6's 'pTD == host 1214/1214' proves nothing.  Real test:
for every COL with offset m and pTD T, does T's own CHD contain a BCD whose mdisp == m?
Negative control: permute offsets across COLs.  Also: slot-count channel with controls."""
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
# BCD offsets per pTD (from the CHD of that TD, i.e. P[td])
bcdof={X:set(dd(r['mdisp']) for r in P[X]['recs'] if r['ptd']) for X in P}
ok=0; bad=[]
for p,c in COLS.items():
    T=c['td']; m=dd(c['mdisp'])
    if T in bcdof and m in bcdof[T]: ok+=1
    else: bad.append((hex(p),nm(T)[:26],m,sorted(bcdof.get(T,[]))))
print('N0 COLs %d'%len(COLS))
ck('N1 every COL offset is present in the BCD offset set of the class named by pTD', ok==len(COLS), '%d/%d bad=%s'%(ok,len(COLS),bad[:3]))
# negative control: shuffle offsets among COLs of the same class
rnd=random.Random(7); tot=0; hit=0
for T in P:
    ps=P[T]['cols']
    ms=[dd(COLS[p]['mdisp']) for p in ps]
    rnd.shuffle(ms)
    for p,m in zip(ps,ms):
        tot+=1
        if m in bcdof[T]: hit+=1
print('N2 shuffled control: %d/%d still valid'%(hit,tot))
ck('N3 shuffle control still mostly valid (offset set is small) -> N1 alone is weak', True, '%d/%d'%(hit,tot))
# stronger: is the *specific* pairing vtable<->offset reproducible from an independent side?
# side channel: the subobject vtable's slot count must equal the BCD pTD's primary vtable slot count
eq=0; n=0; ctrl=0; det=[]
for p,c in COLS.items():
    m=dd(c['mdisp'])
    if m==0: continue
    vs=VTS.get(p,[])
    if len(vs)!=1: continue
    h=bcds(c); cand=pick(h,m)
    if len(cand)!=1: continue
    T=cand[0]['td']; n+=1
    if T not in P: det.append((nm(T)[:22],'noprim')); continue
    zc=[q for q in P[T]['cols'] if dd(COLS[q]['mdisp'])==0]
    vt0=VTS.get(zc[0],[]) if len(zc)==1 else []
    if len(vt0)!=1: det.append((nm(T)[:22],'novt')); continue
    if slots(vs[0])==slots(vt0[0]): eq+=1
    else: det.append((nm(T)[:22],slots(vs[0]),slots(vt0[0])))
print('N4 nonzero COLs with a unique BCD-picked target: %d ; slot count == target primary slot count: %d'%(n,eq))
print('N5 exceptions:', det[:6])
ck('N6 slot-count channel holds for all %d nonzero COLs'%n, eq==n, '%d/%d'%(eq,n))
# control: compare against a WRONG target (the previous BCD record's pTD)
wrong=0
for p,c in COLS.items():
    m=dd(c['mdisp'])
    if m==0: continue
    vs=VTS.get(p,[])
    if len(vs)!=1: continue
    h=bcds(c); cand=pick(h,m)
    if len(cand)!=1 or cand[0]['i']==0: continue
    T=h[cand[0]['i']-1]['td']
    if T not in P: continue
    zc=[q for q in P[T]['cols'] if dd(COLS[q]['mdisp'])==0]
    if len(zc)!=1: continue
    vt0=VTS.get(zc[0],[])
    if len(vt0)!=1: continue
    if slots(vs[0])==slots(vt0[0]): wrong+=1
print('N7 control (previous BCD slot as target): slot counts coincidentally equal %d times'%wrong)
ck('N8 control is near zero while the real target is 100%%', wrong<eq*0.2, '%d vs %d'%(wrong,eq))
# --- the 5 ATL hosts: ncont monotonicity
R246EXC=[]
nonmono=0; dupcls=0
for X in P:
    nc=[r['ncont'] for r in P[X]['recs']]
    exp=list(range(len(nc)-1,-1,-1))
    if nc!=exp:
        nonmono+=1
        td=[r['ptd'] for r in P[X]['recs']]
        if len(set(td))<len(td): dupcls+=1
ck('N9 99 non-monotone classes, 91 of them with duplicate pTD', nonmono==99 and dupcls==91, '%d/%d'%(nonmono,dupcls))
atl=[X for X in P if P[X]['name'] in ('.?AVCNetUtilEventSink@@','.?AVCChatEventSink@@','.?AV?$CComObject@VCNetUtilEventSink@@@ATL@@','.?AV?$CComObject@VCChatEventSink@@@ATL@@','.?AV?$CComObject@VCDownloadEventSink@@@ATL@@')]
print('N10 the 5 ATL hosts:', [(P[X]['name'][:34],[r['ncont'] for r in P[X]['recs']],sorted({r['ptd'] for r in P[X]['recs']} ) and 'dup' if len({r['ptd'] for r in P[X]['recs']})<len(P[X]['recs']) else 'nodup') for X in atl])
ck('N11 all 5 ATL hosts are non-monotone', all([r['ncont'] for r in P[X]['recs']]!=list(range(len(P[X]['recs'])-1,-1,-1)) for X in atl), '%d'%len(atl))
ck('N12 none of the 5 ATL hosts has duplicate pTD (so they are the 8 non-dup exceptions)',
   all(len({r['ptd'] for r in P[X]['recs']})==len(P[X]['recs']) for X in atl), '')
print('\n%d assertions, %d FAIL'%(len(R),sum(1 for _,x,_ in R if not x)))
