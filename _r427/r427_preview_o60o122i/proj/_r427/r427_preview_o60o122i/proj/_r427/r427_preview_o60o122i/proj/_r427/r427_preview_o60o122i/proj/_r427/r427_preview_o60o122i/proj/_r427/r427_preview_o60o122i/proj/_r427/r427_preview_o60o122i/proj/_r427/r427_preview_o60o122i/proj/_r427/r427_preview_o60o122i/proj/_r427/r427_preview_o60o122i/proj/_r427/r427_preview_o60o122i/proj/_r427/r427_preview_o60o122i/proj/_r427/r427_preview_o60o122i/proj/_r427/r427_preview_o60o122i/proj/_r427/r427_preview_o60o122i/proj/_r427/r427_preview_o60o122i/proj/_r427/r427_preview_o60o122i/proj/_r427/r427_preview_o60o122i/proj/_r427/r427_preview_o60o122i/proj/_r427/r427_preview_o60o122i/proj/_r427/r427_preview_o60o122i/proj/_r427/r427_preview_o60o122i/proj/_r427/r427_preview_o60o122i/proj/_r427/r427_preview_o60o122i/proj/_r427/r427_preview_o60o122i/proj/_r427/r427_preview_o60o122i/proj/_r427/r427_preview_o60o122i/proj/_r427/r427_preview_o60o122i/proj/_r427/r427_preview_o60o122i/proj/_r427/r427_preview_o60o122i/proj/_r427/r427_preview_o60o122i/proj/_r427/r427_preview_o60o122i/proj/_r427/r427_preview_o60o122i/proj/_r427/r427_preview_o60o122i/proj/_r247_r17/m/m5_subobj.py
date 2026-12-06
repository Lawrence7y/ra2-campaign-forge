"""R247 m5: object-model byte evidence for the two kinds of NONZERO-offset COL:
 (A) 159 COL(X,m>0) whose pTD IS a class  -> is the subobject vtable the SAME ADDRESS as V(T,0)?
 (B) 101 COL(X,m>0) whose pTD is the HOST itself (interface subobject) -> vtable address identity?
 (C) full BCA dump of the 5 forced-negative positions to see whether mdisp collides with a
     polymorphic base's mdisp, and whether the host has a COL at that offset."""
import sys, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'), t, '|', e)
NEG={0x84a860,0x84a838,0x817ab8,0x817ad8,0x845e30}
def slots(v):
    n=0
    while lib_sec(v+4*n)=='.text': n+=1
    return n
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib
def lib_sec(v): return lib.sec_of(v)
# ---- (A)/(B): every COL with mdisp>0
A=[];B=[]
for p,c in COLS.items():
    m=dd(c['mdisp'])
    if m==0: continue
    X=c['td']; vs=VTS.get(p,[])
    tdsym=rd32(p+0xc)
    ent=dict(p=p,X=X,m=m,tdrtti=tdsym,vt=vs[0] if len(vs)==1 else None,nvs=len(vs))
    if tdsym==X: B.append(ent)
    else: A.append(ent)
print('A0 nonzero-offset COLs total %d ; pTD==host (interface subobject) %d ; pTD==another class %d'
      %(len(A)+len(B),len(B),len(A)))
# For A: locate target class's primary vtable
def primary_vt(T):
    zc=[p for p in P[T]['cols'] if dd(COLS[p]['mdisp'])==0] if T in P else []
    for p in zc:
        vs=VTS.get(p,[])
        if len(vs)==1: return vs[0],p
    return None,None
same=0; diff=[]; nochd=0; chdeq=0; leneq=0; n=0
for e in A:
    T=e['tdrtti']
    if T not in P: nochd+=1; continue
    vt0,pp=primary_vt(T)
    if vt0 is None or e['vt'] is None: continue
    n+=1
    if e['vt']==vt0: same+=1
    else: diff.append((P[e['X']]['name'][:24],e['m'],nm(T)[:24],hex(e['vt']),hex(vt0)))
    if rd32(e['p']+0x10)==rd32(pp+0x10): chdeq+=1
    if slots(e['vt'])==slots(vt0): leneq+=1
print('A1 comparable pairs %d ; subobject vtable address == base class primary vtable: %d ; different: %d'
      %(n,same,len(diff)))
print('A2 sample differences:', diff[:5])
print('A3 CHD(COL(X,m)) == CHD(COL(T,0)) : %d/%d ; slot count equal: %d/%d'%(chdeq,n,leneq,n))
ck('A4 subobject vtable is NOT the base class primary vtable in most cases (distinct copy per host)',
   same< n*0.5, '%d/%d same'%(same,n))
# For B: interface subobject; compare against the host primary vtable
bsame=0; blen=0; bn=0; bdiff=[]
for e in B:
    vt0,pp=primary_vt(e['X'])
    if vt0 is None or e['vt'] is None: continue
    bn+=1
    if e['vt']==vt0: bsame+=1
    else: bdiff.append((P[e['X']]['name'][:24],e['m']))
    if slots(e['vt'])!=slots(vt0): blen+=1
print('B0 interface subobject vtables comparable %d ; same address as host primary vtable %d ; slot count differs %d'
      %(bn,bsame,blen))
ck('B1 every interface subobject vtable is a DISTINCT address from the host primary vtable',
   bsame==0, '%d/%d same'%(bsame,bn))
ck('B2 every interface subobject vtable has a DIFFERENT slot count than the host primary',
   blen==bn, '%d/%d'%(blen,bn))
# ---- (C) the 5 NEG positions
print('\nC0 forced-negative positions (full BCA dump of the host):')
negpos=[(X,m) for X in P for r in P[X]['recs'] if r['ptd'] in NEG for m in [dd(r['mdisp'])]]
seen=set(); out=[]
for X,m in negpos:
    if (X,m) in seen: continue
    seen.add((X,m)); out.append((X,m))
for X,m in sorted(out):
    recs=sorted(P[X]['recs'],key=lambda r:r['i'])
    print('  HOST %-42s numRec=%d colof=%s' % (P[X]['name'][:42],P[X]['num'],
          sorted(colof:=[dd(COLS[p]['mdisp']) for p in P[X]['cols']])))
    for r in recs:
        tag=''
        if dd(r['mdisp'])==m: tag='<== this position'
        print('     i=%2d mdisp=%-5d ncont=%d attr=%-2d pTD=%s %s'
              %(r['i'],dd(r['mdisp']),r['ncont'],r['attr'],nm(r['ptd'])[:44],tag))
