"""R248 s2 (main session): is the MSVC BaseClassArray a PRE-ORDER FOREST whose per-record
numContainedBases is the child count?  If yes, mdisp values are host-relative PMD offsets and a
strong cross-host closure law must hold:
    for host H, node B (child of H), grandchild C:
        mdisp(C|H) - mdisp(B|H) == mdisp(C|B)
checks F1..F5 + negative controls.  Read-only on the R244 parse."""
import sys, collections, random
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'),t,'|',e)

def forest(recs):
    """return (ok, err, nodes) where nodes[i]=list of child indices; pre-order DFS forest."""
    n=len(recs); child=[[] for _ in range(n)]
    def build(i):
        k=recs[i]['ncont'] or 0
        j=i+1; any_=0
        for _ in range(k):
            if j>=n: return None
            sub=build(j)
            if sub is None: return None
            child[i].append(j)
            j=sub
        return j
    end=build(0)
    if end is None: return (False,'child index out of range',None)
    if end!=n: return (False,'consumed %d of %d (extra top-level roots)'%(end,n),None)
    return (True,'',child)

hosts=sorted(P)
ok_n=0; bad=[]
CH={}
for td in hosts:
    recs=P[td]['recs']
    ok,err,ch=forest(recs)
    if ok: ok_n+=1; CH[td]=ch
    else: bad.append((P[td]['name'],len(recs),err))
print('classes %d ; forest-parse OK %d ; failures %d'%(len(hosts),ok_n,len(bad)))
for b in bad[:8]: print('   FAILFOREST',b)
ck('F1 BCA parses as single-root pre-order forest consuming exactly numBaseClasses',ok_n==len(hosts),'%d/%d'%(ok_n,len(hosts)))
# F1b: root record is the class itself (pTD == host td, mdisp 0)
root_self=sum(1 for td in CH if P[td]['recs'][0]['ptd']==td)
root_m0=sum(1 for td in CH if P[td]['recs'][0]['mdisp']==0)
print('root pTD==host %d/%d ; root mdisp==0 %d/%d'%(root_self,len(CH),root_m0,len(CH)))
# F1c: k = ncont equals len(children) by construction; check total children
print('total nodes %d ; total child-edges %d'%(sum(len(P[t]['recs']) for t in CH),sum(len(c) for ch in CH.values() for c in ch)))
# F2: mdisp distinct within host
dup=[];dist_ok=0
for td in CH:
    r=P[td]['recs']; ms=[x['mdisp'] for x in r]
    if len(set(ms))==len(ms): dist_ok+=1
    else: dup.append((P[td]['name'],len(ms),len(set(ms))))
print('hosts with distinct mdisp: %d/%d ; worst dup hosts:'%(dist_ok,len(CH)))
for d in sorted(dup,key=lambda x:-(x[1]-x[2]))[:8]: print('   DUP',d)
ck('F2 all host-relative mdisp values distinct inside one BCA',dist_ok==len(CH),'%d/%d'%(dist_ok,len(CH)))
# F3: nesting monotone (child offset >= parent offset)
tot=0;viol=0;vx=[]
for td,ch in CH.items():
    r=P[td]['recs']
    for i,cs in enumerate(ch):
        for c in cs:
            tot+=1
            if (r[c]['mdisp'] or 0) < (r[i]['mdisp'] or 0):
                viol+=1
                if len(vx)<6: vx.append((P[td]['name'],nm(r[i]['ptd']),r[i]['mdisp'],nm(r[c]['ptd']),r[c]['mdisp']))
print('nesting edges %d ; violations %d ; examples %s'%(tot,viol,vx))
ck('F3 nested base offset >= parent offset (host-relative PMD)',viol==0,'%d violations of %d edges'%(viol,tot))
# F4: cross-host delta closure
def md_in(B,C):
    if B not in P: return None
    hits=[x['mdisp'] for x in P[B]['recs'] if x['ptd']==C]
    return hits[0] if len(hits)==1 else None
tot4=0;m4=0;mm=[];noB=0
for td,ch in CH.items():
    r=P[td]['recs']
    for i,cs in enumerate(ch):
        B=r[i]['ptd']
        if B not in P: continue
        for c in cs:
            C=r[c]['ptd']; tot4+=1
            v=md_in(B,C)
            if v is None: noB+=1; continue
            if (r[c]['mdisp'] or 0)-(r[i]['mdisp'] or 0)==v: m4+=1
            elif len(mm)<8: mm.append((P[td]['name'],nm(B),nm(C),r[i]['mdisp'],r[c]['mdisp'],v))
print('closure edges %d ; matched %d (%.4f) ; unresolvable %d'%(tot4,m4,m4/max(tot4,1),noB))
for x in mm: print('   MISMATCH',x)
ck('F4 mdisp(C|H)-mdisp(B|H) == mdisp(C|B)',m4==tot4-noB,'%d/%d'%(m4,tot4-noB))
# F5 negative controls
random.seed(11)
def closure_rate(mut):
    t=0;m=0
    for td,ch in CH.items():
        r=mut(td)
        for i,cs in enumerate(ch):
            B=r[i]['ptd']
            if B not in P: continue
            for c in cs:
                t+=1
                v=md_in(B,r[c]['ptd'])
                if v is None: continue
                if (r[c]['mdisp'] or 0)-(r[i]['mdisp'] or 0)==v: m+=1
    return m/max(t,1)
def shuf_mdisp(td):
    r=[dict(x) for x in P[td]['recs']]; ms=[x['mdisp'] for x in r]; random.shuffle(ms)
    for x,m in zip(r,ms): x['mdisp']=m
    return r
print('NEG shuffle mdisp within host -> closure rate %.4f (real %.4f)'%(closure_rate(shuf_mdisp),m4/max(tot4,1)))
def shuf_k(td):
    r=[dict(x) for x in P[td]['recs']]; ks=[x['ncont'] for x in r]; random.shuffle(ks)
    for x,k in zip(r,ks): x['ncont']=k
    return r
okn=sum(1 for td in hosts if forest(shuf_k(td))[0])
print('NEG shuffle ncont -> forest-parse OK %d/%d'%(okn,len(hosts)))
ck('F5 negative controls destroy the laws',closure_rate(shuf_mdisp)<m4/max(tot4,1) and okn<ok_n,
   'closure %.4f vs %.4f ; forestOK %d vs %d'%(closure_rate(shuf_mdisp),m4/max(tot4,1),okn,ok_n))
print('SUMMARY %d checks, %d FAIL'%(len(R),sum(1 for _,c,_ in R if not c)))
