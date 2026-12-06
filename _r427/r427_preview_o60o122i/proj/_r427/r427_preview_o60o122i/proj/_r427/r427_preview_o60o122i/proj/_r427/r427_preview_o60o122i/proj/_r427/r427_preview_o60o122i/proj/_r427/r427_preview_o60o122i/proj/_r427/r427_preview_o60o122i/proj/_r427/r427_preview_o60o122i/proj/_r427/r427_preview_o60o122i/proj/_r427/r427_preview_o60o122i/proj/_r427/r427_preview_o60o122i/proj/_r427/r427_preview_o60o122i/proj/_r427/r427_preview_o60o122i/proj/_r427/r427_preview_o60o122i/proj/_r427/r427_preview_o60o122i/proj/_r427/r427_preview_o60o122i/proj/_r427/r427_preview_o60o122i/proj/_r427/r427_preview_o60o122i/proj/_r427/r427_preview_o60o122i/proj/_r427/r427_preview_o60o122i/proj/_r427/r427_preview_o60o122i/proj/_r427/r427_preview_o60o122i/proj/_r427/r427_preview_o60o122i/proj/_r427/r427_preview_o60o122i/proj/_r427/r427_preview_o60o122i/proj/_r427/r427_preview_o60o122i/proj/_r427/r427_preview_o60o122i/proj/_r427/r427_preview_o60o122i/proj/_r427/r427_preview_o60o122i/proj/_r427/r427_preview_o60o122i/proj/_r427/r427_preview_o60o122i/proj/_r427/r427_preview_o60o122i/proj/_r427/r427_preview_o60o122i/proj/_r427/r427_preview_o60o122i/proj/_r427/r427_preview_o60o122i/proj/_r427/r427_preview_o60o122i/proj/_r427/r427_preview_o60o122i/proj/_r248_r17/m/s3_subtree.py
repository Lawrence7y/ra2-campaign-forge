"""R248 s3 (main): CORRECT MSVC semantics -- BCD.numContainedBases is the SUBTREE size (descendant
count), not the child count.  Re-parse every BCA as pre-order with subtree sizes, then measure the
PMD closure law with HONEST power accounting (only non-degenerate triples count)."""
import sys, collections, random
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'),t,'|',e)

def parse_sub(recs):
    """pre-order with subtree sizes; returns list of (i, parent) or None."""
    n=len(recs); par=[None]*n
    def go(i,end_parent):
        # node i: consumes i..i+k
        k=recs[i]['ncont'] or 0
        if i+k>=n+0 and i+k>n-1: return None
        j=i+1
        # children are the nodes that start right after consumed subtrees
        while j<=i+k:
            r=go(j,i)
            if r is None: return None
            j=r
        return j
    end=go(0,None)
    if end is None or end!=n: return None
    # rebuild parents by walking again (iterative, same rule)
    par=[None]*n
    def walk(i):
        k=recs[i]['ncont'] or 0; j=i+1
        while j<=i+k:
            par[j]=i; j=walk(j)
        return j
    walk(0)
    return par

hosts=sorted(P); ok=0; bad=[]
PAR={}
for td in hosts:
    p=parse_sub(P[td]['recs'])
    if p is None: bad.append((P[td]['name'],len(P[td]['recs']),[r['ncont'] for r in P[td]['recs']]))
    else: ok+=1; PAR[td]=p
print('subtree-sizeparse OK %d/%d ; failures %d'%(ok,len(hosts),len(bad)))
for b in bad[:6]: print('   FAILSUB',b)
ck('S1 every BCA is a pre-order array with numContainedBases = subtree size',ok==len(hosts),'%d/%d'%(ok,len(hosts)))
# root facts over ALL hosts
r_self=sum(1 for td in hosts if P[td]['recs'][0]['ptd']==td)
r_m0=sum(1 for td in hosts if P[td]['recs'][0]['mdisp']==0)
r_k=sum(1 for td in hosts if (P[td]['recs'][0]['ncont'] or 0)==len(P[td]['recs'])-1)
print('root pTD==host %d/%d ; root mdisp==0 %d/%d ; root ncont==n-1 %d/%d'%(r_self,len(hosts),r_m0,len(hosts),r_k,len(hosts)))
ck('S2 root record is the class itself, at offset 0, subtree = whole array',r_self==len(hosts) and r_m0==len(hosts) and r_k==len(hosts),
   '%d/%d %d/%d %d/%d'%(r_self,len(hosts),r_m0,len(hosts),r_k,len(hosts)))
# depth / edges
edges=[(td,c,PAR[td][c]) for td in PAR for c in range(len(PAR[td])) if PAR[td][c] is not None]
print('edges %d ; hosts with edges %d'%(len(edges),len(PAR)))
print('mdisp hist over all recs:',sorted(collections.Counter(r['mdisp'] for td in hosts for r in P[td]['recs']).items()))
# closure with power accounting
def md_in(B,C):
    if B not in P: return 'NOB'
    hits=[x['mdisp'] for x in P[B]['recs'] if x['ptd']==C]
    if len(hits)==0: return 'NOC'
    if len(hits)>1: return ('MULTI',tuple(hits))
    return hits[0]
def rate(getm, shuffle=None):
    tot=deg=match=0; degm=0; unmatch=[]
    for td in PAR:
        recs=getm(td)
        for c in range(len(PAR[td])):
            p=PAR[td][c]
            if p is None: continue
            B=recs[p]['ptd']; C=recs[c]['ptd']
            v=md_in(B,C); tot+=1
            hb,hc=(recs[p]['mdisp'] or 0),(recs[c]['mdisp'] or 0)
            if not isinstance(v,int): continue
            d=hc-hb
            nondeg = (d!=0 or v!=0)
            if nondeg: deg+=1
            if d==v:
                match+=1
                if nondeg: degm+=1
            elif len(unmatch)<5: unmatch.append((P[td]['name'],nm(B),nm(C),hb,hc,v))
    return dict(tot=tot,match=match,deg=deg,degmatch=degm,unmatch=unmatch)
real=rate(lambda td: P[td]['recs'])
print('closure REAL: edges %d ; match %d (%.4f) ; non-degenerate %d ; non-deg match %d (%.4f)'
      %(real['tot'],real['match'],real['match']/real['tot'],real['deg'],real['degmatch'],real['degmatch']/max(real['deg'],1)))
for u in real['unmatch']: print('   MISMATCH',u)
random.seed(7)
def shuf(td):
    r=[dict(x) for x in P[td]['recs']]; ms=[x['mdisp'] for x in r]; random.shuffle(ms)
    for x,m in zip(r,ms): x['mdisp']=m
    return r
neg=rate(shuf)
print('closure NEG(shuffle mdisp): edges %d ; match %d (%.4f) ; non-deg %d ; non-deg match %d (%.4f)'
      %(neg['tot'],neg['match'],neg['match']/neg['tot'],neg['deg'],neg['degmatch'],neg['degmatch']/max(neg['deg'],1)))
ck('S3 PMD closure holds on all NON-DEGENERATE edges, and shuffle kills it',
   real['degmatch']==real['deg'] and neg['degmatch']<neg['deg'],
   'real %d/%d ; neg %d/%d'%(real['degmatch'],real['deg'],neg['degmatch'],neg['deg']))
# S4: where do the 216 non-zero offsets sit?  are they exactly the nodes that DISPLACE a base
nz=[(td,i,r) for td in hosts for i,r in enumerate(P[td]['recs']) if (r['mdisp'] or 0)]
print('recs with mdisp!=0 : %d ; distinct values %s'%(len(nz),sorted({r['mdisp'] for _,_,r in nz})))
print('  their depth dist:',sorted(collections.Counter(0 if PAR[td][i] is None else 1 for td,i,r in nz).items()))
print('  hosts touched: %d ; ncont hist %s'%(len({td for td,_,_ in nz}),sorted(collections.Counter(r['ncont'] for _,_,r in nz).items())))
ck('S4 non-zero mdisp only on NON-ROOT nodes (roots are all 0)',all(PAR[td][i] is not None for td,i,r in nz),'%d nodes'%len(nz))
print('SUMMARY %d checks / %d FAIL'%(len(R),sum(1 for _,c,_ in R if not c)))
