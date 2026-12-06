"""R248 m17 (main): the REAL structural fact behind the tautology -- BCD objects are SHARED BY
POINTER across BaseClassArrays.  2615 slots but 1002 distinct record VAs.  Quantify, and re-check
the pre-order parse under the sharing (it still holds).  Also fixes V3 decomposition."""
import sys, collections, random
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'),t,'|',e)
def parse_sub(recs):
    n=len(recs); par=[None]*n
    def go(i):
        k=recs[i]['ncont'] or 0; j=i+1
        while j<=i+k:
            if j>=n: raise IndexError
            par[j]=i; j=go(j)
        return j
    try: return par if go(0)==n else None
    except IndexError: return None
PAR={td:parse_sub(P[td]['recs']) for td in P}
slots=[(td,r['rec']) for td in P for r in P[td]['recs']]
uniq={v for _,v in slots}
print('BCD slots %d ; distinct record VAs %d ; sharing ratio %.3f'%(len(slots),len(uniq),len(slots)/len(uniq)))
ck('S1 BCD records are shared objects, not per-array copies',len(uniq)<len(slots),'%d slots / %d objects'%(len(slots),len(uniq)))
refs=collections.Counter(v for _,v in slots)
print('reference-count hist of the %d objects:'%len(uniq),sorted(collections.Counter(refs.values()).items()))
hosts_of=collections.defaultdict(set)
for td,v in slots: hosts_of[v].add(td)
multi=[v for v in uniq if len(hosts_of[v])>1]
print('objects referenced by >1 array: %d (%.1f%%) ; by >4 arrays: %d'
      %(len(multi),100*len(multi)/len(uniq),sum(1 for v in uniq if len(hosts_of[v])>4)))
# are the shared objects the "interface" ones (mdisp 0, pTD not a class)?
def f(v):
    ptd=rd32(v); nc=rd32(v+4); md=rd32(v+8)
    return (nm(ptd) if ptd else '?', nc, dd(md), ptd in P)
sh=[f(v) for v in multi]
print('shared objects: ncont hist',sorted(collections.Counter(x[1] for x in sh).items())[:6])
print('shared objects: pTD-is-a-class %d/%d ; mdisp hist %s'
      %(sum(1 for x in sh if x[3]),len(sh),sorted(collections.Counter(x[2] for x in sh).items())[:6]))
print('top shared:',collections.Counter(x[0] for x in sh).most_common(8))
# V3 corrected decomposition
tot=res=0; unres_pnz=0; unres_p0=0; unres_p0_nonclass=0
for t in PAR:
    r=P[t]['recs']
    for c in range(len(r)):
        p=PAR[t][c]
        if p is None: continue
        tot+=1
        B=r[p]['ptd']; C=r[c]['ptd']
        ok = B in P and len([x for x in P[B]['recs'] if x['ptd']==C])==1
        if ok: res+=1; continue
        if (r[p]['mdisp'] or 0): unres_pnz+=1
        else:
            unres_p0+=1
            if B not in P: unres_p0_nonclass+=1
print('V3 corrected: edges %d = resolvable %d + unresolvable %d ; unresolvable = %d nonzero-parent + %d zero-parent (of which parent-not-a-class %d)'
      %(tot,res,tot-res,unres_pnz,unres_p0,unres_p0_nonclass))
ck('V3b 391 = 106 nonzero-parent + 285 zero-parent, all 285 parent-not-a-class',
   tot-res==391 and unres_pnz==106 and unres_p0==285 and unres_p0_nonclass==285,
   '%d/%d/%d/%d'%(tot-res,unres_pnz,unres_p0,unres_p0_nonclass))
# does sharing change the pre-order parse?  (parse uses ncont of the shared object too)
okn=sum(1 for t in PAR if PAR[t] is not None)
print('parse under sharing still OK for %d/%d classes'%(okn,len(P)))
ck('S2 pre-order parse survives shared objects',okn==len(P),'%d/%d'%(okn,len(P)))
# root objects: is the root record also shared?
roots=[P[t]['recs'][0]['rec'] for t in P]
print('root record VAs: %d distinct for %d classes'%(len(set(roots)),len(roots)))
ck('S3 each class has its OWN root BCD object (root never shared)',len(set(roots))==len(roots),'%d distinct'%len(set(roots)))
print('SUMMARY %d checks / %d FAIL'%(len(R),sum(1 for _,c,_ in R if not c)))
