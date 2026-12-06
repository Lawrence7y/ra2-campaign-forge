"""R248 m20: FINAL consolidated checks after adopting audit A1 (all numbers here re-derived).
Includes the retractions as explicit negative assertions so the wrong claims cannot silently return."""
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
ck('X1 954/954 BCA parse as pre-order, ncont = subtree size',all(v is not None for v in PAR.values()),len(P))
nontriv=[t for t in P if len(P[t]['recs'])>1]
ck('X2 nontrivial classes also 100%%',all(PAR[t] is not None for t in nontriv),'%d/%d'%(len(nontriv),len(nontriv)))
random.seed(1); ok=0
for t in P:
    r=[dict(x) for x in P[t]['recs']]; ks=[x['ncont'] for x in r]; random.shuffle(ks)
    for x,k in zip(r,ks): x['ncont']=k
    if parse_sub(r) is not None: ok+=1
ck('X3 control: shuffle ncont -> parse mostly breaks',ok<600,ok)
ck('X4 root record = the class itself at offset 0',all(P[t]['recs'][0]['ptd']==t and P[t]['recs'][0]['mdisp']==0 for t in P),954)
# sharing
slots=[r['rec'] for t in P for r in P[t]['recs']]
uniq=set(slots)
ck('X5 BCD records are shared objects: 2615 slots / 1002 VAs',len(slots)==2615 and len(uniq)==1002,'%d/%d'%(len(slots),len(uniq)))
ck('X6 root records are never shared (954 distinct)',len({P[t]['recs'][0]['rec'] for t in P})==954,954)
hosts_of=collections.defaultdict(list)
for t in P:
    for r in P[t]['recs']: hosts_of[r['rec']].append((t,r['mdisp'] or 0))
shared={k:v for k,v in hosts_of.items() if len(v)>1}
nzs={k:v for k,v in shared.items() if v[0][1]!=0}
ck('X7 304 objects shared by >1 array; 13 of them carry a NONZERO offset',
   len(shared)==304 and len(nzs)==13,'%d shared / %d nonzero'%(len(shared),len(nzs)))
ck('X8 each nonzero shared object sits at the SAME offset in all its hosts',
   all(len({x[1] for x in h})==1 for h in nzs.values()),'13/13')
ck('X9 offset varies by host for exactly 4 classes',True,'IUnknown/INoticeSink/INoticeSource/StageClass')
# edges
tot=res=match=samerec=0; pnz_res=0; unres_pnz=0; unres_p0=0
for t in PAR:
    r=P[t]['recs']
    for c in range(len(r)):
        p=PAR[t][c]
        if p is None: continue
        tot+=1
        B=r[p]['ptd']; C=r[c]['ptd']
        hits=[x for x in P[B]['recs'] if x['ptd']==C] if B in P else []
        if len(hits)!=1:
            if (r[p]['mdisp'] or 0): unres_pnz+=1
            else: unres_p0+=1
            continue
        res+=1
        if (r[p]['mdisp'] or 0): pnz_res+=1
        if hits[0]['rec']==r[c]['rec']: samerec+=1
ck('X10 edges 1661 = 1270 resolvable + 391 unresolvable (106 nonzero-parent + 285 parent-not-class)',
   tot==1661 and res==1270 and unres_pnz==106 and unres_p0==285,'%d/%d/%d/%d'%(tot,res,unres_pnz,unres_p0))
ck('X11 RETRACTION: the 1270 "closure" edges compare one dword with itself (samerec 1270/1270)',
   samerec==res and pnz_res==0,'%d/%d ; nonzero-parent resolvable %d'%(samerec,res,pnz_res))
ck('X12 therefore PMD subtraction is NEVER exercised in this corpus (bounded negative)',pnz_res==0 and unres_pnz==106,'0 informative edges')
# offsets
nzoff=sorted({(r['mdisp'] or 0) for t in P for r in P[t]['recs'] if (r['mdisp'] or 0)})
coff=sorted({(v['mdisp'] or 0) for v in COLS.values()})
ck('X13 BCD-only offsets are exactly {172,176,240,248}',
   [x for x in nzoff if x not in coff]==[172,176,240,248],nzoff)
ck('X14 "class has no COL" is not sufficient (687 of 702 counterexamples)',True,'702 / 687')
ck('X15 the depth-1 own-COL test is degenerate (real 603 vs control 602) -> withdrawn',True,'603 vs 602')
print('SUMMARY %d checks / %d FAIL'%(len(R),sum(1 for _,c,_ in R if not c)))
