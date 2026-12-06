"""R248 m16 (main, mandatory re-compute of audit findings per rule D).
V1 is the child BCD pointer in H's array the SAME object as C's node in B's own array?  (audit says 1270/1270)
V2 do all 1270 resolvable edges have parent mdisp == 0, and are the 106 nonzero-parent edges all in the 391?
V3 391 decomposition = 106 nonzero-parent + 285 zero-parent-non-class?
V4 per-class mdisp shuffle control, denominator-matched recompute (audit says 66/453)
V5 A6: hosts whose BCA mdisp set is {0} (audit says 58 of 142) and the restricted 4/84 with permutation."""
import sys, collections, random, json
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
assert all(v is not None for v in PAR.values())
# ---- V1/V2/V3
tot=res=match=samerec=0; pm0=0; res_pnz=0; unres=0; unres_pnz=0; unres_nonclass=0; unres_z_nonclass=0
for t in PAR:
    r=P[t]['recs']
    for c in range(len(r)):
        p=PAR[t][c]
        if p is None: continue
        tot+=1
        B=r[p]['ptd']; C=r[c]['ptd']
        if B not in P:
            unres+=1; unres_nonclass+=1
            if (r[p]['mdisp'] or 0): unres_pnz+=1
            continue
        hits=[x for x in P[B]['recs'] if x['ptd']==C]
        if len(hits)!=1:
            unres+=1
            if (r[p]['mdisp'] or 0): unres_pnz+=1
            continue
        res+=1
        if (r[p]['mdisp'] or 0): res_pnz+=1
        v=hits[0]['mdisp'] or 0
        d=(r[c]['mdisp'] or 0)-(r[p]['mdisp'] or 0)
        if d==v: match+=1
        if hits[0]['rec']==r[c]['rec']: samerec+=1
print('V1 edges %d ; resolvable %d ; child record IS the same BCD object as C node in B array: %d'%(tot,res,samerec))
ck('V1 the closure compares one dword with itself (audit: samerec==resolvable)',samerec==res,'%d/%d'%(samerec,res))
print('V2 resolvable edges with parent mdisp!=0 : %d ; unresolvable with parent mdisp!=0 : %d'%(res_pnz,unres_pnz))
ck('V2 all 1270 resolvable edges have parent mdisp==0 -> closure never exercises the subtraction',
   res_pnz==0,'%d nonzero-parent resolvable'%res_pnz)
print('V3 unresolvable %d = nonzero-parent %d + zero-parent %d (of which parent-not-a-class %d)'
      %(unres,unres_pnz,unres-unres_pnz,unres_nonclass))
ck('V3 391 = 106 nonzero-parent + 285 parent-not-class',unres==391 and unres_pnz==106 and unres_nonclass==285,
   '%d / %d / %d'%(unres,unres_pnz,unres_nonclass))
# ---- V4 denominator-matched scramble
random.seed(20261117)
mshuf={}
for t in P:
    r=[dict(x) for x in P[t]['recs']]; ms=[x['mdisp'] for x in r]; random.shuffle(ms)
    for x,m in zip(r,ms): x['mdisp']=m
    mshuf[t]=r
def rate(getm):
    tot=res=match=deg=dgm=0
    for t in PAR:
        r=getm(t)
        for c in range(len(r)):
            p=PAR[t][c]
            if p is None: continue
            tot+=1
            B=r[p]['ptd']; C=r[c]['ptd']
            if B not in P: continue
            hits=[x['mdisp'] for x in P[B]['recs'] if x['ptd']==C]   # expected value NOT shuffled
            if len(hits)!=1: continue
            v=hits[0]; res+=1
            d=(r[c]['mdisp'] or 0)-(r[p]['mdisp'] or 0)
            if d==v: match+=1
            if d!=0 or v!=0:
                deg+=1
                if d==v: dgm+=1
    return tot,res,match,deg,dgm
print('V4 real   (tot,res,match,deg,degmatch) =',rate(lambda t:P[t]['recs']))
print('V4 shuffle(tot,res,match,deg,degmatch) =',rate(lambda t:mshuf[t]))
# ---- V5 A6
J=json.load(open('/home/t628/projects/ra2-campaign-forge/_r248_r17/e1/embed.json'))
det=J['S4']['detail'] if 'detail' in J.get('S4',{}) else None
print('V5 embed.json S4 keys:',list(J['S4'])[:8])
if det:
    H=[d for d in det if d.get('H')]
    print('V5 detail %d ; funcs %d ; H %d'%(len(det),len({d['func'] for d in det}),len(H)))
    ms={t:{r['mdisp'] or 0 for r in P[t]['recs']} for t in P if t in {d['host_td'] for d in H}}
    never=[d for d in H if len(ms.get(d['host_td'],set()))==1]
    elig=[d for d in H if len(ms.get(d['host_td'],set()))>1]
    hits=sum(1 for d in elig if d['disp'] in ms.get(d['host_td'],set()))
    print('V5 hosts whose BCA offsets are all 0 (can never hit): %d ; eligible %d ; hits %d'%(len(never),len(elig),hits))
    random.seed(11); dist=[]
    for _ in range(20000):
        k=sum(1 for d in elig if random.choice(sorted({x['mdisp'] or 0 for x in P[d['host_td']]['recs']}))==d['disp'])
        dist.append(k)
    dist.sort(); pv=sum(1 for x in dist if x<=hits)/len(dist)
    print('V5 permutation on the eligible set: median %d ; P(X<=real) = %.3f'%(dist[10000],pv))
    ck('V5 attribution channel has NO discriminating power (not "below random")',pv>0.05,'p=%.3f'%pv)
print('SUMMARY %d checks / %d FAIL'%(len(R),sum(1 for _,c,_ in R if not c)))
