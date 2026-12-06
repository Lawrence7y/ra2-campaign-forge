"""R248 s6 (main): break down the 391 non-matching closure edges; make the accounting airtight."""
import sys, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
def parse_sub(recs):
    n=len(recs); par=[None]*n
    def go(i):
        k=recs[i]['ncont'] or 0; j=i+1
        while j<=i+k: par[j]=i; j=go(j)
        return j
    return par if go(0)==n else None
PAR={td:parse_sub(P[td]['recs']) for td in P}
assert all(v is not None for v in PAR.values())
cnt=collections.Counter(); ex=collections.defaultdict(list)
for td in PAR:
    recs=P[td]['recs']
    for c in range(len(recs)):
        p=PAR[td][c]
        if p is None: continue
        B=recs[p]['ptd']; C=recs[c]['ptd']
        if B not in P: cnt['B_not_class']+=1; continue
        hits=[x for x in P[B]['recs'] if x['ptd']==C]
        if len(hits)==0: cnt['B_BCA_lacks_C']+=1; ex['lacks'].append((P[td]['name'],nm(B),nm(C)))
        elif len(hits)>1: cnt['B_BCA_C_ambiguous']+=1; ex['amb'].append((P[td]['name'],nm(B),nm(C),[h['mdisp'] for h in hits]))
        else:
            v=hits[0]['mdisp'] or 0
            d=(recs[c]['mdisp'] or 0)-(recs[p]['mdisp'] or 0)
            cnt['resolved_match' if d==v else 'resolved_mismatch']+=1
            if d!=v: ex['mis'].append((P[td]['name'],nm(B),nm(C),recs[p]['mdisp'],recs[c]['mdisp'],v))
            if d==v and d!=0: cnt['resolved_match_nonzero']+=1
print('edge accounting:',dict(cnt),'total',sum(cnt.values()))
for k in ('lacks','amb','mis'):
    print(k,'sample(<=6):')
    for x in ex[k][:6]: print('   ',x)
