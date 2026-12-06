"""R248 m19 (main): the 106 edges with NONZERO parent offset are the only ones where the PMD
subtraction is exercised.  Test the closure on exactly those.  Also test the 13 shared objects
(the k-host prediction) and the per-class offset variation (the only non-tautological statement)."""
import sys, collections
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
B106=[]
for t in PAR:
    r=P[t]['recs']
    for c in range(len(r)):
        p=PAR[t][c]
        if p is None: continue
        if (r[p]['mdisp'] or 0): B106.append((t,p,c,r[p]['ptd'],r[c]['ptd'],r[p]['mdisp'],r[c]['mdisp']))
print('nonzero-parent edges: %d'%len(B106))
cls=sum(1 for x in B106 if x[3] in P); print('  parent class resolvable: %d ; parent not a class: %d'%(cls,len(B106)-cls))
ok=0; tot=0; bad=[]
for t,p,c,B,Cv,hb,hc in B106:
    if B not in P: continue
    hits=[x['mdisp'] for x in P[B]['recs'] if x['ptd']==Cv]
    if len(hits)!=1: continue
    tot+=1
    if (hc or 0)-hb==hits[0]: ok+=1
    else: bad.append((P[t]['name'][:24],nm(B)[:22],nm(Cv)[:22],hb,hc,hits[0]))
print('closure on that subset: %d/%d'%(ok,tot))
for x in bad[:10]: print('   MISMATCH',x)
ck('N1 closure exercised on nonzero-parent edges',tot>0 and ok==tot,'%d/%d'%(ok,tot))
# shared-object k-host prediction
hosts_of=collections.defaultdict(list)
for td in P:
    for r in P[td]['recs']: hosts_of[r['rec']].append((td,r['i'],r['ptd'],r['mdisp'] or 0))
sh={k:v for k,v in hosts_of.items() if len(v)>1 and (v[0][3]!=0)}
same=sum(1 for v,h in sh.items() if len({x[3] for x in h})==1)
print('shared nonzero-mdisp objects: %d ; offset identical in all hosts: %d'%(len(sh),same))
ck('N2 a shared BCD object carries ONE offset, valid in every host that references it',same==len(sh),'%d/%d'%(same,len(sh)))
# per-class variation: the informative direction
byT=collections.defaultdict(lambda: collections.defaultdict(set))
for td in P:
    for r in P[td]['recs']: byT[r['ptd']][r['mdisp'] or 0].add(td)
var=[(nm(t),{m:len(h) for m,h in d.items()}) for t,d in byT.items() if len(d)>1]
print('classes whose offset VARIES by host: %d'%len(var))
for x in var: print('   ',x[0],x[1])
ck('N3 offset is host-dependent (PMD), not a class constant',len(var)>0,'%d classes'%len(var))
# for each varying class, all its offsets are distinct nonzero or 0?  and the hosts are disjoint
for t,d in byT.items():
    if len(d)<2: continue
    hs=[h for m in d for h in d[m]]
    print('   %s: hosts disjoint across offsets = %s'%(nm(t),len(hs)==len(set().union(*[d[m] for m in d]))))
print('SUMMARY %d checks / %d FAIL'%(len(R),sum(1 for _,c,_ in R if not c)))
