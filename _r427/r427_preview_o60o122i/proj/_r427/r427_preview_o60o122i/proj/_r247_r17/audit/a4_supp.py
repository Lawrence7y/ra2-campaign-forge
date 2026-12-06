"""R247-A1 supplement: what makes C6's control weak/strong, and offset-4 population."""
import sys, collections, random
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib
def Q(*a): print(' '.join(str(x) for x in a))
def slots(v):
    n=0
    while n<8192:
        t=rd32(v+4*n)
        if t is None or lib.sec_of(t)!='.text': break
        n+=1
    return n
colof=collections.defaultdict(set)
for p,c in COLS.items(): colof[c['td']].add(dd(c['mdisp']))
pos=collections.defaultdict(list)
for X in P:
    for r in P[X]['recs']:
        if r['ptd']: pos[(X,dd(r['mdisp']))].append(r)
obs={k for k in pos if k[1] in colof[k[0]]}
def tg(k):
    c=[r for r in pos[k] if dd(r['mdisp'])==k[1]]
    if len(c)>1:
        top=max(r['ncont'] for r in c); c=[r for r in c if r['ncont']==top]
    return c[0]['ptd'] if len(c)==1 else None
TGT={k:tg(k) for k in pos}
def vt_of(X,m):
    for p in P[X]['cols']:
        if dd(COLS[p]['mdisp'])==m:
            vs=VTS.get(p,[]); return vs[0] if len(vs)==1 else None
def primvt(T): return vt_of(T,0) if T in P else None
cls_pos=[k for k in obs if k[1]!=0 and TGT[k] in CLASS]
Q('S1 distinct class targets among 159: %d ;; multiplicity top: %s'
  % (len({TGT[k] for k in cls_pos}),collections.Counter(nm(TGT[k])[:26] for k in cls_pos).most_common(6)))
Q('S1 distinct hosts among 159: %d ;; offsets: %s' % (len({k[0] for k in cls_pos}),dict(sorted(collections.Counter(k[1] for k in cls_pos).items()))))
Q('S1 slot count of all 159 position vtables: %s' % dict(collections.Counter(slots(vt_of(*k)) for k in cls_pos)))
# rival test: every OTHER class record in the same host
riv=0; rivmatch=0; rivals=collections.Counter(); exact_unique=0
for k in cls_pos:
    X,m=k; T=TGT[k]; v=vt_of(X,m); mine=slots(v); seen=set()
    for r in P[X]['recs']:
        T2=r['ptd']
        if T2==T or T2 not in CLASS or dd(r['mdisp'])==m: continue
        if T2 in seen: continue
        seen.add(T2); rivals[len(seen)]+=1; riv+=1
        v0=primvt(T2)
        if v0 and slots(v0)==mine: rivmatch+=1
    if not any(primvt(T2) and slots(primvt(T2))==mine for T2 in seen): exact_unique+=1
Q('S2 rival (=other distinct classes in the same host BCA) tests=%d ; rival slot-count matches=%d (%.3f) ; positions where NO rival matches=%d/%d'
  % (riv,rivmatch,rivmatch/max(riv,1),exact_unique,len(cls_pos)))
# neighbour control decomposition
hc=collections.Counter(); hmatch=collections.Counter()
for k in cls_pos:
    X,m=k; r=P[X]['recs']; i=[j for j,x in enumerate(r) if dd(x['mdisp'])==m and x['ptd']==TGT[k]][0]
    for j in (i+1,i-1):
        if 0<=j<len(r):
            T2=r[j]['ptd']
            if T2 in CLASS:
                nmn=nm(T2)[:26]; hc[nmn]+=1
                v0=primvt(T2)
                if v0 and slots(v0)==slots(vt_of(X,m)): hmatch[nmn]+=1
Q('S3 neighbour classes (with repeats): %s ;; matches: %s' % (dict(hc),dict(hmatch)))
# offset-4/36/172/176/240/248 population by kind
nodef={r['ptd'] for X in P for r in P[X]['recs'] if r['ptd'] and r['ptd'] not in CLASS}
NEG={0x84a860,0x84a838,0x817ab8,0x817ad8,0x845e30}
h2={}
for p,c in COLS.items():
    mm=dd(c['mdisp'])
    if mm!=0:
        cd=pick(bcds(c),mm)
        if len(cd)==1: h2[(c['td'],mm)]=cd[0]['td']
OWN={t for t in h2.values() if t not in CLASS}
def lab(t): return 'CLASS' if t in CLASS else 'NEG' if t in NEG else 'OWN' if t in OWN else 'nounit-other'
oft=collections.defaultdict(collections.Counter)
for X in P:
    for r in P[X]['recs']:
        if r['ptd']: oft[dd(r['mdisp'])][lab(r['ptd'])]+=1
Q('S4 every offset in the BCA universe x record-label:')
for m in sorted(oft): Q('   m=%-6d %s' % (m,dict(sorted(oft[m].items()))))
Q('S5 offset histogram of the 101 no-unit-target (OWN-owning) positions: %s'
  % dict(sorted(collections.Counter(k[1] for k in obs if k[1]!=0 and TGT[k] not in CLASS).items())))
Q('S6 OWN types and the offsets they own: %s'
  % {nm(t)[:24]:sorted({k[1] for k in obs if TGT[k]==t}) for t in OWN})
Q('S7 how many of the 96 offset-4 records belong to NEG: %d' % sum(1 for X in P for r in P[X]['recs'] if dd(r['mdisp'])==4 and r['ptd'] in NEG))
Q('S8 NEG positions: is the NEG TD also the leftmost record (index 0 of the position)? %s'
  % collections.Counter(len(pos[k]) for k in {(X,dd(r['mdisp'])) for X in P for r in P[X]['recs'] if r['ptd'] in NEG}))
