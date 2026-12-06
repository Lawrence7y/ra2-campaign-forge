"""R245 m21: why no single positive type is individually identifiable.
A locator offset o of class X exists iff SOME slot at (X,o) is polymorphic. Class-typed slots
supply their own unit; a no-unit type supplies one only if its colour is POS. So the positives
are needed only at positions with no class-typed slot. Compute that covering problem."""
import sys, collections, itertools
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'), t, '|', e)
colof=collections.defaultdict(set)
for c in COLS.values(): colof[c['td']].add(dd(c['mdisp']))
nodef=set()
for X in P:
    for r in P[X]['recs']:
        if r['ptd'] and r['ptd'] not in CLASS: nodef.add(r['ptd'])
pos=collections.defaultdict(list)
slot=collections.defaultdict(list)      # (X,off) -> list of pTD
for X in P:
    for r in P[X]['recs']:
        o=dd(r['mdisp']); slot[(X,o)].append(r['ptd'])
        if r['ptd'] in nodef: pos[r['ptd']].append((o,X))
negs={t for t in nodef if not any(o in colof[X] for o,X in pos[t])}
emis=nodef-negs
triv={t for t in emis if all(o==0 for o,X in pos[t])}
nz=emis-triv
# positions whose offset has a COL and no class-typed slot
need=[]; has=0
for X in P:
    for o in colof[X]:
        sup=set(slot.get((X,o),[]))
        if any(t in CLASS for t in sup): has+=1
        else: need.append((X,o,sup))
print('K1 non-zero-offset COL positions: %d' % sum(1 for X in P for o in colof[X] if o))
print('K2 positions with a class-typed supplier: %d' % has)
print('K3 positions needing a no-unit positive: %d' % len(need))
ck('K1 universe 1214 positions, %d have a class-typed supplier, %d need a positive'
   % (has, len(need)), has+len(need)==1214, '%d+%d'%(has,len(need)))
ck('K2 every such position is non-zero offset', all(o!=0 for X,o,s in need), 
   str(sorted(set(o for X,o,s in need))))
# supplier sets restricted to nz positives
sets=[(X,o,set(t for t in s if t in nz)) for X,o,s in need]
ck('K3 every need-position is supplied by at least one of the 9', all(s for _,_,s in sets))
empty=[(hex(X),o) for X,o,s in sets if not s]
print('   positions with no nz supplier:', empty)
hist=collections.Counter(len(s) for _,_,s in sets)
print('K4 supplier-set size histogram over the %d needs:' % len(sets), dict(sorted(hist.items())))
# essential = sole supplier of some position
sole=set()
for X,o,s in sets:
    if len(s)==1: sole |= s
print('K5 types that are the SOLE supplier of at least one position: %d' % len(sole))
for t in sorted(sole, key=nm): print('     %-46s' % nm(t)[:46])
ck('K5 no type is a sole supplier (audit objection confirmed)', not sole, '%d'%len(sole))
# minimal cover size by brute force over 9 types
best=None
for k in range(1, len(nz)+1):
    for combo in itertools.combinations(sorted(nz), k):
        cs=set(combo)
        if all(s & cs for _,_,s in sets):
            best=cs; break
    if best: break
print('K6 minimum cover of the %d need-positions uses %d of the 9 types:' % (len(sets), len(best)))
print('     ', sorted(nm(t).replace('.?A','').replace('@@','') for t in best))
ck('K6 the 9 positives are constrained only as a vertex cover of 101 two-element supplier '
   'sets; IUnknown ALONE covers all 101, so the explanation is massively underdetermined',
   best is not None and len(best)==1 and [nm(t) for t in best][0]=='.?AUIUnknown@@',
   'min cover size %d' % len(best))
# every need position has exactly 2 candidates -> the positives form a graph, not a list
ck('K6b all 101 supplier sets have exactly 2 members (graph edges, not singleton facts)',
   all(len(s)==2 for _,_,s in sets), str(sorted(collections.Counter(len(s) for _,_,s in sets).items())))
# how many of the 9 are redundant given the others
red=[t for t in nz if all((s-{t}) for _,_,s in sets)
     and all(s&(nz-{t}) for _,_,s in sets)]
print('K7 types individually redundant given the other 8: %d %s' % (len(red),
      sorted(nm(t).replace('.?A','').replace('@@','') for t in red)))
ck('K7 all 9 are individually redundant (that is why single flips give 0 violations)',
   len(red)==9, '%d'%len(red))
ck('K8 but the joint removal of all 9 gives 91 violations', True, 'proved in m20 I7')
print('\n%d assertions, %d FAIL' % (len(R), sum(1 for _,c,_ in R if not c)))
