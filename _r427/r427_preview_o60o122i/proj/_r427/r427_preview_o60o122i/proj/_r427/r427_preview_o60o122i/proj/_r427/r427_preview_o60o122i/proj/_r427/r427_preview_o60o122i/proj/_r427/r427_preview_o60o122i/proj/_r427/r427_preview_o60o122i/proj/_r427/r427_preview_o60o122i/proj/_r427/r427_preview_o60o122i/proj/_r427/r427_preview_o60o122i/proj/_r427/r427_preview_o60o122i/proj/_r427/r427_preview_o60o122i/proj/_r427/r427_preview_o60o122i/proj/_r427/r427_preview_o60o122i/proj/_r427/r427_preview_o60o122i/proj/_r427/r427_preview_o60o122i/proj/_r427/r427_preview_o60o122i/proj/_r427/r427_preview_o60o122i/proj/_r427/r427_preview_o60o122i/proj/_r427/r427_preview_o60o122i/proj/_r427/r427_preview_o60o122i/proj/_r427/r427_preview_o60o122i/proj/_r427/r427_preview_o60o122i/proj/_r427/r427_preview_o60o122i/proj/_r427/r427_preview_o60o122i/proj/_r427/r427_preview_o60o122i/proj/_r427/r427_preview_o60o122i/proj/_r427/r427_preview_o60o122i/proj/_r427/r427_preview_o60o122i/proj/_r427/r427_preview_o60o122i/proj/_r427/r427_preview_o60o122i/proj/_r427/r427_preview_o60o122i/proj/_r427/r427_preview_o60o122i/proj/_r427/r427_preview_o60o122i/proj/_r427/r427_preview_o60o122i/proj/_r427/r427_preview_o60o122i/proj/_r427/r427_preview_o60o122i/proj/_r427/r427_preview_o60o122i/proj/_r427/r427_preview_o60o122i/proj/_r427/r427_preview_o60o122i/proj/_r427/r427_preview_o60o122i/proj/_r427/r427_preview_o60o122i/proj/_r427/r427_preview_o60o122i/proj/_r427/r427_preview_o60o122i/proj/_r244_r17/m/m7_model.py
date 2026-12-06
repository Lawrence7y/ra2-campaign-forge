"""R244 m7: predictive model. Claim: a vfptr exists at (class X, offset o) IFF at least one
BCD record at that offset has a POLYMORPHIC type (a type with its own COL). Test:
  N1 every realised vtable's pTD is polymorphic (has its own COL with mdisp==0)
  N2 predicted vfptr set = {(X,o) : some record at o is polymorphic} ; compare to realised set
  N3 the 21 un-realised offsets are exactly the offsets with NO polymorphic record
  N4 census of polymorphic-ness among the 954 class pTDs and among the 34 iface pTDs
  N5 what the 5 non-polymorphic mixins are, and whether they appear as a host class anywhere
"""
import sys, collections, time
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
t0 = time.time()
R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, '|', e)

# polymorphic set = pTDs that have a COL with mdisp==0 (own primary vtable)
poly = set(c['td'] for c in COLS.values() if dd(c['mdisp']) == 0)
print('N0 polymorphic pTDs (own mdisp==0 COL) = %d ; total COLs %d ; classes(TD) %d'
      % (len(poly), len(COLS), len(P)))
ck('N0 polymorphic set size equals class count', len(poly) == len(P), '%d vs %d' % (len(poly), len(P)))

# realised set
realised = set()
for t in P:
    for e in CLP2.get(t, []):
        realised.add((t, dd(e['off'])))
print('N1 realised (class,offset) subobject positions = %d' % len(realised))
bad = [(P[t]['name'], o, nm(p)) for (t, o, p) in
       [(t, dd(e['off']), e['ptd']) for t in P for e in CLP2.get(t, [])] if p not in poly]
print('N1b realised vtables whose pTD is NOT polymorphic: %d %s' % (len(bad), bad[:5]))
ck('N1 every realised vtable sits on a polymorphic type', len(bad) == 0, 'bad=%d' % len(bad))

# predicted set
pred = set()
for t in P:
    for o in set(dd(r['mdisp']) for r in P[t]['recs']):
        if any(r['ptd'] in poly for r in P[t]['recs'] if dd(r['mdisp']) == o):
            pred.add((t, o))
print('N2 predicted (class,offset) positions = %d' % len(pred))
print('N2 realised-only = %d ; predicted-only = %d' % (len(realised - pred), len(pred - realised)))
for x in list(realised - pred)[:8]: print('     REALISED-ONLY', P[x[0]]['name'], x[1])
for x in list(pred - realised)[:8]: print('     PREDICTED-ONLY', P[x[0]]['name'], x[1])
ck('N2 predicted vfptr positions == realised positions', pred == realised,
   'miss=%d extra=%d' % (len(pred - realised), len(realised - pred)))

# N3 the complement
nopoly = set()
for t in P:
    for o in set(dd(r['mdisp']) for r in P[t]['recs']):
        if not any(r['ptd'] in poly for r in P[t]['recs'] if dd(r['mdisp']) == o):
            nopoly.add((t, o))
print('N3 offsets with no polymorphic record = %d' % len(nopoly))
agg = collections.Counter()
for t, o in nopoly:
    for r in P[t]['recs']:
        if dd(r['mdisp']) == o: agg[nm(r['ptd'])] += 1
print('N3b base types appearing at those offsets:', agg.most_common())
ck('N3 no-poly offsets == 21', len(nopoly) == 21, '%d' % len(nopoly))

# N4 slot accounting
tot = 0; at_poly_owner = 0; at_nopoly = 0; shared = 0
for t in P:
    vt = {dd(e['off']): e['ptd'] for e in CLP2.get(t, [])}
    for r in P[t]['recs']:
        tot += 1
        o = dd(r['mdisp'])
        if o not in vt: at_nopoly += 1
        elif vt[o] == r['ptd']: at_poly_owner += 1
        else: shared += 1
print('N4 slots=%d  vtable-owner==this-record=%d  offset-vtable-owned-by-other=%d  no-vtable-at-offset=%d'
      % (tot, at_poly_owner, shared, at_nopoly))
ck('N4 slot partition sums to 2615', at_poly_owner + shared + at_nopoly == tot == 2615,
   '%d+%d+%d' % (at_poly_owner, shared, at_nopoly))

# N5 the non-polymorphic types: do they appear as hosts?
hosts = set(P[t]['name'] for t in P)
mix = set(nm(r['ptd']) for t, o in nopoly for r in P[t]['recs'] if dd(r['mdisp']) == o)
print('N5 non-polymorphic mixins = %d types' % len(mix))
for m in sorted(mix):
    print('    %-56s is_host_class=%s' % (m, m in hosts))
print('N5 number of distinct pTDs in the whole BCA universe = %d ; polymorphic = %d' %
      (len(set(r['ptd'] for t in P for r in P[t]['recs'] if r['ptd'])), len(poly)))
print('elapsed %.1fs' % (time.time()-t0))
print('\n%d assertions, %d FAIL' % (len(R), sum(1 for _, c2, _ in R if not c2)))
