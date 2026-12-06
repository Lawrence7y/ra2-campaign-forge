"""R244 m11: why exactly 21 (class,offset) positions lack a vtable (and 2 more slots that
share a duplicate offset)? Test the COMDAT-folded-foreign-record explanation, non-circularly:
  S1 host-count of each BCD record (in how many classes' BCA it appears)
  S2 the 21 missing positions: record address, pTD, host-count, host class
  S3 set of classes that reference ANY type in the 34 no-CHD types; compare to the deviant set
  S4 control: host-count distribution for records in realised positions
  S5 are the 21 records' pTDs used at OTHER offsets somewhere (i.e. the type is real elsewhere)?
"""
import sys, collections, time
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
t0 = time.time()
R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, '|', e)

allptd = set()
for X in P:
    for r in P[X]['recs']:
        if r['ptd']: allptd.add(r['ptd'])
nochd = allptd - set(P)
print('S0 distinct BCA pTDs=%d ; with own CHD=%d ; without=%d' % (len(allptd), len(P), len(nochd)))

hostcnt = collections.Counter()
for X in P:
    for r in P[X]['recs']:
        if r['rec']: hostcnt[r['rec']] += 1
print('S1 record host-count histogram:', collections.Counter(hostcnt.values()).most_common())

realised = {}
for X in P:
    for e in CLP2.get(X, []):
        realised[(X, dd(e['off']))] = e['ptd']
missing = []
for X in P:
    offs = set(dd(r['mdisp']) for r in P[X]['recs'])
    for o in sorted(offs):
        if (X, o) not in realised:
            for r in P[X]['recs']:
                if dd(r['mdisp']) == o: missing.append((X, o, r))
print('S2 missing (class,offset,record) triples = %d over %d positions'
      % (len(missing), len(set((m[0], m[1]) for m in missing))))
for X, o, r in missing:
    print('   %-46s off=%-5d rec=%s hosts=%-2d pTD=%-46s pTDhasCHD=%s' %
          (P[X]['name'], o, hex(r['rec']) if r['rec'] else None, hostcnt[r['rec']],
           nm(r['ptd']), r['ptd'] in P))

cls_nochd = set(X for X in P if any(r['ptd'] in nochd for r in P[X]['recs']))
cls_missing = set(m[0] for m in missing)
print('S3 classes referencing >=1 no-CHD type: %d' % len(cls_nochd))
print('S3 classes with a missing position:      %d' % len(cls_missing))
print('S3 classes with missing but NO no-CHD ref: %s' % [P[x]['name'] for x in cls_missing - cls_nochd])
print('S3 classes with no-CHD ref but NO missing: %d %s' % (
    len(cls_nochd - cls_missing), [P[x]['name'] for x in list(cls_nochd - cls_missing)[:8]]))
ck('S3 every missing position involves a no-CHD type', not (cls_missing - cls_nochd),
   '%d' % len(cls_missing - cls_nochd))

# S4 host count of records at realised positions, split by "vtable owner" vs "shared"
own = collections.Counter(); shr = collections.Counter(); mis = collections.Counter()
for X in P:
    vt = {dd(e['off']): e['ptd'] for e in CLP2.get(X, [])}
    for r in P[X]['recs']:
        o = dd(r['mdisp'])
        if o not in vt: mis[hostcnt[r['rec']]] += 1
        elif vt[o] == r['ptd']: own[hostcnt[r['rec']]] += 1
        else: shr[hostcnt[r['rec']]] += 1
print('S4 host-count of vtable-owner records:', dict(own))
print('S4 host-count of shared-slot records :', dict(shr))
print('S4 host-count of missing-slot records:', dict(mis))

# S5: is the type real elsewhere?
for X, o, r in missing:
    other = [(P[Y]['name'], dd(x['mdisp'])) for Y in P for x in P[Y]['recs'] if x['ptd'] == r['ptd']]
    print('S5 %-40s appears %d times in BCA; offsets=%s' % (nm(r['ptd']), len(other), sorted(set(x[1] for x in other))))
print('elapsed %.1fs' % (time.time()-t0))
print('\n%d assertions, %d FAIL' % (len(R), sum(1 for _, c2, _ in R if not c2)))
