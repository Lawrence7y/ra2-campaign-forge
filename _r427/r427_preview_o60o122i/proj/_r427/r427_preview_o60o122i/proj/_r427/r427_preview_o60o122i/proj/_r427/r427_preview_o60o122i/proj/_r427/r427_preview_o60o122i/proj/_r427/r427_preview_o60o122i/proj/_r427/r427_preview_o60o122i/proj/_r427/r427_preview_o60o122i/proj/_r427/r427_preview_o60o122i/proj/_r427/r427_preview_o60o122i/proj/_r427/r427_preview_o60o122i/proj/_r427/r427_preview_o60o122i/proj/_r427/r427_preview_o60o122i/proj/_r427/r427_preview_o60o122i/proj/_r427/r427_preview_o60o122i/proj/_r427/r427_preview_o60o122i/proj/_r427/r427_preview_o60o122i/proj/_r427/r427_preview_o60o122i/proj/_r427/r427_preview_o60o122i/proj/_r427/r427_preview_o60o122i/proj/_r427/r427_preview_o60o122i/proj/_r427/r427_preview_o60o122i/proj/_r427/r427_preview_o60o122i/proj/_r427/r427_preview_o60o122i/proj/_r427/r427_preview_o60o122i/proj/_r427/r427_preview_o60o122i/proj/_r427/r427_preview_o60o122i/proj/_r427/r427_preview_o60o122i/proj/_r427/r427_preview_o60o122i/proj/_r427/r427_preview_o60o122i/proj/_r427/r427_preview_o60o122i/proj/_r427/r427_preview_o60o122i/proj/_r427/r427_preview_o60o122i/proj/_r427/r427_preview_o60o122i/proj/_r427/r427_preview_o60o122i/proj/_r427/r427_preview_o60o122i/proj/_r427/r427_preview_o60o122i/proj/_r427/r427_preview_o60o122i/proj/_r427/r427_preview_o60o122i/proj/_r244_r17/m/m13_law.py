"""R244 m13: the exact vfptr-emission law, tested both directions.

Candidates for "the CLP2 owner pTD is a no-CHD type" (m8 P2b's 101) are an ARTIFACT of the
tie-break in m3_layout.pick() (max ncont among records sharing an offset), not a law break.
Law L: a vfptr is emitted at (host X, offset o) IFF at least one BCD record of X at offset o
has a pTD that is a class with its own CHD in the image; the 5 non-virtual types emit none.
"""
import sys, collections, time
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
t0 = time.time()
R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, '|', e)

realised = set()
for X in P:
    for e in CLP2.get(X, []): realised.add((X, dd(e['off'])))
allpos = set()
recat = collections.defaultdict(list)
for X in P:
    for r in P[X]['recs']:
        if not r['ptd']: continue
        k = (X, dd(r['mdisp']))
        allpos.add(k); recat[k].append(r)
print('U1 distinct (host,offset) positions = %d ; realised = %d ; gap = %d'
      % (len(allpos), len(realised), len(allpos) - len(realised)))

pred = set(k for k, rs in recat.items() if any(r['ptd'] in P for r in rs))
print('U2 positions with >=1 CHD-class record = %d' % len(pred))
print('U2b realised-only = %d ; predicted-only = %d' % (len(realised - pred), len(pred - realised)))
for x in sorted(realised - pred)[:12]:
    print('     REALISED-ONLY %-46s off=%-5d recs=%s' % (P[x[0]]['name'], x[1],
          [(nm(r['ptd']), r['ncont']) for r in recat[x]]))
for x in sorted(pred - realised)[:12]:
    print('     PRED-ONLY    %-46s off=%-5d recs=%s' % (P[x[0]]['name'], x[1],
          [(nm(r['ptd']), r['ncont']) for r in recat[x]]))
ck('U2 vfptr emitted exactly where a CHD-class record exists', pred == realised,
   'ronly=%d ponly=%d' % (len(realised - pred), len(pred - realised)))

# U3: the artifact test -- for the 101 positions whose CLP2 owner is a no-CHD type, is there
# also a CHD-class record at the same offset?
bad = []
for X in P:
    vt = {dd(e['off']): e['ptd'] for e in CLP2.get(X, [])}
    for o, p in vt.items():
        if p not in P:
            others = [r['ptd'] for r in P[X]['recs'] if dd(r['mdisp']) == o and r['ptd'] in P]
            if not others: bad.append((P[X]['name'], o, nm(p)))
print('U3 CLP2-owner-is-interface positions WITHOUT a CHD-class record at the same offset: %d' % len(bad))
for b in bad[:8]: print('     ', b)
ck('U3 the 101 interface-owned vtables always co-occur with a CHD class record', not bad)

# U4: multiplicity at shared offsets
mc = collections.Counter(len(v) for v in recat.values())
print('U4 records-per-position histogram:', dict(sorted(mc.items())))
multi = [k for k, v in recat.items() if len(v) > 1]
print('U4 positions with >1 record = %d ; of which realised %d' % (len(multi), sum(1 for k in multi if k in realised)))
ck('U4 every multi-record position is realised', all(k in realised for k in multi),
   '%d' % sum(1 for k in multi if k not in realised))

# U5: gap positions in full, with the dead-type names only
gap = sorted(allpos - realised)
print('U5 the %d gap positions:' % len(gap))
for k in gap:
    print('   %-46s off=%-5d all-records-nonvirtual=%s recs=%s' % (
        P[k[0]]['name'], k[1], all(r['ptd'] not in P for r in recat[k]),
        [(nm(r['ptd']), r['ptd'] in P) for r in recat[k]]))
ck('U5 every gap position has only non-CHD records',
   all(all(r['ptd'] not in P for r in recat[k]) for k in gap))

# U6: pTD census of the gap records and their host-count
hc = collections.Counter()
for X in P:
    for r in P[X]['recs']:
        if r['rec']: hc[r['rec']] += 1
print('U6 gap record types with host counts:')
seen = {}
for k in gap:
    for r in recat[k]:
        seen.setdefault(nm(r['ptd']), (hex(r['rec']) if r['rec'] else None, hc[r['rec']], r['ncont'], r['attr']))
for k, v in seen.items(): print('   %-56s rec=%s hosts=%d ncont=%d attr=%d' % (k, v[0], v[1], v[2], v[3]))
print('U7 ncont of every gap record:', collections.Counter(r['ncont'] for k in gap for r in recat[k]))
print('U7b attr of every gap record:', collections.Counter(r['attr'] for k in gap for r in recat[k]))
print('elapsed %.1fs' % (time.time()-t0))
print('\n%d assertions, %d FAIL' % (len(R), sum(1 for _, c2, _ in R if not c2)))
