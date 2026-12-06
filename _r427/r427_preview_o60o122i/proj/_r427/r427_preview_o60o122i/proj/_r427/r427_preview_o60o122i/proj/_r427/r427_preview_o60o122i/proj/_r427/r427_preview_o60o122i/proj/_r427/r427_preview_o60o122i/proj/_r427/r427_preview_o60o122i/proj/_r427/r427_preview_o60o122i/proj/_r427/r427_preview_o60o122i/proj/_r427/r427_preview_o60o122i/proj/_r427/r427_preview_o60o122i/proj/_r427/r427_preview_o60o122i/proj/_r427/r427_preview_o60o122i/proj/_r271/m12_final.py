#!/usr/bin/env python3
# R271 m12: final consumer characterization on the verified-complete site table
# (m7_sites.tsv: 69665 absolute .data operands, 4536/4536 unit slots covered, 0 bad-byte skips
# beyond the 66 single bytes skipped). Questions:
#  C1 who reads unit slots, excluding the 252 unit constructors themselves
#  C2 is there ANY cross-unit iteration (one function reading >=3 different units)?
#  C3 do consumers site at the same unit-internal offsets as the ctor writes?
#  C4 controls: random .data address baseline; read-site rate inside vs outside ctor bodies
import collections, bisect, random

BASE = '/home/t628/projects/ra2-campaign-forge'
units, slot2unit, unitof = [], {}, {}
for line in open(BASE + '/_r271/m2_units.tsv'):
    u, ea, cnt, sl = line.rstrip('\n').split('\t')
    slots = [int(x, 16) for x in sl.split(',')]
    units.append((int(u), int(ea, 16), slots))
    for k, s in enumerate(slots):
        slot2unit.setdefault(s, []).append((int(u), k+1)); unitof[s] = int(u)

UNIT_CTOR = {ea for _, ea, _ in units}
print('UNITS', len(units), 'UNIT_SLOTS', len(slot2unit))

rows = []
for line in open(BASE + '/_r271/m7_sites.tsv'):
    a, d, rw, en, mp = line.rstrip('\n').split('\t')
    rows.append((int(a, 16), int(d, 16), rw, None if en == '-' else int(en, 16)))
print('SITES', len(rows))
IN = [r for r in rows if r[3] is not None]
OUT = [r for r in rows if r[3] is None]
print('IN_CTOR_BODY', len(IN), 'OUTSIDE', len(OUT))
out_read = [r for r in OUT if r[2] == 'R']
print('OUTSIDE_READS', len(out_read), 'distinct_slots', len({r[1] for r in out_read}))

# C1: readers of unit slots outside ctor bodies
hits = [r for r in out_read if r[1] in slot2unit]
print('C1 OUTSIDE_READS_OF_UNIT_SLOTS', len(hits), 'slots', len({r[1] for r in hits}),
      'units', len({unitof[r[1]] for r in hits}), 'of 252')
byfunc = collections.defaultdict(lambda: {'sites': 0, 'slots': set(), 'units': set()})
for a, d, rw, en in hits:
    f = (a >> 12)  # coarse bucket; refined below by prologue
    byfunc[f]['sites'] += 1; byfunc[f]['slots'].add(d); byfunc[f]['units'].add(unitof[d])

# C2: unit-internal offset consistency  (ctor writes vs outside reads)
print('C2 unit-internal pos: ctor writes vs outside reads')
wpos = collections.Counter(); rpos = collections.Counter()
for a, d, rw, en in IN:
    for u, p in slot2unit.get(d, []):
        if rw == 'W': wpos[p] += 1
for a, d, rw, en in hits:
    for u, p in slot2unit.get(d, []): rpos[p] += 1
print('  ctor write pos hist', sorted(wpos.items()))
print('  outside read pos hist', sorted(rpos.items()))

# C3: how many DISTINCT units does the busiest outside reader touch
per_slot = collections.Counter(r[1] for r in hits)
top = per_slot.most_common(10)
print('C3 hottest unit slots read from outside:')
for s, n in top:
    print('   slot %x unit %d pos %s  %d outside reads' % (s, unitof[s], slot2unit[s], n))

# C4 controls
random.seed(271)
allslots = sorted(slot2unit)
d = [r for r in out_read if r[1] not in slot2unit]
print('C4 baseline: outside reads to NON-unit .data slots', len(d),
      'distinct', len({r[1] for r in d}))
tot_slots = 0x87e000 - 0x812000
print('   unit slots %d / .data dword slots %d = %.2f%% of .data'
      % (len(allslots), tot_slots//4, 100.0*len(allslots)/(tot_slots//4)))
print('   unit-slot read sites %d / outside read sites %d = %.2f%%'
      % (len(hits), len(out_read), 100.0*len(hits)/max(1, len(out_read))))

# C5: do the 17 vtable-held entries' unit slots get read anywhere?
VT = [54, 178, 182, 185, 199, 201, 202, 204, 210, 217, 223, 1910, 2215, 2570, 2729, 2993, 3869]
vtslots = {s for s in slot2unit if unitof[s] in VT}
print('C5 vtable-held units', len(VT), 'their slots', len(vtslots),
      'read from outside:', len(vtslots & {r[1] for r in hits}))
# and: are the 17 in the 252-unit set at all?
print('C5 vtable indices inside 252 unit coverage:',
      sorted(set(VT) & {u for u, _, _ in units}))
sr = [179,180,181,1756,1757,2349,2452,2454,2544,2982,3488,3489,3507,3508,3511,3512,3513,3514]
print('C5 single-ret indices inside unit coverage:', sorted(set(sr) & {u for u,_,_ in units}))
