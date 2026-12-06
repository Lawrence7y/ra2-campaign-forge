#!/usr/bin/env python3
# R271 m13: DECISIVE. If the 3944-entry table at 0x812000 has zero code references (m10/m11,
# two independent tools), then either (a) the 252-unit ctor bodies never run and the unit slots
# must be written by someone else, or (b) the ctor bodies do run and the table IS read in some
# way we have not captured. Discriminator: who WRITES the 4536 unit slots?
import collections

BASE = '/home/t628/projects/ra2-campaign-forge'
slot2unit = {}
for line in open(BASE + '/_r271/m2_units.tsv'):
    u, ea, cnt, sl = line.rstrip('\n').split('\t')
    for k, s in enumerate(int(x, 16) for x in sl.split(',')):
        slot2unit.setdefault(s, []).append((int(u), k+1))
alls = set(slot2unit)
print('UNIT_SLOTS', len(alls))

w_in = collections.Counter(); w_out = collections.Counter()
in_slots = set(); out_slots = set()
reads = collections.Counter()
for line in open(BASE + '/_r271/m7_sites.tsv'):
    a, d, rw, en, mp = line.rstrip('\n').split('\t')
    d = int(d, 16)
    if d not in alls: continue
    if rw == 'W':
        if en != '-': w_in[d] += 1; in_slots.add(d)
        else: w_out[d] += 1; out_slots.add(d)
    else:
        reads[d] += 1
print('WRITES_INSIDE_CTOR_BODIES  sites=%d slots=%d' % (sum(w_in.values()), len(in_slots)))
print('WRITES_OUTSIDE_CTOR_BODIES sites=%d slots=%d' % (sum(w_out.values()), len(out_slots)))
print('SLOTS_WITH_NO_WRITE_AT_ALL', len(alls - in_slots - out_slots))
print('SLOTS_WRITTEN_ONLY_INSIDE', len(in_slots - out_slots))
print('SLOTS_WRITTEN_ONLY_OUTSIDE', len(out_slots - in_slots))
print('SLOTS_WRITTEN_BOTH', len(in_slots & out_slots))
print('--- sample outside writes ---')
n = 0
for line in open(BASE + '/_r271/m7_sites.tsv'):
    a, d, rw, en, mp = line.rstrip('\n').split('\t')
    if rw == 'W' and en == '-' and int(d, 16) in alls:
        print('   %s %s %s' % (a, d, mp)); n += 1
        if n >= 12: break
print('READS on unit slots: sites=%d slots=%d' % (sum(reads.values()), len(reads)))
