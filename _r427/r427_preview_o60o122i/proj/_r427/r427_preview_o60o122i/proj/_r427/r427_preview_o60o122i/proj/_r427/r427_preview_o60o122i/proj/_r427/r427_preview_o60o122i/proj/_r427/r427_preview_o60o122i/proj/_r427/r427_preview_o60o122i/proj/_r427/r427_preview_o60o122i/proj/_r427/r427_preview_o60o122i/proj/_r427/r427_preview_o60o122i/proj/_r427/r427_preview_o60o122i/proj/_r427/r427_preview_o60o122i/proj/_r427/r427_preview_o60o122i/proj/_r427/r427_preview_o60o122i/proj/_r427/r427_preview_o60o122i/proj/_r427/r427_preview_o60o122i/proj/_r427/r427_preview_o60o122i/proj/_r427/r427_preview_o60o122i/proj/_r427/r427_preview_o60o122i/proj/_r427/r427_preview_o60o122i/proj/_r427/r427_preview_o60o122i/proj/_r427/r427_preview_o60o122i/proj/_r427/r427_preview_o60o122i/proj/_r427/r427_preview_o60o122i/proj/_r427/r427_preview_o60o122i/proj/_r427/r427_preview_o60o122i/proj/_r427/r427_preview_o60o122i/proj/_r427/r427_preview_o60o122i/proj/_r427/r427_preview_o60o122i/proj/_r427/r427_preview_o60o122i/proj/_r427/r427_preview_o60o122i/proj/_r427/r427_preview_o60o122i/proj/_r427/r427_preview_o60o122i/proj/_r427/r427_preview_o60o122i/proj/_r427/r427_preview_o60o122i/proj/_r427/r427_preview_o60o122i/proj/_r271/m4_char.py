#!/usr/bin/env python3
# R271 m4: characterize the 1629 outside-ctor sites: unit mapping, enclosing function,
# slot clustering, and whether any function does pointer arithmetic across units.
import struct, collections, bisect
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

BASE = '/home/t628/projects/ra2-campaign-forge'
SAMPLE = BASE + '/ra2bench/gamemd.exe'
IB, TABLE_VA, TABLE_END = 0x400000, 0x812000, 0x815da0
TEXT_VA, DATA_LO, DATA_HI = 0x401000, 0x7e1000, 0xc00000

pe = pefile.PE(SAMPLE, fast_load=True)
secs = {s.Name.decode('latin1').rstrip('\x00'): s for s in pe.sections}
ts, ds = secs['.text'], secs['.data']
with open(SAMPLE, 'rb') as f:
    f.seek(ts.PointerToRawData); TEXT = f.read(ts.SizeOfRawData)
va2t = lambda va: TEXT[va - IB - ts.VirtualAddress:] if 0 <= va-IB-ts.VirtualAddress < len(TEXT) else b''

# units from m2_units.tsv
units = []
slot2unit = {}
for line in open(BASE + '/_r271/m2_units.tsv'):
    u, ea, cnt, sl = line.rstrip('\n').split('\t')
    slots = [int(x, 16) for x in sl.split(',')]
    units.append((int(u), int(ea, 16), slots))
    for k, s in enumerate(slots):
        slot2unit.setdefault(s, []).append((int(u), k + 1))
print('UNITS', len(units))

outside = []
for line in open(BASE + '/_r271/m3_outside.tsv'):
    a, kind, v, mn, ops, rw = line.rstrip('\n').split('\t')
    outside.append((int(a, 16), kind, int(v, 16), mn, ops, rw))
print('OUTSIDE', len(outside))

u_of = collections.Counter()
for a, k, v, mn, ops, rw in outside:
    for (u, pos) in slot2unit.get(v, [(None, None)]):
        u_of[u] += 1
print('UNITS_WITH_OUTSIDE_READERS', len([u for u in u_of if u]), 'of 252')
print('TOP_UNITS', u_of.most_common(15))
print('UNITS_ZERO_READERS', 252 - len([u for u in u_of if u]))
# positions used
pos_of = collections.Counter()
for a, k, v, mn, ops, rw in outside:
    for (u, pos) in slot2unit.get(v, []):
        pos_of[pos] += 1
print('UNIT_INTERNAL_POS_HIST', sorted(pos_of.items()))

# enclosing function via 55 8B EC prologue search
def prologue(va):
    lo = va - 0x4000
    seg = TEXT[max(0, lo-IB-ts.VirtualAddress): va-IB-ts.VirtualAddress]
    k = seg.rfind(b'\x55\x8b\xec')
    return (lo + k) if k >= 0 else None
bysite = collections.defaultdict(lambda: {'n': 0, 'slots': set(), 'units': set()})
for a, k, v, mn, ops, rw in outside:
    f = prologue(a)
    d = bysite[f]
    d['n'] += 1; d['slots'].add(v)
    for (u, pos) in slot2unit.get(v, [(None, None)]):
        d['units'].add(u)
print('DISTINCT_ENCLOSING_FUNCS', len(bysite), 'unknown', bysite.pop(None, {'n': 0, 'slots': set(), 'units': set()})['n'])
rank = sorted(bysite.items(), key=lambda kv: -len(kv[1]['slots']))
print('--- top 12 enclosing funcs by distinct slots ---')
for f, d in rank[:12]:
    print('  %x  sites=%d slots=%d units=%d  unit_list=%s' % (f, d['n'], len(d['slots']), len(d['units']), sorted(x for x in d['units'] if x)[:12]))

# pointer-arithmetic check: inside those funcs, look for add/sub with imm on a reg, or
# 4-byte imm in slot window
print('--- slot address clustering (top 20 slot values by site count) ---')
sc = collections.Counter(v for a, k, v, mn, ops, rw in outside)
for v, c in sc.most_common(20):
    us = slot2unit.get(v, [])
    print('  %x x%d units=%s' % (v, c, us[:4]))

# how many DISTINCT enclosing funcs read >=3 distinct units  (H1 criterion)
h1 = [(f, d) for f, d in rank if len([x for x in d['units'] if x]) >= 3]
print('FUNCS_READING_3PLUS_UNITS', len(h1))
for f, d in h1[:10]:
    print('  %x units=%d slots=%d' % (f, len([x for x in d['units'] if x]), len(d['slots'])))

# window range of all outside-read slots
sv = sorted(sc)
print('OUTSIDE_SLOT_MIN', hex(sv[0]), 'MAX', hex(sv[-1]), 'DISTINCT', len(sv))
print('OUTSIDE_SLOT_PAGE_HIST', collections.Counter(v >> 12 for v in sv).most_common(12))
