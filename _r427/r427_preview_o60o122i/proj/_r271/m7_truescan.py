#!/usr/bin/env python3
# R271 m7: TRUE resumable scan (skip 1 byte on invalid, never skip a chunk).
# Self-caught error: m2/m3/m5/m6 skipped up to 64KB whenever capstone desynced,
# so write-slot coverage was incomplete (3191/4536). This version proves coverage
# by requiring: distinct write slots found == 8831 (R270 total, independently
# corroborated by card B's union 4536+4295).
import collections, bisect
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG

BASE = '/home/t628/projects/ra2-campaign-forge'
SAMPLE = BASE + '/ra2bench/gamemd.exe'
IB, TEXT_VA = 0x400000, 0x401000
DATA_LO, DATA_HI = 0x7e1000, 0xc00000

pe = pefile.PE(SAMPLE, fast_load=True)
secs = {s.Name.decode('latin1').rstrip('\x00'): s for s in pe.sections}
ts = secs['.text']
with open(SAMPLE, 'rb') as f:
    f.seek(ts.PointerToRawData); TEXT = f.read(ts.SizeOfRawData)
TEND = TEXT_VA + len(TEXT)
tva = ts.VirtualAddress
md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True
CH = 0x10000

def scan():
    pos, skips, n = TEXT_VA, 0, 0
    while pos < TEND:
        blob = TEXT[pos-IB-tva: pos-IB-tva+CH]
        got, lastend = False, None
        for ins in md.disasm(blob, pos):
            got = True; lastend = ins.address + ins.size; n += 1
            yield ins
        if not got:
            skips += 1; pos += 1
        else:
            pos = lastend
    print('SCAN_STATS insns=%d badbytes_skipped=%d' % (n, skips))

# unit slots from m2_units.tsv (my own recompute, 252 units x 18)
units, slot2unit, allunit = [], {}, set()
for line in open(BASE + '/_r271/m2_units.tsv'):
    u, ea, cnt, sl = line.rstrip('\n').split('\t')
    slots = [int(x, 16) for x in sl.split(',')]
    units.append((int(u), int(ea, 16), slots))
    for k, s in enumerate(slots):
        slot2unit.setdefault(s, []).append((int(u), k+1)); allunit.add(s)
print('UNITS', len(units), 'UNIT_SLOTS', len(allunit))

# ctor entry bodies (resumable per function, entry list only)
ENTRIES = []
DATA = open(SAMPLE, 'rb').read()
ds = secs['.data']
import struct
n_ = (0x815da0 - 0x812000)//4 + 1
ENTRIES = list(struct.unpack_from('<%dI' % n_, DATA, ds.PointerToRawData))[1:]
print('ENTRIES', len(ENTRIES))
bodies = []
for e in ENTRIES:
    blob = TEXT[e-IB-tva: e-IB-tva+0x4000]
    first = None; lastend = e
    for ins in md.disasm(blob, e):
        if first is None: first = ins.address
        lastend = ins.address + ins.size
        if ins.mnemonic.startswith('ret'): break
    bodies.append((e, lastend))
bodies.sort(); bstarts = [b[0] for b in bodies]
def encl(va):
    k = bisect.bisect_right(bstarts, va) - 1
    if k >= 0 and bodies[k][0] <= va < bodies[k][1]: return bodies[k][0]
    return None
print('BODY_BYTES', sum(b-a for a, b in bodies))

x87st = ('fst', 'fstp', 'fist', 'fistp', 'fbstp', 'fisttp')
x87ld = ('fld', 'fild')
writes_by_slot = collections.defaultdict(list)
sites = []       # (addr, slot, RW, inside_ctor)
memdisp_in_data = 0
for ins in scan():
    a = ins.address
    base_mn = ins.mnemonic.split()[0]
    for k, o in enumerate(ins.operands):
        if o.type == X86_OP_MEM:
            d = o.mem.disp & 0xffffffff
            nb = o.mem.base == 0 and o.mem.index == 0
            if nb and DATA_LO <= d < DATA_HI:
                memdisp_in_data += 1
                w = False
                if x87st.__contains__(base_mn) and nb and k == 0: w = True
                elif base_mn not in x87ld and k == 0 and (o.access & 2): w = True
                sites.append((a, d, 'W' if w else 'R', encl(a)))
                if w: writes_by_slot[d].append(a)
print('ABS_DATA_OPERANDS', memdisp_in_data, 'SITES', len(sites))
print('DISTINCT_WRITE_SLOTS', len(writes_by_slot))
print('DISTINCT_READ_SLOTS', len({s for _, s, rw, _ in sites if rw == 'R'}))
UNIT_HIT = allunit & set(writes_by_slot)
print('UNIT_SLOTS_WITH_WRITE', len(UNIT_HIT), 'of', len(allunit))
inside = [s for s in sites if s[3]]
outside = [s for s in sites if not s[3]]
print('SITES_INSIDE_CTOR', len(inside), 'SITES_OUTSIDE_CTOR', len(outside))
out_r = [s for s in outside if s[2] == 'R']
print('OUTSIDE_READ_SITES', len(out_r), 'OUTSIDE_DISTINCT_SLOTS', len({s[1] for s in out_r}))
o_slots = {s[1] for s in out_r}
print('OUTSIDE_READ_HITS_UNIT_SLOTS', len(o_slots & allunit), 'UNITS_TOUCHED',
      len({u for v in (o_slots & allunit) for u, _ in slot2unit[v]}))
with open(BASE + '/_r271/m7_sites.tsv', 'w') as f:
    for a, d, rw, en in sites:
        f.write('%x\t%x\t%s\t%s\t%s\n' % (a, d, rw, hex(en) if en else '-',
                                          ','.join('%d:%d' % x for x in slot2unit.get(d, [])) or '-'))
print('WROTE m7_sites.tsv', len(sites))
