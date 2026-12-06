#!/usr/bin/env python3
# R271 m3: split the 6387 slot-touching sites into (a) inside a constructor entry body
# (write/read by the ctor itself) vs (b) outside any ctor entry body = candidate CONSUMERS.
# Also classify mem sites read vs write, and rank enclosing functions.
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
    f.seek(ds.PointerToRawData); DATA = f.read(ds.SizeOfRawData)
va2t = lambda va: TEXT[va - IB - ts.VirtualAddress:] if 0 <= va - IB - ts.VirtualAddress < len(TEXT) else b''

n = (TABLE_END - TABLE_VA)//4 + 1
ENTRIES = list(struct.unpack_from('<%dI' % n, DATA, TABLE_VA - IB - ds.VirtualAddress))[1:]

md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True

def body(entry):
    out = []
    for i in md.disasm(va2t(entry)[:0x4000], entry):
        out.append(i)
        if i.mnemonic.startswith('ret'):
            break
    return out

BODIES = []
for e in ENTRIES:
    ins = body(e)
    BODIES.append((ins[0].address, ins[-1].address + ins[-1].size))
BODIES.sort()
starts = [b[0] for b in BODIES]
print('ENTRY_BODIES', len(BODIES), 'unique_starts', len(set(starts)))
print('BODY_BYTES_TOTAL', sum(b[1]-b[0] for b in BODIES))
# overlap check
ov = sum(1 for k in range(len(BODIES)-1) if BODIES[k][1] > BODIES[k+1][0])
print('BODY_OVERLAPS', ov)

def encl(va):
    k = bisect.bisect_right(starts, va) - 1
    if k >= 0 and BODIES[k][0] <= va < BODIES[k][1]:
        return BODIES[k]
    return None

hits = []
with open(BASE + '/_r271/m2_hits.tsv') as f:
    for line in f:
        a, kind, v, mn, ops = line.rstrip('\n').split('\t')
        hits.append((int(a, 16), kind, int(v, 16), mn, ops))
print('HITS', len(hits))

# re-derive read/write at each hit site (detail disasm of a small window)
mdsite = Cs(CS_ARCH_X86, CS_MODE_32); mdsite.detail = True
rw = {}
for a, kind, v, mn, ops in hits:
    code = va2t(a)[:16]
    ins = next(mdsite.disasm(code, a), None)
    if ins is None:
        rw[(a, kind)] = '?'
        continue
    x87ld = ins.mnemonic.split()[0] in ('fld', 'fild', 'fist', 'fistp', 'fbstp', 'fisttp')
    x87st = ins.mnemonic.split()[0] in ('fst', 'fstp', 'fist', 'fistp', 'fbstp', 'fisttp')
    w = False
    if kind == 'mem':
        for k, o in enumerate(ins.operands):
            if o.type == 3 and o.mem.base == 0 and o.mem.index == 0 and (o.mem.disp & 0xffffffff) == v:
                if x87st and k == 0:
                    w = True
                elif not x87ld and k == 0 and (o.access & 2):
                    w = True
    rw[(a, kind)] = 'W' if w else ('R' if kind == 'mem' else 'ADDR')

print('KIND_HIST', dict(collections.Counter(rw.values())))
inside = [h for h in hits if encl(h[0])]
outside = [h for h in hits if not encl(h[0])]
print('INSIDE_CTOR_BODIES', len(inside), 'OUTSIDE', len(outside))
print('OUTSIDE_KIND', dict(collections.Counter(h[1] for h in outside)))
print('OUTSIDE_RW', dict(collections.Counter(rw[(h[0], h[1])] for h in outside)))
print('INSIDE_RW', dict(collections.Counter(rw[(h[0], h[1])] for h in inside)))
print('OUTSIDE_DISTINCT_SLOTS', len({h[2] for h in outside}))
print('OUTSIDE_DISTINCT_SITES', len({h[0] for h in outside}))

# rank consumer candidate addresses
cand = collections.Counter(h[0] for h in outside)
print('--- OUTSIDE SITES sorted by addr (first 40) ---')
for a in sorted(cand)[:40]:
    recs = [h for h in outside if h[0] == a]
    print('  %x x%d  %s' % (a, cand[a], '; '.join('%s %s %s' % (h[1], hex(h[2]), h[3]) for h in recs[:3])))

with open(BASE + '/_r271/m3_outside.tsv', 'w') as f:
    for a, kind, v, mn, ops in sorted(outside):
        f.write('%x\t%s\t%x\t%s\t%s\t%s\n' % (a, kind, v, mn, ops, rw[(a, kind)]))
print('WROTE m3_outside.tsv', len(outside))
