#!/usr/bin/env python3
# R271 m11: (1) map the 24 outside-entry-holders to ctor indices + show vtable context;
# (2) cross-check the 18 single-ret indices against vtable occupancy (card B Q2);
# (3) hunt for arithmetic-base access into the table (image-base/section-base + offset);
# (4) independent objdump verification of "zero .text refs to entries".
import struct, collections, subprocess, bisect
import pefile

BASE = '/home/t628/projects/ra2-campaign-forge'
SAMPLE = BASE + '/ra2bench/gamemd.exe'
IB, TEXT_VA = 0x400000, 0x401000
TLO, THI = 0x812000, 0x815da8

pe = pefile.PE(SAMPLE)
secs = [(s.Name.decode('latin1').rstrip('\x00'), s.VirtualAddress + IB, s.Misc_VirtualSize,
         s.SizeOfRawData, s.PointerToRawData) for s in pe.sections]
data = open(SAMPLE, 'rb').read()
D = {n: (v, rs, pr) for n, v, vs, rs, pr in secs}
ds = D['.data']; ts = D['.text']
ENTRIES = list(struct.unpack_from('<%dI' % ((0x815da0-0x812000)//4+1), data, ds[2]))[1:]
E2I = {e: i+1 for i, e in enumerate(ENTRIES)}
ESET = set(ENTRIES)

def rd(va, n):
    for nm, v, vs, rs, pr in secs:
        if v <= va < v + rs:
            o = pr + (va - v); return data[o:o+n]
    return b''

print('=== 1 outside holders -> ctor index ===')
holders = []
for nm, v, vs, rs, pr in secs:
    blob = data[pr:pr+rs]
    for i in range(0, len(blob)-3, 4):
        a = v + i
        d = struct.unpack_from('<I', blob, i)[0]
        if d in ESET and not (TLO <= a < THI):
            holders.append((nm, a, d, E2I[d]))
holders.sort(key=lambda x: x[1])
for nm, a, d, idx in holders:
    print('  %-7s %08x -> entry %08x  ctor_idx %d' % (nm, a, d, idx))
print('HOLDER_COUNT', len(holders), 'DISTINCT_INDICES', len({h[3] for h in holders}))
print('HOLDER_INDICES', sorted({h[3] for h in holders}))

print('=== 2 vtable context: contiguous code-pointer runs around .rdata holders ===')
def is_codeptr(d):
    return TEXT_VA <= d < TEXT_VA + 0x3df38d
for nm, a, d, idx in holders:
    if nm not in ('.rdata',): continue
    lo = a
    while is_codeptr(struct.unpack('<I', rd(lo-4, 4))[0]):
        lo -= 4
    hi = a
    while is_codeptr(struct.unpack('<I', rd(hi+4, 4))[0]):
        hi += 4
    n = (hi - lo)//4 + 1
    vals = [struct.unpack('<I', rd(lo+4*k, 4))[0] for k in range(n)]
    inE = [E2I.get(v) for v in vals]
    inE_s = ('unit-mapped idx ' + ','.join(str(x) for x in inE)) if all(inE) and n <= 14 else \
            ('mapped %d/%d' % (sum(1 for x in inE if x), n))
    print('  holder %08x run [%08x..%08x] n=%d  %s' % (a, lo, hi, n, inE_s))
    if n <= 20:
        print('    targets: %s' % [hex(v) for v in vals])

print('=== 3 the 18 single-ret ctor indices: vtable occupancy? ===')
SR = [179, 180, 181, 1756, 1757, 2349, 2452, 2454, 2544, 2982, 3488, 3489, 3507, 3508, 3511, 3512, 3513, 3514]
SR_HIT = [i for i in SR if i in {h[3] for h in holders}]
print('SINGLE_RET_INDICES', SR)
print('SINGLE_RET_WITH_VTABLE_HOLDER', SR_HIT, 'count', len(SR_HIT))
print('ALL_18_ENTRY_ADDRS', [hex(ENTRIES[i-1]) for i in SR])
print('ALL_18_BYTES', [rd(ENTRIES[i-1], 1).hex() for i in SR])

print('=== 4 arithmetic-base hunt: dwords/immediates near table base ===')
for cand in (0x400000, 0x412000, 0x810000, 0x811000, 0x812000, 0x812400, 0x813000, 0x814000):
    cnt = 0; where = []
    for nm, v, vs, rs, pr in secs:
        blob = data[pr:pr+rs]
        for i in range(0, len(blob)-3, 4):
            if struct.unpack_from('<I', blob, i)[0] == cand:
                cnt += 1; where.append((nm, v+i))
    print('  dword==%08x : %d  %s' % (cand, cnt, where[:6]))

print('=== 5 independent objdump verification (zero .text refs to entries) ===')
out = subprocess.run('i686-w64-mingw32-objdump -d --no-show-raw-insn %s' % SAMPLE,
                     shell=True, capture_output=True, text=True, timeout=900).stdout
hexes = {('0x%x' % e) for e in ENTRIES}
found = collections.Counter()
import re
for line in out.splitlines():
    for m in re.finditer(r'0x([0-9a-f]{7,8})\b', line):
        v = '0x' + m.group(1)
        if v in hexes:
            found[v] += 1
print('OBJDUMP_TEXT lines', len(out.splitlines()), 'entry-address mentions', sum(found.values()),
      'distinct', len(found))
print('  sample mentions', list(found.items())[:12])
print('OBJDUMP table-base 0x812000 mentions', out.count('0x812000'))
