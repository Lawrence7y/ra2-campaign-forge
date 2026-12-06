#!/usr/bin/env python3
# R271 m9: the 3944-entry ctor table has ZERO .text references (m8). Where is it referenced?
# (a) dump .data near table head/end and the hot region 0x815e70..0x815ec0
# (b) whole-image search for dwords == 0x812000 or within [0x812000,0x816000) outside the table
# (c) base relocation check for the table start
import struct, collections
import pefile

BASE = '/home/t628/projects/ra2-campaign-forge'
SAMPLE = BASE + '/ra2bench/gamemd.exe'
IB = 0x400000
pe = pefile.PE(SAMPLE)
secs = [(s.Name.decode('latin1').rstrip('\x00'), s.VirtualAddress + IB, s.Misc_VirtualSize, s.SizeOfRawData, s.PointerToRawData) for s in pe.sections]
for s in secs:
    print('SEC %-8s va=%08x vsz=%06x raw=%06x ptr=%06x' % s)
data = open(SAMPLE, 'rb').read()
def rd(va, n):
    for nm, v, vs, rs, pr in secs:
        if v <= va < v + max(vs, rs):
            o = pr + (va - v)
            return data[o:o+n]
    return None
print('--- .data 0x811ff0..0x812030 (table head) ---')
print(rd(0x811ff0, 0x40).hex(' '))
print('--- .data 0x815d80..0x815db0 (table tail) ---')
print(rd(0x815d80, 0x30).hex(' '))
print('--- .data 0x815e60..0x815ec0 (hot referenced region) ---')
print(rd(0x815e60, 0x60).hex(' '))
for va in range(0x815e70, 0x815ec0, 4):
    b = rd(va, 4)
    print('  [%08x] = %08x  (f32 %r)' % (va, struct.unpack('<I', b)[0], struct.unpack('<f', b)[0]))

TLO, THI = 0x812000, 0x815da4
print('--- whole-image dword scan ---')
hits = collections.defaultdict(list)
for nm, v, vs, rs, pr in secs:
    blob = data[pr:pr+rs]
    for i in range(0, len(blob) - 3, 4):
        d = struct.unpack_from('<I', blob, i)[0]
        if TLO <= d < THI + 0x100:
            hits[nm].append((v + i, d))
print('dwords in [0x812000,0x815ea4) by section:', {k: len(v) for k, v in hits.items()})
for k, lst in hits.items():
    for a, d in lst[:25]:
        inside_table = TLO <= a < THI
        print('  %s %08x -> %08x %s' % (k, a, d, 'IN_TABLE' if inside_table else 'OUTSIDE'))

print('--- base relocations touching 0x812000..0x812020 ---')
try:
    rels = pe.DIRECTORY_ENTRY_BASERELOC
    cnt = 0; near = []
    for r in rels:
        for e in r.entries:
            cnt += 1
            if 0x812000 <= e.rva + IB < 0x816000:
                near.append((hex(e.rva + IB), e.type))
    print('total relocs', cnt, 'in table region', len(near), near[:10])
except Exception as ex:
    print('no relocs:', ex)
