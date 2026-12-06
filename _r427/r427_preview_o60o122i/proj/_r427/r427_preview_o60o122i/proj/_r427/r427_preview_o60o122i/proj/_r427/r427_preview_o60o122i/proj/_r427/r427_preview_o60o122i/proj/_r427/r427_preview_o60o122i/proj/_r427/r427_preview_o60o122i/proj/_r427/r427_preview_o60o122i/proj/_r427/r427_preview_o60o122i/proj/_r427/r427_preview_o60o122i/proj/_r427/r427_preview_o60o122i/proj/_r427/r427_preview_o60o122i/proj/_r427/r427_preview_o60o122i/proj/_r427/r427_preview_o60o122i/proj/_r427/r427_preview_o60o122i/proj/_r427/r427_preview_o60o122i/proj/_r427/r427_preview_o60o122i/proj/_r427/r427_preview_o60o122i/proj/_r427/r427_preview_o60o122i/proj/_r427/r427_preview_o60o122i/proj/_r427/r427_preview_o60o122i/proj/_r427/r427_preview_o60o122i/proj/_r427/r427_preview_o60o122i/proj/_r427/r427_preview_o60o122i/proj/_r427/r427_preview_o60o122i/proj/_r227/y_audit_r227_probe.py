#!/usr/bin/env python3
# R227-AUDIT probe: ebp origin in factory, 0x7d07df nature, hdr field usage census
import hashlib, struct, sys
import pefile
from capstone import *

PE = 'ra2bench/gamemd.exe'
raw = open(PE, 'rb').read()
print('SHA256 ' + hashlib.sha256(raw).hexdigest())
pe = pefile.PE(PE, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
DATA = pe.__data__
SECS = [(s.Name.rstrip(b'\x00').decode(), s.VirtualAddress, s.Misc_VirtualSize,
         s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
TVA0, TRAW, TRAW_SZ = SECS[0][1] + IB, SECS[0][3], SECS[0][4]


def off(va):
    rva = va - IB
    for n, sva, vs, ro, rs in SECS:
        if sva <= rva < sva + max(vs, rs):
            return ro + (rva - sva)
    raise KeyError(hex(va))


def bs(va, n):
    o = off(va); return DATA[o:o + n]


def hx(va, n):
    return ' '.join('%02x' % b for b in bs(va, n))


md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = False
md.skipdata = True


def show(va, n, lim=2000):
    for a, sz, mn, op in list(md.disasm_lite(bs(va, n), va))[:lim]:
        print('  %#010x %-8s %-12s %s' % (a, mn, ' '.join('%02x' % b for b in bs(a, sz)), op))


print('== [P1] ebp writes inside factory 0x7c2590..0x7c2817 ==')
for a, sz, mn, op in md.disasm_lite(bs(0x7c2590, 0x2817 - 0x2590), 0x7c2590):
    if ',' in op:
        d = op.split(',', 1)[0].strip()
        if d in ('ebp', 'ebp '):
            print('  %#x %s %s' % (a, mn, op))
print('== [P1b] factory refs to [ebx+0x40] / 0x40 disps ==')
for a, sz, mn, op in md.disasm_lite(bs(0x7c2590, 0x2817 - 0x2590), 0x7c2590):
    if '+ 0x40' in op and 'ebx' in op:
        print('  %#x %s %s' % (a, mn, op))

print('== [P2] imports ==')
pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
IMP = {}
n = 0
try:
    for e in pe.DIRECTORY_ENTRY_IMPORT:
        for im in e.imports:
            if im.name:
                IMP[im.address] = im.name.decode(); n += 1
except Exception as ex:
    print('  ERR ' + str(ex))
print('  import_thunks=%d' % n)
print('  fread present: ' + str([hex(k) + '=' + v for k, v in IMP.items() if v.lower().startswith(('fread', '_fread', 'readfile'))]))
print('  sample: ' + ', '.join('%s' % v for k, v in list(IMP.items())[:14]))

print('== [P3] 0x7d07df full-ish body (0x60 bytes) + arg reg usage ==')
show(0x7d07df, 0x60)
print('== [P4] does entry[4] 0x7bf289 push count/selector shape ==')
show(0x7bf289, 0x22)

print('== [P5] .text census of disp refs to +0xee/+0xf0/+0xf2/+0xf3/+0xf6/+0xf7 ==')
CH = 0x10000
buf = DATA[TRAW:TRAW + TRAW_SZ]
hits = {}
pos = 0
nins = 0
while pos < len(buf):
    sub = buf[pos:pos + CH]
    last = pos
    for a, sz, mn, op in md.disasm_lite(sub, TVA0 + pos):
        nins += 1
        last = a + sz - TVA0
        if '.byte' == mn:
            continue
        if ' 0x' in ' ' + op:
            for t in (0xee, 0xf0, 0xf2, 0xf3, 0xf6, 0xf7):
                if ('+ %#x' % t) in op:
                    hits.setdefault(t, []).append((a, mn, op))
    pos = last if last > pos else pos + 1
print('  scanned insns=%d' % nins)
for t in (0xee, 0xf0, 0xf2, 0xf3, 0xf6, 0xf7):
    lst = hits.get(t, [])
    print('  disp +%#04x refs=%d' % (t, len(lst)))
    for a, mn, op in lst[:12]:
        print('     %#x %s %s' % (a, mn, op))
