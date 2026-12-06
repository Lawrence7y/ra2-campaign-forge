#!/usr/bin/env python3
# R227-AUDIT probe2: [ebx+0x40] source, 0x7d0844 nature, write census for +0xee/0xf0/0xf2/0xf3
import hashlib, struct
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


def show(va, n, lim=200, tag=''):
    if tag:
        print(tag)
    for a, sz, mn, op in list(md.disasm_lite(bs(va, n), va))[:lim]:
        print('  %#010x %-8s %-12s %s' % (a, mn, ' '.join('%02x' % b for b in bs(a, sz)), op))


def destmem(op):
    if ',' not in op:
        return None
    d = op.split(',', 1)[0].strip()
    for p in ('byte ptr [', 'word ptr [', 'dword ptr ['):
        if d.startswith(p):
            return d[len(p):].rstrip(']')
    return None


print('== [Q1] immediates 0x7bf2xx / 0x7bf240 stored anywhere (function-pointer install) ==')
CH = 0x10000
buf = DATA[TRAW:TRAW + TRAW_SZ]
pos = 0
imm_hits = []
mov40 = []
w_tgt = []
while pos < len(buf):
    sub = buf[pos:pos + CH]
    last = pos
    for a, sz, mn, op in md.disasm_lite(sub, TVA0 + pos):
        last = a + sz - TVA0
        if mn == '.byte':
            continue
        if mn == 'mov' and '0x7bf2' in op:
            imm_hits.append((a, mn, op))
        dm = destmem(op)
        if dm is not None:
            if dm.replace(' ', '') in ('ebx+0x40',):
                mov40.append((a, mn, op))
            base = dm.split('+')[-1].strip()
            if base in ('0xee', '0xf0', '0xf2', '0xf3'):
                w_tgt.append((a, mn, op))
    pos = last if last > pos else pos + 1
print('  mov ...,0x7bf2xx sites=%d' % len(imm_hits))
for t in imm_hits[:10]:
    print('    %#x %s %s' % t)
print('  writes to [reg+0x40] sites=%d' % len(mov40))
for t in mov40[:10]:
    print('    %#x %s %s' % t)
print('  writes to [reg+0xee/0xf0/0xf2/0xf3] sites=%d' % len(w_tgt))
for t in w_tgt[:40]:
    print('    %#x %s %s' % t)

print('== [Q2] 0x7d0844 body (read core?) ==')
show(0x7d0844, 0x80, 80)
print('  ReadFile IAT 0x7e111c refs in .text: appended below')
rf = []
pos = 0
while pos < len(buf):
    sub = buf[pos:pos + CH]
    last = pos
    for a, sz, mn, op in md.disasm_lite(sub, TVA0 + pos):
        last = a + sz - TRAW_SZ * 0 - TRAW + TRAW  # unused
        last = a + sz - TVA0
        if mn == '.byte':
            continue
        if '0x7e111c' in op:
            rf.append((a, mn, op))
    pos = last if last > pos else pos + 1
for t in rf[:24]:
    print('    %#x %s %s' % t)
print('  total ReadFile refs=%d' % len(rf))

print('== [Q3] alignment check at key sites ==')
for va, n in ((0x7c2bf8, 0x10), (0x7597ac, 0x10), (0x7bf25c, 8), (0x7be670, 0x10)):
    print('  raw@%#x = %s' % (va, hx(va, n)))
print('  decode from 0x7c2bfa:')
show(0x7c2bfa, 0x0e, 10)
print('  decode from 0x7597aa:')
show(0x7597aa, 0x10, 10)
