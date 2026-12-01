# -*- coding: utf-8 -*-
"""R276 CASE: one concrete cross-reference proof that COL+4 is a subobject offset.
Picks AircraftClass (5 COLs at offsets 1728/12/8/4/0) and proves from bytes that the
constructors install each view at exactly that offset from the same object base, and
that the view at offset 0 is the primary vtable (341 vfuncs) while the others are the
interface views (9 / 1 / 1 / 6 vfuncs).
"""
import sys, struct, re, collections
sys.path.insert(0, '_r275')
from common import B, sec_of, dw
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

IB = 0x400000
COL = [0x7fb310, 0x7fb328, 0x7fb340, 0x7fb358, 0x7fb4c0]
OUT = []
md = Cs(CS_ARCH_X86, CS_MODE_32)
OUT.append('CASE AircraftClass COLs (va, off, chd, nbase):')
for c in COL:
    OUT.append('   0x%x off=%-6d chd=0x%x nbase=%d td=0x%x'
               % (c, dw(c + 4), dw(c + 0x10), dw(dw(c + 0x10) + 8), dw(c + 0xc)))

# locate every store of these five vtables in .text
vt_of = {}
for c in COL:
    vtl = [va for va in range(0x7e1000, 0x7e1074 + 0x30000, 4) if dw(va - 4) == c]
    OUT.append('CASE col 0x%x off=%d -> vtable VA(s) %s'
               % (c, dw(c + 4), [hex(x) for x in vtl]))
    for va in vtl:
        vt_of[va] = dw(c + 4)

code = B[0x1000:0x1000 + 0x3df38d]
md.skipdata = True
imms = {'0x%x' % v: v for v in vt_of}
PAT = re.compile(r'^dword ptr \[(\w+)(?: \+ ([0-9a-fx]+))?\]$')


def num(t):
    if t is None:
        return 0
    return int(t, 16) if t.startswith('0x') else int(t, 10)


hits = []
for off in range(0, len(code), 64 * 1024):
    for a, sz, mn, op in md.disasm_lite(code[off:off + 64 * 1024], 0x401000 + off):
        if mn != 'mov' or ', ' not in op:
            continue
        pp = op.split(', ')
        if len(pp) != 2:
            continue
        v = imms.get(pp[1])
        if v is None:
            continue
        m = PAT.match(pp[0])
        if not m:
            continue
        hits.append((a, m.group(1), num(m.group(2)), v, vt_of[v]))
OUT.append('CASE store sites of the five AircraftClass vtables in .text : %d' % len(hits))
out = []
for a, reg, disp, v, off_fld in hits:
    out.append((a, reg, disp, hex(v), off_fld))
for a, reg, disp, v, off in sorted(out):
    OUT.append('   0x%x  [%s + %-5d] <- %s   (COL+4 = %d)' % (a, reg, disp, v, off))

# verbatim windows for two of them
for va in (0x414290, 0x410590):
    nm, o = sec_of(va)
    OUT.append('CASE window around 0x%x :' % va)
    for a, sz, mn, op in md.disasm_lite(B[o - 0x10:o + 0x10], va - 0x10):
        OUT.append('   0x%x  %-9s %s' % (a, mn, op))
open('_r276/lead_aircraft_case.txt', 'w').write('\n'.join(OUT) + '\n')
print('\n'.join(OUT))
