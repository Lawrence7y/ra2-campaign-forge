#!/usr/bin/env python3
# R272 m1: RTTI-anchored identification of the two .rdata candidate vtable blocks
#   0x7e10d0..0x7e1354 (162 dwords) and 0x80f2f0..0x80f574
# Goal: prove/disprove "these are C++ vtables" by resolving MSVC RTTI
#   vtable-4 -> CompleteObjectLocator {sig=0, offset, cdOffset, pTypeDescriptor, pClassDescriptor}
#   pTypeDescriptor -> TypeDescriptor {vftable ptr, spare, name[".?AV..."]}
#   pClassDescriptor -> ClassHierarchyDescriptor {sig=0, attributes, numBase, pBaseArray}
# Output per block: slot list, function-entry verdict, class name, install sites in .text.
import struct, sys
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG

BASE = '/home/t628/projects/ra2-campaign-forge'
SAMPLE = BASE + '/ra2bench/gamemd.exe'
IB, TEXT_VA = 0x400000, 0x401000
pe = pefile.PE(SAMPLE, fast_load=True)
secs = [(s.Name.decode('latin1').rstrip('\x00'), s.VirtualAddress+IB, s.Misc_VirtualSize,
         s.SizeOfRawData, s.PointerToRawData) for s in pe.sections]
D = open(SAMPLE, 'rb').read()
ts = [s for s in secs if s[0] == '.text'][0]
TEND = TEXT_VA + ts[3]

def rd(va, n):
    for nm, v, vs, rs, pr in secs:
        if v <= va < v+rs:
            o = pr+(va-v); return D[o:o+n]
    return b''
def u32(va):
    b = rd(va, 4)
    return struct.unpack('<I', b)[0] if len(b) == 4 else None
def sec_of(va, rdonly_ok=True):
    for nm, v, vs, rs, pr in secs:
        if v <= va < v+rs:
            return nm, 'R' if pr == 0 else 'RW'
    return None, None
def cstr(va, maxn=200):
    b = rd(va, maxn); out = b''
    for c in b:
        if c == 0: break
        out += bytes([c])
    return out.decode('latin1')

# ---- control fixtures -------------------------------------------------------
# POS: the well-known .rdata vtable for ?AV?$VectorClass@USubzoneTrackingStruct@@@@
#      was established at 0x7ed500 slot0=0x58a470 in an earlier round.
POS_VT = 0x7ed500
NEG_VT = 0x8750b8   # end of the monotone float table: dword there is a float, not a code ptr

def rtti_of(vt):
    """Resolve MSVC RTTI for a vtable at vt. Returns dict or None."""
    r = u32(vt - 4)
    if r is None: return None
    csec, crw = sec_of(r)
    if csec is None or crw != 'R': return None
    col = rd(r, 20)
    if len(col) < 20: return None
    sig, off, cdoff, ptd, pcd = struct.unpack('<IIIII', col)
    if sig != 0: return None
    tsec, _ = sec_of(ptd)
    if tsec is None: return None
    names = cstr(ptd + 8, 300)
    if not names.startswith('.?'): return None
    d = {'col': r, 'offset': off, 'cdOffset': cdoff, 'ptd': ptd, 'pcd': pcd, 'name': names}
    # class hierarchy descriptor
    ch = rd(pcd, 16)
    if len(ch) == 16:
        csig, attr, nbase, pba = struct.unpack('<IIII', ch)
        d.update(chsig=csig, nbase=nbase, pba=pba)
        bases = []
        for i in range(min(nbase, 8)):
            ba = rd(pba + 4*i, 4)
            if not ba: break
            baddr = struct.unpack('<I', ba)[0]   # BaseClassDescriptor ptr
            bname = cstr(u32(baddr + 4) + 8, 200) if baddr else ''
            bases.append(bname)
        d['bases'] = bases
    return d

def classify_block(lo, hi):
    out = []
    for va in range(lo, hi, 4):
        v = u32(va)
        where, rw = sec_of(v) if v else (None, None)
        out.append((va, v, where, rw))
    return out

def report_block(lo, hi, label):
    print('=' * 78)
    print('BLOCK %s  [0x%x, 0x%x)  %d dwords' % (label, lo, hi, (hi-lo)//4))
    blk = classify_block(lo, hi)
    intext = sum(1 for _, v, w, _ in blk if w == '.text')
    zero = sum(1 for _, v, _, _ in blk if v == 0)
    other = len(blk) - intext - zero
    print('  dwords: .text=%d zero=%d other=%d' % (intext, zero, other))
    # RTTI on every dword boundary that could be a vtable start
    rtti_hits = []
    for va, v, w, _ in blk:
        r = rtti_of(va)
        if r: rtti_hits.append((va, r))
    print('  RTTI-resolvable starts: %d -> %s' % (len(rtti_hits), [hex(a) for a, _ in rtti_hits]))
    for va, r in rtti_hits[:40]:
        print('    VT %08x  class=%-58s bases=%s' % (va, r['name'], r.get('bases')))
    # group slots under each vtable start
    if rtti_hits:
        starts = [a for a, _ in rtti_hits] + [hi]
        for i in range(len(starts)-1):
            a, b = starts[i], starts[i+1]
            slots = [(va, v, w) for va, v, w, _ in blk if a <= va < b]
            bad = [(va, v, w) for va, v, w in slots if w != '.text']
            print('    group 0x%x..0x%x  slots=%d  non-.text=%d %s' %
                  (a, b, len(slots), len(bad), [(hex(x), hex(y) if y else 'NULL') for x, y, _ in bad][:6]))
    return blk, rtti_hits

# ---- self-test on controls --------------------------------------------------
print('CONTROLS')
print('  POS %08x -> %s' % (POS_VT, rtti_of(POS_VT)))
print('  NEG %08x -> %s' % (NEG_VT, rtti_of(NEG_VT)))
print('  NEG (float table interior) %08x -> %s' % (0x8650bc, rtti_of(0x8650bc)))

b1, r1 = report_block(0x7e10d0, 0x7e1354, 'A: 0x7e10d0..0x7e1354')
b2, r2 = report_block(0x80f2f0, 0x80f574, 'B: 0x80f2f0..0x80f574')

# ---- full-image RTTI census (independent scale check) ----------------------
# Scan .rdata for dwords D such that D-4 is inside .rdata and D itself is a code ptr,
# then resolve. Count total vtables in image: a statement we can state absolutely.
rd_sec = [s for s in secs if s[0] == '.rdata'][0]
rlo, rhi = rd_sec[1], rd_sec[1] + rd_sec[3]
tot, named = 0, 0
allvt = []
for va in range(rlo, rhi, 4):
    v = u32(va)
    if not v: continue
    w, rw = sec_of(v)
    if w != '.text': continue
    r = rtti_of(va)
    if r:
        tot += 1; allvt.append((va, r['name']))
print('=' * 78)
print('IMAGE RTTI CENSUS: vtables with COL in .rdata = %d (range 0x%x..0x%x)' % (tot, rlo, rhi))
names = {}
for va, nm in allvt: names[nm] = names.get(nm, 0) + 1
print('  distinct class names = %d' % len(names))
for va, nm in allvt[:0]: pass
if r1 or r2:
    idset = set(a for a, _ in r1) | set(a for a, _ in r2)
    print('  of which inside our two blocks: %d %s' % (len(idset), [hex(x) for x in sorted(idset)]))
