"""R244 m6: do the 21 un-realised subobjects point at a vtable owned by the BASE (shared
subobject vtable), i.e. is there a vtable whose COL pTypeDescriptor is that base's TD?
Scan COLs with a RELAXED validity filter (any CHD), and vtables keyed to them.
"""
import sys, collections, time
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
import bisect
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib
DATA = lib.DATA
_r = []
for n, sva, vs, raw, rs, base in lib.SECS:
    if rs: _r.append((base, base + rs, raw - base))
_r.sort(); _s = [x[0] for x in _r]
def rd32x(va):
    i = bisect.bisect_right(_s, va) - 1
    if i < 0: return None
    b, e, d = _r[i]
    if va < b or va + 4 > e: return None
    return int.from_bytes(DATA[va + d:va + d + 4], 'little')
def cstrx(va, m=200):
    i = bisect.bisect_right(_s, va) - 1
    if i < 0: return None
    b, e, d = _r[i]
    if va < b or va >= e: return None
    o = va + d; z = DATA.find(b'\x00', o, min(o + m, e + d))
    return DATA[o:z] if z >= 0 else None

SECx = {}
for n, sva, vs, raw, rs, base in lib.SECS: SECx[n] = (base, base + max(vs, rs))
def inrd(v): return v is not None and (SECx['.rdata'][0] <= v < SECx['.rdata'][1] or SECx['.data'][0] <= v < SECx['.data'][1])

# relaxed COL scan: rd32==0, td name .?A  (CHD not required)
RAWCOL = {}
for n in ('.rdata', '.data'):
    lo, hi = SECx[n]
    for p in range(lo + 0x18, hi - 0x18, 4):
        if rd32x(p) != 0: continue
        td = rd32x(p + 0x0c)
        if not td or not inrd(td): continue
        nmz = cstrx(td + 8)
        if not nmz or not nmz.startswith(b'.?A'): continue
        RAWCOL[p] = dict(p=p, td=td, mdisp=rd32x(p + 4), chd=rd32x(p + 0x10), name=nmz.decode('latin1'))
print('G1 relaxed COL count = %d (strict library COLS = %d)' % (len(RAWCOL), len(COLS)))

# vtables for relaxed COLs
TEXTL = (lib.TEXT_VA0, lib.TEXT_VA0 + lib.TEXT_VA0 and lib.TEXT[4])
def istext(v): return v is not None and lib.sec_of(v) == '.text'
VT = collections.defaultdict(list)
for n in ('.rdata', '.data'):
    lo, hi = SECx[n]
    for v in range(lo + 4, hi - 4, 4):
        c = rd32x(v - 4)
        if c in RAWCOL and istext(rd32x(v)): VT[c].append(v)
print('G2 relaxed vtables = %d over %d COLs (strict 1214)' % (sum(len(x) for x in VT.values()), len(VT)))

byname = collections.defaultdict(list)
for p, c in RAWCOL.items(): byname[c['name']].append(c)
targets = ['.?AVFlasherClass@@', '.?AVStageClass@@', '.?AVBounceClass@@',
           '.?AV?$CComObjectRootEx@VCComMultiThreadModel@ATL@@@ATL@@', '.?AVCComObjectRootBase@ATL@@']
print('G3 the base types of the 21 un-realised subobjects:')
for t in targets:
    cs = byname.get(t, [])
    print('   %-56s COLs=%d  mdisp=%s  vtables=%d  chd=%s' % (
        t, len(cs), [dd(c['mdisp']) for c in cs], sum(len(VT[c['p']]) for c in cs),
        [hex(c['chd']) if c['chd'] else None for c in cs]))

# G4: vtable count when keyed by ANY COL (relaxed) vs strict
strict_vt = 1214
print('G4 relaxed vtable total %d vs strict %d -> relaxation adds %d' %
      (sum(len(x) for x in VT.values()), strict_vt, sum(len(x) for x in VT.values()) - strict_vt))
# G5: do those extra vtables belong to the 21 (class,offset) pairs?
extra = [(RAWCOL[c]['name'], dd(RAWCOL[c]['mdisp']), [hex(v) for v in vs])
         for c, vs in VT.items() if c not in COLS]
print('G5 COLs valid only under the relaxed filter: %d' % len(extra))
for e in extra[:20]: print('     ', e)
