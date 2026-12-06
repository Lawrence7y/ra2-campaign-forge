#!/usr/bin/env python3
# R282 main-session: verify AbstractClass CHD at 0x7fb108 + the 4-COL cascade installed by ctor 0x4105a0.
import sys, collections
sys.path.insert(0,'_r279')
from common import B, SECS, TIVFT, sec_of, dw, raw_span

def tdn(td):
    if td is None or dw(td) != TIVFT: return None
    o = sec_of(td + 8)[1]
    if o is None: return None
    r = B[o:o+96].split(b'\x00')[0]
    try: s = r.decode('ascii')
    except Exception: return None
    return s if '.?A' in s else None

def chd_bcd(chd):
    n = dw(chd + 8); arr = dw(chd + 0xc)
    if n is None or arr is None: return None
    out = []
    for i in range(n):
        p = dw(arr + 4 * i)
        if p is None: return None
        out.append((tdn(dw(p)), dw(p+4), dw(p+8), dw(p+0xc), dw(p+0x10), p))
    return out

def cols_all():
    res = []
    for sec in ('.rdata', '.data'):
        base, span = raw_span(sec)
        for va in range(base, base + span - 0x13, 4):
            if dw(va) != 0: continue
            nm = tdn(dw(va + 0xc))
            if nm is None: continue
            res.append((va, dw(va+4), nm, dw(va+0x10)))
    return res

print('=== CHD 0x7fb108 (AbstractClass) BCD array ===')
for e in chd_bcd(0x7fb108) or []:
    print('  name=%-40s ncb=%s mdisp=%-6s pdisp=%s vdisp=%s bcd=0x%x' % e)

print('=== 4 vptrs written by ctor 0x4105a0 ===')
for vt in (0x7e1f50, 0x7e1f34, 0x7e1f2c, 0x7e1f24):
    col = dw(vt - 4)
    print('  vt=0x%x  vt-4=0x%x  sig0=%s mdisp=%s td=0x%x name=%s chd=0x%x' % (
        vt, col, dw(col) if col else None, dw(col+4) if col else None,
        dw(col+0xc) if col else 0, tdn(dw(col+0xc) if col else None), dw(col+0x10) if col else 0))

print('=== per-TypeDescriptor COL count histogram (all COLs) ===')
cs = cols_all()
print('TOTAL_COLS %d' % len(cs))
g = collections.defaultdict(list)
for va, m, nm, chd in cs: g[(nm, chd)].append((m, va))
h = collections.Counter(len(v) for v in g.values())
print('COLCOUNT_HISTO', sorted(h.items()))
four = [k for k, v in g.items() if len(v) == 4 and sorted(x[0] for x in v) == [0,4,8,12]]
print('TD_WITH_4_VIEWS_0_4_8_12 = %d' % len(four))
for k in four[:20]: print('   ', k[0], hex(k[1]))
