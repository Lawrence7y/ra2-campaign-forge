"""R244 m27: raw hex dump of the COL region to settle the record layout by inspection.
Prints 0x10-aligned rows with annotations for every dword that my scanners classify.
"""
import sys, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib

COL = set(COLS)
VTSET = {}
for c, vl in VTS.items():
    for v in vl: VTSET[v] = c
CHDS = {c['chd'] for c in COLS.values()}
BCAS = {c['bca'] for c in COLS.values()}
def kind(v):
    if not v: return ''
    if v in COL: return 'COL'
    if v in VTSET: return 'vtable'
    if v in CHDS: return 'CHD'
    if v in BCAS: return 'BCA'
    td = v
    if lib.sec_of(v):
        nz = cstr_at(v + 8)
        if nz and nz.startswith(b'.?A') and rd32(v) == 0: return 'TD?'
    return ''

def dump(a, n):
    for row in range(a, a + n, 0x10):
        ds = [rd32(row + 4*i) for i in range(4)]
        cells = []
        for i, d in enumerate(ds):
            k = kind(d)
            cells.append('%08x%s' % (d, ('<'+k+'>') if k else ''))
        print('  %08x  %s' % (row, '  '.join('%-16s' % c for c in cells)))

lo = min(COLS); hi = max(COLS) + 0x18
print('COL range %s .. %s  (size 0x%x = %d bytes; 1214*0x18 = %d)'
      % (hex(lo), hex(hi), hi - lo, hi - lo, 1214 * 0x18))
print('=== first 0x90 bytes ===')
dump(lo - 0x20, 0x90)
print()
print('=== a 205-case neighbourhood: COL 0x7fa6a8 ===')
dump(0x7fa680, 0x80)
print()
print('=== a zero-case neighbourhood: pick a COL with 6th==0 and a following COL ===')
for c in sorted(COLS.values(), key=lambda x: x['p']):
    if not rd32(c['p'] + 0x14) and (c['p'] + 0x18) in COL:
        print('  p=%s (class %s) 6th=0 ; next COL at p+0x18' % (hex(c['p']), nm(c['td'])))
        dump(c['p'] - 0x10, 0x60)
        break
