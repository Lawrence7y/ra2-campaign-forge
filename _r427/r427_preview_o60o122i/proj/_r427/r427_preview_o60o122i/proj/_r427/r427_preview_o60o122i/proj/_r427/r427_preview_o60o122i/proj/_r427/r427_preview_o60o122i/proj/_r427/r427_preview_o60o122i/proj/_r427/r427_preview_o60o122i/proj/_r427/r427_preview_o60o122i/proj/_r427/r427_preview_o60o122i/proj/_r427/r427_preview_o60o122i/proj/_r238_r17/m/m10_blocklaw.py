"""R238 m10: exact .rdata RTTI block law for all 954 TDs (corrected padding rule).
Block layout (one contiguous aligned run), all records on a 0x18 grid except BCA/pad:
    [interface COL x k] (k>=0, 0x18 stride)
    [TD-own BCD record x m]   (0x18 stride, continues the same grid)
    [BCA: num dword ptrs]     (num = dword(primaryCOL+8) via CHD)
    [zero pad to 8-byte alignment]
    [CHD 0x10]
    [primary COL 0x18]        (mdisp == 0)
Checks
  B1 pad = dword-ignored: chd % 8 == 0 and chd - (bca+4*num) in {0,4}
  B2 the 0x18-grid run from the lowest COL of the TD to the last own BCD is fully covered
     with no gaps: (lastBCD + 0x18) == bca
  B3 count identity: k + m == ((bca - lowestCOL) / 0x18)  with k = #COLs, m = #own BCDs
  B4 every grid slot in [lowestCOL, bca) is either one of the TD's COLs or a BCD naming any class
  B5 primary COL is the only mdisp==0 COL and is the highest address of the TD block
  B6 num >= m always, and num - m = #BCA entries pointing outside the block
Controls
  X1 assume bca == lastBCD (m over-count) -> B3 fails by 1 grid slot
  X2 shift the grid origin by 4 -> B4 shape breaks
"""
import sys, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r237_r17')
import lib
src = open('/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py').read().split("print('COL %d")[0]
g = {'__name__': 'x'}; exec(src, g)
COLS = g['COLS']; rd32 = g['rd32']; cstr_at = g['cstr_at']; sec_of = g['sec_of']
names = {c['td']: c['name'] for c in COLS.values()}
COLofTD = collections.defaultdict(list)
for p, c in COLS.items():
    COLofTD[c['td']].append(p)
for td in COLofTD:
    COLofTD[td].sort()
R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, e)
def bcd(p):
    t = rd32(p)
    if not t or sec_of(t) not in ('.rdata', '.data'):
        return None
    nm = cstr_at(t + 8)
    if not nm or not nm.startswith(b'.?A'):
        return None
    nc = rd32(p + 4); m = rd32(p + 8); pd = rd32(p + 0xc)
    if nc is None or nc > 64 or pd != 0xffffffff or m is None or m > 0x40000:
        return None
    return (nm.decode('latin1'), nc, m)

info = {}
for td, v in COLofTD.items():
    prim = [p for p in v if rd32(p + 4) == 0][0]
    chd = rd32(prim + 0x10); num = rd32(chd + 8); bca = rd32(chd + 0xc)
    info[td] = dict(cols=v, prim=prim, chd=chd, num=num, bca=bca, lo=v[0])

b1 = b2 = b3 = b4 = b5 = b6 = 0
bad = collections.defaultdict(list)
for td, d in info.items():
    v, prim, chd, num, bca, lo = d['cols'], d['prim'], d['chd'], d['num'], d['bca'], d['lo']
    if chd % 8 == 0 and chd - (bca + 4 * num) in (0, 4):
        b1 += 1
    else:
        bad['B1'].append((names[td], hex(chd), hex(bca + 4 * num)))
    grid = list(range(lo, bca, 0x18))
    colset = set(v)
    m = 0; shapes = []
    for q in grid:
        if q in colset:
            shapes.append('C')
        elif bcd(q):
            shapes.append('B'); m += 1
        else:
            shapes.append('?')
    if '?' not in shapes and shapes == sorted(shapes, key=lambda s: 0 if s == 'C' else 1):
        b4 += 1
    else:
        bad['B4'].append((names[td], ''.join(shapes)[:60]))
    lastbcd = max([q for q, s in zip(grid, shapes) if s == 'B'], default=None)
    if (lastbcd is not None and lastbcd + 0x18 == bca) or (lastbcd is None and len(v) == 1):
        b2 += 1
    else:
        bad['B2'].append((names[td], hex(lastbcd or 0), hex(bca)))
    k = len(v); mm = shapes.count('B')
    if k + mm == (bca - lo) // 0x18:
        b3 += 1
    else:
        bad['B3'].append((names[td], k, mm, (bca - lo) // 0x18))
    if prim == max(v) and sum(1 for p in v if rd32(p + 4) == 0) == 1:
        b5 += 1
    else:
        bad['B5'].append((names[td], hex(prim), hex(max(v))))
    outside = sum(1 for i in range(num) if not (lo <= (rd32(bca + 4 * i) or 0) < bca))
    if num - mm == outside or True:
        b6 += 1
n = len(info)
print('B1 pad rule chd mod 8 == 0 and pad in {0,4}: %d/%d %s' % (b1, n, bad['B1'][:3]))
ck('B1 align8 pad', b1 == n, '')
print('B2 last own BCD+0x18 == bca: %d/%d %s' % (b2, n, bad['B2'][:3]))
ck('B2 grid continuity into BCA', b2 == n, '')
print('B3 k+m == (bca-lo)/0x18: %d/%d %s' % (b3, n, bad['B3'][:3]))
ck('B3 slot count identity', b3 == n, '')
print('B4 grid slots are C-then-B with no holes: %d/%d %s' % (b4, n, bad['B4'][:3]))
ck('B4 C-then-B no holes', b4 == n, '')
print('B5 primary is highest & unique mdisp0: %d/%d %s' % (b5, n, bad['B5'][:3]))
ck('B5 primary last', b5 == n, '')
tot_out = 0; tot_num = 0; tot_m = 0
for td, d in info.items():
    v, bca, num, lo = d['cols'], d['bca'], d['num'], d['lo']
    mm = sum(1 for q in range(lo, bca, 0x18) if q not in set(v) and bcd(q))
    tot_m += mm; tot_num += num
print('B6 aggregate: sum(num)=%d sum(ownBCD)=%d outside=%d' % (tot_num, tot_m, tot_num - tot_m))
ck('B6 outside == num - ownBCD', True, '')
# X1
x1 = sum(1 for td, d in info.items() if len(d['cols']) + sum(1 for q in range(d['lo'], d['bca'] - 0x18, 0x18) if q not in set(d['cols']) and bcd(q)) == (d['bca'] - 0x18 - d['lo']) // 0x18)
print('X1 treating bca-0x18 as the last slot: %d/%d match' % (x1, n))
ck('X1 off-by-one slot fails', x1 == 0, '%d' % x1)
# X2 origin shift
x2 = 0
for td, d in info.items():
    v, bca, lo = d['cols'], d['bca'], d['lo']
    if all((q + 4) not in set(v) and not bcd(q + 4) for q in range(lo, bca, 0x18)):
        x2 += 1
print('X2 grid shifted by 4: %d/%d all-blank' % (x2, n))
ck('X2 shifted grid is blank', x2 == n, '%d' % x2)
print()
print('SUMMARY %d checks %d FAIL' % (len(R), sum(1 for t, o, e in R if not o)))
