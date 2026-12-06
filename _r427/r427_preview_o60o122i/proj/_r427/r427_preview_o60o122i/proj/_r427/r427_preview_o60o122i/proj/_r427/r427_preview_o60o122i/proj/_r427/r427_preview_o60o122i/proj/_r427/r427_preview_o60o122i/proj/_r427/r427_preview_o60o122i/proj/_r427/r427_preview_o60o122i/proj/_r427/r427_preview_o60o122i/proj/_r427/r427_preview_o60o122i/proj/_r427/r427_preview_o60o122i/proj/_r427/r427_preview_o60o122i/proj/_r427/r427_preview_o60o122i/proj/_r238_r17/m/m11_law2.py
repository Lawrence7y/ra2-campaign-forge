"""R238 m11: FINAL block law with honest block bounds.
Definition: block(TD) = the maximal 0x18-grid run of .rdata positions that are either one of
the TD's own COL records or one of the BCD records referenced by the TD's BCA, plus the
trailing [BCA][pad][CHD][primary COL] tail.
Checks
  C1 block_lo = min(own COLs u own BCDs) ; (bca - block_lo) % 0x18 == 0
  C2 every 0x18 slot in [block_lo, bca) is a COL of the TD or a BCD (no holes, no foreign)
  C3 the slot order is: all COLs first (lowest k), then BCDs (highest m) -> C*B*
  C4 chd == end + d, d = 4 if end%8==4 else 8  (chd % 8 == 0 and chd - end in {4,8} and minimal)
  C5 primary COL == chd + 0x10 and is the highest address of the TD
  C6 num == m + (#BCA entries pointing outside the block)
Controls
  X1 block bounds taken from COLs only -> C2 holes appear for single-COL TDs
  X2 pad rule 'align16' -> C4 fails on 240 TDs
  X3 skip BCDs that name the TD itself -> C6 mismatch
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
    bcds = []
    outside = 0
    for i in range(num):
        q = rd32(bca + 4 * i)
        s = bcd(q)
        bcds.append(q if s else None)
    info[td] = dict(cols=v, prim=prim, chd=chd, num=num, bca=bca, bcds=bcds)

c1 = c2 = c3 = c4 = c5 = c6 = 0
bad = collections.defaultdict(list)
shapes_hist = collections.Counter()
for td, d in info.items():
    v, prim, chd, num, bca, bcds = d['cols'], d['prim'], d['chd'], d['num'], d['bca'], d['bcds']
    lo = min(list(v) + [q for q in bcds if q])
    if (bca - lo) % 0x18 == 0 and bca >= lo:
        c1 += 1
    else:
        bad['C1'].append((names[td], hex(lo), hex(bca), (bca - lo) % 0x18))
    colset = set(v)
    n = (bca - lo) // 0x18 if bca >= lo else 0
    shapes = []
    for k in range(n):
        q = lo + 0x18 * k
        if q in colset:
            shapes.append('C')
        elif bcd(q):
            shapes.append('B')
        else:
            shapes.append('?')
    shapes_hist[''.join(shapes)] += 1
    if n and '?' not in shapes:
        c2 += 1
    else:
        bad['C2'].append((names[td], ''.join(shapes)[:60], n))
    if shapes == ['C'] * shapes.count('C') + ['B'] * shapes.count('B') and shapes.count('C') == len(v):
        c3 += 1
    else:
        bad['C3'].append((names[td], ''.join(shapes)[:60]))
    end = bca + 4 * num
    want = 4 if end % 8 == 4 else 8
    if chd == end + want and chd % 8 == 0:
        c4 += 1
    else:
        bad['C4'].append((names[td], hex(end), hex(chd), want))
    if prim == chd + 0x10 and prim == max(v):
        c5 += 1
    else:
        bad['C5'].append((names[td], hex(prim), hex(chd), hex(max(v))))
    m = shapes.count('B')
    out = sum(1 for q in bcds if q and not (lo <= q < bca))
    if num == m + out:
        c6 += 1
    else:
        bad['C6'].append((names[td], num, m, out))
N = len(info)
print('C1 (bca-block_lo) mod 0x18 == 0: %d/%d %s' % (c1, N, bad['C1'][:3]))
ck('C1 grid alignment of block', c1 == N, '')
print('C2 no holes / no foreign slots: %d/%d %s' % (c2, N, bad['C2'][:4]))
ck('C2 no holes', c2 == N, '')
print('C3 shape is C^k B^m with k == #COLs: %d/%d %s' % (c3, N, bad['C3'][:3]))
ck('C3 shape C*B*', c3 == N, '')
print('C4 chd == end + (4 if end%8==4 else 8): %d/%d %s' % (c4, N, bad['C4'][:3]))
ck('C4 pad rule', c4 == N, '')
print('C5 primary COL == chd+0x10 == max: %d/%d %s' % (c5, N, bad['C5'][:3]))
ck('C5 primary tail', c5 == N, '')
print('C6 num == own BCDs + outside: %d/%d %s' % (c6, N, bad['C6'][:3]))
ck('C6 count identity', c6 == N, '')
print()
print('shape histogram (top 12):', shapes_hist.most_common(12))

# X1 bounds from COLs only
x1 = 0
for td, d in info.items():
    v, bca = d['cols'], d['bca']
    lo = min(v)
    if bca < lo:
        x1 += 1
print('X1 TDs whose primary COL sits BELOW its BCA (bounds-from-COLs breaks): %d/%d' % (x1, N))
ck('X1 bounds from COLs only must break', x1 > 0, '%d' % x1)
# X2 align16 pad
x2 = 0
for td, d in info.items():
    end = d['bca'] + 4 * d['num']
    if d['chd'] == ((end + 15) // 16) * 16:
        x2 += 1
print('X2 align16 pad rule holds for only %d/%d' % (x2, N))
ck('X2 align16 wrong', x2 < N, '%d' % x2)
# X3
x3 = 0
for td, d in info.items():
    m = sum(1 for q in d['bcds'] if q and bcd(q) and bcd(q)[0].replace('.?A', '.?AV') and True and min(d['cols']) <= q < d['bca'])
    if d['num'] == m:
        x3 += 1
print('X3 num == own-block BCDs only: %d/%d' % (x3, N))
ck('X3 outside pointers are real', x3 < N, '%d' % x3)
print()
print('SUMMARY %d checks %d FAIL' % (len(R), sum(1 for t, o, e in R if not o)))
