"""R238 m12: FINAL, honest description of the .rdata RTTI pool (three independent facts).
FACT-A tail triple (all 954 TDs):
    end = bca + 4*num ; chd = end + (4 if end%8 == 4 else 8) ; primary COL = chd + 0x10
    => chd is 8-aligned and the pad is never 0 (always 4 or 8 bytes).
FACT-B per-TD own block (multi-COL TDs only, k>=2):
    own COLs occupy the k lowest 0x18 slots, immediately followed by own BCD records on the
    same grid, then the BCA array.  So (bca - min(cols)) % 0x18 == 0 and the slots are C*B*.
FACT-C single-COL TDs: their BCD records are NOT in their own block; they live in a shared
    descriptor pool (BCA entries point above the COL).  Quantify how many.
Checks
  A1 pad rule with min-pad>0, all 954
  A2 chd%8==0 all 954
  A3 primary == chd+0x10 all 954
  B1 (bca-min(cols))%0x18==0 for the 94 multi-COL TDs
  B2 those blocks are C*B* with k == #COLs and no foreign/hole slots
  C1 for single-COL TDs, BCA target %... distribution: how many entries land above the COL
  C2 the shared pool is itself a monotone 0x18 grid: distinct own-BCD addresses of all TDs
     sorted -> consecutive difference multiple of 0x18
Controls
  X1 pad rule align16 -> mismatch count
  X2 for single-COL TDs force the multi-COL law -> must fail (proves the two regimes differ)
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
    bcds = [rd32(bca + 4 * i) for i in range(num)]
    info[td] = dict(cols=v, prim=prim, chd=chd, num=num, bca=bca, bcds=bcds)
N = len(info)

a1 = a2 = a3 = 0; bad = collections.defaultdict(list)
pads = collections.Counter()
for td, d in info.items():
    end = d['bca'] + 4 * d['num']
    pad = 4 if end % 8 == 4 else 8
    pads[pad] += 1
    if d['chd'] == end + pad:
        a1 += 1
    else:
        bad['A1'].append((names[td], hex(end), hex(d['chd']), pad))
    if d['chd'] % 8 == 0:
        a2 += 1
    if d['prim'] == d['chd'] + 0x10:
        a3 += 1
print('pad histogram', dict(sorted(pads.items())))
print('A1 chd == end + pad(min>0): %d/%d %s' % (a1, N, bad['A1'][:4]))
ck('A1 pad rule', a1 == N, '')
print('A2 chd 8-aligned: %d/%d' % (a2, N))
ck('A2 chd aligned', a2 == N, '')
print('A3 primary == chd+0x10: %d/%d' % (a3, N))
ck('A3 primary follows CHD', a3 == N, '')

multi = [td for td, d in info.items() if len(d['cols']) > 1]
single = [td for td, d in info.items() if len(d['cols']) == 1]
b1 = b2 = 0; bad2 = []
shapes = collections.Counter()
for td in multi:
    d = info[td]
    lo = min(d['cols'])
    if (d['bca'] - lo) % 0x18 == 0:
        b1 += 1
    else:
        bad2.append((names[td], hex(lo), hex(d['bca']), (d['bca'] - lo) % 0x18))
print()
print('B1 multi-COL block on the 0x18 grid: %d/%d %s' % (b1, len(multi), bad2[:4]))
ck('B1 multi grid', b1 == len(multi), '')
for td in multi:
    d = info[td]
    lo = min(d['cols']); n = (d['bca'] - lo) // 0x18
    colset = set(d['cols']); shape = ''
    for k in range(n):
        q = lo + 0x18 * k
        shape += 'C' if q in colset else ('B' if bcd(q) else '?')
    shapes[shape] += 1
    if '?' not in shape and shape == 'C' * (len(d['cols']) - 1) + 'B' * (n - len(d['cols']) + 1):
        b2 += 1
print('B2 multi-COL shape C^(k-1) B^m exact (primary COL sits after the CHD): %d/%d' % (b2, len(multi)))
ck('B2 multi shape', b2 == len(multi), '')
print('   shape histogram (all multi):', shapes.most_common(8))

# C1
above = 0; below = 0; tot = 0; nones = 0
for td in single:
    d = info[td]
    for q in d['bcds']:
        tot += 1
        if not q or not bcd(q):
            nones += 1; continue
        if q > d['prim']:
            above += 1
        else:
            below += 1
print()
print('C1 single-COL BCA entries: total %d, above own COL %d, below %d, unresolvable %d' % (tot, above, below, nones))
ck('C1 all single-COL BCA entries resolve', nones == 0, '%d' % nones)
# C2 grid of pool
allb = sorted(set(q for td in single for q in info[td]['bcds'] if q and bcd(q)))
print('C2 distinct BCD addresses referenced by single-COL TDs:', len(allb))
top = collections.Counter((q // 0x18) for q in allb)
dup = sum(1 for v in top.values() if v > 1)
ck('C2 BCD addresses are distinct records (0x18-apart within a block)', dup == 0, 'collisions=%d' % dup)
print('   per-address reference count histogram:', dict(sorted(collections.Counter(collections.Counter(q for td in single for q in info[td]['bcds'] if q and bcd(q)).values()).items())))
# X1
x1 = sum(1 for td, d in info.items() if d['chd'] == ((d['bca'] + 4 * d['num'] + 15) // 16) * 16)
print('X1 align16 pad would match only %d/%d' % (x1, N))
ck('X1 align16 wrong', x1 < N, '%d' % x1)
# X2
x2 = sum(1 for td in single if (info[td]['bca'] - min(info[td]['cols'])) % 0x18 == 0 and info[td]['bca'] > min(info[td]['cols']))
print('X2 single-COL TDs that would satisfy the multi law: %d/%d' % (x2, len(single)))
ck('X2 regimes differ', x2 < len(single), '%d' % x2)
print()
print('SUMMARY %d checks %d FAIL' % (len(R), sum(1 for t, o, e in R if not o)))
