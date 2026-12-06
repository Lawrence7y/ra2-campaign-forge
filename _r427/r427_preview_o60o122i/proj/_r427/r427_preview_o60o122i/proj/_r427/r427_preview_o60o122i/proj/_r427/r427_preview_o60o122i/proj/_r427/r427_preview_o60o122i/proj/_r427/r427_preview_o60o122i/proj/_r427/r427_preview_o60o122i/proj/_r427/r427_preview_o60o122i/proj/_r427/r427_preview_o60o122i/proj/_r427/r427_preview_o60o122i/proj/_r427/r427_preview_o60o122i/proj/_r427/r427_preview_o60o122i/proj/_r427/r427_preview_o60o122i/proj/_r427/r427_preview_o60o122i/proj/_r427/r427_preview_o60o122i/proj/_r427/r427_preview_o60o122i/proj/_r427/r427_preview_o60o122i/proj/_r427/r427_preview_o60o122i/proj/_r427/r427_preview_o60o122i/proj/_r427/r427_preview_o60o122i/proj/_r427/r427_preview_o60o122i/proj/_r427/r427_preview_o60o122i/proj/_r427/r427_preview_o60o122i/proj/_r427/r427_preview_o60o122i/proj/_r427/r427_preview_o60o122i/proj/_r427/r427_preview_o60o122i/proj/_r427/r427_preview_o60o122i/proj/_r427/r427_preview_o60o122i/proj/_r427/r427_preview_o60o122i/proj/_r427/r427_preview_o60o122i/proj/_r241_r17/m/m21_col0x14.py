"""R241 m21: COL is 0x14 bytes, not 0x18.  This is the root cause of the 205 negative gaps.

m19/m20 found 205 units whose bca sits 4 bytes BELOW the previous unit's "COL+0x18" end, and
R240's 205 walk terminations at a CHD pBCA slot were exactly that count.

Reading the bytes (m4 dump): a CompleteObjectLocator is FIVE dwords
    +0x00 signature (=0)   +0x04 mdisp   +0x08 (0)   +0x0c pTypeDescriptor   +0x10 pClassDescriptor
i.e. 0x14 bytes.  R240 recorded 0x18 because the dword right after pClassDescriptor is the first
BCD record of that unit, so "COL+0x18" accidentally landed on a record.

Checks
  N0 pTD is at COL+0xc and pCHD at COL+0x10 for 1214/1214 locators (re-measure)
  N1 the dword at COL+0x14 is either a valid record or the next unit's BCA, never a locator field
  N2 unit tiling with unit_end = COL+0x14: every inter-unit gap is 0x18*k plus at most one
     4-byte alignment pad, and the pad occurs exactly when unit_end % 8 == 4
  N3 with that convention the records-per-gap histogram is non-negative and sums to 1002
  N4 R240's "205" is exactly the number of units with k == 0 under this correct convention
Controls
  X1 the 0x18 convention must produce exactly 205 negative gaps (reproduce the R240 artefact)
  X2 assuming a 4-byte pad always present must break N2
"""
import sys, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r237_r17')
import lib
src = open('/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py').read().split("print('COL %d")[0]
g = {'__name__': 'x'}
exec(src, g)
COLS = g['COLS']; rd32 = g['rd32']; cstr_at = g['cstr_at']; sec_of = g['sec_of']

COLofTD = collections.defaultdict(list)
for p, c in COLS.items():
    COLofTD[c['td']].append(p)
P = {}
for td, pv in COLofTD.items():
    v0 = [p for p in pv if rd32(p + 4) == 0][0]
    chd = rd32(v0 + 0x10); num = rd32(chd + 8); bca = rd32(chd + 0xc)
    P[td] = dict(num=num, bca=bca, chd=chd, cols=sorted(pv), primary=v0,
                 vals=[rd32(bca + 4 * i) for i in range(num)], name=COLS[v0]['name'])
allb = set(v for d in P.values() for v in d['vals'] if v)

def slot_ok(v):
    t = rd32(v)
    if not t or sec_of(t) not in ('.rdata', '.data'):
        return False
    nm = cstr_at(t + 8)
    if not nm or not nm.startswith(b'.?A'):
        return False
    nc = rd32(v + 4); m = rd32(v + 8); pd = rd32(v + 0xc)
    return nc is not None and nc <= 64 and pd == 0xffffffff and m is not None and m <= 0x40000

R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, '|', e)

# N0
n0 = sum(1 for p_, c in COLS.items()
         if sec_of(rd32(p_ + 0xc)) in ('.rdata', '.data')
         and (cstr_at(rd32(p_ + 0xc) + 8) or b'').startswith(b'.?A')
         and sec_of(rd32(p_ + 0x10)) in ('.rdata', '.data'))
ck('N0 pTD at COL+0xc and pCHD at COL+0x10 for all locators', n0 == len(COLS),
   '%d/%d' % (n0, len(COLS)))

# N1: what sits at COL+0x14
kinds = collections.Counter()
for p_, c in COLS.items():
    v = rd32(p_ + 0x14)
    if v in allb:
        kinds['record'] += 1
    elif v in set(d['bca'] for d in P.values()):
        kinds['next_bca'] += 1
    elif v in COLS:
        kinds['locator'] += 1
    elif v == 0:
        kinds['zero'] += 1
    else:
        kinds['other'] += 1
print('N1 dword at COL+0x14 census:', dict(kinds))
ck('N1 COL+0x14 is never a locator field', kinds['locator'] == 0, '%s' % dict(kinds))

# N2/N3: tiling with unit_end = primary + 0x14
order = sorted(P, key=lambda t: P[t]['bca'])
neg = 0; pads = 0; sizes = collections.Counter(); bad = []
prev_end = None
for td in order:
    d = P[td]
    b = d['bca']
    if prev_end is not None:
        gap = b - prev_end
        if gap < 0:
            neg += 1
        else:
            pad = 4 if prev_end % 8 == 4 else 0
            rem = gap - pad
            if rem < 0 or rem % 0x18:
                bad.append((P[td]['name'][:28], hex(prev_end), hex(b), gap, pad, rem))
            else:
                sizes[rem // 0x18] += 1
                if pad:
                    pads += 1
    prev_end = d['primary'] + 0x14
print('N2 units=%d negative_gaps=%d bad=%d pads_used=%d' % (len(order), neg, len(bad), pads))
print('   bad samples:', bad[:5])
ck('N2 tiling exact with COL=0x14 and 8-byte record alignment', neg == 0 and not bad,
   'neg=%d bad=%d' % (neg, len(bad)))
print('N3 records-per-gap histogram:', dict(sorted(sizes.items())))
tot = sum(k * v for k, v in sizes.items())
print('N3 records implied=%d  pool=%d' % (tot, len(allb)))
ck('N3 implied record count equals the pool', tot == len(allb), '%d vs %d' % (tot, len(allb)))

# N4 / X1: the 0x18 convention
neg18 = 0; sizes18 = collections.Counter()
prev_end = None
for td in order:
    d = P[td]
    if prev_end is not None:
        gap = d['bca'] - prev_end
        if gap < 0:
            neg18 += 1
        else:
            sizes18[gap // 0x18 if gap % 0x18 == 0 else -2] += 1
    prev_end = d['primary'] + 0x18
print('X1 with COL=0x18: negative gaps=%d (R240 recorded 205)' % neg18)
ck('N4/X1 the 0x18 convention reproduces exactly the 205 artefact', neg18 == 205, 'neg=%d' % neg18)
ck('N4 the 205 artefact == number of k==0 units', sizes.get(0, 0) == 205, 'k0=%d' % sizes.get(0, 0))

# X2: pad always
bad2 = 0
prev_end = None
for td in order:
    d = P[td]
    if prev_end is not None:
        gap = d['bca'] - prev_end
        if gap < 0 or (gap - 4) % 0x18:
            bad2 += 1
    prev_end = d['primary'] + 0x14
ck('X2 "pad always 4" breaks the tiling (control)', bad2 > 0, 'bad=%d' % bad2)

# extra: is the pad 4 exactly when needed?
prev_end = None; mism = []
for td in order:
    d = P[td]
    b = d['bca']
    if prev_end is not None and b - prev_end >= 0:
        need = 4 if prev_end % 8 == 4 else 0
        got = 4 if (b - prev_end) % 0x18 == 4 else 0
        if need != got:
            mism.append((P[td]['name'][:26], hex(prev_end), hex(b)))
    prev_end = d['primary'] + 0x14
print('N2b pad-needed vs pad-observed mismatches: %d %s' % (len(mism), mism[:4]))
print('\nFAILS=%d / %d' % (sum(1 for t, c, e in R if not c), len(R)))
for t, c, e in R:
    if not c:
        print('  FAILED:', t, e)
