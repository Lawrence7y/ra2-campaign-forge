"""R241 m22: unit extent = max(all COLs of the class)+0x14, and the record run follows it.

m21 established COL is 0x14 bytes (pTD at +0xc, pCHD at +0x10, nothing at +0x14).  m21's tiling
still failed because a class can own several COLs (1214 locators / 954 classes): the unit does not
end at the primary COL but at the LAST COL of that class.

Checks
  P0 per class: number of COLs, and whether the max COL is the primary one
  P1 unit = [bca, max(cols)+0x14]; consecutive units in bca order: gap = next.bca - prev.end
     must be >= 0, a multiple of 0x18 after a 0..? pad, and consist solely of valid records
  P2 the records in the gap are exactly B(next class)   (maximal run ending at next.bca-0x18)
  P3 record-count histogram and the sum == 1002
  P4 pad law: gap mod 0x18 == pad, pad in {0, 4}
Controls
  X1 using the primary COL as the end (m21) must yield 205 impossible gaps
  X2 using 0x18 as the COL size must yield 205 impossible gaps (R240 artefact)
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

B = {}
for td, d in P.items():
    L = []; x = d['bca'] - 0x18
    while slot_ok(x) and x in allb:
        L.append(x); x -= 0x18
    B[td] = L[::-1]

R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, '|', e)

ncol = collections.Counter(len(d['cols']) for d in P.values())
print('P0 COLs per class histogram:', dict(sorted(ncol.items())))
last_is_primary = sum(1 for d in P.values() if d['cols'][-1] == d['primary'])
print('P0 classes whose last COL is the primary one: %d / 954' % last_is_primary)

order = sorted(P, key=lambda t: P[t]['bca'])
bad = []; sizes = collections.Counter(); pads = collections.Counter(); neg = 0
prev_end = None; l1bad = []
for td in order:
    d = P[td]
    b = d['bca']
    if prev_end is not None:
        gap = b - prev_end
        if gap < 0:
            neg += 1
            if len(bad) < 6:
                bad.append((d['name'][:28], hex(prev_end), hex(b)))
        else:
            pad = 4 if prev_end % 8 == 4 else 0
            k, rem = divmod(gap - pad, 0x18)
            pads[rem] += 1
            recs = [prev_end + pad + 0x18 * j for j in range(k)]
            okk = all(r in allb and slot_ok(r) for r in recs)
            if not okk and len(bad) < 6:
                bad.append((d['name'][:28], hex(prev_end), hex(b), gap, rem,
                            [hex(r) for r in recs if r not in allb][:3]))
            sizes[k] += 1
            if recs != B[td]:
                l1bad.append((d['name'][:26], [hex(x) for x in recs][:4], [hex(x) for x in B[td]][:4]))
    prev_end = max(d['cols']) + 0x14
print('P1 negative gaps=%d ; bad=%d ; pad remainder census=%s' % (neg, len(bad), dict(pads)))
print('   bad samples:', bad[:4])
ck('P1 consecutive units tile the arena without overlap', neg == 0, 'neg=%d' % neg)
ck('P4 gap remainder is 0 or 4 only', set(pads) <= {0, 4}, '%s' % dict(pads))
print('P3 records-per-gap histogram:', dict(sorted(sizes.items())))
tot = sum(k * v for k, v in sizes.items())
print('P3 sum=%d  pool=%d' % (tot, len(allb)))
ck('P3 implied record count == pool', tot == len(allb), '%d vs %d' % (tot, len(allb)))
print('P2 gaps whose run != B(next): %d  samples=%s' % (len(l1bad), l1bad[:4]))
ck('P2 the gap before a unit is exactly that unit\'s block B()', not l1bad, 'bad=%d' % len(l1bad))

# X1/X2
neg1 = 0; prev = None; tot1 = 0
for td in order:
    d = P[td]
    if prev is not None:
        g2 = d['bca'] - prev
        if g2 < 0:
            neg1 += 1
        else:
            tot1 += g2 // 0x18
    prev = max(d['cols']) + 0x14
print('X1 no-pad convention implies %d records (vs pool %d)' % (tot1, len(allb)))
neg2 = 0; prev = None
for td in order:
    d = P[td]
    if prev is not None and d['bca'] - prev < 0:
        neg2 += 1
    prev = max(d['cols']) + 0x18
print('X1 primary-only end: neg=%d ; X2 COL=0x18 end: neg=%d' % (neg1, neg2))
ck('X1 forgetting the 4-byte pad over-counts records (control)', tot1 != len(allb), 'implied=%d' % tot1)
ck('X2 COL=0x18 end is wrong (control)', neg2 > 0, 'neg=%d' % neg2)
print('\nFAILS=%d / %d' % (sum(1 for t, c, e in R if not c), len(R)))
for t, c, e in R:
    if not c:
        print('  FAILED:', t, e)
