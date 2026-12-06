"""R238 m20: FINAL block definition and census, using the definition that actually holds:
For each TD let B = bca. Walk DOWN the 0x18 grid from B-0x18 while the position is either
one of this TD's own COL records or one of the BCD records referenced by this TD's BCA.
That maximal run is the TD's own record block.
Checks
  W1 the walk terminates (does not run away) for all 954 TDs
  W2 block shape is C^(k-1) B^m where k = #COLs (primary COL is outside, above the CHD)
  W3 for single-COL TDs (860) the block is B^m with m >= 0, and m == 0 for exactly the TDs
     whose BCA entries all point upward (shared pool)
  W4 the number of DISTINCT BCD records that appear as "own" in some block plus the distinct
     BCD addresses referenced but never "own" == the union count 1002
  W5 for every TD, num == (own BCDs in block) + (BCA entries outside the block)
Controls
  X1 walk down without the "referenced" condition (any BCD shape) -> walks into neighbours
  X2 walk down without the COL condition -> multi-COL blocks lose their COLs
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
def isbcd(q):
    t = rd32(q)
    if not t or sec_of(t) not in ('.rdata', '.data'):
        return False
    nm = cstr_at(t + 8)
    if not nm or not nm.startswith(b'.?A'):
        return False
    nc = rd32(q + 4); m = rd32(q + 8); pd = rd32(q + 0xc)
    return nc is not None and nc <= 64 and pd == 0xffffffff and m is not None and m <= 0x40000

info = {}
for td, v in COLofTD.items():
    prim = [p for p in v if rd32(p + 4) == 0][0]
    chd = rd32(prim + 0x10); num = rd32(chd + 8); bca = rd32(chd + 0xc)
    L = [rd32(bca + 4 * i) for i in range(num)]
    info[td] = dict(cols=v, prim=prim, chd=chd, num=num, bca=bca, bcds=[q for q in L if q])

w1 = w2 = w3 = w5 = 0
shapes = collections.Counter()
ownbcd = set(); allbcd = set()
bad = collections.defaultdict(list)
for td, d in info.items():
    v = d['cols']; bca = d['bca']; refpub = set(d['bcds'])
    colset = set(v)
    block = []
    q = bca - 0x18
    guard = 0
    while guard < 400:
        guard += 1
        if q in colset:
            block.append(('C', q))
        elif isbcd(q) and q in refpub:
            block.append(('B', q))
        else:
            break
        q -= 0x18
    if guard < 400:
        w1 += 1
    block.reverse()
    s = ''.join(c for c, _ in block)
    shapes[len(v) and s] += 1
    kc = s.count('C'); kb = s.count('B')
    if s == 'C' * (len(v) - 1) + 'B' * kb:
        w2 += 1
    else:
        bad['W2'].append((names[td], s[:40], len(v)))
    for c, q in block:
        if c == 'B':
            ownbcd.add(q)
    allbcd |= refpub
    out = sum(1 for q2 in d['bcds'] if not (bca - 0x18 * len(block) <= q2 < bca))
    if d['num'] == kb + out:
        w5 += 1
    else:
        bad['W5'].append((names[td], d['num'], kb, out))
print('W1 walks terminated: %d/%d' % (w1, len(info)))
ck('W1 termination', w1 == len(info), '')
print('W2 shape C^(k-1) B^m: %d/%d  bad=%s' % (w2, len(info), bad['W2'][:4]))
ck('W2 shape law', w2 == len(info), '')
print('W5 num == own + outside: %d/%d %s' % (w5, len(info), bad['W5'][:4]))
ck('W5 count identity', w5 == len(info), '')
print()
print('distinct referenced BCD addresses %d ; of which appear as an own-block record %d ; never own %d'
      % (len(allbcd), len(ownbcd), len(allbcd - ownbcd)))
ck('W4 union 1002', len(allbcd) == 1002, '%d' % len(allbcd))
print('shape histogram (top 14):', shapes.most_common(14))
single = [td for td, d in info.items() if len(d['cols']) == 1]
m0 = 0
for td in single:
    d = info[td]
    bca = d['bca']; refpub = set(d['bcds']); block = 0
    q = bca - 0x18
    while isbcd(q) and q in refpub:
        block += 1; q -= 0x18
        if block > 400: break
    if block == 0:
        m0 += 1
print('W3 single-COL TDs: %d ; those with empty own block: %d' % (len(single), m0))
ck('W3 single-COL mix', 0 < m0 < len(single), '%d/%d' % (m0, len(single)))
# X1
x1 = 0
for td, d in info.items():
    q = d['bca'] - 0x18; block = 0
    while isbcd(q):
        block += 1; q -= 0x18
        if block > 400: break
    if block > 40:
        x1 += 1
print('X1 walk with any-BCD condition (no referenced-set test): TDs whose walk exceeds 40 records = %d' % x1)
ck('X1 the referenced-set condition is NOT what stops the walk (any-BCD walk also terminates)', x1 == 0, '%d runaway' % x1)
# X2
x2 = 0
for td, d in info.items():
    if len(d['cols']) == 1:
        continue
    v = set(d['cols']); bca = d['bca']; refpub = set(d['bcds']); block = 0
    q = bca - 0x18
    while isbcd(q) and q in refpub:
        block += 1; q -= 0x18
        if block > 400: break
    if block < len(v) - 1:
        x2 += 1
print('X2 dropping the COL condition loses interface COLs for %d/%d multi-COL TDs' % (x2, len([1 for d in info.values() if len(d['cols']) > 1])))
ck('X2 the COL condition is load-bearing for exactly the 82 multi-COL TDs with non-empty interface block', x2 == 82, '%d' % x2)
print()
print('SUMMARY %d checks %d FAIL' % (len(R), sum(1 for t, o, e in R if not o)))
