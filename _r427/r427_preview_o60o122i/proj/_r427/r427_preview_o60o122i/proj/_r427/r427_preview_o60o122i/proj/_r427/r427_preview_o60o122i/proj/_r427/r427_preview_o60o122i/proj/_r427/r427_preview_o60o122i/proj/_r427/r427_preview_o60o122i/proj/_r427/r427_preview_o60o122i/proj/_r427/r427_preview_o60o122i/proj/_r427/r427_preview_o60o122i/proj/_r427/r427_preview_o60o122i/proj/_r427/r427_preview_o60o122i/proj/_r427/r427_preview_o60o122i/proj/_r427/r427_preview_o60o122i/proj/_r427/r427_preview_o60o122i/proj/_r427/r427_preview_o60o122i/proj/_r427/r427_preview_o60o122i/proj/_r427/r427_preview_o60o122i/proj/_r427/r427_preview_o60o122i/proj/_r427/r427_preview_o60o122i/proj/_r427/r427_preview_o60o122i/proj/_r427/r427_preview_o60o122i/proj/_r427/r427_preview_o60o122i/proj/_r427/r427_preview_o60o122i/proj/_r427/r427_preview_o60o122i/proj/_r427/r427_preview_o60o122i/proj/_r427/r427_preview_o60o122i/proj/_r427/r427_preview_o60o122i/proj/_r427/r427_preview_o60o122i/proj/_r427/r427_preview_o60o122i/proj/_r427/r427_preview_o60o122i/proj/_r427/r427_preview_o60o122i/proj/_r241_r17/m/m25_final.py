"""R241 m25: FINAL consolidation -- every R241 fact recomputed in one pass with assertions.

Renumbered claims (all measured, no estimates):
  F1 COL is 0x14 bytes: signature/mdisp/0/pTD/pCHD; pTD at +0xc and pCHD at +0x10 for 1214/1214;
     dword at +0x14 is 0 or a BCD record, never a locator field.
  F2 a class unit is [BCA 4*num][pad 4|8][CHD 0x10][one 0x14 COL per interface]; ordering the 954
     units by BCA gives non-negative inter-unit gaps (no overlap).
  F3 the inter-unit space holds ONLY BCD records, each of the 1002 exactly once.
  F4 B(X) = maximal 0x18 record run ending at bca(X)-0x18 partitions the pool; B(X) subset of
     vals(X); |B(X)| <= num(X); ascending address == strictly descending BCA slot index.
  F5 numContainedBases law.
  F6 COMDAT fold exactness (6-dword tuples).
  F7 mdisp non-decreasing along BCA, 5 ATL exceptions.
  R1 REFUTED: "emission order = primary COL address order" (44 counter-examples).
  R2 REFUTED: "COL is 0x18" (produces 205 impossible unit overlaps).
Controls: 0x10 stride, upward block placement, no-pad tiling, reverse slot order.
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
vals = {td: [v for v in d['vals'] if v] for td, d in P.items()}
R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, '|', e)

def rec_ok(v):
    t = rd32(v)
    if not t or sec_of(t) not in ('.rdata', '.data'):
        return False
    nm = cstr_at(t + 8)
    if not nm or not nm.startswith(b'.?A'):
        return False
    nc = rd32(v + 4); m = rd32(v + 8); pd = rd32(v + 0xc)
    return nc is not None and nc <= 64 and pd == 0xffffffff and m is not None and m <= 0x40000

# ---------- F1 ----------
f1a = sum(1 for p_, c in COLS.items()
          if sec_of(rd32(p_ + 0xc)) in ('.rdata', '.data')
          and (cstr_at(rd32(p_ + 0xc) + 8) or b'').startswith(b'.?A')
          and sec_of(rd32(p_ + 0x10)) in ('.rdata', '.data'))
cens = collections.Counter('record' if rd32(p_ + 0x14) in allb else
                           ('zero' if rd32(p_ + 0x14) == 0 else 'other') for p_ in COLS)
print('F1 COL=%d  pTD@+0xc & pCHD@+0x10: %d ; dword@+0x14 census=%s' % (len(COLS), f1a, dict(cens)))
ck('F1a locator fields at +0xc/+0x10 for every locator', f1a == len(COLS), '%d/%d' % (f1a, len(COLS)))
ck('F1b no locator reads a field at +0x14', cens['other'] == 0, '%s' % dict(cens))

# ---------- F2 ----------
order = sorted(P, key=lambda t: P[t]['bca'])
neg = 0; prev = None
for td in order:
    if prev is not None and P[td]['bca'] < prev:
        neg += 1
    prev = max(P[td]['cols']) + 0x14
ck('F2a unit end = last COL + 0x14 gives no overlap', neg == 0, 'neg=%d' % neg)
neg18 = 0; prev = None
for td in order:
    if prev is not None and P[td]['bca'] < prev:
        neg18 += 1
    prev = max(P[td]['cols']) + 0x18
ck('R2 control: COL=0x18 produces overlaps', neg18 == 205, 'neg=%d' % neg18)

# ---------- F3 ----------
inside = []; sizes = collections.Counter(); prev = None
for td in order:
    b = P[td]['bca']
    if prev is not None:
        ins = sorted(x for x in allb if prev < x < b)
        inside += ins
        sizes[len(ins)] += 1
    prev = max(P[td]['cols']) + 0x14
cnt = collections.Counter(inside)
print('F3 records inside inter-unit gaps: %d distinct, multiplicity %s ; histogram=%s sum=%d'
      % (len(cnt), sorted(set(cnt.values())), dict(sorted(sizes.items())), sum(sizes.values())))
ck('F3a every record lies in exactly one inter-unit gap', set(cnt) == allb and set(cnt.values()) == {1},
   'distinct=%d/%d' % (len(cnt), len(allb)))
ck('F3b gap histogram', dict(sorted(sizes.items())) == {0: 245, 1: 472, 2: 212, 3: 14, 4: 3, 5: 3, 7: 1, 8: 1, 10: 1, 12: 1},
   '%s' % dict(sorted(sizes.items())))

# ---------- F4 ----------
B = {}
for td, d in P.items():
    L = []; x = d['bca'] - 0x18
    while rec_ok(x) and x in allb:
        L.append(x); x -= 0x18
    B[td] = L[::-1]
bc = collections.Counter(x for L in B.values() for x in L)
ck('F4a B(X) partitions the pool', set(bc) == allb and set(bc.values()) == {1},
   '%d distinct mult %s' % (len(bc), sorted(set(bc.values()))))
ck('F4b B(X) subset vals(X)', all(set(B[t]) <= set(vals[t]) for t in P), '%d classes' % len(P))
ck('F4c |B| <= num', all(len(B[t]) <= P[t]['num'] for t in P), 'max |B|=%d' % max(len(B[t]) for t in P))
desc = 0
for td in P:
    s = [vals[td].index(x) for x in B[td]]
    if all(s[i] > s[i + 1] for i in range(len(s) - 1)):
        desc += 1
ck('F4d ascending address == descending slot index', desc == len(P), '%d/%d' % (desc, len(P)))
print('F4 |B| histogram:', dict(sorted(collections.Counter(len(B[t]) for t in P).items())))

# ---------- F5 ----------
c1 = sum(1 for td in P if P[td]['vals'] and P[td]['vals'][0] and rd32(P[td]['vals'][0] + 4) == P[td]['num'] - 1)
ck('F5a ncont(slot0) == num-1', c1 == len(P), '%d/%d' % (c1, len(P)))
n = 0; ok = 0
for td in P:
    for v in vals[td]:
        T = rd32(v)
        if T in P:
            n += 1
            if rd32(v + 4) == P[T]['num'] - 1:
                ok += 1
ck('F5b ncont == base own num-1 when the base has a COL', ok == n, '%d/%d' % (ok, n))
over = sum(1 for td in P for v in vals[td] if rd32(v) in P and rd32(v + 4) > P[rd32(v)]['num'] - 1)
ck('F5c no ncont overflow', over == 0, 'over=%d' % over)

# ---------- F6 ----------
def tup(v): return tuple(rd32(v + 4 * i) for i in range(6))
bt = collections.defaultdict(list)
for v in allb: bt[tup(v)].append(v)
ck('F6a 1002 record contents pairwise distinct', len(bt) == len(allb), '%d tuples' % len(bt))
dupcls = 0
for td in P:
    ts = [tup(v) for v in vals[td]]
    if len(ts) != len(set(ts)): dupcls += 1
ck('F6b no class repeats a record tuple', dupcls == 0, 'dup=%d' % dupcls)
bybase = collections.Counter(tup(v)[0] for v in allb)
multi = [b for b, c in bybase.items() if c > 1]
print('F6 bases with >1 record: %d' % len(multi))
for b in multi:
    print('   %-34s x%d' % ((cstr_at(b + 8) or b'?').decode('latin1')[:34], bybase[b]))
ck('F6c exactly 5 bases own more than one record', len(multi) == 5, '%d' % len(multi))

# ---------- F7 ----------
f7 = 0; ex = []
for td in P:
    ms = [rd32(v + 8) for v in vals[td]]
    if all(ms[i] <= ms[i + 1] for i in range(len(ms) - 1)):
        f7 += 1
    else:
        ex.append(P[td]['name'][:38])
ck('F7 mdisp non-decreasing along BCA (5 ATL exceptions)', f7 == 949, '%d/954' % f7)
print('   exceptions:', ex)

# ---------- R1 ----------
own = {}
for td, L in B.items():
    for x in L:
        own[x] = td
refs = collections.defaultdict(list)
for td in P:
    for v in vals[td]:
        refs[v].append(td)
dis = [r for r in allb if own[r] != min(refs[r], key=lambda t: P[t]['primary'])]
ck('R1 geometric owner != min-primary referrer exists (refutes primary-order emission)',
   len(dis) > 0, 'counter-examples=%d' % len(dis))

# ---------- controls ----------
B10 = {}
for td, d in P.items():
    L = []; x = d['bca'] - 0x10
    while rec_ok(x) and x in allb:
        L.append(x); x -= 0x10
    B10[td] = L
c10 = collections.Counter(x for L in B10.values() for x in L)
ck('X1 0x10 stride breaks the partition', set(c10) != allb, 'distinct=%d' % len(c10))
up = 0
for td, d in P.items():
    k = len(B[td])
    if k and all(rec_ok(d['bca'] + 0x18 * (i + 1)) and d['bca'] + 0x18 * (i + 1) in allb for i in range(k)) \
       and vals[td][:k] == [d['bca'] + 0x18 * (i + 1) for i in range(k)]:
        up += 1
ck('X2 upward placement fails (control)', up == 0, 'matches=%d' % up)
tot_nopad = 0; prev = None
for td in order:
    if prev is not None:
        tot_nopad += (P[td]['bca'] - prev) // 0x18
    prev = max(P[td]['cols']) + 0x14
ck('X3 ignoring the 4-byte pad over-counts records', tot_nopad != len(allb), 'implied=%d' % tot_nopad)
print('\nFAILS=%d / %d' % (sum(1 for t, c, e in R if not c), len(R)))
for t, c, e in R:
    if not c:
        print('  FAILED:', t, e)
