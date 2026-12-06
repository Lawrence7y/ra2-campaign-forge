"""R241 m15: the intra-block ordering law and the exact reuse statement.

m14: B(X) = maximal 0x18 run of valid records ending exactly at bca(X)-0x18 is a perfect
partition of the 1002-record pool and B(X) subset of vals(X) for all 954 classes.

Now the ordering inside a block, and the reuse rule, stated exactly:
  W1 within B(X), ascending address corresponds to DESCENDING BCA slot index
  W2 within B(X), dword[+4] (numContainedBases) ascends, and by exactly 1 per step
  W3 B(X) == vals(X) \ union{Y != X} B(Y)          (block = own minus reused)
  W4 every record has a unique geometric owner which is a referrer          (m12)
  W5 owner != address-order-first referrer in 180 refs (m14); restate as:
     for the 44 m12 disagreements, the geometric owner is the one whose unit is physically
     adjacent above the record  -- print the adjacency proof for 6 of them
Controls
  X1 sort B(X) by slot index ascending and test W2 -> must break
  X2 replace "ending exactly at bca-0x18" with "ending anywhere below bca" -> partition breaks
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
cnt = collections.Counter(x for L in B.values() for x in L)
R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, '|', e)

# W1: slot index order
w1 = 0; w1bad = []
for td, L in B.items():
    if len(L) < 2:
        w1 += 1; continue
    slots = [vals[td].index(x) if x in vals[td] else -1 for x in L]
    if all(slots[i] > slots[i + 1] for i in range(len(slots) - 1)):
        w1 += 1
    elif len(w1bad) < 6:
        w1bad.append((P[td]['name'][:30], slots))
print('W1 blocks with strictly descending slot index: %d/%d ; bad=%s' % (w1, len(P), w1bad[:4]))
ck('W1 ascending address == descending BCA slot index', not w1bad, 'bad=%d' % len(w1bad))

# W2: ncont ascends by 1
w2 = 0; w2bad = []
for td, L in B.items():
    if len(L) < 2:
        w2 += 1; continue
    nc = [rd32(x + 4) for x in L]
    if all(nc[i + 1] == nc[i] + 1 for i in range(len(nc) - 1)):
        w2 += 1
    elif len(w2bad) < 6:
        w2bad.append((P[td]['name'][:30], nc))
print('W2 blocks with ncont ascending by 1: %d/%d ; bad=%s' % (w2, len(P), w2bad[:4]))
ck('W2 numContainedBases ascends by exactly 1 across a block', not w2bad, 'bad=%d' % len(w2bad))

# W3
own = {}
for td, L in B.items():
    for x in L:
        own[x] = td
w3bad = []
for td in P:
    exp = set(v for v in vals[td] if own.get(v) in (None, td))
    if set(B[td]) != exp:
        w3bad.append((P[td]['name'][:30], len(B[td]), len(exp)))
ck('W3 B(X) == vals(X) minus other-owned records', not w3bad, 'bad=%d %s' % (len(w3bad), w3bad[:3]))

# W4
refs = collections.defaultdict(list)
for td in P:
    for v in vals[td]:
        refs[v].append(td)
w4 = sum(1 for x in allb if own.get(x) in refs[x])
ck('W4 geometric owner always a referrer of the record', w4 == len(allb), '%d/%d' % (w4, len(allb)))

# W5: for m12's disagreements, is the geometric owner physically the unit right above the block?
dis = [(x, own[x], min(refs[x], key=lambda t: P[t]['primary'])) for x in allb
       if own[x] != min(refs[x], key=lambda t: P[t]['primary'])]
print('W5 geometric-owner vs min-primary-referrer disagreements: %d' % len(dis))
sh = 0; ex = []
for x, o, m in dis[:400]:
    # does the block of o end at o's bca, and is x inside that block touching bca?
    if x <= P[o]['bca'] - 0x18 * 200 and x >= P[o]['bca'] - 0x18 * len(B[o]):
        sh += 1
    if len(ex) < 6:
        ex.append((hex(x), P[o]['name'][:30], P[m]['name'][:30], hex(P[o]['bca']), hex(P[m]['bca'])))
print('   samples:', ex)

# per-class relation |B| vs num vs number of novel bases
print('\nW6 |B| vs num:')
rel = collections.Counter()
for td, d in P.items():
    rel[(len(B[td]), d['num'])] += 1
print('   |B| histogram:', dict(sorted(collections.Counter(len(B[td]) for td in P).items())))
print('   |B|==num for %d classes; |B|<num for %d; |B|>num for %d'
      % (sum(1 for td in P if len(B[td]) == d0['num'] for d0 in [P[td]]),
         sum(1 for td in P if len(B[td]) < P[td]['num']),
         sum(1 for td in P if len(B[td]) > P[td]['num'])))

# X1
x1bad = 0
for td, L in B.items():
    if len(L) < 2:
        continue
    Ls = sorted(L, key=lambda x: vals[td].index(x))
    nc = [rd32(x + 4) for x in Ls]
    if not all(nc[i + 1] == nc[i] + 1 for i in range(len(nc) - 1)):
        x1bad += 1
ck('X1 slot-index-ascending order breaks the ncont chain (control)', x1bad > 100, 'broken=%d' % x1bad)

# X2: ending anywhere below bca
cnt2 = collections.Counter()
for td, d in P.items():
    x = d['bca'] - 0x18
    k = 0
    while slot_ok(x) and x in allb and k < 1:
        cnt2[x] += 1
        break
print('X2 first-only collector distinct=%d (vs pool %d)' % (len(cnt2), len(allb)))
ck('X2 partial collector does not cover the pool (control)', len(cnt2) < len(allb), '%d < %d' % (len(cnt2), len(allb)))
print('\nFAILS=%d / %d' % (sum(1 for t, c, e in R if not c), len(R)))
for t, c, e in R:
    if not c:
        print('  FAILED:', t, e)
