"""R241 m16: the complete record-arena law (slot->address mapping + who emits).

Established so far:
  B(X) = maximal 0x18 valid-record run ending exactly at bca(X)-0x18
       - partitions the 1002-record pool (1002/1002, multiplicity 1)
       - B(X) subset of vals(X), 954/954
       - ascending address == descending BCA slot index, 954/954
This script pins the exact mapping and the emitter rule:
  T1 block(X) == { bca - 0x18*(i+1) : i = 0..k-1 }  and those are exactly vals[0..k-1]
     (slot 0 = self, chain laid downward)
  T2 k < num  <=>  the tail slots k..num-1 are reused from elsewhere
  T3 every reused record is owned by a class D whose own chain CONTAINS X's TD,
     i.e. a more-derived class emitted the base-chain record (MSVC COMDAT behaviour)
  T4 the 246 empty-block classes: their slot 0 is owned by some D containing them
Controls
  X1 slot index reversed (bca + 0x18*(i+1) upward) must not match
  X2 T3 with "owner is an ancestor of X" instead of descendant must fail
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
# full slot list including zeros
slots = {td: d['vals'] for td, d in P.items()}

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
own = {}
for td, L in B.items():
    for x in L:
        own[x] = td
def tdn(v):
    t = rd32(v)
    return (cstr_at(t + 8) or b'?').decode('latin1') if t else '?'

R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, '|', e)

# T1: block == first k slots, mapped downward from bca
t1 = 0; t1bad = []
for td, d in P.items():
    k = len(B[td])
    if k == 0:
        t1 += 1; continue
    exp_addr = [d['bca'] - 0x18 * (i + 1) for i in range(k)][::-1]
    exp_vals = slots[td][:k]
    if exp_addr == B[td] and exp_vals == B[td]:
        t1 += 1
    elif len(t1bad) < 6:
        t1bad.append((d['name'][:30], k, [hex(x) for x in B[td]], [hex(x) for x in exp_addr]))
print('T1 blocks matching "first k slots at bca-0x18*(i+1)": %d/%d  bad=%s' % (t1, len(P), t1bad[:4]))
ck('T1 block == first k BCA slots, laid downward from own BCA', not t1bad, 'bad=%d' % len(t1bad))

# T2
k_lt = sum(1 for td in P if len(B[td]) < P[td]['num'])
k_eq = sum(1 for td in P if len(B[td]) == P[td]['num'])
k_gt = sum(1 for td in P if len(B[td]) > P[td]['num'])
print('T2 |B|<num: %d ; ==num: %d ; >num: %d' % (k_lt, k_eq, k_gt))
ck('T2 |B| never exceeds num', k_gt == 0, 'gt=%d' % k_gt)

# T3: reused records owned by a class whose chain contains X's TD
def chain_has(tdD, tdX):
    """D's vals' pTDs include X's TD?"""
    for v in slots[tdD]:
        if v and rd32(v) == tdX:
            return True
    return False

t3 = 0; t3bad = []
for td, d in P.items():
    k = len(B[td])
    reu = slots[td][k:]
    ok = True
    for v in reu:
        if not v:
            continue
        D = own.get(v)
        if D is None or D == td or not chain_has(D, td):
            ok = False
            if len(t3bad) < 8:
                t3bad.append((d['name'][:26], hex(v), P[D]['name'][:26] if D else '?',
                              hex(P[D]['bca']) if D else '0'))
            break
    if ok:
        t3 += 1
print('T3 classes whose every reused record is emitted by a class containing them: %d/%d  bad=%s'
      % (t3, len(P), t3bad[:5]))
ck('T3 reuse source is always a more-derived class (chain contains X)', not t3bad, 'bad=%d' % len(t3bad))

# T4: empty blocks
emp = [td for td in P if not B[td]]
t4 = 0; t4bad = []
for td in emp:
    v0 = slots[td][0] if slots[td] else None
    D = own.get(v0)
    if D is not None and D != td and chain_has(D, td):
        t4 += 1
    elif len(t4bad) < 8:
        t4bad.append((P[td]['name'][:26], hex(v0) if v0 else '0',
                      P[D]['name'][:26] if D else '?', tdn(v0) if v0 else '?'))
print('T4 empty-block classes whose slot0 is owned by a containing class: %d/%d  bad=%s'
      % (t4, len(emp), t4bad[:5]))
ck('T4 empty-block classes are fully emitted by their derived classes', not t4bad, 'bad=%d' % len(t4bad))

# X1: reverse direction
x1 = 0
for td, d in P.items():
    k = len(B[td])
    if k == 0:
        x1 += 1; continue
    up = [d['bca'] + 0x18 * (i + 1) for i in range(k)]
    if all(slot_ok(x) for x in up) and slots[td][:k] == up:
        x1 += 1
ck('X1 upward placement does not match (control)', x1 < 200, 'matches=%d/954' % x1)

# X2: ancestor test
anc = 0
for td, d in P.items():
    k = len(B[td])
    ok = True
    for v in slots[td][k:]:
        if not v:
            continue
        D = own.get(v)
        if D is None or D == td or not chain_has(td, D):
            ok = False; break
    if ok:
        anc += 1
ck('X2 "reuse source is an ancestor" fails (control)', anc < 500, 'matches=%d/954' % anc)

# summary of distributions
print('\nSUMMARY')
print('  |B| histogram:', dict(sorted(collections.Counter(len(B[td]) for td in P).items())))
print('  num histogram:', dict(sorted(collections.Counter(P[td]['num'] for td in P).items())))
print('  block sizes: sum=%d pool=%d' % (sum(len(L) for L in B.values()), len(allb)))
print('\nFAILS=%d / %d' % (sum(1 for t, c, e in R if not c), len(R)))
for t, c, e in R:
    if not c:
        print('  FAILED:', t, e)
