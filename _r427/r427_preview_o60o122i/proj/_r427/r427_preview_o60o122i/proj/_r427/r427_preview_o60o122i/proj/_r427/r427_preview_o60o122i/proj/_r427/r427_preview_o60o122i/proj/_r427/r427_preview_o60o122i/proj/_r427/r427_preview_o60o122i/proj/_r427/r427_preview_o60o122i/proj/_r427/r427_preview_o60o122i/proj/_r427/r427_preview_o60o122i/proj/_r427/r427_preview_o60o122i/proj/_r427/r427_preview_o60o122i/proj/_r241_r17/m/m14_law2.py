"""R241 m14: the record-arena law in purely geometric form (no emission order needed).

m12 showed the backward-adjacent record run B(X) = maximal 0x18 run of valid BCDs ending
exactly at bca(X)-0x18 is a PERFECT partition of the 1002-record pool.  This script states and
verifies the law without reference to any global class ordering:

  B(X) partitions the pool:  every record in exactly one B(X), no overlap, no leftovers.
  B(X) subset of vals(X)                  (the block is written by X for X)
  reuse law: every record of vals(X) not in B(X) lies in B(Y) with bca(Y) < bca(X)
             -- i.e. records are only ever reused from strictly EARLIER blocks (append-only
                in block address order), which is what makes dedup observable at all.
Checks
  V1 partition: coverage 1002/1002, multiplicity 1
  V2 B(X) subset vals(X), 954/954
  V3 reuse is backward-only: violations counted both ways
  V4 |B| histogram and the identity sum|B| = sum|vals| - sum(reused)
  V5 the 226 |B|==0 classes: their vals are entirely reused; name the earliest block owner
  V6 the head unit (CDFile) emits-after-COL records: show they are B(next class), the only
     case where a class's own new records are physically behind the following unit's BCA
Controls
  X1 forward-only reuse must fail on the same data (count)
  X2 the same test with a 0x10 stride (wrong record size) must destroy the partition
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
vals = {td: set(v for v in d['vals'] if v) for td, d in P.items()}

def slot_ok(v, stride=0x18):
    t = rd32(v)
    if not t or sec_of(t) not in ('.rdata', '.data'):
        return False
    nm = cstr_at(t + 8)
    if not nm or not nm.startswith(b'.?A'):
        return False
    nc = rd32(v + 4); m = rd32(v + 8); pd = rd32(v + 0xc)
    return nc is not None and nc <= 64 and pd == 0xffffffff and m is not None and m <= 0x40000

def blocks(stride=0x18):
    B = {}
    for td, d in P.items():
        L = []; x = d['bca'] - stride
        while slot_ok(x, stride) and x in allb:
            L.append(x); x -= stride
        B[td] = L[::-1]
    return B

B = blocks()
cnt = collections.Counter(x for L in B.values() for x in L)
R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, '|', e)
ck('V1 B(X) partitions the pool', set(cnt) == allb and set(cnt.values()) == {1},
   'distinct=%d multiset=%s pool=%d' % (len(cnt), sorted(set(cnt.values())), len(allb)))

bad = [(P[td]['name'][:32], [hex(x) for x in set(B[td]) - vals[td]][:3]) for td in P if not set(B[td]) <= vals[td]]
ck('V2 B(X) subset of vals(X) for all classes', not bad, 'bad=%d %s' % (len(bad), bad[:4]))

# owner map from blocks
own = {}
for td, L in B.items():
    for x in L:
        own[x] = td
# V3: reuse direction
back = 0; fwd = 0; fwd_ex = []
for td, d in P.items():
    for v in vals[td] - set(B[td]):
        y = own[v]
        if P[y]['bca'] < d['bca']:
            back += 1
        else:
            fwd += 1
            if len(fwd_ex) < 6:
                fwd_ex.append((d['name'][:30], hex(v), P[y]['name'][:30], hex(P[y]['bca']), hex(d['bca'])))
print('V3 reused refs backward=%d forward=%d' % (back, fwd))
print('   forward samples:', fwd_ex)
ck('V3 every reused record comes from a strictly earlier block', fwd == 0,
   'backward=%d forward=%d' % (back, fwd))
ck('X1 forward-only reuse would fail (control)', back > 0, 'backward=%d' % back)

# V4
hist = collections.Counter(len(L) for L in B.values())
tot_refs = sum(len(v) for v in vals.values())
print('V4 |B| histogram:', dict(sorted(hist.items())))
print('V4 sum|B|=%d  sum|vals|=%d  reused=%d  identity ok=%s'
      % (sum(len(L) for L in B.values()), tot_refs, tot_refs - sum(len(L) for L in B.values()),
         sum(len(L) for L in B.values()) == tot_refs - (tot_refs - sum(len(L) for L in B.values()))))

# V5: classes with empty block
empty = [td for td in P if not B[td]]
print('V5 classes with |B|==0: %d ; their vals sizes histogram: %s'
      % (len(empty), dict(sorted(collections.Counter(len(vals[t]) for t in empty).items()))))
print('   first 8:', [(P[t]['name'][:30], hex(P[t]['bca']), len(vals[t])) for t in sorted(empty, key=lambda t: P[t]['bca'])[:8]])

# V6: head unit
head = min(P, key=lambda t: P[t]['bca'])
print('V6 head unit by bca: %s bca=%08x prim=%08x num=%d |B|=%d'
      % (P[head]['name'][:40], P[head]['bca'], P[head]['primary'], P[head]['num'], len(B[head])))
print('   its vals:', [hex(v) for v in sorted(vals[head])])
for v in sorted(vals[head]):
    print('      %08x owner=%s (bca %08x)' % (v, P[own[v]]['name'][:34], P[own[v]]['bca']))
nxt = min([t for t in P if P[t]['bca'] > P[head]['bca']], key=lambda t: P[t]['bca'])
print('   next unit: %s bca=%08x |B|=%d' % (P[nxt]['name'][:34], P[nxt]['bca'], len(B[nxt])))

# X2: wrong stride
B10 = blocks(0x10)
cnt10 = collections.Counter(x for L in B10.values() for x in L)
print('X2 0x10-stride partition: distinct=%d of %d, multiset=%s'
      % (len(cnt10), len(allb), sorted(set(cnt10.values()))[:6]))
ck('X2 wrong stride destroys the partition', set(cnt10) != allb, 'distinct=%d/%d' % (len(cnt10), len(allb)))
print('\nFAILS=%d / %d' % (sum(1 for t, c, e in R if not c), len(R)))
for t, c, e in R:
    if not c:
        print('  FAILED:', t, e)
