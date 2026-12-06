"""R241 m30: the two record partitions (physical block B vs dedup-first-reference k).

R240 todo-1 asked: reconstruct the pool by assigning each record to the class that FIRST
references it, in emission order.  R241 shows this is not decidable from bytes, because two
different set partitions of the same 1002 records exist:

  B  (physical)  : B(X) = maximal 0x18 valid-record run ending at bca(X)-0x18.  Partition,
                   B(X) subset vals(X), unique geometric owner per record.
  k  (dedup)     : k(X) = vals(X) minus everything referenced by an earlier class in address
                   order.  Also a partition (sum k = 1002), but a DIFFERENT one.

This script measures where they differ and why the difference is not resolvable statically.
Checks
  P1 both partitions are exact (each record exactly once)
  P2 agreement count and direction of disagreement
  P3 for a record X references but does not own, its geometric owner is FAR away (> 0x200)
     or shares the same base TD -- classify
  P4 the 246 empty-block classes: all their records are owned by an ancestor-side class
  P5 gap-count vs |B| histogram differ by exactly one (the arena head unit has no predecessor)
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

def rec_ok(v):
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
    while rec_ok(x) and x in allb:
        L.append(x); x -= 0x18
    B[td] = L[::-1]
own = {}
for td, L in B.items():
    for x in L:
        own[x] = td

order = sorted(P, key=lambda t: P[t]['bca'])
seen = set(); K = {}
for td in order:
    K[td] = set(v for v in vals[td] if v not in seen)
    seen.update(vals[td])

R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, '|', e)

cb = collections.Counter(x for L in B.values() for x in L)
ckK = collections.Counter(x for S in K.values() for x in S)
print('P1 B: distinct=%d mult=%s ; K: distinct=%d mult=%s ; pool=%d'
      % (len(cb), sorted(set(cb.values())), len(ckK), sorted(set(ckK.values())), len(allb)))
ck('P1 both partitions are exact', set(cb) == allb and set(cb.values()) == {1}
   and set(ckK) == allb and set(ckK.values()) == {1}, 'ok')

agree = sum(1 for td in P if set(B[td]) == K[td])
dis = [td for td in P if set(B[td]) != K[td]]
print('P2 classes where B(X) == K(X): %d/954 ; differing=%d' % (agree, len(dis)))
extra_B = sum(len(set(B[td]) - K[td]) for td in dis)
extra_K = sum(len(K[td] - set(B[td])) for td in dis)
print('P2 differing records: B-only=%d K-only=%d (equal by partition: %s)'
      % (extra_B, extra_K, extra_B == extra_K))
ck('P2 the two partitions differ but on the same record count', extra_B == extra_K and extra_B > 0,
   'B-only=%d K-only=%d' % (extra_B, extra_K))
print('P2 |B| vs |K| for the differing classes (first 8):',
      [(P[td]['name'][:24], len(B[td]), len(K[td])) for td in dis[:8]])

# P3: distance/semantics of swapped records
kind = collections.Counter(); ex = []
for td in dis:
    for x in set(B[td]) - K[td]:
        d_owner = P[td]['bca'] - x
        other = next(t2 for t2 in P if x in K[t2])
        kind['owner_is_self' if own.get(x) == td else 'owner_other'] += 1
        kind['dist_le_0x40' if abs(d_owner) <= 0x40 else 'dist_gt_0x40'] += 1
        if len(ex) < 6:
            ex.append((P[td]['name'][:22], hex(x), d_owner, P[other]['name'][:22]))
print('P3 classification:', dict(kind))
print('   samples (referrer, record, dist_to_own_bca, k-owner):', ex)

# P4
emp = [td for td in P if not B[td]]
print('P4 empty-block classes=%d ; all their k-sets nonempty: %s'
      % (len(emp), all(K[t] for t in emp)))
ownclass = collections.Counter()
for td in emp:
    for x in vals[td]:
        ownclass['same' if own.get(x) == td else 'other'] += 1
ck('P4 no empty-block class owns any record', ownclass['same'] == 0, '%s' % dict(ownclass))

# P5
prev = None; gapc = collections.Counter()
for td in order:
    if prev is not None:
        gapc[len([x for x in allb if prev < x < P[td]['bca']])] += 1
    prev = max(P[td]['cols']) + 0x14
hb = collections.Counter(len(B[td]) for td in P)
print('P5 |B| histogram      :', dict(sorted(hb.items())))
print('P5 gap-count histogram:', dict(sorted(gapc.items())))
diff = {k: hb.get(k, 0) - gapc.get(k, 0) for k in set(hb) | set(gapc) if hb.get(k, 0) != gapc.get(k, 0)}
ck('P5 the two histograms differ only by the head unit (no predecessor gap)', diff == {0: 1}, '%s' % diff)
print('\nFAILS=%d / %d' % (sum(1 for t, c, e in R if not c), len(R)))
for t, c, e in R:
    if not c:
        print('  FAILED:', t, e)
