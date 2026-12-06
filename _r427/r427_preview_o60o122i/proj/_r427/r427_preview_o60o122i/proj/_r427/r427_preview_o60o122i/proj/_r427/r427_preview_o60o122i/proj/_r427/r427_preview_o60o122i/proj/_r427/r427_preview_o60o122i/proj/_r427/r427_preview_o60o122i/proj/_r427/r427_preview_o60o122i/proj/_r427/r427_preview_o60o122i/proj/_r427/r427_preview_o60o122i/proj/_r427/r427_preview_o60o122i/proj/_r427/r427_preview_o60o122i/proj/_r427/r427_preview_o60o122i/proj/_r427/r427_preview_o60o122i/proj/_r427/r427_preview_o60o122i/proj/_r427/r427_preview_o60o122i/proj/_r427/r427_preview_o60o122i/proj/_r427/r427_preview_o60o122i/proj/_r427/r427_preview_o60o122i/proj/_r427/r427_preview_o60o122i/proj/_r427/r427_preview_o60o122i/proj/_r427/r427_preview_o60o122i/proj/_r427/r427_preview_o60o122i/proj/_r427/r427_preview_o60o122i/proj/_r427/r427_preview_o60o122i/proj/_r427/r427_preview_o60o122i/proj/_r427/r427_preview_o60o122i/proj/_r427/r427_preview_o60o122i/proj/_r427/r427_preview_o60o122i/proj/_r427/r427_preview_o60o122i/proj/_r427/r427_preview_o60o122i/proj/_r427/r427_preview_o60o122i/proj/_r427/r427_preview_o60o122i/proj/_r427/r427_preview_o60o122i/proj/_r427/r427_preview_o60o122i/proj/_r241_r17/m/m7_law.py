"""R241 m7: THE emission law, tested as local placement instead of a global cursor.

m6 showed a global append-only cursor is wrong (141 violations) and the "records after own
COL" model holds only 27 times while "records immediately before own BCA" holds 688 times.

New law (local placement):
  k(X) = | vals(X) minus union of vals(Y) for every class Y with primary(Y) < primary(X) |
  those k(X) records must be physically the k(X)-record 0x18 run adjacent to X's own unit,
  i.e. either  [bca-0x18k , bca)   (shape S1, dominant)
       or     [primary+0x18 , primary+0x18+0x18k)   (shape S2, first-unit fallback)
Checks
  E1 k(X) computed and histogram printed
  E2 for every class, the k(X) new records == a contiguous 0x18 run
  E3 that run is either S1 or S2 (exhaustive; classify and count)
  E4 S1 and S2 runs are pairwise disjoint across classes
Controls
  X1 use order by bca instead of primary for the "earlier" test -> k changes? count differences
  X2 use "later" instead of "earlier" (i.e. union over higher-primary classes) -> shapes must break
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

R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, '|', e)

order = sorted(P, key=lambda t: P[t]['primary'])
seen = set()
knew = {}
newset = {}
for td in order:
    vs = [v for v in P[td]['vals'] if v]
    nw = [v for v in vs if v not in seen]
    newset[td] = nw
    knew[td] = len(nw)
    seen.update(vs)
print('E1 k(X) histogram:', dict(sorted(collections.Counter(knew.values()).items())))
print('E1 total new = %d ; distinct pool = %d' % (sum(knew.values()), len(set(v for d in P.values() for v in d['vals'] if v))))

runsize = 0; contig_bad = []
shape = collections.Counter(); bad = []
for td in order:
    nw = newset[td]
    d = P[td]
    if not nw:
        shape['zero'] += 1
        continue
    s = sorted(nw)
    if any(s[i + 1] - s[i] != 0x18 for i in range(len(s) - 1)):
        contig_bad.append((d['name'][:34], [hex(x) for x in s]))
        continue
    lo, hi = s[0], s[-1]
    if hi + 0x18 == d['bca']:
        shape['S1_before_bca'] += 1
    elif lo == d['primary'] + 0x18:
        shape['S2_after_col'] += 1
    else:
        bad.append((d['name'][:34], hex(lo), hex(hi), hex(d['bca']), hex(d['primary'])))
ck('E2 new records form a contiguous 0x18 run', not contig_bad, 'bad=%d %s' % (len(contig_bad), contig_bad[:3]))
print('E3 shape census:', dict(shape))
print('E3 unexplained placements: %d %s' % (len(bad), bad[:6]))
ck('E3 every placement is S1 or S2', not bad, 'unexplained=%d' % len(bad))

# E4: disjointness of the claimed runs
claim = collections.Counter()
for td in order:
    for v in newset[td]:
        claim[v] += 1
dupe = [(hex(v), c) for v, c in claim.items() if c > 1]
ck('E4 new-record runs are pairwise disjoint', not dupe, 'dup=%d %s' % (len(dupe), dupe[:4]))

# X1/X2 controls
seen2 = set(); k2 = {}
for td in sorted(P, key=lambda t: P[t]['bca']):
    vs = [v for v in P[td]['vals'] if v]
    nw = [v for v in vs if v not in seen2]
    k2[td] = len(nw); seen2.update(vs)
ck('X1 bca order gives the same k', k2 == knew, 'differing=%d' % sum(1 for t in P if k2[t] != knew[t]))

seen3 = set(); k3 = {}
for td in reversed(order):
    vs = [v for v in P[td]['vals'] if v]
    nw = [v for v in vs if v not in seen3]
    k3[td] = len(nw); seen3.update(vs)
sh = collections.Counter()
for td in order:
    nw = set(v for v in P[td]['vals'] if v) ^ set()  # placeholder
bad3 = 0
seen4 = set()
for td in reversed(order):
    vs = [v for v in P[td]['vals'] if v]
    nw = sorted(v for v in vs if v not in seen4)
    seen4.update(vs)
    if not nw:
        continue
    d = P[td]
    ok = (any(nw[i + 1] - nw[i] != 0x18 for i in range(len(nw) - 1)) == False) and \
         (nw[-1] + 0x18 == d['bca'] or nw[0] == d['primary'] + 0x18)
    if not ok:
        bad3 += 1
ck('X2 reverse order breaks the placement law (control)', bad3 > 20, 'violations=%d' % bad3)

# print the first 30 with their shape and offsets
print('\nE5 first 30 classes: name, k, shape, gap-to-bca')
for td in order[:30]:
    d = P[td]; nw = sorted(newset[td])
    if not nw:
        print('  %-46s k=0' % d['name'][:46]); continue
    if nw[-1] + 0x18 == d['bca']:
        sh = 'S1 before bca, %d recs at %08x' % (len(nw), nw[0])
    elif nw[0] == d['primary'] + 0x18:
        sh = 'S2 after col, %d recs at %08x' % (len(nw), nw[0])
    else:
        sh = '?? %08x..%08x' % (nw[0], nw[-1])
    print('  %-46s k=%-2d %s' % (d['name'][:46], knew[td], sh))
print('\nFAILS=%d / %d' % (sum(1 for t, c, e in R if not c), len(R)))
for t, c, e in R:
    if not c:
        print('  FAILED:', t, e)
