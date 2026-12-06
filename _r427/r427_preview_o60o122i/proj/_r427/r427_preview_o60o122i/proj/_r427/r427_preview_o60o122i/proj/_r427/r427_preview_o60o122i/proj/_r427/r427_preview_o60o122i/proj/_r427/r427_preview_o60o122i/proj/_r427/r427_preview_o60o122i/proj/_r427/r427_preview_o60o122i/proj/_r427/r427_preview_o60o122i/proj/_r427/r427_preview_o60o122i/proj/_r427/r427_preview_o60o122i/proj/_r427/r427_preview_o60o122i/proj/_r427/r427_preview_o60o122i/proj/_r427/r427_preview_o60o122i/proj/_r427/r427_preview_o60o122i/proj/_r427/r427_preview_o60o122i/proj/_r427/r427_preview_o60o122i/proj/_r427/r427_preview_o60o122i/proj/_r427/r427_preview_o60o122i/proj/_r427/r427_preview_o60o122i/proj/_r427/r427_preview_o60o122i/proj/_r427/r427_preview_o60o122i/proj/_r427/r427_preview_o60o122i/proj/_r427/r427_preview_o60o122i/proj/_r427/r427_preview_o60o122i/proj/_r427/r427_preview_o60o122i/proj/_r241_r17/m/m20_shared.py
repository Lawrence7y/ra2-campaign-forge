"""R241 m20: BaseClassArray is COMDAT-folded too (fixes m19's 299 negative gaps).

m19 found 205 units whose bca is 4 bytes BELOW the previous unit's end, and 94 more anomalies.
Root cause hypothesis: two classes can share ONE BaseClassArray (identical base chains), so
indexing units by class splits one physical array in two and produces impossible geometry.

Checks
  Y1 distinct bca values over 954 classes; multiplicity histogram
  Y2 for each shared bca, the classes sharing it have identical CHD? identical num? identical
     COL? print the group shapes
  Y3 with units keyed by DISTINCT bca (and CHD resolved per group), redo the tiling test of m19
  Y4 the 205 R240 "CHD pBCA slot" walk terminations coincide with the shared-bca groups
Controls
  X1 count distinct chd as well (should equal distinct bca if 1:1)
  X2 two classes sharing a BCA must have the same num (else the array is not shared but read wrong)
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

byb = collections.defaultdict(list)
for td, d in P.items():
    byb[d['bca']].append(td)
h = collections.Counter(len(v) for v in byb.values())
print('Y1 distinct bca=%d ; group-size histogram=%s' % (len(byb), dict(sorted(h.items()))))
R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, '|', e)
ck('Y1 some BCAs are shared by exactly 2 classes', h.get(2, 0) > 0,
   'pairs=%d singles=%d' % (h.get(2, 0), h.get(1, 0)))

c2bad = []
for b, tds in byb.items():
    if len(tds) > 1:
        ns = set(P[t]['num'] for t in tds)
        cds = set(P[t]['chd'] for t in tds)
        if len(ns) != 1 or len(cds) != 1:
            c2bad.append((hex(b), [(P[t]['name'][:22], P[t]['num'], hex(P[t]['chd'])) for t in tds]))
print('Y2 shared-bca groups with differing num/chd: %d %s' % (len(c2bad), c2bad[:3]))
ck('X2/Y2 a shared BCA implies a shared CHD and num', not c2bad, 'bad=%d' % len(c2bad))

distchd = set(P[t]['chd'] for t in P)
ck('X1 distinct chd == distinct bca', len(distchd) == len(byb), '%d vs %d' % (len(distchd), len(byb)))

# print a few groups
print('\nY2 sample groups:')
for b, tds in list(sorted(byb.items()))[:6]:
    print('   bca=%08x  %s' % (b, [P[t]['name'][:34] for t in tds]))
for b, tds in [x for x in byb.items() if len(x[1]) > 1][:6]:
    print('   shared bca=%08x  %s' % (b, [P[t]['name'][:40] for t in tds]))

# Y3: tile by distinct bca
unit = {}
for b, tds in byb.items():
    t = tds[0]
    unit[b] = (b, max(P[x]['primary'] + 0x18 for x in tds), P[t]['num'], P[t]['chd'])
orderb = sorted(unit)
hole = []; sizes = collections.Counter()
prev_end = None
for b in orderb:
    b0, e0, num, chd = unit[b]
    if prev_end is not None:
        gap = b0 - prev_end
        k = gap // 0x18 if gap >= 0 else -1
        ok = gap >= 0 and gap % 0x18 == 0
        recs = [prev_end + 0x18 * j for j in range(k)] if k > 0 else []
        ok = ok and all(r in allb for r in recs)
        if not ok:
            hole.append((hex(prev_end), hex(b0), gap))
        sizes[k] += 1
    prev_end = e0
print('\nY3 units by distinct bca: %d ; gaps not whole records: %d %s' % (len(orderb), len(hole), hole[:6]))
ck('Y3 tiling works when units are keyed by distinct BCA', not hole, 'bad=%d' % len(hole))
print('Y3 records-per-gap histogram:', dict(sorted(sizes.items())))
tot = sum(sizes[k] * k for k in sizes if k > 0)
print('Y3 records implied by gaps=%d  pool=%d' % (tot, len(allb)))

# Y4: 205 relation
r240 = 205
print('Y4 shared-bca classes (all members of size>1 groups counted once each): %d ; groups=%d'
      % (sum(len(v) for v in byb.values() if len(v) > 1), h.get(2, 0)))
print('Y4 R240 reported 205 walk terminations at a CHD pBCA slot')
print('\nFAILS=%d / %d' % (sum(1 for t, c, e in R if not c), len(R)))
for t, c, e in R:
    if not c:
        print('  FAILED:', t, e)
