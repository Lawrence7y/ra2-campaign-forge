"""R241 m10: reconcile m3 (gap census 340) with m7 (688 runs before BCA).

m3's gap census and m7's placement law cannot both be right.  This script recomputes the
"records strictly between two consecutive RTTI element addresses" census from scratch, then
for every class checks the two independent quantities:
    run_before(X)  = maximal 0x18-run of valid records ending exactly at bca(X)-0x18
    run_after(X)   = maximal 0x18-run starting exactly at primary(X)+0x18
and reports, for the classes where run_before(X) is non-empty, whether every one of those
records is strictly inside the gap that precedes bca(X).  If some are not, they are element
addresses themselves -- that is the bug in m3's census, and we print the count.

Checks
  Z0 gap census recomputed; total records inside gaps
  Z1 number of gaps holding >=1 record
  Z2 for all classes: run_before/run_after lengths, adjacency exactness
  Z3 membership test: are run records element addresses? (explains any census shortfall)
  Z4 record addresses that coincide with element addresses: count and who
"""
import sys, collections, bisect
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

elem = collections.defaultdict(list)
for td, d in P.items():
    elem[d['bca']].append(('bca', td)); elem[d['chd']].append(('chd', td))
for p, c in COLS.items():
    elem[p].append(('col', c['td']))
addrs = sorted(elem)
aset = set(addrs)

# Z0: straightforward census
tot = 0; ngap = 0; per_gap = collections.Counter()
in_gap = set()
for i in range(len(addrs) - 1):
    a, b = addrs[i], addrs[i + 1]
    x = a + 0x18 - ((a + 0x18 - min(allb)) % 0x18)
    c = 0
    while x < b:
        if x in allb:
            c += 1; in_gap.add(x)
        x += 0x18
    if c:
        ngap += 1
    per_gap[c] += 1
    tot += c
print('Z0 gaps=%d  gaps_with_records=%d  records_inside_gaps=%d  pool=%d  outside=%d'
      % (len(addrs) - 1, ngap, tot, len(allb), len(allb - in_gap)))
print('Z0 per-gap record-count histogram:', dict(sorted(per_gap.items())))

# Z2: direct runs
rb = {}; ra = {}
for td, d in P.items():
    k = 0; x = d['bca'] - 0x18
    while slot_ok(x) and x in allb:
        k += 1; x -= 0x18
    rb[td] = k
    k2 = 0; y = d['primary'] + 0x18
    while slot_ok(y) and y in allb:
        k2 += 1; y += 0x18
    ra[td] = k2
print('Z2 run_before histogram:', dict(sorted(collections.Counter(rb.values()).items())))
print('Z2 run_after  histogram:', dict(sorted(collections.Counter(ra.values()).items())))
print('Z2 classes with run_before>0: %d ; run_after>0: %d'
      % (sum(1 for v in rb.values() if v), sum(1 for v in ra.values() if v)))

# Z3: are the run records inside the preceding gap?
notgap = []
for td, d in P.items():
    if rb[td] == 0:
        continue
    for j in range(rb[td]):
        x = d['bca'] - 0x18 * (j + 1)
        if x not in in_gap:
            notgap.append((P[td]['name'][:32], hex(x), x in aset))
print('Z3 run_before records NOT counted by the gap census: %d  (element addr: %d)  e.g. %s'
      % (len(notgap), sum(1 for z in notgap if z[2]), notgap[:5]))

# Z4: which element kind occupies those coordinates?
kinds = collections.Counter()
for nm, hx, ise in notgap[:0]:
    pass
cnt4 = 0
for td, d in P.items():
    for j in range(rb[td]):
        x = d['bca'] - 0x18 * (j + 1)
        if x in aset:
            cnt4 += 1
            kinds[','.join(k for k, t in elem[x])] += 1
print('Z4 run_before records that are ALSO element addresses: %d ; kinds=%s' % (cnt4, dict(kinds)))

# Z5: sum relation
print('Z5 sum(run_before)=%d  sum(run_after)=%d  (pool=%d, overlap=%d)'
      % (sum(rb.values()), sum(ra.values()), len(allb),
         len(set([P[td]['bca'] - 0x18 * (j + 1) for td in P for j in range(rb[td])]) &
             set([P[td]['primary'] + 0x18 + 0x18 * j for td in P for j in range(ra[td])]))))

# Z6: relation between run_before and k(X) from m7
order = sorted(P, key=lambda t: P[t]['primary'])
seen = set(); knew = {}
for td in order:
    vs = [v for v in P[td]['vals'] if v]
    knew[td] = len([v for v in vs if v not in seen])
    seen.update(vs)
eq = sum(1 for td in P if rb[td] == knew[td])
eqa = sum(1 for td in P if ra[td] == knew[td])
print('Z6 run_before == k : %d/954 ; run_after == k : %d/954' % (eq, eqa))
mism = [(P[td]['name'][:34], knew[td], rb[td], ra[td]) for td in order if rb[td] != knew[td]][:12]
print('Z6 first mismatches (name,k,run_before,run_after):')
for m in mism:
    print('   ', m)
