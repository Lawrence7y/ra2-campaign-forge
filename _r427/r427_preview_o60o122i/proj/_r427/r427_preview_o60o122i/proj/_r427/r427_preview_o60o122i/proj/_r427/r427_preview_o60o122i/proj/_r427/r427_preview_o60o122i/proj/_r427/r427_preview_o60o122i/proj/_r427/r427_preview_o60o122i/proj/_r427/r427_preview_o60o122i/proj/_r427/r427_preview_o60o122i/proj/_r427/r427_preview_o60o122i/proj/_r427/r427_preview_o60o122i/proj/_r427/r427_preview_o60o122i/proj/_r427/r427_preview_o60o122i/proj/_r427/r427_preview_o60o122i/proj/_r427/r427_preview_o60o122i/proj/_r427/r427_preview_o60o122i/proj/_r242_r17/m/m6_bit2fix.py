"""R242 m6: (a) predicate battery for CHD attributes bit2 (0x4);
(b) corrected slot-hosting statistic (records that live in another class's block);
(c) the R241 9 exceptions re-tested with the CORRECT criterion (|B| slots != first k slots)
    plus host-is-in-own-BCA test."""
import sys, collections, itertools
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r237_r17')
src = open('/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py').read().split("print('COL %d")[0]
g = {'__name__': 'x'}; exec(src, g)
COLS = g['COLS']; rd32 = g['rd32']; cstr_at = g['cstr_at']; sec_of = g['sec_of']
COLofTD = collections.defaultdict(list)
for p, c in COLS.items(): COLofTD[c['td']].append(p)
P = {}
for td, pv in COLofTD.items():
    v0 = [p for p in pv if rd32(p + 4) == 0][0]
    chd = rd32(v0 + 0x10); num = rd32(chd + 8); bca = rd32(chd + 0xc)
    vals = [rd32(bca + 4 * i) for i in range(num)]
    P[td] = dict(num=num, bca=bca, chd=chd, cols=sorted(pv), attr=rd32(chd + 4),
                 name=COLS[v0]['name'], vals=vals,
                 ptd=[rd32(v) if v else None for v in vals],
                 md=[rd32(v + 8) if v else None for v in vals])

def rec_ok(v):
    t = rd32(v)
    if not t or sec_of(t) not in ('.rdata', '.data'): return False
    nm = cstr_at(t + 8)
    if not nm or not nm.startswith(b'.?A'): return False
    nc = rd32(v + 4); m = rd32(v + 8); pd = rd32(v + 0xc)
    return nc is not None and nc <= 64 and pd == 0xffffffff and m is not None and m <= 0x40000
allb = set(v for d in P.values() for v in d['vals'] if v)
B = {}
for td, d in P.items():
    L = []; q = d['bca'] - 0x18
    while rec_ok(q) and q in allb: L.append(q); q -= 0x18
    B[td] = L[::-1]
owner = {q: td for td, L in B.items() for q in L}

ATTR = {a: [t for t in P if P[t]['attr'] == a] for a in sorted(set(P[t]['attr'] for t in P))}
print('ATTR sizes:', {a: len(v) for a, v in ATTR.items()})

# ---------------- (a) predicate battery for bit2 ----------------
def mds(td):
    return [m for m in P[td]['md'] if m is not None]
CAND = {}
def add(name, fn): CAND[name] = fn
add('nz_mdisp_values>=2', lambda t: len(set(m for m in mds(t) if m)) >= 2)
add('nz_mdisp_slots>=2', lambda t: sum(1 for m in mds(t) if m) >= 2)
add('max_mdisp>=8', lambda t: max(mds(t)) >= 8)
add('max_mdisp>=12', lambda t: max(mds(t)) >= 12)
add('max_mdisp>=0x10', lambda t: max(mds(t)) >= 0x10)
add('ncol>=3', lambda t: len(P[t]['cols']) >= 3)
add('ncol>=4', lambda t: len(P[t]['cols']) >= 4)
add('num>=9', lambda t: P[t]['num'] >= 9)
add('#nz_mdisp >= ncol-1', lambda t: sum(1 for m in mds(t) if m) >= len(P[t]['cols']) - 1)
add('#nz_mdisp > ncol_nonprimary', lambda t: sum(1 for m in mds(t) if m) > sum(1 for p in P[t]['cols'] if rd32(p + 4) != 0))
add('A: 2+ distinct nz mdisp AND #nz>#nonprimaryCOL',
    lambda t: len(set(m for m in mds(t) if m)) >= 2 and sum(1 for m in mds(t) if m) > sum(1 for p in P[t]['cols'] if rd32(p + 4) != 0))
add('B: #nz_mdisp > #nonprimaryCOL', lambda t: sum(1 for m in mds(t) if m) > sum(1 for p in P[t]['cols'] if rd32(p + 4) != 0))
add('C: ncol >= 3 and #nz>=2', lambda t: len(P[t]['cols']) >= 3 and sum(1 for m in mds(t) if m) >= 2)
print('\n=== P1 predicate battery: want attr=5 33/33, attr=1 0/66, attr=0 0/855 ===')
best = []
for nm, fn in CAND.items():
    r = {a: sum(1 for t in S if fn(t)) for a, S in ATTR.items()}
    perfect = (r.get(5) == 33 and r.get(1) == 0 and r.get(0) == 0)
    print('  %-52s %s  %s' % (nm, r, '<<< PERFECT' if perfect else ''))
    if perfect: best.append(nm)
print('P1 perfect predicates:', best)

# ---------------- (b) corrected hosting statistic ----------------
tot_slots = 0; hosted_else = 0; host_same = 0; classes_with = 0; notinbca = 0
host_names = collections.Counter()
for td, d in P.items():
    n = 0
    for i, q in enumerate(d['vals']):
        if not q: continue
        tot_slots += 1
        h = owner.get(q)
        if h is None: host_names['<unowned>'] += 1; continue
        if h == td: host_same += 1
        else:
            hosted_else += 1; n += 1
            if d['ptd'][i] != P[h]['ptd'][0]: notinbca += 1
    if n: classes_with += 1
print('\n=== P2 slot hosting (corrected) ===')
print('P2a BCA slots with a record = %d ; record owned by own class = %d ; owned by another class = %d'
      % (tot_slots, host_same, hosted_else))
print('P2b classes with >=1 foreign-hosted slot = %d/%d' % (classes_with, len(P)))
print('P2c foreign-hosted slots whose pTD differs from host TD: %d/%d' % (notinbca, hosted_else))
bc = collections.Counter()
for td, d in P.items():
    c = sum(1 for q in d['vals'] if q and owner.get(q) not in (None, td))
    bc[c] += 1
print('P2d histogram #foreign-hosted slots per class =', dict(sorted(bc.items())))

# ---------------- (c) the R241 9 exceptions, correct criterion ----------------
print('\n=== P3 R241 9-exception criterion: set(B slot indices) == set(range(|B|)) ===')
exc = []
for td, d in P.items():
    v = [q for q in d['vals'] if q]
    k = len(B[td]); inb = set(B[td])
    idx = [v.index(q) for q in B[td]]
    if set(idx) != set(range(k)):
        exc.append((td, k, tuple(idx)))
print('P3a exception count = %d' % len(exc))
d_own = set()
for td, k, idx in sorted(exc, key=lambda x: P[x[0]]['name']):
    d = P[td]; v = [q for q in d['vals'] if q]; inb = set(B[td])
    missing = [(i, q) for i, q in enumerate(v) if q not in inb]
    print('  -- %-46s attr=%d bca=0x%06x num=%2d |B|=%2d idx=%s' % (d['name'], d['attr'], d['bca'], d['num'], k, idx))
    for i, q in missing:
        h = owner.get(q); hn = P[h]['name'] if h in P else '?'
        inown = d['ptd'][i] in set(d['ptd'])
        print('       slot%-2d rec=0x%06x host=%-46s hostTDinOwnBCA=%s' % (i, q, hn, h in [rd32(x) for x in d['vals'] if x]))
        d_own.add(h)
print('P3b distinct host classes of the missing records: %d -> %s'
      % (len(d_own), sorted(P[h]['name'] for h in d_own if h in P)))

# ---------------- (d) summary table for the 3 attribute values ----------------
print('\n=== P4 final attribute profile ===')
for a, S in sorted(ATTR.items()):
    print('attr=%d n=%d' % (a, len(S)))
    print('   #own non-primary COL : %s' % dict(sorted(collections.Counter(sum(1 for p in P[t]['cols'] if rd32(p + 4) != 0) for t in S).items())))
    print('   #BCA records mdisp!=0: %s' % dict(sorted(collections.Counter(sum(1 for m in mds(t) if m) for t in S).items())))
    print('   #distinct nz mdisp   : %s' % dict(sorted(collections.Counter(len(set(m for m in mds(t) if m)) for t in S).items())))
    print('   num range            : (%d,%d)' % (min(P[t]['num'] for t in S), max(P[t]['num'] for t in S)))
