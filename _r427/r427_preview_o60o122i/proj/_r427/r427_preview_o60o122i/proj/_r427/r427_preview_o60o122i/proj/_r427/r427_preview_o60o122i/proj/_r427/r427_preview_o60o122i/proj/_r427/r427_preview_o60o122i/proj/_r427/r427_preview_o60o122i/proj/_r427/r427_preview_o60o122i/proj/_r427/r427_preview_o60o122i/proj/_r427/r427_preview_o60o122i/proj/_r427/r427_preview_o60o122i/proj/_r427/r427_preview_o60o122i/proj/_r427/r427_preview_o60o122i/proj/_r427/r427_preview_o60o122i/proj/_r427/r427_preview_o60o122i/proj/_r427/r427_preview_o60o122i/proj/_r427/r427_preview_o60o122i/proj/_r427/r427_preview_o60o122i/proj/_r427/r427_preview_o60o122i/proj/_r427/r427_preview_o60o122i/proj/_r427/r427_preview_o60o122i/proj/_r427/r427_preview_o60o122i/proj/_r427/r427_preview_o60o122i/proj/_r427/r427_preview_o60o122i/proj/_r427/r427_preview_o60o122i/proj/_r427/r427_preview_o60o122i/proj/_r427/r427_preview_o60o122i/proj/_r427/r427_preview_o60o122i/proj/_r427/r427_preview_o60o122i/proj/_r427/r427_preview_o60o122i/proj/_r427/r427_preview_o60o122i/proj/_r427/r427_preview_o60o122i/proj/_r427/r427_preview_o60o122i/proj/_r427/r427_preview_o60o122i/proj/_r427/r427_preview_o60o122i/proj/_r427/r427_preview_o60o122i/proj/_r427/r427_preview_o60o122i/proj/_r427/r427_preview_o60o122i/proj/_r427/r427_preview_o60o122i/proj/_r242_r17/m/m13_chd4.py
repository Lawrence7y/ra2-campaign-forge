"""R242 m13: pin CHD attributes bit2 (0x4) = ambiguous-base flag by characterising WHICH pTD
repeats at multiple mdisp for attr=1 vs attr=5 classes."""
import sys, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r237_r17')
src = open('/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py').read().split("print('COL %d")[0]
g = {'__name__': 'x'}; exec(src, g)
COLS = g['COLS']; rd32 = g['rd32']; cstr_at = g['cstr_at']; sec_of = g['sec_of']
COLofTD = collections.defaultdict(list)
for p_, c in COLS.items(): COLofTD[c['td']].append(p_)
P = {}
for td, pv in COLofTD.items():
    v0 = [p_ for p_ in pv if rd32(p_ + 4) == 0][0]
    chd = rd32(v0 + 0x10); num = rd32(chd + 8); bca = rd32(chd + 0xc)
    vals = [rd32(bca + 4 * i) for i in range(num)]
    P[td] = dict(num=num, bca=bca, chd=chd, cols=sorted(pv), attr=rd32(chd + 4),
                 name=COLS[v0]['name'], vals=vals,
                 ptd=[rd32(v) if v else None for v in vals],
                 md=[rd32(v + 8) if v else None for v in vals],
                 nc=[rd32(v + 4) if v else None for v in vals])
def nm(t): return (cstr_at(t + 8) or b'?').decode('latin1')
def reps(td):
    d = P[td]; idx = collections.defaultdict(list)
    for i, t in enumerate(d['ptd']):
        if t: idx[t].append(i)
    out = []
    for t, sl in idx.items():
        ms = set(d['md'][i] for i in sl)
        if len(ms) > 1: out.append((nm(t), len(sl), tuple(sorted(ms)), min(d['nc'][i] for i in sl)))
    return out
print('=== V1 repeated-pTD profile per class, split by CHD attributes ===')
for a in (1, 5):
    ts = [t for t in P if P[t]['attr'] == a]
    print('\n--- attr=%d n=%d ---' % (a, len(ts)))
    nrep = collections.Counter(len(reps(t)) for t in ts)
    print('V1a #repeated-pTD histogram =', dict(sorted(nrep.items())))
    names = collections.Counter()
    for t in ts:
        for r in reps(t): names[r[0]] += 1
    print('V1b repeated pTD names (top 12) =', names.most_common(12))
    ncs = collections.Counter()
    for t in ts:
        for r in reps(t): ncs[r[3]] += 1
    print('V1c min(numContainedBases) over the repeats =', dict(sorted(ncs.items())))
print('\n=== V2 hypothesis: bit2 set iff a repeated pTD is NOT .?AUIUnknown@@ ===')
def h(td):
    return any(r[0] != '.?AUIUnknown@@' for r in reps(td))
for a in (0, 1, 5):
    ts = [t for t in P if P[t]['attr'] == a]
    print('  attr=%d h=%d/%d' % (a, sum(1 for t in ts if h(t)), len(ts)))
print('\n=== V3 hypothesis: bit2 set iff a repeated pTD has numContainedBases==0 (pure interface) ===')
def h3(td):
    return any(r[3] == 0 for r in reps(td))
for a in (0, 1, 5):
    ts = [t for t in P if P[t]['attr'] == a]
    print('  attr=%d h3=%d/%d' % (a, sum(1 for t in ts if h3(t)), len(ts)))
print('\n=== V4 hypothesis: bit2 set iff repeated pTD count >= 2 distinct names ===')
for a in (1, 5):
    ts = [t for t in P if P[t]['attr'] == a]
    print('  attr=%d #distinct-repeated-names hist=%s' % (a, dict(sorted(collections.Counter(len(reps(t)) for t in ts).items()))))
print('\n=== V5 attr=1 classes WITHOUT any repeat (the 8) ===')
for t in P:
    if P[t]['attr'] == 1 and not reps(t):
        print('   %-46s num=%d cols=%d' % (P[t]['name'], P[t]['num'], len(P[t]['cols'])))
print('\n=== V6 attr=5 classes: exact repeated-pTD list ===')
for t in sorted([t for t in P if P[t]['attr'] == 5], key=lambda x: P[x]['name']):
    print('   %-46s %s' % (P[t]['name'], reps(t)))
print('\n=== V7 attr=1 classes WITH repeats: exact repeated-pTD list (first 12) ===')
for t in sorted([t for t in P if P[t]['attr'] == 1 and reps(t)], key=lambda x: P[x]['name'])[:12]:
    print('   %-46s %s' % (P[t]['name'], reps(t)))
