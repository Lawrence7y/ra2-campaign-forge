"""R242 m15: test the textbook meaning of CHD bit2 (0x4) = ambiguous inheritance:
count DISTINCT PATHS from the class to each ancestor through the BCA direct-base graph
(each base slot has ncont = number of its own direct bases that follow it).
A base is ambiguous iff it is reachable by >=2 distinct paths."""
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

def paths(t, cap=10000):
    """Return dict ptd -> number of distinct paths reaching it (slot0 = own record, path 1)."""
    d = P[t]; n = d['num']
    cnt = collections.Counter()
    def walk(i):
        cnt[d['ptd'][i]] += 1
        k = d['nc'][i] or 0
        for j in range(i + 1, min(i + 1 + k, n)):
            walk(j)
    walk(0)
    return cnt

print('=== X1 distinct-path counts per class, split by CHD attributes ===')
res = {}
for t in P:
    res[t] = paths(t)
for a in (0, 1, 5):
    ts = [t for t in P if P[t]['attr'] == a]
    amb = {t: [nm(k) for k, v in res[t].items() if v > 1] for t in ts}
    namb = sum(1 for t in ts if amb[t])
    print('attr=%d n=%d  classes with >=1 ambiguous (path>1) base = %d' % (a, len(ts), namb))
    if namb:
        cc = collections.Counter(len(amb[t]) for t in ts if amb[t])
        print('     #ambiguous-base histogram =', dict(sorted(cc.items())))
        print('     top names =', collections.Counter(x for t in ts for x in amb[t]).most_common(6))
print('\n=== X2 exact test: bit2 set <=> >=1 base reachable by >=2 paths ===')
for a in (1, 5):
    S = [t for t in P if P[t]['attr'] == a]
    print('  attr=%d has-ambiguous=%d/%d' % (a, sum(1 for t in S if any(v > 1 for v in res[t].values())), len(S)))
print('\n=== X3 the 8 attr=1 classes with NO repeated pTD: are they ambiguous? ===')
for t in P:
    if P[t]['attr'] == 1 and len(set(x for x in P[t]['ptd'] if x)) == len([x for x in P[t]['ptd'] if x]):
        a = [nm(k) for k, v in res[t].items() if v > 1]
        print('   %-46s ambiguous=%s pathcounts=%s' % (P[t]['name'], a, {nm(k): v for k, v in res[t].items()}))
print('\n=== X4 path multiplicity histogram over all 954 classes ===')
hist = collections.Counter()
for t in P:
    m = max(res[t].values())
    hist[(P[t]['attr'], min(m, 6))] += 1
for k in sorted(hist): print('   attr=%d maxpath=%s -> %d' % (k + (hist[k],)))
