"""R242 m14: exhaustive separator search for CHD attributes bit2 (0x4) among the 99 MI classes."""
import sys, collections, itertools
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

print('=== W1 UUnknown mdisp multiset per class, by CHD attr ===')
for a in (0, 1, 5):
    ts = [t for t in P if P[t]['attr'] == a]
    hist = collections.Counter()
    for t in ts:
        ms = tuple(sorted(rd32(v + 8) for v in P[t]['vals'] if v and nm(rd32(v)) == '.?AUIUnknown@@'))
        hist[ms] += 1
    print('attr=%d : UUnknown mdisp multiset -> %d distinct ; top 8 = %s'
          % (a, len(hist), hist.most_common(8)))

MI = [t for t in P if P[t]['attr'] & 1]
print('\n=== W2 among the %d MI classes, is bit2 <=> "UUnknown appears at mdisp 0 AND 4"? ===' % len(MI))
def p_04(t):
    ms = set(rd32(v + 8) for v in P[t]['vals'] if v and nm(rd32(v)) == '.?AUIUnknown@@')
    return 0 in ms and 4 in ms
for a in (1, 5):
    S = [t for t in MI if P[t]['attr'] == a]
    print('  attr=%d p_04=%d/%d' % (a, sum(1 for t in S if p_04(t)), len(S)))

print('\n=== W3 full feature battery on MI classes ===')
def feats(t):
    d = P[t]
    ms = [rd32(v + 8) for v in d['vals'] if v]
    unk = [rd32(v + 8) for v in d['vals'] if v and nm(rd32(v)) == '.?AUIUnknown@@']
    # direct base walk on the record pointers
    i = 1; bases = []
    while i < d['num']:
        r = rd32(d['bca'] + 4 * i + 4)
        if r is None or r < 0: break
        bases.append(i); i += r + 1
    colmd = sorted(rd32(q + 4) for q in d['cols'])
    f = dict(
        num=d['num'], ncol=len(d['cols']), nbase=len(bases), nunk=len(set(unk)),
        maxmdisp=max(ms), nunz=sum(1 for x in ms if x), ndistinct_md=len(set(ms)),
        maxcolmd=max(colmd), ncolmd_nz=sum(1 for x in colmd if x),
        sumunk=sum(set(unk)), has0=0 in set(unk), has4=4 in set(unk),
        has24=24 in set(unk), has1728=1728 in set(unk), unkmax=max(unk) if unk else -1,
        nslot_unk=sum(1 for v in d['vals'] if v and nm(rd32(v)) == '.?AUIUnknown@@'),
        nrec=len([v for v in d['vals'] if v]),
        maxnc=max((x for x in d['nc'] if x is not None), default=0),
        n_after_first_base=d['num'] - 1 - (bases[0] if bases else 0),
    )
    return f
F = {t: feats(t) for t in MI}
A5 = [t for t in MI if P[t]['attr'] & 4]; A1 = [t for t in MI if not (P[t]['attr'] & 4)]
print('  |attr=5|=%d  |attr=1|=%d' % (len(A5), len(A1)))
keys = sorted(F[A5[0]])
found = []
for k in keys:
    v5 = set(F[t][k] for t in A5); v1 = set(F[t][k] for t in A1)
    if not (v5 & v1):
        found.append(k); print('  SEPARATES: %-16s v5=%s v1=%s' % (k, sorted(v5), sorted(v1)))
    else:
        print('  overlap  %-16s shared=%s' % (k, sorted(v5 & v1)))
print('\nW3a single-feature separators:', found)

print('\n=== W4 two-feature conjunction search (feature op constant, and 2-feature equality) ===')
import json
hits = []
vals = {}
for k in keys:
    vals[k] = sorted(set(F[t][k] for t in MI))
for k in keys:
    for c in vals[k]:
        for op in ('==', '>=', '<=', '>', '<', '!='):
            def test(t, k=k, c=c, op=op):
                v = F[t][k]
                return {'==': v == c, '>=': v >= c, '<=': v <= c, '>': v > c, '<': v < c, '!=': v != c}[op]
            if all(test(t) for t in A5) and not any(test(t) for t in A1):
                hits.append(('%s %s %s' % (k, op, c)))
print('W4a single predicates that hold on all attr=5 and no attr=1 : %d' % len(hits))
for h in hits[:20]: print('   ', h)
print('\nW5 if none: the attr=1 classes that break each top candidate')
for k in ('nunk', 'nslot_unk', 'has4', 'nbase'):
    for t in A1[:3]:
        pass
cnt = collections.Counter()
for t in A1: cnt[(F[t]['nunk'], F[t]['has4'], F[t]['nbase'])] += 1
print('  attr=1 (nunk,has4,nbase) histogram =', dict(sorted(cnt.items())))
cnt2 = collections.Counter()
for t in A5: cnt2[(F[t]['nunk'], F[t]['has4'], F[t]['nbase'])] += 1
print('  attr=5 (nunk,has4,nbase) histogram =', dict(sorted(cnt2.items())))
