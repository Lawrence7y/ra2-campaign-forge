"""R242 m18: recompute the auditor's A7e/A7f numbers (pairwise conjunctions) so the wording
can be corrected from 'not statically decidable' to the measured bounded-search negative."""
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
                 md=[rd32(v + 8) if v else None for v in vals],
                 nc=[rd32(v + 4) if v else None for v in vals])
def nm(t): return (cstr_at(t + 8) or b'?').decode('latin1')
A5 = [t for t in P if P[t]['attr'] & 4]; A1 = [t for t in P if P[t]['attr'] == 1]
def feats(t):
    d = P[t]; ms = [m for m in d['md'] if m is not None]
    i = 1; nb = 0
    while i < d['num']:
        r = rd32(d['bca'] + 4 * i + 4)
        if r is None or r < 0: break
        nb += 1; i += r + 1
    return dict(num=d['num'], ncol=len(d['cols']), nbase=nb, maxmd=max(ms),
                nunz=sum(1 for x in ms if x), ndist=len(set(ms)),
                maxcolmd=max(rd32(q + 4) for q in d['cols']),
                ncolnz=sum(1 for q in d['cols'] if rd32(q + 4)),
                nunk=len(set(m for v, m in zip(d['vals'], d['md']) if v and nm(rd32(v)) == '.?AUIUnknown@@')),
                nslotunk=sum(1 for v in d['vals'] if v and nm(rd32(v)) == '.?AUIUnknown@@'),
                nrec=len([v for v in d['vals'] if v]))
F = {t: feats(t) for t in P}
KS = sorted(F[A5[0]]); OPS = ['==', '>=', '<=', '>', '<', '!=']
def pred(k, op, c):
    return {'==': lambda v: v == c, '>=': lambda v: v >= c, '<=': lambda v: v <= c,
            '>': lambda v: v > c, '<': lambda v: v < c, '!=': lambda v: v != c}[op]
atoms = len(KS) * 6 * len(set(F[t][k] for k in []) ) if False else 0
tot = 0
for k in KS:
    tot += len(set(F[t][k] for t in P)) * 6
print('Q1 atoms enumerated (feature x op x const-from-954) = %d' % tot)
# atoms that cover ALL 33
covers = []
for k in KS:
    for c in sorted(set(F[t][k] for t in P)):
        for op in OPS:
            f = pred(k, op, c)
            if all(f(F[t][k]) for t in A5): covers.append((k, op, c, f))
print('Q2 atoms covering all 33 = %d' % len(covers))
# pairwise conjunction of covering atoms: perfect iff none of the 66 attr=1 satisfies both
tried = 0; perfect = []
for (k1, o1, c1, f1), (k2, o2, c2, f2) in itertools.combinations(covers, 2):
    tried += 1
    if not any(f1(F[t][k1]) and f2(F[t][k2]) for t in A1): perfect.append((k1, o1, c1, k2, o2, c2))
print('Q3 pairwise conjunctions tried = %d ; perfect = %d' % (tried, len(perfect)))
# also triples over covering atoms for a stronger statement
tri = 0; triperfect = 0
if len(covers) <= 120:
    for a, b, c in itertools.combinations(covers, 3):
        tri += 1
        if not any(a[3](F[t][a[0]]) and b[3](F[t][b[0]]) and c[3](F[t][c[0]]) for t in A1):
            triperfect += 1
print('Q4 triple conjunctions tried = %d ; perfect = %d' % (tri, triperfect))
print('Q5 STRICT wording: the negative is a BOUNDED SEARCH over %d atoms + %d pairs + %d triples;'
      ' it is NOT a proof that no byte-level rule exists.' % (tot, tried, tri))
