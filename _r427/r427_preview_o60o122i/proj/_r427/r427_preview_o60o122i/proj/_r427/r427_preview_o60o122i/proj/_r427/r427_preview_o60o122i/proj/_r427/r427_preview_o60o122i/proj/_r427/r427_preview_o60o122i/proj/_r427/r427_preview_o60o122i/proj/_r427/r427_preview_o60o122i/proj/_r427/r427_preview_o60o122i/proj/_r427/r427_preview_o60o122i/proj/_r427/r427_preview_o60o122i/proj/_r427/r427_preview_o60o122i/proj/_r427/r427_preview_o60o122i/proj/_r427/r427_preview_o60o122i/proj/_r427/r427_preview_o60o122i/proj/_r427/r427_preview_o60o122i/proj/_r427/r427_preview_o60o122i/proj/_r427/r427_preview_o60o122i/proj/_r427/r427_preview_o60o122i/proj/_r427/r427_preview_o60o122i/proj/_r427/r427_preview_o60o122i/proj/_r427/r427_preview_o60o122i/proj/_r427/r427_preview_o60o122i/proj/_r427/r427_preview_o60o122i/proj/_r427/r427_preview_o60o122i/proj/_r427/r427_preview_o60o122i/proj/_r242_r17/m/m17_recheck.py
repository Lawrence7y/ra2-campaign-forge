"""R242 m17: recompute the three audit corrections (rule D: auditor claims must be recomputed).
  Q1 exact count of (feature, op, const) discriminants over the 99-class MI domain
     with constants drawn from ALL 954 classes -> audit says 534, my m16 labelled 1200 (hardcoded).
  Q2 stronger form of the BCD bit1 law: bit1 == (CHD bit0 AND md>=2) -> audit says 0 violations.
  Q3 the permute control: pure A3 is CHD-independent so it CANNOT change; the gated variant is
     what m16 measured. Verify both readings explicitly.
"""
import sys, collections, random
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
allb = sorted(set(v for d in P.values() for v in d['vals'] if v))
A5 = [t for t in P if P[t]['attr'] & 4]; A1 = [t for t in P if P[t]['attr'] == 1]

def feats(t):
    d = P[t]; ms = [m for m in d['md'] if m is not None]
    i = 1; nb = 0
    while i < d['num']:
        r = rd32(d['bca'] + 4 * i + 4)
        if r is None or r < 0: break
        nb += 1; i += r + 1
    return dict(num=d['num'], ncol=len(d['cols']), nbase=nb,
                maxmd=max(ms), nunz=sum(1 for x in ms if x), ndist=len(set(ms)),
                maxcolmd=max(rd32(q + 4) for q in d['cols']),
                ncolnz=sum(1 for q in d['cols'] if rd32(q + 4)),
                nunk=len(set(m for v, m in zip(d['vals'], d['md']) if v and nm(rd32(v)) == '.?AUIUnknown@@')),
                nslotunk=sum(1 for v in d['vals'] if v and nm(rd32(v)) == '.?AUIUnknown@@'),
                nrec=len([v for v in d['vals'] if v]))
F = {t: feats(t) for t in P}

print('=== Q1 exact discriminant count over the 99-class MI domain ===')
KS = sorted(F[A5[0]])
OPS = ['==', '>=', '<=', '>', '<', '!=']
tried = 0; hits = []
for k in KS:
    CONSTS = sorted(set(F[t][k] for t in P))          # constants from ALL 954 classes
    for c in CONSTS:
        for op in OPS:
            tried += 1
            f = {'==': lambda v: v == c, '>=': lambda v: v >= c, '<=': lambda v: v <= c,
                 '>': lambda v: v > c, '<': lambda v: v < c, '!=': lambda v: v != c}[op]
            if all(f(F[t][k]) for t in A5) and not any(f(F[t][k]) for t in A1):
                hits.append((k, op, c))
print('Q1a features=%d ops=%d ; exact tried=%d ; hits=%d' % (len(KS), len(OPS), tried, len(hits)))
print('Q1b audit claim 534 -> %s ; m16 label 1200 was a hardcoded arithmetic tag, NOT a measurement'
      % ('MATCH' if tried == 534 else 'MISMATCH(%d)' % tried))
# best single predicate agreement for reference
best = None
for k in KS:
    for c in sorted(set(F[t][k] for t in P)):
        for op in OPS:
            f = {'==': lambda v: v == c, '>=': lambda v: v >= c, '<=': lambda v: v <= c,
                 '>': lambda v: v > c, '<': lambda v: v < c, '!=': lambda v: v != c}[op]
            n = sum(1 for t in A5 + A1 if f(F[t][k]) == (P[t]['attr'] & 4 != 0))
            if best is None or n > best[0]: best = (n, k, op, c)
print('Q1c best predicate agreement = %d/99 (%s %s %s)' % best)

print('\n=== Q2 stronger form: bit1 == (CHD bit0 AND md>=2) ===')
viol = 0; pairs = 0
for td, d in P.items():
    mdby = collections.defaultdict(set)
    for t, m in zip(d['ptd'], d['md']):
        if t: mdby[t].add(m)
    for i, v in enumerate(d['vals']):
        if not v: continue
        pairs += 1
        want = bool(rd32(v + 0x14) & 0x2)
        got = bool(d['attr'] & 1) and len(mdby[d['ptd'][i]]) >= 2
        if want != got: viol += 1
print('Q2a pairs=%d viol=%d -> audit A3c %s' % (pairs, viol, 'CONFIRMED' if viol == 0 else 'REFUTED'))
# and the narrow form without the bit0 gate
viol2 = 0
for td, d in P.items():
    mdby = collections.defaultdict(set)
    for t, m in zip(d['ptd'], d['md']):
        if t: mdby[t].add(m)
    for i, v in enumerate(d['vals']):
        if not v: continue
        if bool(rd32(v + 0x14) & 0x2) != (len(mdby[d['ptd'][i]]) >= 2): viol2 += 1
print('Q2b narrow form viol=%d' % viol2)

print('\n=== Q3 permute control, both readings stated explicitly ===')
# reading P (pure): bit1 == (md>=2) : CHD-independent, permuting CHD attrs cannot change it
# reading G (gated): bit1 == (shuffled bit0 AND md>=2)
res_p = collections.Counter(); res_g = []
for seed in range(16):
    random.seed(seed)
    names = list(P); at = [P[t]['attr'] for t in names]
    sh = at[:]; random.shuffle(sh); SH = dict(zip(names, sh))
    okp = okg = n = 0
    for td, d in P.items():
        mdby = collections.defaultdict(set)
        for t, m in zip(d['ptd'], d['md']):
            if t: mdby[t].add(m)
        for i, v in enumerate(d['vals']):
            if not v: continue
            n += 1
            md2 = len(mdby[d['ptd'][i]]) >= 2
            if bool(rd32(v + 0x14) & 0x2) == md2: okp += 1
            if bool(rd32(v + 0x14) & 0x2) == (bool(SH[td] & 1) and md2): okg += 1
    res_p[okp] += 1; res_g.append(okg)
print('Q3a PURE reading agreement across 16 seeds = %s (distinct values: %d) -> CHD-independent: %s'
      % (dict(res_p), len(res_p), len(res_p) == 1))
print('Q3b GATED reading agreement across 16 seeds = min=%d max=%d (all < 2615: %s)'
      % (min(res_g), max(res_g), max(res_g) < 2615))
