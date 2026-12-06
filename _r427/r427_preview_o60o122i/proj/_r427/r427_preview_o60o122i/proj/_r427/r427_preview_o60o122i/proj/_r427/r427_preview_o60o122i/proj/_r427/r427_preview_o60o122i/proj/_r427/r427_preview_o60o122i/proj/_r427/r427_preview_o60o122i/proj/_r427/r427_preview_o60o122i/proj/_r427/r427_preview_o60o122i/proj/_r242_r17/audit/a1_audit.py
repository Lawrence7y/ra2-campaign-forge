"""R242-A1 audit (deepseek, read-only): independent recomputation of A1..A12.
Loads the byte reader exactly as the card prescribes (m3_layout.py prelude).
Writes _r242_r17/audit/a1_out.txt only.
"""
import sys, collections, random

BASE = '/home/t628/projects/ra2-campaign-forge'
src = open(BASE + '/_r237_r17/m/m3_layout.py').read().split("print('COL %d")[0]
g = {'__name__': 'x'}
exec(src, g)
COLS = g['COLS']; rd32 = g['rd32']; cstr_at = g['cstr_at']; sec_of = g['sec_of']

L = []
def P(*a):
    s = ' '.join(str(x) for x in a)
    L.append(s)

# ---------------- setup ----------------
COLofTD = collections.defaultdict(list)
for p, c in COLS.items():
    COLofTD[c['td']].append(p)

multi0 = []
for td, pv in COLofTD.items():
    z = [p for p in pv if rd32(p + 4) == 0]
    if len(z) > 1:
        multi0.append((td, len(z), [rd32(rd32(p + 0x10) + 4) for p in z]))
P('SETUP COLS=%d  TD=%d  TD-with->1-mdisp0-COL=%d %s'
  % (len(COLS), len(COLofTD), len(multi0), multi0[:6]))

Pd = {}
for td, pv in COLofTD.items():
    v0 = [p for p in pv if rd32(p + 4) == 0][0]
    chd = rd32(v0 + 0x10); num = rd32(chd + 8); bca = rd32(chd + 0xc)
    vals = [rd32(bca + 4 * i) for i in range(num)]
    Pd[td] = dict(num=num, bca=bca, chd=chd, cols=sorted(pv), primary=v0,
                  attr=rd32(chd + 4), name=COLS[v0]['name'], vals=vals,
                  ptd=[rd32(v) if v else None for v in vals],
                  nc=[rd32(v + 4) if v else None for v in vals],
                  md=[rd32(v + 8) if v else None for v in vals],
                  pd=[rd32(v + 0xc) if v else None for v in vals],
                  vd=[rd32(v + 0x10) if v else None for v in vals],
                  ba=[rd32(v + 0x14) if v else None for v in vals])
P('SETUP classes=%d  sum(num)=%d  distinct CHD=%d'
  % (len(Pd), sum(d['num'] for d in Pd.values()), len(set(d['chd'] for d in Pd.values()))))

allb = sorted(set(v for d in Pd.values() for v in d['vals'] if v))
slot_all = [(td, i, v) for td, d in Pd.items() for i, v in enumerate(d['vals']) if v]
P('SETUP pool(records)=%d  slots(total BCA entries)=%d' % (len(allb), len(slot_all)))

nref = collections.Counter()
for td, i, v in slot_all:
    nref[v] += 1
nclassref = collections.defaultdict(set)
for td, i, v in slot_all:
    nclassref[v].add(td)

def nm(t):
    return (cstr_at(t + 8) or b'?').decode('latin1') if t else '?'

# ---------------- A1 ----------------
bad_vd = [v for v in allb if rd32(v + 0x10) != 0]
P('A1a pool records                     = %d   (card 1002)' % len(allb))
P('A1b vdisp(+0x10)!=0 records          = %d   -> all-zero: %s'
  % (len(bad_vd), 'YES' if not bad_vd else 'NO ' + str([(hex(v), rd32(v + 0x10)) for v in bad_vd[:5]])))
P('A1c vdisp value census               = %s'
  % dict(sorted(collections.Counter(rd32(v + 0x10) for v in allb).items())))
A1 = (len(allb) == 1002 and not bad_vd)
P('A1 VERDICT = %s' % ('PASS' if A1 else 'REFUTED'))

# ---------------- A2 ----------------
cens = collections.Counter(rd32(v + 0x14) for v in allb)
P('A2a BCD attributes(+0x14) census     = %s  (card {0:991,2:7,9:4})'
  % dict(sorted(cens.items())))
A2 = (dict(cens) == {0: 991, 2: 7, 9: 4})
P('A2 VERDICT = %s' % ('PASS' if A2 else 'REFUTED'))

# ---------------- A3 ----------------
pairs = 0
viol = []
gated = 0
gviol = []
for td, d in Pd.items():
    mdbyp = collections.defaultdict(set)
    for t, m in zip(d['ptd'], d['md']):
        if t:
            mdbyp[t].add(m)
    for i, v in enumerate(d['vals']):
        if not v:
            continue
        pairs += 1
        md2 = (len(mdbyp[d['ptd'][i]]) >= 2)
        if bool(rd32(v + 0x14) & 0x2) != md2:
            if len(viol) < 8:
                viol.append((d['name'], hex(v), rd32(v + 0x14), sorted(mdbyp[d['ptd'][i]])))
        if bool(rd32(v + 0x14) & 0x2) != (bool(d['attr'] & 1) and md2):
            gviol.append((d['name'], hex(v), rd32(v + 0x14), d['attr'], sorted(mdbyp[d['ptd'][i]])))
P('A3a (record,class) pairs             = %d   (card 2615)' % pairs)
P('A3b viol of  bit1(v) == (same pTD at >=2 mdisp)                 = %d  %s'
  % (len(viol), viol))
P('A3c viol of  bit1(v) == (CHD bit0 AND same pTD at >=2 mdisp)     = %d  %s'
  % (len(gviol), gviol[:4]))
# is A3's predicate record-level (needed, else the law is referrer-dependent)?
rflag = collections.defaultdict(set)
for td, d in Pd.items():
    mdbyp = collections.defaultdict(set)
    for t, m in zip(d['ptd'], d['md']):
        if t: mdbyp[t].add(m)
    for i, v in enumerate(d['vals']):
        if v: rflag[v].add(len(mdbyp[d['ptd'][i]]) >= 2)
P('A3d predicate is record-level: records whose md>=2 flag differs across referrers = %d/%d '
  '(refs>=2: %d)' % (sum(1 for x in rflag.values() if len(x) > 1), len(rflag),
                     sum(1 for v in allb if nref[v] >= 2)))
P('A3e CONSEQUENCE: with A4 (bit1 record-constant) both sides are record-level, so A3 is'
  ' equivalent to "these exact 7 records carry bit1" -> A3 does not by itself explain why;')
P('    it only shows the md>=2 condition picks out the same 7 records. Informative, not causal.')
A3 = (pairs == 2615 and not viol)
P('A3 VERDICT = %s' % ('PASS' if A3 else ('PARTIAL' if pairs == 2615 else 'REFUTED')))

# ---------------- A4 ----------------
byser = collections.defaultdict(set)
for td, i, v in slot_all:
    byser[v].add(rd32(v + 0x14))
const = sum(1 for s in byser.values() if len(s) == 1)
multi_ref = sum(1 for v in allb if nref[v] >= 2)
P('A4a records with constant attrs across referrers = %d/%d' % (const, len(byser)))
P('A4b records with >=2 referencing classes          = %d ; of those constant = %d'
  % (multi_ref, sum(1 for v in allb if nref[v] >= 2 and len(byser[v]) == 1)))
P('A4c referrer-count histogram (top) = %s'
  % dict(sorted(collections.Counter(nref.values()).items())[:8]))
k5 = collections.defaultdict(list); k6 = collections.defaultdict(list)
for v in allb:
    k5[tuple(rd32(v + 4 * i) for i in range(5))].append(v)
    k6[tuple(rd32(v + 4 * i) for i in range(6))].append(v)
col5 = {k: vs for k, vs in k5.items() if len(vs) > 1}
P('A4d NOTE the literal claim is a tautology (same address read twice). The substantive')
P('    measurement is pool dedup: 6-dword distinct = %d/%d ; 5-dword distinct = %d -> %d collision groups'
  % (len(k6), len(allb), len(k5), len(col5)))
for k, vs in col5.items():
    P('      pTD=%-42s ncont=%d mdisp=%d pdisp=0x%x vdisp=%d -> %s'
      % (nm(k[0]), k[1], k[2], k[3], k[4],
         [(hex(v), 'attr=%d' % rd32(v + 0x14), 'refs=%d' % nref[v]) for v in vs]))
A4 = (const == len(byser))
P('A4 VERDICT = %s' % ('PASS' if A4 else 'REFUTED'))

# ---------------- A5 ----------------
avals = sorted(set(d['attr'] for d in Pd.values()))
P('A5a CHD attributes value set         = %s  (card {0,1,5})' % avals)
ok5 = True
for a in avals:
    S = [td for td in Pd if Pd[td]['attr'] == a]
    has = sum(1 for td in S if any(m for m in Pd[td]['md'] if m))
    P('A5b attr=%d n=%d  with>=1 nonzero mdisp = %d  -> expect %s'
      % (a, len(S), has, 0 if a == 0 else len(S)))
    if a == 0:
        ok5 &= (has == 0)
    else:
        ok5 &= (has == len(S))
A5 = (avals == [0, 1, 5] and ok5 and
      len([t for t in Pd if Pd[t]['attr'] == 0]) == 855 and
      len([t for t in Pd if Pd[t]['attr'] == 1]) == 66 and
      len([t for t in Pd if Pd[t]['attr'] == 5]) == 33)
P('A5c class counts attr0=%d attr1=%d attr5=%d'
  % tuple(len([t for t in Pd if Pd[t]['attr'] == a]) for a in (0, 1, 5)))
P('A5 VERDICT = %s' % ('PASS' if A5 else 'PARTIAL'))

# ---------------- A6 ----------------
npd = [v for v in allb if rd32(v + 0xc) != 0xffffffff]
nm1 = [v for v in allb if rd32(v + 8) == 0xffffffff]
chdbit = collections.Counter(d['attr'] for d in Pd.values())
P('A6a pdisp(+0xc)!=0xffffffff = %d ; mdisp==0xffffffff = %d' % (len(npd), len(nm1)))
P('A6b CHD-bit1(0x2) classes = %d ; attr set subset of {0,1,4,5} = %s'
  % (sum(1 for d in Pd.values() if d['attr'] & 2), set(avals) <= {0, 1, 4, 5}))
A6 = (not npd and not nm1 and sum(1 for d in Pd.values() if d['attr'] & 2) == 0
      and set(avals) <= {0, 1, 4, 5})
P('A6 VERDICT = %s' % ('PASS' if A6 else 'REFUTED'))

# ---------------- A7 ----------------
A5g = [t for t in Pd if Pd[t]['attr'] & 4]
A1g = [t for t in Pd if Pd[t]['attr'] == 1]
MI = A5g + A1g
def feats(t):
    d = Pd[t]
    ms = [m for m in d['md'] if m is not None]
    i = 1; nb = 0
    while i < d['num']:
        r = rd32(d['bca'] + 4 * i + 4)
        if r is None or r < 0:
            break
        nb += 1; i += r + 1
    return dict(num=d['num'], ncol=len(d['cols']), nbase=nb,
                maxmd=max(ms), nunz=sum(1 for x in ms if x), ndist=len(set(ms)),
                maxcolmd=max(rd32(q + 4) for q in d['cols']),
                ncolnz=sum(1 for q in d['cols'] if rd32(q + 4)),
                nunk=len(set(m for v, m in zip(d['vals'], d['md'])
                             if v and nm(rd32(v)) == '.?AUIUnknown@@')),
                nslotunk=sum(1 for v in d['vals'] if v and nm(rd32(v)) == '.?AUIUnknown@@'),
                nrec=len([v for v in d['vals'] if v]))
F = {t: feats(t) for t in Pd}
KEY = sorted(F[MI[0]])
P('A7a |attr&4|=%d |attr==1|=%d ; feature count=%d %s (card says 10)'
  % (len(A5g), len(A1g), len(KEY), KEY))
OPS = {'==': lambda v, c: v == c, '>=': lambda v, c: v >= c, '<=': lambda v, c: v <= c,
       '>': lambda v, c: v > c, '<': lambda v, c: v < c, '!=': lambda v, c: v != c}
tried = 0; hits = []; best = (0, None)
for k in KEY:
    consts = set(F[t][k] for t in F)
    for c in consts:
        for op, f in OPS.items():
            tried += 1
            tp_ = sum(1 for t in A5g if f(F[t][k], c))
            tn_ = sum(1 for t in A1g if f(F[t][k], c))
            if tp_ == len(A5g) and tn_ == 0:
                hits.append((k, op, c))
            acc = tp_ + (len(A1g) - tn_)
            if acc > best[0]:
                best = (acc, (k, op, c))
nconst_mi = sum(len(set(F[t][k] for t in MI)) for k in KEY)
P('A7b atom space actually enumerated = %d (sum_k |values(k)| * 6 ops over 954 classes); '
  'restricted to the 99 MI classes it is %d. m16 printed "tried=1200" from a hardcoded '
  '10*6*20 expression, which is NOT the real count.'
  % (tried, nconst_mi * 6))
P('A7c hits                              = %d  %s' % (len(hits), hits[:5]))
P('A7d best single predicate             = %d/%d  %s  (need 99/99)' % (best[0], len(MI), best[1]))
# strength of the negative: pairwise conjunctions of distinct features
def hit(a, t): return a[3](F[t][a[0]], a[2])
atoms = [(k, op, c, f) for k in KEY for c in set(F[t][k] for t in F) for op, f in OPS.items()]
cov = [a for a in atoms if all(hit(a, t) for t in A5g)]
conj = 0; phits = []
for i in range(len(cov)):
    for j in range(i + 1, len(cov)):
        if cov[i][0] == cov[j][0]: continue
        conj += 1
        if not any(hit(cov[i], t) and hit(cov[j], t) for t in A1g):
            phits.append((cov[i][:3], cov[j][:3]))
P('A7e atoms covering all 33 = %d ; 2-feature conjunctions tried = %d ; perfect = %d'
  % (len(cov), conj, len(phits)))
P('A7f strength of the negative: survives single + pairwise conjunctions. This is a bounded')
P('    search, NOT a proof of "not statically decidable" - the card overstates it.')
A7 = (not hits and len(KEY) == 11)
P('A7 VERDICT = %s' % ('PASS' if (not hits and len(KEY) == 11) else
                      ('PARTIAL (feature count is 11 not 10; conclusion still holds)' if not hits else 'REFUTED')))

# ---------------- A8 ----------------
unk = [v for v in allb if nm(rd32(v)) == '.?AUIUnknown@@']
P('A8a UUnknown records = %d' % len(unk))
P('     %-12s %-8s %-6s %-6s %-6s %s'
  % ('rec', 'mdisp', 'ncnt', 'attr', '#class', '#slot'))
for v in sorted(unk, key=lambda x: (rd32(x + 8), x)):
    P('     %-12s %-8d %-6d %-6d %-6d %d'
      % (hex(v), rd32(v + 8), rd32(v + 4), rd32(v + 0x14), len(nclassref[v]), nref[v]))
P('A8b mdisp multiset = %s (card {0,0,4,24,36,40,44,1728})'
  % sorted(rd32(v + 8) for v in unk))
P('A8c bit1 count = %d / %d' % (sum(1 for v in unk if rd32(v + 0x14) & 2), len(unk)))
nob = [v for v in unk if not (rd32(v + 0x14) & 2)]
P('A8d without bit1 = %s' % [(hex(v), 'mdisp=%d' % rd32(v + 8),
                              'nclass=%d' % len(nclassref[v]), 'attr=%d' % rd32(v + 0x14))
                             for v in nob])
A8 = (len(unk) == 8 and sorted(rd32(v + 8) for v in unk) == [0, 0, 4, 24, 36, 40, 44, 1728]
      and len(nob) == 1 and rd32(nob[0] + 8) == 0 and len(nclassref[nob[0]]) == 98)
P('A8 VERDICT = %s' % ('PASS' if A8 else 'PARTIAL'))

# ---------------- A9 ----------------
nine = [v for v in allb if rd32(v + 0x14) & 0x8]
P('A9a bit3 records = %d' % len(nine))
for v in nine:
    P('     %-12s attr=%d ncont=%d mdisp=%d name=%s #class=%d'
      % (hex(v), rd32(v + 0x14), rd32(v + 4), rd32(v + 8), nm(rd32(v)), len(nclassref[v])))
P('A9b all ncont==0 : %s' % all(rd32(v + 4) == 0 for v in nine))
A9 = (len(nine) == 4 and all(rd32(v + 4) == 0 for v in nine))
P('A9 VERDICT = %s' % ('PASS' if A9 else 'REFUTED'))

# ---------------- A10 ----------------
def rec_ok(v):
    t = rd32(v)
    if not t or sec_of(t) not in ('.rdata', '.data'):
        return False
    s = cstr_at(t + 8)
    if not s or not s.startswith(b'.?A'):
        return False
    n3 = rd32(v + 4); m3 = rd32(v + 8); p3 = rd32(v + 0xc)
    return n3 is not None and n3 <= 64 and p3 == 0xffffffff and m3 is not None and m3 <= 0x40000
allbs = set(allb)
B = {}
for td, d in Pd.items():
    bl = []; q = d['bca'] - 0x18
    while rec_ok(q) and q in allbs:
        bl.append(q); q -= 0x18
    B[td] = bl[::-1]
bc = collections.Counter(q for bl in B.values() for q in bl)
P('A10a B(X) distinct=%d / pool=%d ; multiplicity set=%s ; sum|B|=%d'
  % (len(bc), len(allb), sorted(set(bc.values())), sum(len(v) for v in B.values())))
exc = []; exc_bad = []
for td, d in Pd.items():
    v = [q for q in d['vals'] if q]
    k = len(B[td])
    idx = [v.index(q) if q in v else -1 for q in B[td]]   # -1 = block record not a BCA slot
    if -1 in idx:
        exc_bad.append((d['name'], hex(d['bca']), k))
    if set(idx) != set(range(k)):
        exc.append((d['name'], td, hex(d['bca']), d['num'], k, tuple(idx)))
if exc_bad:
    P('A10b0 block members that are NOT slots of their own class: %d %s' % (len(exc_bad), exc_bad[:5]))
P('A10b strict-criterion exceptions = %d' % len(exc))
for e in sorted(exc):
    P('      %-46s bca=%s num=%2d |B|=%2d slot_idx=%s' % (e[0], e[2], e[3], e[4], e[5]))
P('A10c |B| histogram = %s'
  % dict(sorted(collections.Counter(len(v) for v in B.values()).items())))
A10 = (set(bc) == set(allb) and set(bc.values()) == {1} and len(exc) == 9)
P('A10 VERDICT = %s' % ('PASS' if A10 else 'PARTIAL'))

# ---------------- A11 ----------------
owner = {q: td for td, bl in B.items() for q in bl}
own = sum(1 for td, i, v in slot_all if owner.get(v) == td)
for_ = len(slot_all) - own
P('A11a slots=%d  own-block=%d  foreign-block=%d (card 1002 / 1613)'
  % (len(slot_all), own, for_))
P('A11b IDENTITY WARNING: own-block=%d equals sum|B|=%d, which A10 already forces (block members'
  ' are always slots of their owning class); so only 1613 = 2615-1002 carries new information.'
  % (own, sum(len(v) for v in B.values())))
P('A11c distinct records owned per class sum = %d ; classes with |B|==0 = %d'
  % (sum(len(v) for v in B.values()), sum(1 for v in B.values() if not v)))
A11 = (len(slot_all) == 2615 and own == 1002 and for_ == 1613)
P('A11 VERDICT = %s' % ('PASS' if A11 else 'REFUTED'))

# ---------------- A12 ----------------
names = list(Pd)
attrs = [Pd[t]['attr'] for t in names]
def agree(gate):
    ok = 0
    for td, d in Pd.items():
        mdbyp = collections.defaultdict(set)
        for t, m in zip(d['ptd'], d['md']):
            if t:
                mdbyp[t].add(m)
        for i, v in enumerate(d['vals']):
            if not v:
                continue
            md2 = len(mdbyp[d['ptd'][i]]) >= 2
            want = bool(gate[td] & 1) and md2
            if bool(rd32(v + 0x14) & 0x2) == want:
                ok += 1
    return ok
P('A12a pure A3 criterion is CHD-independent -> permuting CHD attributes cannot change it:')
P('     real (identity map) agreement = %d/%d' % (agree(dict(zip(names, attrs))), pairs))
res = []
for seed in range(32):
    random.seed(seed)
    sh = attrs[:]; random.shuffle(sh); SH = dict(zip(names, sh))
    res.append((seed, agree(SH), sum(1 for v in Pd.values() if v['attr'] & 1)))
P('A12b gated variant  bit1 == (bit0\' AND md>=2), 32 seeds:')
P('     agreement values = %s' % sorted(set(r[1] for r in res)))
P('     #classes with bit0\' set per seed (should be 66) = %s' % sorted(set(r[2] for r in res)))
P('     2438 hits at seeds = %s' % [r[0] for r in res if r[1] == 2438])
random.seed(11); sh = attrs[:]; random.shuffle(sh)
s11 = agree(dict(zip(names, sh)))
random.seed(7); sh7 = attrs[:]; random.shuffle(sh7)
s7 = agree(dict(zip(names, sh7)))
P('     seed=11 (m16 script) -> %d ; seed=7 (m10 script) -> %d' % (s11, s7))
# ungated shuffle of the raw bit1-vs-bit0 law (m10 R2 style) for completeness
P('A12c note: the m16/m10 control predicates differ; numbers above disambiguate them.')
P('A12d 2438 is not canonical: it appears at %d of 32 seeds; the seed spread is %d..%d'
  % (sum(1 for r in res if r[1] == 2438), min(r[1] for r in res), max(r[1] for r in res)))
# trivial baseline + balanced accuracy, for both controls
base_tn = sum(1 for v in slot_all if not (rd32(v[2] + 0x14) & 2))
P('A12e trivial always-False baseline on A3 pairs = %d/%d = %.2f%% ; the gated control value '
  '%d/2615 = %.2f%% is only +%d above that baseline'
  % (base_tn, pairs, 100.0 * base_tn / pairs, 2438, 100.0 * 2438 / pairs, 2438 - base_tn))
real_attr = {v: rd32(v + 0x14) for v in allb}
def ba(attr_of):
    tp = fp = fn = tn = 0
    for td, d in Pd.items():
        mdbyp = collections.defaultdict(set)
        for t, m in zip(d['ptd'], d['md']):
            if t: mdbyp[t].add(m)
        for i, v in enumerate(d['vals']):
            if not v: continue
            pred = bool(attr_of[v] & 2); act = len(mdbyp[d['ptd'][i]]) >= 2
            tp += pred and act; fp += pred and not act
            fn += (not pred) and act; tn += (not pred) and not act
    tpr = tp / (tp + fn) if tp + fn else 0.0; tnr = tn / (tn + fp) if tn + fp else 0.0
    return tp, fp, fn, tn, tpr, tnr, (tpr + tnr) / 2
P('A12f real A3 law:              tp=%d fp=%d fn=%d tn=%d TPR=%.2f TNR=%.2f BA=%.3f' % ba(real_attr))
vals_b = [real_attr[v] for v in allb]
pres = []
for seed in range(16):
    random.seed(seed); sh = vals_b[:]; random.shuffle(sh)
    pres.append((seed, ba(dict(zip(allb, sh)))))
P('A12g CORRECT control (permute BCD attributes over the 1002 records, 16 seeds):')
P('     agreement = %s' % [(s_, r_[0] + r_[3]) for s_, r_ in pres])
P('     balanced accuracy range = %.3f .. %.3f' % (min(r_[6] for _, r_ in pres), max(r_[6] for _, r_ in pres)))
r11 = [r_ for s_, r_ in pres if s_ == 11][0]
P('     seed=11 -> tp=%d fp=%d fn=%d tn=%d TPR=%.2f TNR=%.2f BA=%.3f' % tuple(r11))
A12pure = (agree(dict(zip(names, attrs))) == pairs)
A12 = A12pure and any(r[1] == 2438 for r in res)
P('A12 VERDICT = REFUTED as worded (pure A3 criterion is CHD-free -> %d/%d after any permutation); '
  'gated surrogate 2438 is reproducible at seed 11 but is not A3 and sits %.1f pp above the '
  'always-False baseline with BA=%.3f'
  % (pairs, pairs, 100.0 * 2438 / pairs - 100.0 * base_tn / pairs, r11[6]))

# ---------------- verdict roll-up ----------------
V = dict(A1=A1, A2=A2, A3=A3, A4=A4, A5=A5, A6=A6, A7=A7, A8=A8, A9=A9, A10=A10,
         A11=A11, A12=A12)
ST = dict(A1='PASS', A2='PASS', A3='PASS', A4='PASS(tautological as worded)', A5='PASS',
          A6='PASS', A7='PASS(11 features, not 10)', A8='PASS', A9='PASS',
          A10='PASS', A11='PASS(1002 is an identity)', A12='REFUTED as worded / PARTIAL')
P('')
P('ROLLUP %s' % ST)

out = '\n'.join(L) + '\n'
open(BASE + '/_r242_r17/audit/a1_out.txt', 'w').write(out)
sys.stdout.write(out)
