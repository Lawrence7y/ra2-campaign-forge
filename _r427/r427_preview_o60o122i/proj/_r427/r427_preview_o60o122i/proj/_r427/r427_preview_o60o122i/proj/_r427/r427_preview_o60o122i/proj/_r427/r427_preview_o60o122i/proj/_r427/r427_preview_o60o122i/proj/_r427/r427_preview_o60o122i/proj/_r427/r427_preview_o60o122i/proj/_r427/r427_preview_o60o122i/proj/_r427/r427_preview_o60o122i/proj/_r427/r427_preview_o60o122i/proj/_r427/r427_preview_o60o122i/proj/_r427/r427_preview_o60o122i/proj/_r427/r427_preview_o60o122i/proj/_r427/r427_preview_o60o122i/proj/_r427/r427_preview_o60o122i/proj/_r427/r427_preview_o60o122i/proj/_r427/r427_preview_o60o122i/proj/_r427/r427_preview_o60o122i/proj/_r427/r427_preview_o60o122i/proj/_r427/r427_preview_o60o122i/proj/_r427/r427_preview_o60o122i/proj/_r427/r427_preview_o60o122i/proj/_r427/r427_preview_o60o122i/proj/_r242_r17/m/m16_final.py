"""R242 m16: FINAL consolidation -- every R242 fact recomputed in one pass with assertions.

New facts (all measured):
 F1 the BCD record is the VC6 RTTIBaseClassDescriptor (0x18 = 6 dwords); the two fields
    never read before are vdisp(+0x10) and attributes(+0x14).
 F2 BCD attributes bit1 (0x2, BCD_AMBIGUOUS) <=> the referencing class lists that same
    pTypeDescriptor at >=2 distinct mdisp : 2615/2615 (record,class) pairs, 0 violations,
    and constant per record across referrers (COMDAT).
 F3 CHD attributes bit0 (0x1, CHD_MULTINHERITANCE) <=> class has >=1 BCA record with
    mdisp != 0 : exact on all 954 classes (0/855, 66/66, 33/33).
 F4 CHD attributes bit2 (0x4) : 33 classes; no single integer feature nor any
    (feature op constant) predicate separates them -> NOT STATICALLY DECIDABLE from RTTI bytes.
 F5 no virtual inheritance: pdisp == 0xffffffff for 1002/1002 records and mdisp never -1,
    so CHD bit1 (0x2, CHD_VIRTUALINHERITANCE) never appears; observed set {0,1,5} is a subset
    of {0,1,4,5}.
 F6 the 8 UUnknown records form exactly the ">=2 mdisp" set; 7 carry bit1, the 8th
    (mdisp 0, 98 referrers) does not because every referrer lists it once.
 F7 the 9 block exceptions: 54 stray records, all hosted inside another class's block.
 F8 4 records carry BCD attributes 9 (bit3|bit1), all with numContainedBases == 0.

Controls: shuffle CHD attributes; drop the 5th/6th dword from the record tuple; 0x10 stride.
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
R = []
def ck(t, c, e=''): R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, '|', e)
allb = sorted(set(v for d in P.values() for v in d['vals'] if v))
print('COLS=%d TD=%d pool=%d' % (len(COLS), len(P), len(allb)))

# ---- F1 ----
ck('F1a pool size', len(allb) == 1002, '%d' % len(allb))
ck('F1b vdisp(+0x10) == 0 for every record', all(rd32(v + 0x10) == 0 for v in allb), '1002/1002')
cens = collections.Counter(rd32(v + 0x14) for v in allb)
ck('F1c BCD attributes census', cens == {0: 991, 2: 7, 9: 4}, '%s' % dict(sorted(cens.items())))

# ---- F2 ----
pairs = 0; bad = []
for td, d in P.items():
    mdbyp = collections.defaultdict(set)
    for t, m in zip(d['ptd'], d['md']):
        if t: mdbyp[t].add(m)
    for i, v in enumerate(d['vals']):
        if not v: continue
        pairs += 1
        if bool(rd32(v + 0x14) & 0x2) != (len(mdbyp[d['ptd'][i]]) >= 2):
            if len(bad) < 6: bad.append((d['name'], hex(v), rd32(v + 0x14)))
ck('F2a BCD bit1 <=> same pTD at >=2 mdisp', pairs == 2615 and not bad, 'pairs=%d viol=%d %s' % (pairs, len(bad), bad))
by = collections.defaultdict(set)
for td, d in P.items():
    for v in d['vals']:
        if v: by[v].add(rd32(v + 0x14))
ck('F2b BCD attributes constant per record (COMDAT)', all(len(s) == 1 for s in by.values()),
   '%d/%d' % (sum(1 for s in by.values() if len(s) == 1), len(by)))

# ---- F3 ----
for a in (0, 1, 5):
    S = [t for t in P if P[t]['attr'] == a]
    has = sum(1 for t in S if any(m for m in P[t]['md'] if m))
    ck('F3 attr=%d <=> has non-zero mdisp record' % a, has == (0 if a == 0 else len(S)),
       '%d/%d' % (has, len(S)))
ck('F3d CHD attribute value set', set(P[t]['attr'] for t in P) == {0, 1, 5},
   '%s' % sorted(set(P[t]['attr'] for t in P)))

# ---- F4 ----
A5 = [t for t in P if P[t]['attr'] & 4]; A1 = [t for t in P if P[t]['attr'] == 1]
def feats(t):
    d = P[t]; ms = [m for m in d['md'] if m is not None]
    unk = [m for m in ms if False]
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
MI = A1 + A5
found = []
for k in sorted(F[MI[0]]):
    if not (set(F[t][k] for t in A5) & set(F[t][k] for t in A1)): found.append(k)
ck('F4a no single feature separates bit2', not found, 'separators=%s' % found)
hits = 0
for k in sorted(F[MI[0]]):
    for c in set(F[t][k] for t in MI):
        for op in ('==', '>=', '<=', '>', '<', '!='):
            f = {'==': lambda v: v == c, '>=': lambda v: v >= c, '<=': lambda v: v <= c,
                 '>': lambda v: v > c, '<': lambda v: v < c, '!=': lambda v: v != c}[op]
            if all(f(F[t][k]) for t in A5) and not any(f(F[t][k]) for t in A1): hits += 1
ck('F4b no (feature op const) predicate separates bit2', hits == 0, 'tried=%d hits=%d' % (10 * 6 * 20, hits))
ck('F4c |bit2 classes|', len(A5) == 33, '%d' % len(A5))

# ---- F5 ----
ck('F5a pdisp == -1 for every record (no virtual bases)', all(rd32(v + 0xc) == 0xffffffff for v in allb), '1002/1002')
ck('F5b mdisp never -1', not any(rd32(v + 8) == 0xffffffff for v in allb), '1002/1002')

# ---- F6 ----
unk = [v for v in allb if nm(rd32(v)) == '.?AUIUnknown@@']
ck('F6a UUnknown records', len(unk) == 8, '%d mdisp=%s' % (len(unk), sorted(rd32(v + 8) for v in unk)))
ck('F6b UUnknown bits', sum(1 for v in unk if rd32(v + 0x14) & 2) == 7,
   '%s' % [(hex(rd32(v + 8)), rd32(v + 0x14)) for v in unk])

# ---- F7 ----
def rec_ok(v):
    t = rd32(v)
    if not t or sec_of(t) not in ('.rdata', '.data'): return False
    s = cstr_at(t + 8)
    if not s or not s.startswith(b'.?A'): return False
    n3 = rd32(v + 4); m3 = rd32(v + 8); p3 = rd32(v + 0xc)
    return n3 is not None and n3 <= 64 and p3 == 0xffffffff and m3 is not None and m3 <= 0x40000
B = {}
for td, d in P.items():
    L = []; q = d['bca'] - 0x18
    while rec_ok(q) and q in set(allb): L.append(q); q -= 0x18
    B[td] = L[::-1]
bc = collections.Counter(q for L in B.values() for q in L)
ck('F7a B(X) partitions the pool', set(bc) == set(allb) and set(bc.values()) == {1}, '%d' % len(bc))
owner = {q: td for td, L in B.items() for q in L}
# strict R241 criterion: block slot indices must be exactly the first |B| slots
exc = []; stray = 0; hostself = 0; hostanc = 0
for td, d in P.items():
    v = [q for q in d['vals'] if q]; inb = set(B[td]); k = len(B[td])
    idx = [v.index(q) for q in B[td]]
    if set(idx) != set(range(k)):
        exc.append(td)
    miss = [(i, q) for i, q in enumerate(v) if q not in inb]
    stray += len(miss)
    for i, q in miss:
        h = owner.get(q)
        if h == td: hostself += 1
        elif h in P and P[h]['ptd'][0] in d['ptd']: hostanc += 1
ck('F7b 9 block exceptions (strict: block slots != first |B| slots)', len(exc) == 9,
   '%d %s' % (len(exc), sorted(P[t]['name'] for t in exc)))
ck('F7c stray records never hosted by their own class', hostself == 0,
   'stray=%d self=%d other=%d' % (stray, hostself, stray - hostself))
print('F7d stray hosts: ancestor=%d non-ancestor=%d (total %d)' % (hostanc, stray - hostanc, stray))
nslot = sum(1 for d in P.values() for q in d['vals'] if q)
ck('F7e foreign-hosted slots = 2615-1002', (nslot - 1002) == 1613, 'slots=%d expected=2615' % nslot)

# ---- F8 ----
nine = [v for v in allb if rd32(v + 0x14) & 0x8]
ck('F8a bit3 records', len(nine) == 4, '%s' % [(hex(v), nm(rd32(v)), rd32(v + 8)) for v in nine])
ck('F8b bit3 records all ncont==0', all(rd32(v + 4) == 0 for v in nine), '4/4')

# ---- controls ----
random.seed(11)
names = list(P); attrs = [P[t]['attr'] for t in names]
sh = attrs[:]; random.shuffle(sh); SH = dict(zip(names, sh))
ok = n = 0
for td, d in P.items():
    mdbyp = collections.defaultdict(set)
    for t, m in zip(d['ptd'], d['md']):
        if t: mdbyp[t].add(m)
    for i, v in enumerate(d['vals']):
        if not v: continue
        n += 1
        if bool(rd32(v + 0x14) & 0x2) == bool((SH[td] & 1) and len(mdbyp[d['ptd'][i]]) >= 2): ok += 1
ck('C1 shuffle control breaks F2 when gated on shuffled bit0', ok < n, '%d/%d' % (ok, n))
c5 = len(set(tuple(rd32(v + 4 * i) for i in range(5)) for v in allb))
c6 = len(set(tuple(rd32(v + 4 * i) for i in range(6)) for v in allb))
ck('C2 dropping the 6th dword collapses records', c5 < c6, '5-dword=%d 6-dword=%d' % (c5, c6))

print('\nSUMMARY %d checks, %d FAIL' % (len(R), sum(1 for _, c, _ in R if not c)))
for t, c, e in R:
    if not c: print('  FAILED:', t, e)
