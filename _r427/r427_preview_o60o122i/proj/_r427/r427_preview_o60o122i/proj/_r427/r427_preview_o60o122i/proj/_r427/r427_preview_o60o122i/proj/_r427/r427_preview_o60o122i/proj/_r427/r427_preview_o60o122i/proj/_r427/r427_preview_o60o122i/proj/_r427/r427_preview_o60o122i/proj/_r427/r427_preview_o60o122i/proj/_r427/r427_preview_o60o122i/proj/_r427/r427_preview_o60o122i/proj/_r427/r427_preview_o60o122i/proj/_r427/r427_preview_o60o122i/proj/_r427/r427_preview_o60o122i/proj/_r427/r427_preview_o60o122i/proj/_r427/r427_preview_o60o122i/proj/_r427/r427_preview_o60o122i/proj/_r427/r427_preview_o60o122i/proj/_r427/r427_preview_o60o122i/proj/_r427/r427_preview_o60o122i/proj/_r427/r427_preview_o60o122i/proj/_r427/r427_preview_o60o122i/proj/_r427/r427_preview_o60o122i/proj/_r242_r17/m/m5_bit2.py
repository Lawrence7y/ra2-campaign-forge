"""R242 m5: decide bit2 (0x4) of CHD attributes by measuring, per class, the BCA-level
duplicate-pTD pattern: same pTypeDescriptor appearing in 2+ slots and whether those slots'
records carry DIFFERENT mdisp. Also the 9-exception final characterisation + host-is-a-base test."""
import sys, collections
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
    P[td] = dict(num=num, bca=bca, chd=chd, cols=sorted(pv), attr=rd32(chd + 4),
                 name=COLS[v0]['name'], vals=[rd32(bca + 4 * i) for i in range(num)],
                 ptd=[rd32(bca + 4 * i) for i in range(num)] and None)
    P[td]['ptd'] = [rd32(v) if v else None for v in P[td]['vals']]
    P[td]['md'] = [rd32(v + 8) if v else None for v in P[td]['vals']]

print('=== N1 BCA-level duplicate pTD: mdisp equal or different? ===')
rows = []
for td, d in P.items():
    idx = collections.defaultdict(list)
    for i, t in enumerate(d['ptd']):
        if t: idx[t].append(i)
    dups = {t: v for t, v in idx.items() if len(v) > 1}
    if not dups: continue
    diff = sum(1 for t, v in dups.items() if len(set(d['md'][i] for i in v)) > 1)
    same = len(dups) - diff
    rows.append((d['attr'], d['name'], len(dups), diff, same,
                 {hex(t): [d['md'][i] for i in v] for t, v in list(dups.items())[:2]}))
ct = collections.Counter((a, diff > 0, same > 0) for a, _, _, diff, same, _ in rows)
print('N1a cross-tab attributes x (some dup has DIFFERENT mdisp) x (some dup has SAME mdisp):')
for k in sorted(ct): print('   attr=%d hasDiffMdisp=%s hasSameMdisp=%s -> %d' % (k + (ct[k],)))
print('N1b per-attribute totals:', dict(sorted(collections.Counter(a for a, *_ in rows).items())))
print('N1c classes with dup pTD whose mdisp are ALL equal:',
      sorted((a, n) for a, n, _, diff, same, _ in rows if diff == 0))

print('\n=== N2 exact test of predicate bit2 == "BCA has a repeated pTD at a different mdisp" ===')
def p2(td):
    d = P[td]; idx = collections.defaultdict(list)
    for i, t in enumerate(d['ptd']):
        if t: idx[t].append(i)
    return any(len(set(d['md'][i] for i in v)) > 1 for v in idx.values() if len(v) > 1)
tp = [t for t in P if P[t]['attr'] == 5]
fp = [t for t in P if P[t]['attr'] == 1]
f0 = [t for t in P if P[t]['attr'] == 0]
print('  attr=5 & predicate : %d/%d' % (sum(1 for t in tp if p2(t)), len(tp)))
print('  attr=1 & predicate : %d/%d' % (sum(1 for t in fp if p2(t)), len(fp)))
print('  attr=0 & predicate : %d/%d' % (sum(1 for t in f0 if p2(t)), len(f0)))
nop = [P[t]['name'] for t in fp if not p2(t)]
print('  attr=1 without predicate (%d): %s' % (len(nop), sorted(nop)))

print('\n=== N3 exact test of predicate bit0 == "some BCA record has mdisp != 0" ===')
def p0(td):
    return any(m not in (None, 0) for m in P[td]['md'])
for a, S in ((0, f0), (1, fp), (5, tp)):
    print('  attr=%d & nonZeroRecordMdisp: %d/%d' % (a, sum(1 for t in S if p0(t)), len(S)))

print('\n=== N4 9 exceptions: full characterisation + host-is-ancestor test ===')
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
exc = []
for td, d in P.items():
    v = [q for q in d['vals'] if q]
    inb = set(B[td])
    miss = [(i, q) for i, q in enumerate(v) if q not in inb]
    if miss: exc.append((td, miss))
print('N4a exceptions = %d' % len(exc))
allok = True
for td, miss in sorted(exc, key=lambda x: P[x[0]]['name']):
    d = P[td]; anc = set(d['ptd'])
    print('  -- %-46s attr=%d |B|=%d missing=%d' % (d['name'], d['attr'], len(B[td]), len(miss)))
    for i, q in miss:
        h = owner.get(q); hn = P[h]['name'] if h in P else '?'
        isanc = (h in anc) if h else False
        same_rec = 'sameRecordAsB' if q in B[td] else ''
        print('       slot%-2d rec=0x%06x host=%-46s hostIsInOwnBCA=%s' % (i, q, hn, isanc))
        if not isanc: allok = False
print('N4b every missing record host is a pTD appearing in the class own BCA : %s' % allok)

# N5: how many classes have vals(X) as ONE contiguous 0x18 run ending at bca-0x18?
cont = 0; noncont = []
for td, d in P.items():
    v = sorted([q for q in d['vals'] if q])
    if not v: cont += 1; continue
    if v[-1] == d['bca'] - 0x18 and all(v[i + 1] - v[i] == 0x18 for i in range(len(v) - 1)):
        cont += 1
    else:
        noncont.append((d['name'], d['attr'], len(v), hex(v[0]), hex(v[-1]), hex(d['bca'])))
print('\nN5 classes whose BCA-referenced records form ONE contiguous 0x18 run ending at bca-0x18: %d/%d'
      % (cont, len(P)))
print('N5b non-contiguous list (%d):' % len(noncont))
for e in sorted(noncont): print('   %-46s attr=%d n=%2d rec[0x%s..0x%s] bca=0x%s' % e)
