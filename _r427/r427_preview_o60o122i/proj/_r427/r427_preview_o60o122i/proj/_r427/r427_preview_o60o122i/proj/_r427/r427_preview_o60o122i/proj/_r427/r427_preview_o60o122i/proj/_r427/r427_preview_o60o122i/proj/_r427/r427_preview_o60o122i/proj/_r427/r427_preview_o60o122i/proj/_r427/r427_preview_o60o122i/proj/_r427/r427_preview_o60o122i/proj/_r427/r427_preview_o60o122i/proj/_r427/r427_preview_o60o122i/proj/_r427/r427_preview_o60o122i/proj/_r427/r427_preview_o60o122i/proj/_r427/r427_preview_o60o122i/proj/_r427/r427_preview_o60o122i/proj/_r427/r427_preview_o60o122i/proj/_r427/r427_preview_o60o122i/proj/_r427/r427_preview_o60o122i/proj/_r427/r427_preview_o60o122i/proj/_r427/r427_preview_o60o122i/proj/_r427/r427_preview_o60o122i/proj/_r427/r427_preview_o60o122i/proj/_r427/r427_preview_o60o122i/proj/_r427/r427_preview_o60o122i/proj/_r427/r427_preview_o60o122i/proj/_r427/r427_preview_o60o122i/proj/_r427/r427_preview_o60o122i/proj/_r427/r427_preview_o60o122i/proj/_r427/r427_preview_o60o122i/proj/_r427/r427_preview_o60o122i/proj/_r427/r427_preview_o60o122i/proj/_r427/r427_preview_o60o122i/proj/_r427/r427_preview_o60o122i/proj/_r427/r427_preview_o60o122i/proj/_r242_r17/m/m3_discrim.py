"""R242 m3: find measurable discriminators between CHD attributes==1 and ==5.
Feature search is exhaustive over a fixed feature battery; a feature only counts if it
separates the two sets perfectly (0 violations both ways)."""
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
    chd = rd32(v0 + 0x10)
    P[td] = dict(num=rd32(chd + 8), bca=rd32(chd + 0xc), chd=chd, cols=sorted(pv),
                 attr=rd32(chd + 4), name=COLS[v0]['name'],
                 vals=[rd32(rd32(chd + 0xc) + 4 * i) for i in range(rd32(chd + 8))])
TD = {td: P[td]['name'] for td in P}
A1 = sorted([t for t in P if P[t]['attr'] == 1])
A5 = sorted([t for t in P if P[t]['attr'] == 5])

def feats(td):
    d = P[td]; bca = d['bca']; num = d['num']
    vals = [v for v in d['vals'] if v]
    tds = [rd32(v) for v in vals]
    cnt = collections.Counter(tds)
    # direct base walk
    i = 1; bases = []
    while i < num:
        r = rd32(bca + 4 * i + 4)
        if r is None or r < 0: break
        bases.append(i); i += r + 1
    # per-pTD mdisp sets
    mm = collections.defaultdict(set)
    for p in d['cols']: mm[COLS[p]['td']].add(rd32(p + 4))
    mdsp = sorted(rd32(p + 4) for p in d['cols'])
    return dict(
        num=num, ncol=len(d['cols']), ndup=sum(v - 1 for v in cnt.values() if v > 1),
        ndistinct=len(cnt), ndirect=len(bases),
        maxmdisp=max(mdsp), maxncont=max(rd32(v + 4) for v in vals),
        n_own_in_bca=sum(1 for x in tds if x == rd32(vals[0])),
        root_idx=sum(1 for x in tds if rd32(bca + 4 * (tds.index(x)) + 4) == num - 1),
        # does BCA contain a record whose own num differs from its slot index gap
        gapless=all(rd32(bca + 4 * i + 4) == num - 1 - i for i in range(num) if i == 0) and True,
        ncol_gt_2=len(d['cols']) > 2,
        has4plus=len(d['cols']) >= 4,
        mdsp_gap0=mdsp[:2], 
        multioff=sum(1 for k, v in mm.items() if len(v) > 1),
        nvirt=sum(1 for k, v in mm.items() if len(v) > 2),
        bca_dup_adjacent=any(tds[i] == tds[i + 1] for i in range(len(tds) - 1)),
        # consecutive slot gap pattern
        gaps=tuple(rd32(bca + 4 * i + 4) for i in range(num)),
        slotdelta=tuple(rd32(bca + 4 * i + 4) == (rd32(bca + 4 * (i - 1) + 4) - 1 if i else 0) for i in range(1, num)),
        names=tuple(d['name']),
        nmid=len(vals) - len(bases),
        minmdisp=min(mdsp),
        mdspsum=sum(mdsp),
        ncoldiv=len(d['cols']) - sum(1 for k, v in mm.items() if len(v) > 1),
        recncont=tuple(rd32(v + 4) for v in vals),
        recmdisp=tuple(rd32(v + 8) for v in vals),
        pdisp_ok=all(rd32(v + 0xc) == 0xffffffff for v in vals),
        maxmdisp_v=max(rd32(v + 8) for v in vals),
        nzero_mdisp=sum(1 for v in vals if rd32(v + 8) == 0),
        nneg_ncont=sum(1 for v in vals if rd32(v + 4) > 60),
        bca_step_all=all(rd32(bca + 4 * i + 4) < rd32(bca + 4 * (i - 1) + 4) for i in range(1, len(vals))),
        first_slot_gap=rd32(bca + 4 + 4) if num > 1 else 0,
        nslot_eq_num=sum(1 for i in range(num) if rd32(bca + 4 * i + 4) is not None),
    )

F1 = {t: feats(t) for t in A1}
F5 = {t: feats(t) for t in A5}
keys = [k for k in F1[A1[0]] if k != 'names']
print('=== single-feature separation attr==1 (%d) vs attr==5 (%d) ===' % (len(A1), len(A5)))
sep = []
for k in keys:
    v1 = set(repr(F1[t][k]) for t in A1); v5 = set(repr(F5[t][k]) for t in A5)
    inter = v1 & v5
    if not inter:
        sep.append(k); print('SEPARATES: %-14s  attr1 values=%d  attr5 values=%d' % (k, len(v1), len(v5)))
    else:
        print('  overlap  %-14s  |attr1|=%-3d |attr5|=%-3d shared=%d' % (k, len(v1), len(v5), len(inter)))
print('\nperfect separators:', sep)

# show attr=5 numeric profile vs attr=1
for nm, S in (('attr1', A1), ('attr5', A5)):
    print('\n--- %s profile (n=%d) ---' % (nm, len(S)))
    for k in ('num', 'ncol', 'ndup', 'ndirect', 'maxmdisp', 'multiOff' if False else 'multioff', 'nvirt', 'nmid', 'nzero_mdisp', 'maxmdisp_v'):
        print('   %-12s %s' % (k, dict(sorted(collections.Counter(F1 if nm == 'attr1' else F5[t][k] for t in S).items()))))

# Look for a structural signature: does BCA contain the same pTD at two different slots with
# different mdisp in the *class's own* COL list => virtual inheritance
print('\n=== per-class COL mdisp sets (attr=5) ===')
for t in A5:
    d = P[t]
    print('  %-46s attr=%d cols=%d  mdisp=%s' % (d['name'], d['attr'], len(d['cols']), sorted(rd32(p + 4) for p in d['cols'])))
print('\n=== per-class COL mdisp sets (attr=1, first 20) ===')
for t in A1[:20]:
    d = P[t]
    print('  %-46s attr=%d cols=%d  mdisp=%s' % (d['name'], d['attr'], len(d['cols']), sorted(rd32(p + 4) for p in d['cols'])))
