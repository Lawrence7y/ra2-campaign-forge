"""R241 A1 audit (deepseek, read-only): independent recomputation of 7 R241 facts A..G.
Reuses _r237_r17/m/m3_layout.py prefix for COLS/rd32/cstr_at/sec_of. No capstone.
"""
import sys, collections, hashlib
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r237_r17')
import lib
M3 = '/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py'
src = open(M3).read().split("print('COL %d")[0]
src = src.split('\nVTS = collections')[0]
g = {'__name__': 'x'}
exec(src, g)
COLS = g['COLS']; rd32 = g['rd32']; cstr_at = g['cstr_at']; sec_of = g['sec_of']
print('exe sha256=%s size=%d' % (hashlib.sha256(lib.DATA).hexdigest()[:32], lib.FSIZE))

R = []
R2ALL = []
def ck(tag, cond, ev=''):
    R.append((tag, bool(cond))); R2ALL.append((tag[0], bool(cond))); print(('  [%s] ' % ('CONFIRMED' if cond else 'REFUTED')).ljust(14), tag, '|', ev)

COLofTD = collections.defaultdict(list)
for p, c in COLS.items():
    COLofTD[c['td']].append(p)
P = {}
for td, pv in COLofTD.items():
    v0 = [p for p in pv if rd32(p + 4) == 0][0]
    chd = rd32(v0 + 0x10); num = rd32(chd + 8); bca = rd32(chd + 0xc)
    P[td] = dict(num=num, bca=bca, chd=chd, cols=sorted(pv), primary=v0,
                 vals=[rd32(bca + 4 * i) for i in range(num)],
                 name=COLS[v0]['name'].replace('.?AV', '').replace('@@', ''))
vals = {td: [v for v in d['vals'] if v] for td, d in P.items()}
allb = sorted(set(v for d in P.values() for v in d['vals'] if v))
pool = set(allb)

# ---------------- A ----------------
print('\n== A -- pool cardinalities ==')
ck('A COL=1214', len(COLS) == 1214, 'COL=%d' % len(COLS))
ck('A TD-dedup=954', len(P) == 954, 'TD=%d' % len(P))
ck('A BCD distinct=1002', len(allb) == 1002,
   'distinct=%d range=%08x..%08x sum(num)=%d' % (len(allb), allb[0], allb[-1], sum(d['num'] for d in P.values())))

# ---------------- B ----------------
print('\n== B -- geometric block B(td) ==')
def slot_ok(v):
    t = rd32(v)
    if not t or sec_of(t) not in ('.rdata', '.data'):
        return False
    nm = cstr_at(t + 8)
    if not nm or not nm.startswith(b'.?A'):
        return False
    nc = rd32(v + 4); m = rd32(v + 8); pd = rd32(v + 0xc)
    return nc is not None and nc <= 64 and pd == 0xffffffff and m is not None and m <= 0x40000

Braw, Bin = {}, {}
for td, d in P.items():
    L = []; x = d['bca'] - 0x18
    while slot_ok(x):
        L.append(x); x -= 0x18
    Braw[td] = L[::-1]
    x = d['bca'] - 0x18; L2 = []
    while slot_ok(x) and x in pool:
        L2.append(x); x -= 0x18
    Bin[td] = L2[::-1]
multi = collections.Counter(x for L in Braw.values() for x in L)
print('  B(raw, card-literal: slot_ok only): |poolcov|=%d mult=%s members_outside_pool=%d'
      % (len(set(multi)), sorted(set(multi.values())), sum(1 for x in multi if x not in pool)))
cn = collections.Counter(x for L in Bin.values() for x in L)
print('  B(in-pool variant, m14 definition): distinct=%d mult=%s  sum|B|=%d'
      % (len(cn), sorted(set(cn.values())), sum(len(L) for L in Bin.values())))
ck('B1 B(td) perfect partition of 1002', set(cn) == pool and set(cn.values()) == {1},
   'covered=%d/%d mult=%s missing=%d extra=%d' % (len(cn), len(pool), sorted(set(cn.values())),
                                                   len(pool - set(cn)), len(set(cn) - pool)))
hist = collections.Counter(len(L) for L in Bin.values())
exp = {0: 246, 1: 472, 2: 212, 3: 14, 4: 3, 5: 3, 7: 1, 8: 1, 10: 1, 12: 1}
print('  B2 |B| histogram:', dict(sorted(hist.items())), ' sum=', sum(len(L) for L in Bin.values()))
ck('B2 |B| histogram == card', dict(hist) == exp, 'diff=%s' % ({k: (exp.get(k, 0), hist.get(k, 0))
                                                              for k in set(exp) | set(hist) if exp.get(k, 0) != hist.get(k, 0)}))
sub = [td for td in P if set(Bin[td]) <= set(vals[td])]
le = [td for td in P if len(Bin[td]) <= P[td]['num']]
ck('B3a B(td) subset vals(td) 954/954', len(sub) == 954, '%d/954' % len(sub))
ck('B3b |B(td)| <= num(td) 954/954', len(le) == 954, '%d/954' % len(le))

# ---------------- C ----------------
print('\n== C -- intra-block index order ==')
dec = 0; contig = 0; bad = []
minz = 0; maxz = 0; maxtail = 0; notstart = []
for td in P:
    L = Bin[td]
    d = P[td]
    idx = [d['vals'].index(x) for x in L]
    if all(idx[i] > idx[i + 1] for i in range(len(idx) - 1)):
        dec += 1
    else:
        bad.append((d['name'][:26], idx))
    if not idx or (max(idx) - min(idx) + 1 == len(idx)):
        contig += 1
    if idx:
        if min(idx) == 0: minz += 1
        if max(idx) == 0: maxz += 1
        if max(idx) == d['num'] - 1: maxtail += 1
        if min(idx) != 0: notstart.append((d['name'][:30], [min(idx), max(idx), d['num'], len(idx)]))
ck('C1 address-ascending => slot index strictly descending 954/954', dec == 954, '%d/954 bad=%s' % (dec, bad[:3]))
ck('C2 index interval contiguous for 945, 9 non-zero-start classes',
   contig == 945 and len(notstart) == 0, 'contig(incl. empty)=%d noncontig=%d' % (contig, 954 - contig))
nc_ = [td for td in P if Bin[td] and max(P[td]['vals'].index(x) for x in Bin[td])
       - min(P[td]['vals'].index(x) for x in Bin[td]) + 1 != len(Bin[td])]
print('  non-contiguous index intervals: %d' % len(nc_))
for td in sorted(nc_, key=lambda t: P[t]['bca']):
    idx = [P[td]['vals'].index(x) for x in Bin[td]]
    print('     %-40s idx=%s num=%d span=%d..%d |B|=%d' % (P[td]['name'][:40], idx, P[td]['num'],
                                                           min(idx), max(idx), len(idx)))
ck('C2b the 9 non-contiguous intervals are exactly the card 9',
   len(nc_) == 9, 'n=%d' % len(nc_))
alt = {'min_idx==0': sum(1 for td in P if Bin[td] and min(P[td]['vals'].index(x) for x in Bin[td]) == 0),
       'max_idx==0': sum(1 for td in P if Bin[td] and max(P[td]['vals'].index(x) for x in Bin[td]) == 0),
       'max_idx==num-1': sum(1 for td in P if Bin[td] and max(P[td]['vals'].index(x) for x in Bin[td]) == P[td]['num'] - 1),
       'empty(|B|=0)': hist[0]}
print('  C-gloss readings of "interval start == 0": %s' % alt)
ck('C3 card gloss "interval start (max-index end) == 0 -> 945" holds',
   alt['max_idx==0'] == 945 or alt['min_idx==0'] == 945,
   'max_idx0=%d min_idx0=%d ; the 945/9 split is the CONTIGUITY split, not a start-value split'
   % (alt['max_idx==0'], alt['min_idx==0']))
print('  index-interval reads: min_idx==0:%d  max_idx==0:%d  max_idx==num-1:%d  |B|==0:%d'
      % (minz, maxz, maxtail, hist[0]))
print('  non-zero-interval-start classes: %d' % len(notstart))
for n, i in sorted(notstart):
    print('     %-32s idx[min,max]=%-3d,%-3d num=%-3d |B|=%d' % (n, i[0], i[1], i[2], i[3]))

# ---------------- D ----------------
print('\n== D -- numContainedBases ==')
s0 = [td for td in P if P[td]['vals'] and rd32(P[td]['vals'][0] + 4) == P[td]['num'] - 1]
ck('D1 dword[slot0+4]==num-1 954/954', len(s0) == 954, '%d/954' % len(s0))
tot = 0; ok = 0; bad2 = []; over = 0
for td, d in P.items():
    for v in d['vals']:
        if not v: continue
        bt = rd32(v)
        if bt in P:
            tot += 1
            nc = rd32(v + 4)
            if nc == P[bt]['num'] - 1: ok += 1
            elif len(bad2) < 5: bad2.append((d['name'][:24], hex(v), nc, P[bt]['num'] - 1))
        nc = rd32(v + 4)
        if bt in P and nc > P[bt]['num'] - 1: over += 1
ck('D2 refs to base-with-COL ncont==num(base)-1', ok == tot and tot == 1913,
   '%d/%d (card 1913) sum_refs=%d no-COL-base refs=%d bad=%s' % (ok, tot, sum(len(d['vals']) for d in P.values()),
                                                                  sum(len(d['vals']) for d in P.values()) - tot, bad2[:3]))
ck('D3 no ncont > num(base)-1', over == 0, 'over=%d' % over)

# ---------------- E ----------------
print('\n== E -- COMDAT fold exactness ==')
def tup(v): return tuple(rd32(v + 4 * i) for i in range(6))
by = collections.defaultdict(list)
for v in allb: by[tup(v)].append(v)
dup = {k: v for k, v in by.items() if len(v) > 1}
ck('E1 1002 record tuples pairwise distinct', not dup and len(by) == 1002, 'tuples=%d colliding=%d' % (len(by), len(dup)))
f2 = []
for td, d in P.items():
    seen = {}
    for i, v in enumerate(d['vals']):
        if not v: continue
        if tup(v) in seen: f2.append((d['name'][:24], seen[tup(v)], i))
        seen[tup(v)] = i
ck('E2 no class lists the same tuple twice', not f2, 'bad=%d %s' % (len(f2), f2[:3]))
byp = collections.defaultdict(list)
for v in allb: byp[rd32(v)].append(v)
m1 = {k: v for k, v in byp.items() if len(v) > 1}
print('  bases with >1 record: %d  histogram=%s' % (len(m1), dict(sorted(collections.Counter(len(v) for v in byp.values()).items()))))
for k, v in sorted(m1.items(), key=lambda kv: -len(kv[1])):
    nm = (cstr_at(k + 8) or b'?').decode('latin1').replace('.?AV', '').replace('@@', '')
    print('     %-34s n=%d mdisp=%s' % (nm, len(v), sorted(set(rd32(x + 8) for x in v))))
ck('E3 exactly 5 bases own >1 record', len(m1) == 5, 'n=%d' % len(m1))

# ---------------- F ----------------
print('\n== F -- mdisp monotone along BCA ==')
mono = 0; exc = []
for td, d in P.items():
    ms = [rd32(v + 8) for v in d['vals'] if v]
    if all(ms[i] <= ms[i + 1] for i in range(len(ms) - 1)): mono += 1
    else: exc.append((d['name'][:34], ms))
print('  non-decreasing: %d/954 ; exceptions=%d' % (mono, len(exc)))
for n, ms in exc: print('     %-36s %s' % (n, ms))
ck('F1 mdisp non-decreasing 949/954', mono == 949, '%d/954' % mono)

# ---------------- G ----------------
print('\n== G -- primary-COL address order emission ==')
order = sorted(P, key=lambda td: P[td]['primary'])
seen = set(); newc = 0; per = {}
for td in order:
    lst = []
    for v in P[td]['vals']:
        if v and v not in seen:
            seen.add(v); lst.append(v)
    per[td] = lst; newc += len(lst)
print('  greedy over primary-COL address order: emitted=%d pool=%d cover_ok=%s' % (newc, len(allb), seen == pool))
ck('G1 dedup-count sum over primary order == 1002', newc == 1002 and seen == pool, 'sum=%d cover=%d/%d' % (newc, len(seen), len(pool)))
emit = [td for td in P if per[td]]
print('  emitting classes=%d  new-count histogram=%s'
      % (len(emit), dict(sorted(collections.Counter(len(per[t]) for t in emit).items()))))

def shape_ok(td):
    """card shape: the class's new records form ONE contiguous 0x18 run that starts either
    at bca-0x18 going down, or at primary+0x18 going up."""
    d = P[td]; nw = sorted(per[td])
    if not nw: return False
    if not all(nw[i + 1] - nw[i] == 0x18 for i in range(len(nw) - 1)): return False
    down = (nw[-1] == d['bca'] - 0x18)
    up = (nw[0] == d['primary'] + 0x18)
    return down or up

def shape_ok_perrec(td, a):
    d = P[td]
    return ((d['bca'] - a) % 0x18 == 0 and a < d['bca']) or (a > d['primary'] and (a - d['primary'] - 0x18) % 0x18 == 0)
good = [td for td in emit if shape_ok(td)]
badg = [td for td in emit if not shape_ok(td)]
pr = [td for td in emit if all(shape_ok_perrec(td, a) for a in per[td])]
print('  per-record loose variant (no single-run requirement): ok=%d/%d' % (len(pr), len(emit)))
for td in sorted(badg, key=lambda t: P[t]['bca']):
    print('     BREAK %-38s prim=%08x bca=%08x new=%s' % (P[td]['name'][:38], P[td]['primary'],
                                                          P[td]['bca'], [hex(x) for x in per[td]]))
ck('G2 unit-shape (one contiguous run) holds for only 715/728 emitters',
   len(good) == 715 and len(emit) == 728, 'ok=%d/%d broken=%d' % (len(good), len(emit), len(badg)))
r2 = []
for td, L in Bin.items():
    idx = [P[td]['vals'].index(x) for x in L]
    r2.append(('C', bool(not idx or max(idx) - min(idx) + 1 == len(idx))))
print('\n== ROLLUP per fact ==')
sec = {}
for tag, ok in R2ALL:
    sec.setdefault(tag, []).append(ok)
for k in 'ABCDEFG':
    v = sec.get(k, [])
    if not v: print('  %s: UNVERIFIABLE (no check ran)' % k); continue
    print('  %s: %s  (%d/%d checks)' % (k, 'CONFIRMED' if all(v) else 'REFUTED', sum(v), len(v)))
bad = [k for k in 'ABCDEFG' if k in sec and not all(sec[k])]
print('\nSUMMARY CONFIRMED=%d REFUTED=%d UNVERIFIABLE=%d'
      % (len([k for k in sec if all(sec[k])]), len(bad), 7 - len([k for k in 'ABCDEFG' if k in sec])))
for t, c in R:
    if not c: print('  REFUTED:', t)
