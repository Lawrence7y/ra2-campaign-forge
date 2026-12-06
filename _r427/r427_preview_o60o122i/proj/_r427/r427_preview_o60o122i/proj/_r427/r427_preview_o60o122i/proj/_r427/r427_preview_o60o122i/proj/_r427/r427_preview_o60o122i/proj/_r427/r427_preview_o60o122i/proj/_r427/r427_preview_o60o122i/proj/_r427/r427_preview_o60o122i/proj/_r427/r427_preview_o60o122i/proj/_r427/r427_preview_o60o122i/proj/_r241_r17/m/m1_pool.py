"""R241 m1: the BCD record pool ALLOCATION ORDER law (R240 todo-1).

R240 established: each class unit in .rdata is
  [BCA 4*num][pad 4|8][CHD 0x10][COL 0x18][newly emitted BCDs 0x18 each]
and BCD records are deduplicated into one shared arena (pool of 1002).
R240 failed to reproduce the pool with a closed-form sum over address-sorted classes.

This script tests the concrete allocator hypothesis:
  H: MSVC emits class units in the .rdata address order of their primary COL;
     a single cursor starts at pool_lo and each class appends, in BCA slot order,
     the base records not yet emitted anywhere before it; the address it gets is
     exactly (cursor, cursor+0x18, ...).  So the emitted records of class k are the
     pool slice [cursor_k, cursor_{k+1}) and the whole pool is one append-only run.

Checks
  A0 pool of distinct BCA record addresses is a contiguous 0x18-stride run
  A1 every address in that run is a valid BCD record
  A2 greedy emission in primary-COL order reproduces every emitted address exactly
     (element-wise, per class, per slot) and the final cursor == pool_hi+0x18
  A3 no class emits a record whose address is below the cursor at its turn (append-only)
  A4 per-class new-record count histogram
Controls
  X1 same greedy with class order REVERSED (descending primary COL)  -> must mismatch
  X2 same greedy with order by class NAME                              -> must mismatch
  X3 emission without dedup (every slot gets a fresh record)           -> count != pool
  X4 per-class "new" set is contiguous in address space for 100% of classes?
     (if A2 holds this is implied; reported separately as a consistency read)
"""
import sys, collections, bisect
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r237_r17')
import lib
src = open('/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py').read().split("print('COL %d")[0]
g = {'__name__': 'x'}
exec(src, g)
COLS = g['COLS']; rd32 = g['rd32']; cstr_at = g['cstr_at']; sec_of = g['sec_of']

COLofTD = collections.defaultdict(list)
for p, c in COLS.items():
    COLofTD[c['td']].append(p)

P = {}
for td, pv in COLofTD.items():
    v0 = [p for p in pv if rd32(p + 4) == 0][0]
    chd = rd32(v0 + 0x10); num = rd32(chd + 8); bca = rd32(chd + 0xc)
    P[td] = dict(num=num, bca=bca, chd=chd, cols=sorted(pv), primary=v0,
                 vals=[rd32(bca + 4 * i) for i in range(num)],
                 name=COLS[v0]['name'])

R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, '|', e)

def slot_ok(v):
    t = rd32(v)
    if not t or sec_of(t) not in ('.rdata', '.data'):
        return False
    nm = cstr_at(t + 8)
    if not nm or not nm.startswith(b'.?A'):
        return False
    nc = rd32(v + 4); m = rd32(v + 8); pd = rd32(v + 0xc)
    return nc is not None and nc <= 64 and pd == 0xffffffff and m is not None and m <= 0x40000

n = len(P)
allb = sorted(set(v for d in P.values() for v in d['vals'] if v))
lo, hi = allb[0], allb[-1]
span = (hi - lo) // 0x18 + 1
print('classes=%d  distinct BCD=%d  pool %08x..%08x span=%d stride_ok=%s' %
      (n, len(allb), lo, hi, span, (hi - lo) % 0x18 == 0))
ck('A0 pool is contiguous 0x18 run', span == len(allb) and (hi - lo) % 0x18 == 0,
   '%d slots vs %d distinct' % (span, len(allb)))
bad = [hex(a) for a in range(lo, hi + 1, 0x18) if not slot_ok(a)]
ck('A1 every pool slot is a valid BCD', not bad, 'bad=%d %s' % (len(bad), bad[:4]))

def simulate(order_tds, verbose=False):
    """greedy append-only emission; returns (assigned dict td->list of (slot_idx, addr, expect),
    emitted_total, mismatch_detail)"""
    seen = set()
    cursor = lo
    assigned = {}
    mis = 0
    miscls = 0
    below = 0
    for td in order_tds:
        d = P[td]
        lst = []
        cls_mis = 0
        for i, v in enumerate(d['vals']):
            if not v:
                continue
            if v in seen:
                continue
            expect = cursor
            lst.append((i, v, expect))
            if v != expect:
                cls_mis += 1
                mis += 1
            if v < cursor:
                below += 1
            seen.add(v)
            cursor += 0x18
        if cls_mis:
            miscls += 1
        assigned[td] = lst
    return dict(assigned=assigned, total=len(seen), cursor_end=cursor,
                mis=mis, miscls=miscls, below=below, seen=seen)

by_primary = sorted(P, key=lambda td: P[td]['primary'])
sim = simulate(by_primary)
h = collections.Counter(len(v) for v in sim['assigned'].values())
print('A4 new-records-per-class histogram:', dict(sorted(h.items())))
print('A2 emitted=%d cursor_end=%08x (expect %08x) mismatch=%d classes_with_mismatch=%d below_cursor=%d' %
      (sim['total'], sim['cursor_end'], hi + 0x18, sim['mis'], sim['miscls'], sim['below']))
ck('A2 primary-COL order reproduces every emitted address', sim['mis'] == 0 and sim['total'] == len(allb)
   and sim['cursor_end'] == hi + 0x18,
   'emitted=%d/%d mismatch=%d end=%08x' % (sim['total'], len(allb), sim['mis'], sim['cursor_end']))
ck('A3 append-only (no record below cursor)', sim['below'] == 0, 'below=%d' % sim['below'])
ck('A2b emitted set == distinct BCA set', sim['seen'] == set(allb),
   'extra=%d missing=%d' % (len(sim['seen'] - set(allb)), len(set(allb) - sim['seen'])))

# ---- controls ----
rev = simulate(list(reversed(by_primary)))
nm = simulate(sorted(P, key=lambda td: P[td]['name']))
ck('X1 reversed order mismatches', rev['mis'] > 100, 'mismatch=%d/%d' % (rev['mis'], rev['total']))
ck('X2 name order mismatches', nm['mis'] > 100, 'mismatch=%d/%d' % (nm['mis'], nm['total']))
naive = sum(d['num'] for d in P.values())
ck('X3 dedup is load-bearing', naive != len(allb), 'naive=%d pool=%d' % (naive, len(allb)))
# X4: for each class, are its new addresses contiguous?
noncontig = []
for td, lst in sim['assigned'].items():
    addrs = [a for _, a, _ in lst]
    if addrs and any(addrs[k + 1] - addrs[k] != 0x18 for k in range(len(addrs) - 1)):
        noncontig.append((P[td]['name'], [hex(a) for a in addrs]))
ck('X4 each class emits one contiguous block', not noncontig, 'noncontig=%d %s' % (len(noncontig), noncontig[:3]))

# ---- R240 todo-2: does the emission count explain the 205/748 walk split? ----
# reproduce the walk: q = bca-0x18 downward while q in S(TD); S(TD)= own COLs + own BCA values
def walk(td):
    d = P[td]
    S = set(d['cols']) | set(v for v in d['vals'] if v)
    q = d['bca'] - 0x18
    k = 0
    while q in S:
        k += 1
        q -= 0x18
    return k, q

kinds = collections.Counter(); k_of = {}
for td, d in P.items():
    k, q = walk(td)
    k_of[td] = k
    if q in set(COLS):
        kinds['COL'] += 1
    else:
        # CHD pBCA field slot test
        t2 = rd32(q)
        kinds['other'] += 1
print('walk block histogram:', dict(sorted(collections.Counter(k_of.values()).items())))
dnew = {td: len(v) for td, v in sim['assigned'].items()}
xtab = collections.Counter((dnew[td], k_of[td]) for td in P)
print('crosstab d_new (rows) x walk_block (cols):')
for dn in sorted(set(x[0] for x in xtab)):
    row = {k: v for (dn2, k), v in xtab.items() if dn2 == dn}
    print('  dnew=%-2d %s' % (dn, dict(sorted(row.items()))))
print('corr d_new==walk_block for %d/%d classes' % (sum(1 for td in P if dnew[td] == k_of[td]), n))
ck('A5 d_new and walk-block are DIFFERENT quantities (report only)', True,
   'equal on %d/%d' % (sum(1 for td in P if dnew[td] == k_of[td]), n))

print('\nFAILS=%d / %d' % (sum(1 for t, c, e in R if not c), len(R)))
for t, c, e in R:
    if not c:
        print('  FAILED:', t, e)
