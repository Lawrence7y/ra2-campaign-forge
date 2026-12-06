"""R241 m5: where exactly do the record blocks sit relative to their class unit?

m4's dump showed two contradicting readings:
  CCFile (bca 0x7fa568, num=5): its 5 slot values are exactly the 5 records at
     0x7fa4f0..0x7fa550, i.e. the 0x78 bytes immediately BEFORE its BCA  (pattern P_before)
  CDFile (bca 0x7fa4b0, num=4): its 4 slot values 0x7fa4f0/0x7fa508/0x7fa520/0x7fa538
     sit AFTER its own COL (0x7fa4d8..0x7fa4ec)                     (pattern P_after)
So we test both patterns over all 954 classes and measure which one holds where.

Checks
  P0 block_before(bca, num) is inside .rdata, 0x18-strided, all valid BCDs
  P1 vals == set(block_before)                       (B_before)
  P2 vals == the 0x18 run that starts at primary+0x18 for num records   (B_after)
  P3 for each class, vals is one contiguous 0x18 run (either side)
  P4 grid census: how many valid BCD records exist on the 0x18 grid vs how many are
     BCA-referenced (unreferenced = records emitted but deduped away?)
Controls
  X1 the same census one record lower/higher of pool bounds must be invalid
  X2 blocks must not overlap two classes (address claimed by two different classes' block)
"""
import sys, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r237_r17')
import lib
src = open('/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py').read().split("print('COL %d")[0]
g = {'__name__': 'x'}
exec(src, g)
COLS = g['COLS']; rd32 = g['rd32']; cstr_at = g['cstr_at']; sec_of = g['sec_of']; SEC = g['SEC']

COLofTD = collections.defaultdict(list)
for p, c in COLS.items():
    COLofTD[c['td']].append(p)
P = {}
for td, pv in COLofTD.items():
    v0 = [p for p in pv if rd32(p + 4) == 0][0]
    chd = rd32(v0 + 0x10); num = rd32(chd + 8); bca = rd32(chd + 0xc)
    P[td] = dict(num=num, bca=bca, chd=chd, cols=sorted(pv), primary=v0,
                 vals=[rd32(bca + 4 * i) for i in range(num)], name=COLS[v0]['name'])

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

allb = set(v for d in P.values() for v in d['vals'] if v)
lo_p = min(allb)
# ---- raw dump of the region start ----
LO, HI = 0x7fa380, 0x7fa4c8
CHDS = set(d['chd'] for d in P.values()); BCAS = set(d['bca'] for d in P.values())
def label(val):
    if val is None: return '??'
    if val in COLS: return 'COL %s' % COLS[val]['name'][:40]
    if val in CHDS: return 'CHD'
    if val in BCAS: return 'BCA'
    if slot_ok(val): return 'BCD pTD=%s' % (cstr_at(rd32(val) + 8) or b'?').decode('latin1')[:40]
    if val in P: return 'TD %s' % P[val]['name'][:40]
    if lib.sec_of(val) == '.text': return 'CODE'
    if val == 0: return '0'
    if val == 0xffffffff: return '-1'
    if val and lib.sec_of(val): return 'ptr(%s)' % lib.sec_of(val)
    return 'num %d' % val
print('=== raw dump %08x..%08x ===' % (LO, HI))
for a in range(LO, HI, 4):
    print('%08x  %08x  %s' % (a, rd32(a) or 0, label(rd32(a))))

# ---- P0/P1: block before ----
bb_ok = bb_eq = 0; bb_bad = []
for td, d in P.items():
    st = d['bca'] - 0x18 * d['num']
    blk = [st + 0x18 * j for j in range(d['num'])]
    ok = st >= lo_p - 0x18 * 400 and all(slot_ok(x) for x in blk)
    if ok:
        bb_ok += 1
        if set(v for v in d['vals'] if v) == set(blk):
            bb_eq += 1
    elif len(bb_bad) < 6:
        bb_bad.append((d['name'][:34], hex(st), [slot_ok(x) for x in blk][:6]))
n = len(P)
print('P0 block_before all-valid: %d/%d  bad samples=%s' % (bb_ok, n, bb_bad))
print('P1 vals == block_before: %d/%d' % (bb_eq, n))

# ---- P2: run after primary COL ----
ba_ok = ba_eq = 0; ba_bad = []
for td, d in P.items():
    st = d['primary'] + 0x18
    blk = [st + 0x18 * j for j in range(d['num'])]
    if all(slot_ok(x) for x in blk):
        ba_ok += 1
        if set(v for v in d['vals'] if v) == set(blk):
            ba_eq += 1
    elif len(ba_bad) < 6:
        ba_bad.append((d['name'][:34], hex(st), [slot_ok(x) for x in blk][:6]))
print('P2 run_after_primary all-valid: %d/%d  bad=%s' % (ba_ok, n, ba_bad[:4]))
print('P2 vals == run_after_primary: %d/%d' % (ba_eq, n))

# ---- P3: is each class's vals a contiguous 0x18 run anywhere? ----
contig = 0; nonc = []
for td, d in P.items():
    vs = [v for v in d['vals'] if v]
    if not vs:
        contig += 1; continue
    s = sorted(vs)
    if all(s[i + 1] - s[i] == 0x18 for i in range(len(s) - 1)):
        contig += 1
    elif len(nonc) < 6:
        nonc.append((d['name'][:34], [hex(x) for x in s]))
print('P3 vals form one contiguous 0x18 run: %d/%d  non-contig=%s' % (contig, n, nonc[:4]))

# ---- P4: grid census ----
lo_scan, hi_scan = lo_p - 0x18 * 64, max(d['bca'] for d in P.values()) + 0x18 * 64
valid = [a for a in range(lo_scan, hi_scan, 0x18) if slot_ok(a)]
print('P4 valid BCD records on grid: %d ; BCA-referenced: %d ; unreferenced: %d'
      % (len(valid), len(allb), len(set(valid) - allb)))
unref = sorted(set(valid) - allb)
print('   unreferenced sample:', [hex(x) for x in unref[:8]], '... last', [hex(x) for x in unref[-3:]])
print('   unreferenced are contiguous from pool start? first=%08x pool_lo=%08x' % (unref[0] if unref else 0, lo_p))
ck('X1 pool bounds tight', not slot_ok(lo_p - 0x18 * 400), 'checked')
# blocks overlap check: which classes claim the same record
claim = collections.Counter()
for td, d in P.items():
    for v in d['vals']:
        if v: claim[v] += 1
h = collections.Counter(claim.values())
print('X2 record sharing histogram (refs per record):', dict(sorted(h.items())))
print('X2 records referenced by >=2 classes: %d' % sum(1 for k, v in claim.items() if v >= 2))

# first 24 classes in address order: block_before relation table
print('\nfirst 24 classes: bca, num, block_before_lo, vals==blk?, after_run?_eq')
for td in sorted(P, key=lambda t: P[t]['primary'])[:24]:
    d = P[td]
    st = d['bca'] - 0x18 * d['num']
    blk = set(st + 0x18 * j for j in range(d['num']))
    ast = d['primary'] + 0x18
    ablk = set(ast + 0x18 * j for j in range(d['num']))
    vs = set(v for v in d['vals'] if v)
    print('  %-44s bca=%08x num=%-2d bb_lo=%08x bb=%s ab=%s' %
          (d['name'][:44], d['bca'], d['num'], st, vs == blk, vs == ablk))
print('\nFAILS=%d / %d' % (sum(1 for t, c, e in R if not c), len(R)))
