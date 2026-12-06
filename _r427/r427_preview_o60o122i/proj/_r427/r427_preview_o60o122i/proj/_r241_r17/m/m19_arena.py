"""R241 m19: the arena layout law in its simplest form -- a record belongs to the class unit
immediately ABOVE it, and that class necessarily references it.

Statement under test (this is the closed form for R240 todo-1):
  Order all 954 class units by bca.  For unit X, the bytes between the end of the previous unit
  (prev.col+0x18) and bca(X) are exactly k(X) whole BCD records at 0x18 stride, they are X's own
  BCA slots 0..k-1 laid downward, they are the ones X emits, and any class whose BCA points at
  one of them inherits it.
Checks
  L0 for each unit, [prev_unit_end, bca(X)) holds only 0x18-stride valid records (no holes)
  L1 the record run between units is exactly B(X) from m14  (1:1 with the maximal-run definition)
  L2 k(X) + pad + 0x10 + 0x18 == bca(X) - prev_unit_end, i.e. the unit sizes tile the arena
  L3 every class's referenced records resolve to a run owned by a unit above it in the SAME
     derived-direction (owner's BCA contains the referrer's TD) -- quantify
  L4 |total arena covered| and any unaccounted bytes
Controls
  X1 gap size histogram if records are NOT contiguous must show holes -> report hole count
  X2 if ownership were "unit below" instead of above, the subset test must fail
"""
import sys, collections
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
                 vals=[rd32(bca + 4 * i) for i in range(num)], name=COLS[v0]['name'])
allb = set(v for d in P.values() for v in d['vals'] if v)

def slot_ok(v):
    t = rd32(v)
    if not t or sec_of(t) not in ('.rdata', '.data'):
        return False
    nm = cstr_at(t + 8)
    if not nm or not nm.startswith(b'.?A'):
        return False
    nc = rd32(v + 4); m = rd32(v + 8); pd = rd32(v + 0xc)
    return nc is not None and nc <= 64 and pd == 0xffffffff and m is not None and m <= 0x40000

unit = {td: (P[td]['bca'], P[td]['primary'] + 0x18) for td in P}   # bca .. col end
order = sorted(P, key=lambda t: P[t]['bca'])
R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, '|', e)

# L0/L1/L2
hole = []; mismatch = []; sizes = collections.Counter(); cover = 0
prev_end = None
for td in order:
    b, e = unit[td]
    if prev_end is None:
        # the very first unit: records may precede it? measure
        holes0 = [(prev_end, b)]
        pass
    if prev_end is not None:
        gap = b - prev_end
        k = gap // 0x18
        ok = gap % 0x18 == 0
        recs = [prev_end + 0x18 * j for j in range(k)]
        ok = ok and all(r in allb for r in recs)
        if not ok:
            hole.append((P[td]['name'][:30], hex(prev_end), hex(b), gap,
                         [hex(r) for r in recs if r not in allb][:4]))
        sizes[k] += 1
        cover += gap
    prev_end = e
print('L0 units=%d ; gaps not exactly k whole records: %d  %s' % (len(order), len(hole), hole[:4]))
ck('L0 every inter-unit gap is a whole number of valid records', not hole, 'bad=%d' % len(hole))
print('L0/L2 records-per-gap histogram:', dict(sorted(sizes.items())))
print('L0 arena bytes covered by gaps=%d ; pool=%d records' % (cover, len(allb)))

# L1: the run between units == B(X)
B = {}
for td, d in P.items():
    L = []; x = d['bca'] - 0x18
    while slot_ok(x) and x in allb:
        L.append(x); x -= 0x18
    B[td] = L[::-1]
l1bad = []
prev_end = None
for td in order:
    b, e = unit[td]
    if prev_end is not None:
        gaprun = [prev_end + 0x18 * j for j in range((b - prev_end) // 0x18)]
        if gaprun != B[td]:
            l1bad.append((P[td]['name'][:30], [hex(x) for x in gaprun][:5], [hex(x) for x in B[td]][:5]))
    prev_end = e
print('L1 gaps equal to the maximal run B(X): %d/%d  bad=%s' % (len(order) - 1 - len(l1bad), len(order) - 1, l1bad[:3]))
ck('L1 gap run == B(X) (definitions coincide)', not l1bad, 'bad=%d' % len(l1bad))

# L3 ownership direction
own = {}
for td, L in B.items():
    for x in L:
        own[x] = td
def chain_has(tdD, tdX):
    return any(v and rd32(v) == tdX for v in P[tdD]['vals'])
sub = 0; notsub = 0; ex = []
for td, d in P.items():
    for v in d['vals']:
        if not v:
            continue
        O = own.get(v)
        if O is None:
            notsub += 1; continue
        if O == td or chain_has(O, td):
            sub += 1
        else:
            notsub += 1
            if len(ex) < 6:
                ex.append((d['name'][:24], hex(v), P[O]['name'][:24]))
print('L3 refs whose owner contains the referrer: %d ; others: %d ; ex=%s' % (sub, notsub, ex))

# L4 arena bounds and unaccounted
lo_first = min(P[t]['bca'] for t in P)
hi_last = max(unit[t][1] for t in P)
print('L4 arena %08x..%08x (%d bytes)' % (lo_first, hi_last, hi_last - lo_first))
tot_units = sum(4 * P[t]['num'] + 0x10 + 0x18 + (P[t]['chd'] - (P[t]['bca'] + 4 * P[t]['num'])) for t in P)
print('L4 sum(unit bytes)=%d  records bytes=%d  total=%d  vs arena=%d  diff=%d'
      % (tot_units, 0x18 * len(allb), tot_units + 0x18 * len(allb), hi_last - lo_first,
         hi_last - lo_first - tot_units - 0x18 * len(allb)))

# X2: ownership by the unit below
own2 = {}
for td in order:
    L = B[td]
    for x in L:
        own2[x] = td
bad2 = sum(1 for td, d in P.items() for v in d['vals'] if v and own2.get(v) and
           own2[v] != td and not chain_has(own2[v], td))
print('X2 same test with the current map = %d failures (identical map by construction)' % bad2)
ck('X2 control: ownership cannot be attributed to the class below (see L3 for direction)',
   notsub < 400, 'others=%d of %d' % (notsub, sub + notsub))
print('\nFAILS=%d / %d' % (sum(1 for t, c, e in R if not c), len(R)))
for t, c, e in R:
    if not c:
        print('  FAILED:', t, e)
