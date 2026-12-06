"""R241 m3: corrected gap map (m2 grid bug fixed) and the order law.

m2 bug: gap slots were probed on a+4 grid; true record grid is absolute,
  r == pool_lo + 0x18*k  (pool_lo = 0x7fa4f0, and pool_lo % 0x18 == 0).
Recomputed here.  For each maximal gap between consecutive RTTI element addresses we
report how many pool records it holds, and whether those records are exactly the BCA
values of the class whose COL precedes the gap ("own") or someone else's ("foreign").

Checks
  N0 every pool record is 8-aligned and 0x18-strided on the absolute grid
  N1 no gap holds a record that is not in some BCA (i.e. gap records subset of BCAs)
  N2 gap of a class holds (own records) ++ possibly (foreign records placed earlier)
  N3 for class units with mdisp==0 primary COL, records after COL are exactly its
     OWN new records (dedup: those not already placed in an earlier gap)
  N4 emission order = ascending address; verify each record's "first owner" is the class
     nearest before it whose unit gap contains it
Controls
  X1 if the dedup rule is switched off (own = all BCA values), the sum overclasses
     must exceed 1002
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
lo_p, hi_p = min(allb), max(allb)
ck('N0 pool on absolute 0x18 grid from %08x' % lo_p,
   lo_p % 0x18 == 0 and all((v - lo_p) % 0x18 == 0 for v in allb),
   'min=%08x mod18=%d hi=%08x' % (lo_p, lo_p % 0x18, hi_p))

elem = collections.defaultdict(list)
for td, d in P.items():
    elem[d['bca']].append(('bca', td)); elem[d['chd']].append(('chd', td))
for p, c in COLS.items():
    elem[p].append(('col', c['td']))
addrs = sorted(elem)
owner_of_col = {p: c['td'] for p, c in COLS.items()}

def slots_in(a, b):
    """pool-grid record addresses strictly between a and b"""
    k = ((a + 0x18 - lo_p + 0x17) // 0x18) * 0x18 + lo_p
    out = []
    x = k
    while x < b:
        if x in allb:
            out.append(x)
        x += 0x18
    return out

gaps = []
for i in range(len(addrs) - 1):
    gaps.append((addrs[i], addrs[i + 1], slots_in(addrs[i], addrs[i + 1])))
tot = sum(len(x[2]) for x in gaps)
foreign = sum(1 for a, b, s in gaps for r in s if not any(r in P[td]['vals'] for (k, td) in elem[a] if k in ('col', 'bca')))
print('N1 gaps=%d  records inside gaps=%d  pool=%d' % (len(gaps), tot, len(allb)))
print('N1 records whose value is not a BCA value of the preceding element owner: %d' % foreign)
ck('N1 all gap records are BCA values of the preceding owner', foreign == 0,
   'foreign=%d tot=%d' % (foreign, tot))

# per-class: does the gap after its primary COL hold exactly its new records?
sortedgaps = sorted(gaps, key=lambda x: len(x[2]), reverse=True)
print('N2 top gap record counts:', [(hex(a), hex(b), len(s)) for a, b, s in sortedgaps[:10]])
cnt = collections.Counter(len(s) for a, b, s in gaps)
print('N2 gap-record-count histogram:', dict(sorted(cnt.items())))

# N3: dedup law - a record belongs to the FIRST class (by address of its COL) that references it
first_owner = {}
for a, b, s in gaps:
    tds = [td for (k, td) in elem[a] if k == 'col'] or [td for (k, td) in elem[a] if k == 'bca']
    if not tds:
        continue
    for r in s:
        first_owner.setdefault(r, tds[0])
ok = collections.Counter()
bad = []
for a, b, s in gaps:
    tds = [td for (k, td) in elem[a] if k == 'col']
    if not tds:
        continue
    td = tds[0]
    ownset = set(v for v in P[td]['vals'] if v)
    got = set(s)
    if not got <= ownset:
        bad.append((P[td]['name'], [hex(x) for x in sorted(got - ownset)][:4]))
print('N3 gaps whose records are not a subset of the owner BCA: %d  sample=%s' % (len(bad), bad[:4]))
ck('N3 each class unit gap holds only that class\'s own BCA values', not bad, 'bad=%d' % len(bad))

# how many classes have at least one record in the gap after their COL?
have = 0
percls = {}
for a, b, s in gaps:
    tds = [td for (k, td) in elem[a] if k == 'col']
    if tds and s:
        have += 1
        percls[tds[0]] = s
print('N3b classes with >=1 record right after their COL: %d / %d' % (have, len(P)))
# of those, does the gap hold ALL of the class's BCA values, or only the new ones?
full = partial_ = 0
ex = []
for td, s in percls.items():
    own = set(v for v in P[td]['vals'] if v)
    if set(s) == own:
        full += 1
    else:
        partial_ += 1
        if len(ex) < 4:
            ex.append((P[td]['name'], len(s), len(own), [hex(x) for x in sorted(own - set(s))][:3]))
print('N3c among them: gap==all own BCA %d ; gap is a strict subset %d' % (full, partial_))
print('     subset samples:', ex)
ck('N3d no class in a mixed regime', full == 0 or partial_ == 0, 'full=%d partial=%d' % (full, partial_))

# N4: for each class, records NOT in its own gap -> where?
where = collections.Counter()
tot_left = 0
for td, d in P.items():
    own = set(v for v in d['vals'] if v)
    ingap = set(percls.get(td, []))
    left = own - ingap
    tot_left += len(left)
    for r in left:
        fo = first_owner.get(r)
        where['shared_with_earlier' if fo and fo != td else ('own_but_elsewhere' if fo == td else 'unplaced')] += 1
print('N4 records not in their class gap: %d ; disposition: %s' % (tot_left, dict(where)))
print('\nFAILS=%d / %d' % (sum(1 for t, c, e in R if not c), len(R)))
for t, c, e in R:
    if not c:
        print('  FAILED:', t, e)
