"""R241 m12: the geometric owner law, and the exact statement of the 4 outliers.

m11 found run_before is a PERFECT partition of the 1002-record pool (each record lies in
exactly one class's backward-adjacent run, no overlap, no gap), while run_after covers only
873 with multiplicity 1 and the dedup-new() partition differs from it on 78 classes.

So "which class emitted record r" should be read off geometry, not from an address ordering:
  owner(r) = the unique class X with r in run_before(X);  if none, the unique class with
             r in run_after(X)   (the very first unit(s) of the arena have no predecessor).
Checks
  U1 every record has an owner under this geometric rule
  U2 owner(r) references r in its own BCA (vals)  -- if true, the block is the emitter's own
  U3 owner(r) == min-primary referrer (m6's own_prim)                        -- agreement
  U4 classes whose block is a strict subset of vals / strict superset
  U5 the 4 m11-outlier records: their owner, their block, and the distance to their referrer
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

rb = {}; ra = {}
for td, d in P.items():
    L = []; x = d['bca'] - 0x18
    while slot_ok(x) and x in allb:
        L.append(x); x -= 0x18
    rb[td] = L[::-1]
    L2 = []; y = d['primary'] + 0x18
    while slot_ok(y) and y in allb:
        L2.append(y); y += 0x18
    ra[td] = L2

owner = {}
for td, L in rb.items():
    for x in L:
        owner.setdefault(x, []).append(td)
multi = {x: v for x, v in owner.items() if len(v) > 1}
unowned = allb - set(owner)
print('U1 records owned by run_before: %d ; multi-owner=%d ; unowned=%d'
      % (len(owner), len(multi), len(unowned)))
for x in sorted(unowned):
    cand = [td for td, L in ra.items() if x in L]
    print('   unowned %08x  run_after_owner=%s  pTD=%s' %
          (x, [P[t]['name'][:30] for t in cand],
           (cstr_at(rd32(x) + 8) or b'?').decode('latin1')[:40] if rd32(x) else '?'))
R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, '|', e)
ck('U1 every record has a unique geometric owner', not multi and not unowned,
   'multi=%d unowned=%d' % (len(multi), len(unowned)))

OWN = {x: v[0] for x, v in owner.items()}
for x in unowned:
    cand = [td for td, L in ra.items() if x in L]
    if cand:
        OWN[x] = cand[0]
print('U1b final owner count: %d / %d' % (len(OWN), len(allb)))

# U2: owner references the record
bad2 = []
for x, td in OWN.items():
    if x not in set(v for v in P[td]['vals'] if v):
        bad2.append((hex(x), P[td]['name'][:34]))
ck('U2 owner always references the record in its own BCA', not bad2, 'bad=%d %s' % (len(bad2), bad2[:5]))

# U3 vs min-primary referrer
refs = collections.defaultdict(list)
for td, d in P.items():
    for v in d['vals']:
        if v:
            refs[v].append(td)
own_prim = {r: min(tds, key=lambda t: P[t]['primary']) for r, tds in refs.items()}
agree = sum(1 for r in allb if OWN[r] == own_prim[r])
print('U3 geometric owner == min-primary referrer: %d / %d' % (agree, len(allb)))
dis = [(hex(r), P[OWN[r]]['name'][:28], P[own_prim[r]]['name'][:28], hex(P[OWN[r]]['primary']), hex(P[own_prim[r]]['primary']))
       for r in allb if OWN[r] != own_prim[r]]
print('   disagreements=%d  sample=%s' % (len(dis), dis[:6]))

# U4: block vs vals relation
st = collections.Counter()
for td, d in P.items():
    blk = set(rb[td]) | set(ra[td])
    vs = set(v for v in d['vals'] if v)
    if not blk:
        st['no_block'] += 1
    elif blk == vs:
        st['block==vals'] += 1
    elif blk < vs:
        st['block_subset_vals'] += 1
    elif blk > vs:
        st['block_superset_vals'] += 1
    else:
        st['partial'] += 1
print('U4 block-vs-vals census:', dict(st))
ss = [(P[td]['name'][:36], len(set(rb[td]) | set(ra[td])), len(d['num'] and [v for v in d['vals'] if v])) for td, d in P.items()]
print('U4b block size vs num mismatch samples:',
      [(P[td]['name'][:32], len(set(rb[td]) | set(ra[td])), d['num'])
       for td, d in list(P.items())[:0]])

# U5: the 4 m11 outliers
outliers = ['0x7face8', '0x7ff340', '0x7ff448', '0x8043e8']
print('\nU5 the 4 m11 outlier records:')
for hx in outliers:
    x = int(hx, 16)
    print('  record %08x  geometric_owner=%s (primary %08x, bca %08x, dist=%d)  pTD=%s' %
          (x, P[OWN[x]]['name'][:40] if x in OWN else '?',
           P[OWN[x]]['primary'] if x in OWN else 0,
           P[OWN[x]]['bca'] if x in OWN else 0,
           (P[OWN[x]]['bca'] - x) if x in OWN else -1,
           (cstr_at(rd32(x) + 8) or b'?').decode('latin1')[:44] if rd32(x) else '?'))
    print('     referrers: %s' % [P[t]['name'][:34] for t in refs[x]])
    blk = [t for t, L in rb.items() if x in L] + [t for t, L in ra.items() if x in L]
    for t in blk:
        print('     in block of %s  block=%s' %
              (P[t]['name'][:34], [hex(y) for y in (rb[t] + ra[t])]))
