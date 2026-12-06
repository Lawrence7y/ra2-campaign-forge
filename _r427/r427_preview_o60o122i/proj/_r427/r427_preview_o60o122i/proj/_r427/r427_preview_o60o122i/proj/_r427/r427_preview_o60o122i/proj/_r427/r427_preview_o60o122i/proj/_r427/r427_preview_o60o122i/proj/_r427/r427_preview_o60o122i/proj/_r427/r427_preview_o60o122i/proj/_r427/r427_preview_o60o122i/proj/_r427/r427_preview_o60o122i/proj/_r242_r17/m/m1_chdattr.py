"""R242 m1: CHD attributes census + 9 exception byte evidence.
Independent of R241 numbers: recompute everything from PE bytes."""
import sys, collections, bisect
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r237_r17')
src = open('/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py').read().split("print('COL %d")[0]
g = {'__name__': 'x'}
exec(src, g)
COLS = g['COLS']; rd32 = g['rd32']; cstr_at = g['cstr_at']; sec_of = g['sec_of']

COLofTD = collections.defaultdict(list)
for p, c in COLS.items():
    COLofTD[c['td']].append(p)
P = {}
for td, pv in COLofTD.items():
    v0s = [p for p in pv if rd32(p + 4) == 0]
    v0 = v0s[0]
    chd = rd32(v0 + 0x10); num = rd32(chd + 8); bca = rd32(chd + 0xc)
    P[td] = dict(num=num, bca=bca, chd=chd, cols=sorted(pv), primary=v0,
                 vals=[rd32(bca + 4 * i) for i in range(num)], name=COLS[v0]['name'])

def rec_ok(v):
    t = rd32(v)
    if not t or sec_of(t) not in ('.rdata', '.data'):
        return False
    nm = cstr_at(t + 8)
    if not nm or not nm.startswith(b'.?A'):
        return False
    nc = rd32(v + 4); m = rd32(v + 8); pd = rd32(v + 0xc)
    return nc is not None and nc <= 64 and pd == 0xffffffff and m is not None and m <= 0x40000

allb = set()
for d in P.values():
    for v in d['vals']:
        if v: allb.add(v)

# ---------- A: CHD field census over distinct CHD ----------
chds = {}
for td, d in P.items():
    chds[d['chd']] = td
print('distinct CHD = %d (TD=%d)  CHD positions in .rdata=%d .data=%d'
      % (len(chds), len(P),
         sum(1 for c in chds if sec_of(c) == '.rdata'), sum(1 for c in chds if sec_of(c) == '.data')))
sig = collections.Counter(rd32(c) for c in chds)
attr = collections.Counter(rd32(c + 4) for c in chds)
print('A1 CHD signature census  =', dict(sorted(sig.items())))
print('A2 CHD attributes census =', dict(sorted(attr.items())), 'sum=%d' % sum(attr.values()))
# full-field census to catch anything else
fl = collections.Counter((rd32(c), rd32(c + 4), rd32(c + 8), rd32(c + 0xc)) for c in chds)
print('A3 distinct (sig,attr,num,bca) tuples = %d ; num==dword(bca-field)?' % len(fl))
selfc = sum(1 for c, td in chds.items() if rd32(c + 0xc) == P[td]['bca'] and rd32(c + 8) == P[td]['num'])
print('A4 chd.num==num and chd.bca==bca (self consistency) = %d/%d' % (selfc, len(chds)))

# per-attribute class lists
byattr = collections.defaultdict(list)
for c, td in chds.items():
    byattr[rd32(c + 4)].append((P[td]['name'], P[td]['num'], P[td]['bca'], c, len(P[td]['cols']),
                                sum(1 for p in P[td]['cols'] if rd32(p + 4) != 0)))
for a in sorted(byattr):
    lst = byattr[a]
    print('\nA5 attributes==%d : %d classes' % (a, len(lst)))
    print('   num histogram =', dict(sorted(collections.Counter(x[1] for x in lst).items())))
    print('   #COL histogram =', dict(sorted(collections.Counter(x[4] for x in lst).items())))
    print('   #nonprimary(mdisp!=0) COL histogram =', dict(sorted(collections.Counter(x[5] for x in lst).items())))
    if len(lst) <= 70:
        for nm, num, bca, c, ncol, nmis in sorted(lst):
            print('     %-46s num=%2d bca=0x%06x chd=0x%06x cols=%d mdisp!=0:%d' % (nm, num, bca, c, ncol, nmis))

# ---------- B: 9 exceptions of block == reversed(first k slots) ----------
B = {}
for td, d in P.items():
    L = []; x = d['bca'] - 0x18
    while rec_ok(x) and x in allb:
        L.append(x); x -= 0x18
    B[td] = L[::-1]
bc = collections.Counter(x for L in B.values() for x in L)
print('\nB1 B(X) covers %d distinct, multiplicity set %s (pool=%d)'
      % (len(bc), sorted(set(bc.values())), len(allb)))
exc = []
for td, d in P.items():
    v = [x for x in d['vals'] if x]
    idx = []
    okall = True
    for x in B[td]:
        if x in v: idx.append(v.index(x))
        else: okall = False
    k = len(B[td])
    if not okall or set(idx) != set(range(k)):
        exc.append((d['name'], td, d['bca'], d['num'], k, tuple(idx)))
print('B2 exceptions: block slots != first k slots : %d' % len(exc))
for nm, td, bca, num, k, idx in sorted(exc):
    print('   %-46s bca=0x%06x num=%2d |B|=%2d slot_idx=%s' % (nm, bca, num, k, idx))

# ---------- C: byte-level evidence for the exception classes ----------
print('\nC1 byte dumps (TD-0x? , CHD 0x10, BCA 4*num, block, first COL) :')
for nm, td, bca, num, k, idx in sorted(exc):
    d = P[td]; c = d['chd']
    print('  -- %s  TD=0x%06x CHD=0x%06x' % (nm, td, c))
    print('     CHD bytes : %s' % g['DATA'][g['off_of'](c):g['off_of'](c) + 0x10].hex())
    b = bca
    row = g['DATA'][g['off_of'](b):g['off_of'](b) + 4 * num]
    print('     BCA[%d]    : %s' % (num, row.hex()))
    print('     vals       : %s' % [hex(x) if x else None for x in d['vals']])
    print('     B(X)       : %s' % [hex(x) for x in B[td]])
    if B[td]:
        lo = B[td][0]
        print('     block bytes: %s' % g['DATA'][g['off_of'](lo):g['off_of'](lo) + 0x18 * k].hex())

# ---------- D: controls ----------
# D1: 0x10 stride control -> block should not tile
c10 = 0; x = None
for td, d in P.items():
    L = []; x = d['bca'] - 0x10
    while rec_ok(x) and x in allb:
        L.append(x); x -= 0x10
    c10 += len(L)
print('\nD1 control 0x10 stride total block members = %d (0x18: %d)' % (c10, sum(len(v) for v in B.values())))
# D2: upward blocks (bca+0x18) should yield ~0 valid partitions
up = 0
for td, d in P.items():
    x = d['bca'] + 0x18
    while rec_ok(x) and x in allb: up += 1; x += 0x18
print('D2 control upward blocks members = %d' % up)
# D3: is attributes 5 correlated with any CHD that has num>1?
print('D3 attributes x (num>1) :',
      {(a, n > 1): sum(1 for nm, num, *_ in byattr[a] if (num > 1) == (n > 1)) for a in byattr for n in (0, 1)})
