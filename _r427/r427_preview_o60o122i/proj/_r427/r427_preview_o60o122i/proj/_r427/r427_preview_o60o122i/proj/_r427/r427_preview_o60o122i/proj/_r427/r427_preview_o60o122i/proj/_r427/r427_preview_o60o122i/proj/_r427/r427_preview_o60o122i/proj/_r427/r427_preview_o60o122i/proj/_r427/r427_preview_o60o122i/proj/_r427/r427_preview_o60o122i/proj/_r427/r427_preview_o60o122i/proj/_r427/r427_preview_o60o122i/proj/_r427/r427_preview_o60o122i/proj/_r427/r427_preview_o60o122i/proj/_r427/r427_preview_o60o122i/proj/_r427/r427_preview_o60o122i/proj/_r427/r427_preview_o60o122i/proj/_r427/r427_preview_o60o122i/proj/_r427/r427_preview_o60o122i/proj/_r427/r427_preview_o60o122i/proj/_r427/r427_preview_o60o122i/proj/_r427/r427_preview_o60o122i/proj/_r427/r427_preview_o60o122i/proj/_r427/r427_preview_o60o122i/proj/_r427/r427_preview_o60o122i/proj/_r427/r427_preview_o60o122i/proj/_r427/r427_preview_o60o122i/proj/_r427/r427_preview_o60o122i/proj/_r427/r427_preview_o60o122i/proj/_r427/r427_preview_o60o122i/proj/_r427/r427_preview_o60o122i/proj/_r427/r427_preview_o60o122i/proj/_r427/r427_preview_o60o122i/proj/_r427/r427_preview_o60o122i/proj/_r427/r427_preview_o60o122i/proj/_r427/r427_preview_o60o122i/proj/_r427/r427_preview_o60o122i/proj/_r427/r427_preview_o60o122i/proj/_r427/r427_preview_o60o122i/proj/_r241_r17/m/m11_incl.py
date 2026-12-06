"""R241 m11: the closed-form emission law, stated as a set inclusion.

Definitions (all measured in m7/m10):
  run_before(X) = maximal 0x18 run of records ending exactly at bca(X)-0x18
  run_after(X)  = maximal 0x18 run of records starting exactly at primary(X)+0x18
  new(X)        = X's BCA values not referenced by any class with a LOWER primary COL
                  (k(X) = |new(X)|; sum k = 1002 = pool, so new() is a partition)

Law under test
  L1  new(X) subset of (run_before(X) union run_after(X))            for all 954
  L2  new(X) meets run_before(X) in a suffix of run_before (i.e. its top end)
  L3  new(X) meets run_after(X)  in a prefix of run_after
  L4  the two pieces, taken in address order, are each contiguous 0x18
  L5  #classes with a two-piece new set is small and enumerated
  L6  run_before/run_after are each exactly the record runs of the arena, so every record
      appears in exactly one run_before and at most one run_after
Controls
  X1 replace new() with all(X) (no dedup): L1 must fail massively
  X2 reverse the primary order in the new() definition: L1 must fail massively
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
    L = []
    x = d['bca'] - 0x18
    while slot_ok(x) and x in allb:
        L.append(x); x -= 0x18
    rb[td] = L[::-1]                     # ascending address order
    L2 = []
    y = d['primary'] + 0x18
    while slot_ok(y) and y in allb:
        L2.append(y); y += 0x18
    ra[td] = L2

# L6 partition sanity
cntb = collections.Counter(x for L in rb.values() for x in L)
cnta = collections.Counter(x for L in ra.values() for x in L)
print('L6 run_before covers pool: %d/%d ; each exactly once: %s' % (len(cntb), len(allb), set(cntb.values()) == {1}))
print('L6 run_after  covers: %d/%d ; max multiplicity %d' % (len(cnta), len(allb), max(cnta.values()) if cnta else 0))

order = sorted(P, key=lambda t: P[t]['primary'])
seen = set(); new = {}
for td in order:
    vs = [v for v in P[td]['vals'] if v]
    new[td] = set(v for v in vs if v not in seen)
    seen.update(vs)
print('L6 sum|new| = %d (pool %d) ; classes emitting 0: %d'
      % (sum(len(v) for v in new.values()), len(allb), sum(1 for v in new.values() if not v)))

R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, '|', e)

def incl(newset):
    bad = []
    for td in P:
        if not newset[td]:
            continue
        U = set(rb[td]) | set(ra[td])
        if not newset[td] <= U:
            bad.append((P[td]['name'][:30], [hex(x) for x in sorted(newset[td] - U)][:4]))
    return bad

bad = incl(new)
print('L1 violations: %d  samples=%s' % (len(bad), bad[:5]))
ck('L1 new(X) subset of run_before(X) union run_after(X)', not bad, 'violations=%d' % len(bad))

# L2/L3 suffix/prefix membership
l2bad = 0; l3bad = 0
for td in P:
    if not new[td]:
        continue
    B = rb[td]; A = ra[td]
    inB = [x for x in B if x in new[td]]
    inA = [x for x in A if x in new[td]]
    if inB and inB != B[len(B) - len(inB):]:
        l2bad += 1
    if inA and inA != A[:len(inA)]:
        l3bad += 1
ck('L2 new-meets-run_before is its suffix', l2bad == 0, 'bad=%d' % l2bad)
ck('L3 new-meets-run_after is its prefix', l3bad == 0, 'bad=%d' % l3bad)

# L4/L5: piece census
two = []; one = 0; zero = 0; other = 0
for td in P:
    if not new[td]:
        zero += 1; continue
    inB = [x for x in rb[td] if x in new[td]]
    inA = [x for x in ra[td] if x in new[td]]
    pieces = [p for p in (inB, inA) if p]
    ok = True
    for pz in pieces:
        for i in range(len(pz) - 1):
            if pz[i + 1] - pz[i] != 0x18:
                ok = False
    if not ok:
        other += 1
        continue
    if len(pieces) == 1:
        one += 1
    else:
        two.append(td)
print('L4 piece census: zero=%d one=%d two=%d non-contiguous-piece=%d' % (zero, one, len(two), other))
ck('L4 every piece is a contiguous 0x18 run', other == 0, 'bad=%d' % other)
print('L5 two-piece classes: %d' % len(two))
for td in two:
    d = P[td]
    inB = [x for x in rb[td] if x in new[td]]
    inA = [x for x in ra[td] if x in new[td]]
    print('   %-46s k=%d  before=%s after=%s' %
          (d['name'][:46], len(new[td]),
           [hex(x) for x in inB], [hex(x) for x in inA]))

# controls
allv = {td: set(v for v in P[td]['vals'] if v) for td in P}
ck('X1 no-dedup all(vals) is NOT inside the adjacent runs (control)', len(incl(allv)) > 100,
   'violations=%d' % len(incl(allv)))
seen2 = set(); new2 = {}
for td in reversed(order):
    vs = [v for v in P[td]['vals'] if v]
    new2[td] = set(v for v in vs if v not in seen2)
    seen2.update(vs)
ck('X2 reverse-order new() is NOT inside the adjacent runs (control)', len(incl(new2)) > 100,
   'violations=%d' % len(incl(new2)))
print('\nFAILS=%d / %d' % (sum(1 for t, c, e in R if not c), len(R)))
for t, c, e in R:
    if not c:
        print('  FAILED:', t, e)
