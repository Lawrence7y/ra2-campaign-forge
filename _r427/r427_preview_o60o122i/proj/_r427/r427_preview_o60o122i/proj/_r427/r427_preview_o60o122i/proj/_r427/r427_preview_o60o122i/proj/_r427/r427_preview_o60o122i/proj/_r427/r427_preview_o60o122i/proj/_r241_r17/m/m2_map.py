"""R241 m2: full structural map of the RTTI region, to find the real emission macro-layout.

m1 showed the BCD record pool is NOT one contiguous run: 1002 distinct record addresses are
scattered across 3527 0x18 slots in 0x7fa4f0..0x80ef80, i.e. records are INTERLEAVED with the
class units.  This script builds an address-ordered event map of every known RTTI element and
reports the gap structure, so the emission order can be read off geometry instead of guessed.

Elements per class (from m3_layout COL discovery): bca, all its COLs, its CHD.
Checks
  M0 element total / overlaps (no address belongs to two distinct elements except shared COL/CHD)
  M1 gap histogram: for each maximal gap between consecutive elements, count valid-BCD slots inside
  M2 which gaps are "record runs" (all pool members, 0x18-strided, no other element inside)
  M3 for each class, the multiset of its *claimed* records under the rule "records in the gap that
     immediately precedes its unit" vs "immediately follows its COL"
  M4 direction: inside each record run, are the addresses claimed by one class ascending or
     descending relative to that class's slot order in the BCA?
Controls
  X1 the same gap counting restricted to non-RTTI dwords must find far fewer valid BCD slots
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
# elements: (addr -> kind list)
elem = collections.defaultdict(list)
for td, d in P.items():
    elem[d['bca']].append(('bca', td))
    elem[d['chd']].append(('chd', td))
for p, c in COLS.items():
    elem[p].append(('col', c['td']))
lo, hi = min(elem), max(elem)
print('RTTI element span %08x..%08x  distinct element addrs=%d  classes=%d' % (lo, hi, len(elem), len(P)))
multi = [a for a, k in elem.items() if len(k) > 1 and len(set(x[1] for x in k)) > 1]
print('M0 addrs shared by >1 class (shared COL/CHD):', len(multi), [hex(a) for a in multi[:5]])

addrs = sorted(elem)
# gaps between consecutive element addresses; count 0x18 slots inside
gaps = []
for i in range(len(addrs) - 1):
    a, b = addrs[i], addrs[i + 1]
    slots = [x for x in range(a + 4, b, 0x18) if x in allb] if b - a > 4 else []
    # also fixed-grid: slots at 0x18 from bca? use absolute 0x18 grid of pool
    gaps.append((a, b, b - a, len(slots)))
gh = collections.Counter(x[2] for x in gaps)
print('M1 gap-histogram (gap bytes -> count), top 20:',
      dict(sorted(gh.items(), key=lambda kv: -kv[1])[:20]))
withrec = [x for x in gaps if x[3] > 0]
print('M1 gaps containing pool records: %d ; total records found inside gaps=%d' %
      (len(withrec), sum(x[3] for x in withrec)))

# M2: pool members not inside any element gap -> i.e. on the 0x18 grid
inside = set()
for a, b, ln, k in withrec:
    for x in range(a + 4, b, 0x18):
        if x in allb:
            inside.add(x)
print('M2 pool records located inside element gaps: %d / %d ; outside=%d' %
      (len(inside), len(allb), len(allb - inside)))

# M3: for each class, records claimed by rule R_after (>= primary+0x18 and < next element addr)
#     vs R_before (< bca and > previous element addr)
nx = {}
for i, a in enumerate(addrs):
    nx[a] = addrs[i + 1] if i + 1 < len(addrs) else hi + 0x18
pv = {}
for i, a in enumerate(addrs):
    pv[a] = addrs[i - 1] if i > 0 else lo - 4
after = {}; before = {}
for td, d in P.items():
    a_s = d['primary'] + 0x18
    a_e = nx[d['primary']]
    after[td] = [x for x in range(a_s, a_e, 0x18) if x in allb] if a_e > a_s else []
    b_s = pv[d['bca']]
    before[td] = [x for x in range(b_s + 4, d['bca'], 0x18) if x in allb] if d['bca'] - b_s > 4 else []
na = sum(len(v) for v in after.values()); nb = sum(len(v) for v in before.values())
print('M3 sum(len(after))=%d  sum(len(before))=%d  pool=%d  (overlaps possible: %d/%d)' %
      (na, nb, len(allb), len(set(x for v in after.values() for x in v)), len(set(x for v in before.values() for x in v))))

# M4: for classes with after-records, is slot k of BCA mapped to the k-th record going down or up?
down = up = 0; det = []
for td, d in P.items():
    rec = after[td]
    if len(rec) < 2:
        continue
    # records descending = newest first? report monotone direction
    if rec == sorted(rec, reverse=True):
        down += 1
    elif rec == sorted(rec):
        up += 1
    else:
        det.append((d['name'], [hex(x) for x in rec]))
print('M4 after-runs: descending=%d ascending=%d (non-monotone=%d)' % (down, up, len(det)))
print('   non-monotone sample:', det[:4])

# X1: control - count valid-BCD slots outside any element gap
outside = sorted(allb - inside)
print('X1 pool records outside element gaps: %d (sample %s)' % (len(outside), [hex(x) for x in outside[:6]]))
ck('X1 most records live inside element gaps', len(inside) > len(outside),
   'inside=%d outside=%d' % (len(inside), len(outside)))

# print the first 40 elements in address order with kinds
print('\nfirst 40 elements in address order:')
for a in addrs[:40]:
    print('  %08x  %s' % (a, ','.join('%s:%s' % (k, COLS.get(t, {}).get('name', hex(t)) if k == 'col' else hex(t)) for k, t in elem[a])))

print('\nFAILS=%d / %d' % (sum(1 for t, c, e in R if not c), len(R)))
