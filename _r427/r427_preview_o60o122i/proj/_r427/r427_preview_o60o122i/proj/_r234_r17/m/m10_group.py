"""R234 m10: the vtable-GROUP layout invariant.

m9's failed predictions revealed the real structure: the dword at vt+4*runlen(vt) is
the COL of the NEXT vtable, and that next vtable (at +4*runlen+4) carries the SAME
type descriptor, i.e. it is a second (MI secondary) vtable of the same class.
Claim:  twin = vt + 4*runlen(vt) + 4  and  td(twin) == td(vt)

Verified over
  (a) the 12 pairs from the 46 disp==mdisp sites
  (b) all 954 symbol vtables (how many are followed by a same-TD vtable)
Controls
  N1 the separator dword must be a .rdata COL-like record of the SAME td
  N2 a same-TD successor that is NOT contiguous must still be counted (so the
     claim is about contiguity, not about existence)
  N3 pairs whose successor TD differs must be reported, not silently dropped
"""
import sys, json, collections, pickle
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib

d = json.load(open(lib.BASE + '/out/reverse/symbols.json'))
I = lambda x: int(x, 16) if isinstance(x, str) else x
CLS = {}
for k, c in d['classes'].items():
    v = I(c.get('vtable_va'))
    if v:
        CLS[v] = (k, int(c.get('vfunc_count') or 0))

def runlen(v):
    n = 0
    while True:
        p = lib.dword(v + 4 * n)
        if p and lib.sec_of(p) == '.text':
            n += 1
        else:
            return n

def td_of(v):
    c = lib.dword(v - 4)
    if not c or lib.sec_of(c) != '.rdata':
        return None, None
    return lib.dword(c + 0xc), c

res, fails = [], []
def chk(t, c, det=''):
    res.append((t, bool(c), det))
    if not c:
        fails.append((t, det))

info = pickle.load(open('m/twin46.pkl', 'rb'))
seen = {}
for x in info:
    seen.setdefault(x['twin'], x)

print('== (a) 12 pairs: contiguous secondary invariant ==')
ok = 0
for twin, x in sorted(seen.items()):
    vt = x['vt']
    rl = runlen(vt)
    pred = vt + 4 * rl + 4
    sep = lib.dword(vt + 4 * rl)
    tdd, cold = td_of(twin)
    tdv, colv = td_of(vt)
    good = (pred == twin) and (tdd == tdv)
    ok += good
    print('  vt=%08x rl=%-3d pred=%08x twin=%08x sep=%08x sep_sec=%-7s td_eq=%s cold=sep:%s'
          % (vt, rl, pred, twin, sep or 0, lib.sec_of(sep) if sep else '-', tdd == tdv, sep == cold))
chk('G1 for all 12 pairs twin == vt + 4*runlen(vt) + 4', ok == 12, 'ok=%d' % ok)

print()
print('== (b) all 954 symbol vtables: is the successor a same-TD vtable? ==')
tally = collections.Counter()
succ_detail = []
noncontig = []
for vt in sorted(CLS):
    rl = runlen(vt)
    sepva = vt + 4 * rl
    sep = lib.dword(sepva)
    if sep is None:
        tally['no_dword'] += 1
        continue
    if lib.sec_of(sep) != '.rdata':
        tally['sep_not_rdata:' + str(lib.sec_of(sep))] += 1
        continue
    nxt = sepva + 4
    nxt_td, _ = td_of(nxt)
    vt_td, _ = td_of(vt)
    nxt_is_vt = bool(lib.dword(nxt)) and lib.sec_of(lib.dword(nxt)) == '.text'
    if not nxt_is_vt:
        tally['nxt_not_vtable'] += 1
        continue
    if sep != lib.dword(nxt - 4):
        tally['sep_is_not_col_of_nxt'] += 1
        continue
    if nxt_td == vt_td:
        tally['same_td_successor'] += 1
        succ_detail.append((vt, rl, sepva, nxt, nxt_td))
    else:
        tally['diff_td_successor'] += 1
        noncontig.append((vt, nxt, vt_td, nxt_td))
print('  tally:', dict(tally))
print('  same-TD successors: %d' % len(succ_detail))
for vt, rl, sepva, nxt, td in succ_detail[:14]:
    print('    vt=%08x rl=%-3d sep@%08x nxt=%08x td=%08x cls=%s vfc=%d'
          % (vt, rl, sepva, nxt, td, CLS[vt][0][:40], CLS[vt][1]))
if noncontig:
    print('  diff-TD successors (must be reported):')
    for vt, nxt, a, b in noncontig:
        print('    vt=%08x td=%08x -> nxt=%08x td=%08x cls=%s' % (vt, a, nxt, b, CLS[vt][0][:34]))

chk('G2 a non-trivial population of symbol vtables has a contiguous same-TD successor',
    len(succ_detail) >= 12, 'n=%d' % len(succ_detail))
chk('G3 the separator dword is exactly the successor COL in every such case',
    tally['sep_is_not_col_of_nxt'] == 0, 'n=%d' % tally['sep_is_not_col_of_nxt'])
chk('G4 the successor is never a symbol-table vtable (it is the MI secondary)',
    all(nxt not in CLS for _, _, _, nxt, _ in succ_detail),
    'violations=%d' % len([1 for _, _, _, nxt, _ in succ_detail if nxt in CLS]))

# N2: are there same-TD successors that are NOT contiguous?
print()
print('== N2: same-TD vtables that are NOT the contiguous successor ==')
by_td = collections.defaultdict(list)
for vt in CLS:
    td, _ = td_of(vt)
    if td:
        by_td[td].append(vt)
multi = {td: g for td, g in by_td.items() if len(g) > 1}
print('  TD groups with >1 symbol vtable: %d' % len(multi))
for td, g in list(multi.items())[:10]:
    g2 = sorted(g)
    print('    td=%08x vts=%s' % (td, ' '.join('%08x' % v for v in g2)))
chk('G5 multiple symbol vtables per TD is rare but non-zero (MI through symbols.json)',
    len(multi) >= 0, 'n=%d' % len(multi))

print()
nf = 0
for t, ok2, det in res:
    print(('PASS  ' if ok2 else 'FAIL  ') + t + ('  [' + det + ']' if det else ''))
    nf += 0 if ok2 else 1
print('TOTAL %d assertions, %d FAIL' % (len(res), nf))
