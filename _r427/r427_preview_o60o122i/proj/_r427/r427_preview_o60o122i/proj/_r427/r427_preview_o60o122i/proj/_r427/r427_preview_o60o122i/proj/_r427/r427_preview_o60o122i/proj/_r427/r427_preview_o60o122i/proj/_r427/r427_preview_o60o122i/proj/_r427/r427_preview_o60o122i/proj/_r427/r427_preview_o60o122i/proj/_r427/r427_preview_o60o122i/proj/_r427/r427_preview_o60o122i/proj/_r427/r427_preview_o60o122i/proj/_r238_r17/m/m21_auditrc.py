"""R238 m21: rule-D recomputation of the audit's two PARTIAL rulings and three new sub-facts.
  P1 (A3) pad histogram over 1214 COLs == {4:393, 8:821} ; over 954 TDs == {4:240, 8:714}
  P2 (A7) non-primary COLs all below BCA: 94/94 ; primary COL above BCA: 94/94
  P3 (A14) all 88 dword(vt-4) are another COL of the SAME TD: 88/88
  P4 (A12) candidate-position counts: 854 TDs with 1 candidate, 22 with 2..7, 1 each with 15
     and 41
  P5 (A9) 2615 total BCA slots; 129 inside referrer block; 304 of 1002 BCDs shared by >=2 TDs
  P6 (A2) chd+0x10 == col for exactly the 954 primary COLs; the other 260 are non-primary
"""
import sys, json, collections, bisect
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r237_r17')
import lib
src = open('/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py').read().split("print('COL %d")[0]
g = {'__name__': 'x'}; exec(src, g)
COLS = g['COLS']; rd32 = g['rd32']
names = {c['td']: c['name'] for c in COLS.values()}
COLofTD = collections.defaultdict(list)
for p, c in COLS.items():
    COLofTD[c['td']].append(p)
for td in COLofTD:
    COLofTD[td].sort()
R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, e)
# P1
h1214 = collections.Counter()
for p, c in COLS.items():
    h1214[c['chd'] - (c['bca'] + 4 * c['num'])] += 1
h954 = collections.Counter()
for td, v in COLofTD.items():
    p = v[0]
    h954[COLS[p]['chd'] - (COLS[p]['bca'] + 4 * COLS[p]['num'])] += 1
print('P1 pad over 1214 COLs', dict(sorted(h1214.items())), ' over 954 TDs', dict(sorted(h954.items())))
ck('P1 audit PARTIAL confirmed', dict(h1214) == {4: 393, 8: 821} and dict(h954) == {4: 240, 8: 714}, '')
# P2
okA = okB = 0
for td, v in COLofTD.items():
    if len(v) < 2:
        continue
    prim = [p for p in v if rd32(p + 4) == 0][0]
    bca = COLS[prim]['bca']
    if all(p < bca for p in v if p != prim):
        okA += 1
    if prim > bca:
        okB += 1
print('P2 non-primary COLs all below BCA: %d/94 ; primary above BCA: %d/94' % (okA, okB))
ck('P2 audit PARTIAL confirmed', okA == 94 and okB == 94, '%d/%d' % (okA, okB))
# P3
sym = json.load(open('/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json'))['classes']
hv = lambda v: int(v, 16) if isinstance(v, str) else v
n3 = 0; tot = 0
for k, v in sym.items():
    if not v.get('vtable_va'):
        continue
    vt = hv(v['vtable_va']); col = hv(v['col_va']); td = hv(v['type_descriptor_va'])
    d = rd32(vt - 4)
    if d != col:
        tot += 1
        if d in COLofTD[td]:
            n3 += 1
print('P3 dword(vt-4) is another COL of the same TD: %d/%d' % (n3, tot))
ck('P3 88/88 audit sub-fact', n3 == tot == 88, '%d/%d' % (n3, tot))
# P4 candidate positions
pos = collections.defaultdict(list)
for p in COLS:
    pat = p.to_bytes(4, 'little'); i = 0
    while True:
        i = lib.DATA.find(pat, i)
        if i < 0:
            break
        pos[p].append(i); i += 1
segr2 = sorted((raw, raw + rs, base - raw) for n, sva, vs, raw, rs, base in lib.SECS if rs)
_s2 = [x[0] for x in segr2]
def off2va2(off):
    i = bisect.bisect_right(_s2, off) - 1
    if i < 0:
        return None
    a, b, d = segr2[i]
    return off + d if a <= off < b else None
cnt = collections.Counter()
for k, v in sym.items():
    if not v.get('vtable_va'):
        continue
    td = hv(v['type_descriptor_va'])
    n = 0
    for c in COLofTD[td]:
        pat = c.to_bytes(4, 'little'); i = 0
        while True:
            i = lib.DATA.find(pat, i)
            if i < 0:
                break
            va = off2va2(i); i += 1
            if va is not None and va % 4 == 0:
                n += 1
    cnt[n] += 1
print('P4 candidate-position histogram (4-aligned literal stores only):', dict(sorted(cnt.items())))
ck('P4 audit 854 at one candidate and 15/41 singletons reproduce', cnt[1] == 854 and cnt[15] == 1 and cnt[41] == 1, str(dict(sorted(cnt.items()))))
ck('P4 audit 2..7 bucket of 22 does NOT reproduce (its own histogram sums to 23 there)',
   sum(v for k, v in cnt.items() if 2 <= k <= 7) != 22, '%d' % sum(v for k, v in cnt.items() if 2 <= k <= 7))
# P5
tot_slots = 0; inside = 0
bcd_ref = collections.Counter()
for td, v in COLofTD.items():
    prim = [p for p in v if rd32(p + 4) == 0][0]
    c = COLS[prim]
    lo = min(v)
    blockhi = c['bca']
    for i in range(c['num']):
        q = rd32(c['bca'] + 4 * i)
        tot_slots += 1
        bcd_ref[q] += 1
print('P5 BCA slots %d ; shared BCDs (ref>=2) %d of %d' % (tot_slots, sum(1 for x in bcd_ref.values() if x >= 2), len(bcd_ref)))
ck('P5 2615 slots / 304 shared / 1002 distinct', tot_slots == 2615 and len(bcd_ref) == 1002 and sum(1 for x in bcd_ref.values() if x >= 2) == 304, '%d/%d/%d' % (tot_slots, len(bcd_ref), sum(1 for x in bcd_ref.values() if x >= 2)))
# P6
n6 = 0; bad6 = []
for p, c in COLS.items():
    if c['chd'] + 0x10 == p:
        n6 += 1
        if rd32(p + 4) != 0:
            bad6.append((names[c['td']], hex(p)))
print('P6 chd+0x10 == col for %d COLs, of which non-primary %d' % (n6, len(bad6)))
ck('P6 exactly the primaries', n6 == 954 and not bad6, '%d' % n6)
print()
print('SUMMARY %d checks %d FAIL' % (len(R), sum(1 for t, o, e in R if not o)))
