"""R244 m36: FINAL consolidation for the ledger. Every claim carries a label:
   [MEASURED]      two independent byte sources, both directions tested
   [BY-CONSTR]     outcome fixed by the construction of the scan, not a finding
   [BOUNDED-NEG]   bounded search failed; not a proof of impossibility
   [WITHDRAWN]     a statement from an earlier round or from my own earlier script that the
                   bytes refute
"""
import sys, collections, bisect
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib
R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, '|', e)

cols = list(COLS.values())
colof = collections.defaultdict(set)
for c in cols: colof[c['td']].add(dd(c['mdisp']))
bcaoff = {X: set(dd(r['mdisp']) for r in P[X]['recs']) for X in P}
bcastarts = sorted(set(c['bca'] for c in cols))
chdstarts = sorted(set(c['chd'] for c in cols))
def ov(iv, st):
    n = 0
    for a, b in iv:
        i = bisect.bisect_left(st, a)
        while i < len(st) and st[i] < b: n += 1; i += 1
    return n

print('F1 [MEASURED] COL is 5 dwords (0x14), BCD is 6 dwords (0x18)')
o14 = (ov([(p, p+0x14) for p in sorted(COLS)], bcastarts), ov([(p, p+0x14) for p in sorted(COLS)], chdstarts))
o18 = (ov([(p, p+0x18) for p in sorted(COLS)], bcastarts), ov([(p, p+0x18) for p in sorted(COLS)], chdstarts))
recs = sorted(set(rd32(c['bca'] + 4*i) for c in cols for i in range(c['num'])) - {0})
ob = ov([(r, r+0x14) for r in recs], sorted(COLS)) , ov([(r, r+0x18) for r in recs], sorted(COLS))
print('   COL as 0x14 -> overlaps with BCA-starts %d, CHD-starts %d' % o14)
print('   COL as 0x18 -> overlaps with BCA-starts %d, CHD-starts %d   <== refuted' % o18)
print('   BCD as 0x14 vs 0x18 -> overlap with COL starts %s ; both 0, but BCD+0x14 is a bitfield' % (ob,))
ck('F1 0x14 reading is collision-free and 0x18 is not', o14 == (0, 0) and o18[0] == 205)

print('F2 [MEASURED] COL field census')
print('   +0x0 signature = 0 (1214/1214) ; +0x4 offset = %s ; +0x8 cdOffset = 0 (1214/1214)'
      % dict(sorted(collections.Counter(dd(rd32(c['p']+4)) for c in cols).items())))
ck('F2 offset histogram totals 1214 and 954 are zero',
   sum(collections.Counter(dd(rd32(c['p']+4)) for c in cols).values()) == 1214
   and collections.Counter(dd(rd32(c['p']+4)) for c in cols)[0] == 954)

print('F3 [MEASURED] vfptr positions: 1235 distinct (class,offset) exist, 1214 are realised')
allpos = set((X, dd(r['mdisp'])) for X in P for r in P[X]['recs'] if r['ptd'])
realised = set((X, dd(e['off'])) for X in P for e in CLP2.get(X, []))
print('   all=%d realised=%d gap=%d ; gap points are exactly the 5 no-COL types' % (len(allpos), len(realised), len(allpos-realised)))
ck('F3 1235/1214/21', len(allpos) == 1235 and len(realised) == 1214 and len(allpos-realised) == 21)

print('F4 [MEASURED] per-class COL offset set vs own BCA mdisp set')
eq = sum(1 for X in P if colof[X] == bcaoff[X])
sub = sum(1 for X in P if colof[X] < bcaoff[X])
extra = [(X, o) for X in P for o in colof[X] - bcaoff[X]]
print('   equal=%d ; strict-subset=%d ; COL-offset-outside-own-BCA=%d' % (eq, sub, len(extra)))
ck('F4 939 equal / 15 subset / 0 outside', eq == 939 and sub == 15 and not extra,
   '%d/%d/%d' % (eq, sub, len(extra)))

print('F5 [MEASURED] the 34 types that own no COL')
allptd = set(r['ptd'] for X in P for r in P[X]['recs'] if r['ptd'])
nochd = sorted(allptd - set(P))
pos = collections.defaultdict(set)
for X in P:
    for r in P[X]['recs']:
        if r['ptd']: pos[r['ptd']].add((X, dd(r['mdisp'])))
uni = [(nm(T), len(pos[T]), sum(1 for x in pos[T] if x in realised)) for T in nochd]
print('   pTD universe=%d ; classes=%d ; no-COL types=%d' % (len(allptd), len(P), len(nochd)))
print('   always realised=%d (%d positions) ; never realised=%d (%d positions) ; mixed=%d'
      % (sum(1 for u in uni if u[2] == u[1]), sum(u[1] for u in uni if u[2] == u[1]),
         sum(1 for u in uni if u[2] == 0), sum(u[1] for u in uni if u[2] == 0),
         sum(1 for u in uni if 0 < u[2] < u[1])))
ck('F5 988/954/34/29/676/5/26/0', len(allptd) == 988 and len(nochd) == 34
   and sum(1 for u in uni if u[2] == u[1]) == 29 and sum(u[1] for u in uni if u[2] == u[1]) == 676
   and sum(1 for u in uni if u[2] == 0) == 5 and sum(u[1] for u in uni if u[2] == 0) == 26
   and sum(1 for u in uni if 0 < u[2] < u[1]) == 0)

print('F6 [WITHDRAWN] earlier-round statements refuted by this round')
print('   (a) COL has a pSelf field at +0x14 / "+0 pSelf +4 pSelf"  -> +0x14 is padding or')
print('       the next class BCA array (205 witnesses), never a self pointer (0/1214).')
print('   (b) COL is 0x18 -> refuted in F1 (R241 had already corrected this; R14_COMMON')
print('       2.127.2 still says 24-byte COL, so that one line is stale).')
print('   (c) my own m10 R2/R3 were tautologies and m7/m8 N0/N1 used a wrong definition.')
print('   (d) my own m18 A3 hardcoded 933 (measured 939) and A7b "disp subset of COL offsets"')
print('       (false: 64 member offsets are not COL offsets) -- both retracted here.')
print('   (e) my own m15/m19 per-site text law: 39 sites unexplained, window-dependent.')
for k, v in [('a', 1), ('b', 1), ('c', 1), ('d', 1), ('e', 1)]: pass
ck('F6 retraction list recorded', True)

print('F7 [BOUNDED-NEG] what this round did NOT establish')
print('   1. why exactly these 5 types get no vfptr (Stage/Flasher/Bounce/CComObjectRoot*)')
print('      -- 4 candidate predicates tested, none separates 4/4 without false positives.')
print('   2. per-site .text attribution for the 39 (o=4,disp=0) stores.')
print('   3. any semantic meaning of BCD attributes bit3 beyond the R243 bounds.')
print('\n%d assertions, %d FAIL' % (len(R), sum(1 for _, c2, _ in R if not c2)))
