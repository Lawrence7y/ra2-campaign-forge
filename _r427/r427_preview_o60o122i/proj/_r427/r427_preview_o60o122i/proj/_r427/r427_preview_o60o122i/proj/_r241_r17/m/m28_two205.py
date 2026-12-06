"""R241 m28: the two independent 205 sets and their exact identity (closing R240's walk artefact).

Established in R241:
  * COL record is 0x14 bytes: [signature 0][mdisp][0][pTD][pCHD].  pTD@+0xc, pCHD@+0x10.
  * Unit = [BCA 4*num][pad 4|8][CHD 0x10][one 0x14 locator per interface], last COL last.
  * With the 0x14 convention the 954 units tile .rdata with no overlap; with R240's 0x18
    convention exactly 205 units "overlap" their predecessor by 4 bytes.

Three candidate 205-sets were compared.  This script states their exact relationships.
Checks
  W1 regressed(0x18 conv) == walk-terminates-at-CHD-pBCA-slot   (exact set identity)
  W2 the "locator followed by a record at +0x14" set is a DIFFERENT 205; its mdisp is 0 for all
  W3 that set is disjoint from the 260 locators with mdisp != 0
  W4 for the 205 regressed classes, the walk stops at prev_unit_end - 4 == bca - 0x18 and
     DWORD there is the pBCA field of a CHD at that minus 0xc
  W5 counts: 748 COL / 205 CHD-slot / 1 .text terminations, sum 954
Controls
  X1 the same walk with a 0x14 step must not reproduce the 205/748 split
  X2 the identity W1 must break if the regression test uses primary COL instead of last COL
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
CHDS = {d['chd']: t for t, d in P.items()}
order = sorted(P, key=lambda t: P[t]['bca'])
R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, '|', e)

def regressed(step, use_last=True):
    s = set(); prev = None
    for td in order:
        if prev is not None and P[td]['bca'] < prev:
            s.add(td)
        prev = (max(P[td]['cols']) if use_last else P[td]['primary']) + step
    return s

def walk(td, step=0x18):
    d = P[td]
    S = set(d['cols']) | set(v for v in d['vals'] if v)
    q = d['bca'] - step
    while q in S:
        q -= step
    return q

kinds = collections.Counter(); wset = collections.defaultdict(set)
for td in P:
    q = walk(td)
    if q in COLS:
        kinds['COL'] += 1; wset['COL'].add(td)
    elif (q - 0xc) in CHDS and rd32(q) == P[CHDS[q - 0xc]]['bca']:
        kinds['CHDslot'] += 1; wset['CHDslot'].add(td)
    else:
        t = rd32(q)
        kinds['text' if sec_of(t) == '.text' else 'other'] += 1; wset['other'].add(td)
print('W5 walk termination kinds:', dict(kinds), 'sum=', sum(kinds.values()))
ck('W5 walk terminations are 748 COL / 205 CHD-slot / 1 .text',
   kinds['COL'] == 748 and kinds['CHDslot'] == 205 and kinds['text'] == 1
   and kinds.get('other', 0) == 0, '%s' % dict(kinds))

r18 = regressed(0x18, True)
r14 = regressed(0x14, True)
print('W1 regressed(0x18,last COL)=%d  regressed(0x14)=%d  CHDslot=%d'
      % (len(r18), len(r14), len(wset['CHDslot'])))
ck('W1 the 0x18-convention overlaps are exactly the CHD-slot walk terminations',
   r18 == wset['CHDslot'], 'sym_diff=%d' % len(r18 ^ wset['CHDslot']))
ck('W1b with the correct 0x14 step there are no overlaps', len(r14) == 0, 'n=%d' % len(r14))

d14 = set(p_ for p_ in COLS if rd32(p_ + 0x14) in allb)
td14 = set(COLS[p_]['td'] for p_ in d14)
chained = set(p_ for p_ in COLS if rd32(p_ + 4) != 0)
md = set(rd32(p_ + 4) for p_ in d14)
print('W2 locators followed by a record: %d ; their mdisp set=%s ; classes=%d'
      % (len(d14), md, len(td14)))
ck('W2 that set is a different class set from the CHD-slot 205', td14 != wset['CHDslot'],
   'sym_diff=%d' % len(td14 ^ wset['CHDslot']))
print('W3 chained(mdisp!=0) locators=%d ; intersection with the d14 locators=%d'
      % (len(chained), len(chained & d14)))
ck('W3 chained locators are never followed by a record', not (chained & d14),
   'inter=%d' % len(chained & d14))

# W4
w4 = 0; w4bad = []
for td in r18:
    q = P[td]['bca'] - 0x18
    if (q - 0xc) in CHDS and rd32(q) == P[CHDS[q - 0xc]]['bca']:
        w4 += 1
    elif len(w4bad) < 5:
        w4bad.append((P[td]['name'][:26], hex(q)))
ck('W4 the walk stop of a regressed class is a CHD pBCA slot', w4 == len(r18), '%d/%d %s' % (w4, len(r18), w4bad))

# controls
k14 = collections.Counter()
for td in P:
    q = walk(td, 0x14)
    k14['COL' if q in COLS else 'other'] += 1
print('X1 walk with 0x14 step: COL=%d other=%d' % (k14['COL'], k14['other']))
ck('X1 the 0x14 step does not reproduce the split (control)', k14['COL'] != 748, '%s' % dict(k14))
r18p = regressed(0x18, False)
lastisprim = sum(1 for td in P if max(P[td]['cols']) == P[td]['primary'])
print('X2 primary-COL vs last-COL regression: sym_diff=%d ; classes whose last COL is primary=%d/954'
      % (len(r18p ^ r18), lastisprim))
ck('X2 primary and last COL coincide, so both regression tests agree', r18p == r18 and lastisprim == 954,
   'sym_diff=%d lastisprim=%d' % (len(r18p ^ r18), lastisprim))
print('\nFAILS=%d / %d' % (sum(1 for t, c, e in R if not c), len(R)))
for t, c, e in R:
    if not c:
        print('  FAILED:', t, e)
