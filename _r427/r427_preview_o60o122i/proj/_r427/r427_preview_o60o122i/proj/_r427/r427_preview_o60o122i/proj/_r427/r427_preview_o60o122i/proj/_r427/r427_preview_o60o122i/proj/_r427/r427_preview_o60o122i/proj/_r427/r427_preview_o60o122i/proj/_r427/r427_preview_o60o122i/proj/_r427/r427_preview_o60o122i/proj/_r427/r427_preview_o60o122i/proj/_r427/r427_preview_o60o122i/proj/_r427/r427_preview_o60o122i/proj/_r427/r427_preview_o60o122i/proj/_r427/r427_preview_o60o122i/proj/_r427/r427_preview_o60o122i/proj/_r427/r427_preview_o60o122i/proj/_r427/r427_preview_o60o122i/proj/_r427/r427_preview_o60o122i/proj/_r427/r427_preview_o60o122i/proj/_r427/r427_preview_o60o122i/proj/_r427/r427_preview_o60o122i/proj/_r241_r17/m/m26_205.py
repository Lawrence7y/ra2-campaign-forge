"""R241 m26: are the three 205s the same 205?

R240  : 205 classes whose walk stops at another class's CHD pBCA field slot.
R233  : 205 "chained" locators (mdisp != 0) among the 1214.
m21   : 205 unit pairs whose bca is 4 bytes below the previous unit's (primary COL + 0x18) end.
m25/F1: 205 locators whose dword at +0x14 is a BCD record (the rest 1009 are zero).

If the four sets coincide, the "chained locator" of R233 and the "0x18 record block" artefact of
R238/R239 have ONE common cause: a locator followed immediately by its first BCD record.
Checks
  S1 set identity: chained205 == dword14_record205 == regressed205 == walk205
  S2 for a chained locator, is the following record's pTD the same TD as the locator?
  S3 the 1009 non-chained locators: what precedes them (0 dword) -- uniform?
  S4 direction: the chained locator is the LAST COL of its class? (i.e. the class's own record
     run starts right there)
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

def rec_ok(v):
    t = rd32(v)
    if not t or sec_of(t) not in ('.rdata', '.data'):
        return False
    nm = cstr_at(t + 8)
    if not nm or not nm.startswith(b'.?A'):
        return False
    nc = rd32(v + 4); m = rd32(v + 8); pd = rd32(v + 0xc)
    return nc is not None and nc <= 64 and pd == 0xffffffff and m is not None and m <= 0x40000

R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, '|', e)

# set A: chained locators (mdisp != 0)
chained = set(p_ for p_, c in COLS.items() if rd32(p_ + 4) != 0)
# also the ones where dword[+0x14] is a record
d14 = set(p_ for p_ in COLS if rd32(p_ + 0x14) in allb)
# regressed units under the 0x18 convention
order = sorted(P, key=lambda t: P[t]['bca'])
regr = set()
prev = None
for td in order:
    if prev is not None and P[td]['bca'] < prev:
        regr.add(td)
    prev = max(P[td]['cols']) + 0x18
# R240 walk: q = bca-0x18 downward in S(TD); stop where q not in S and q is another CHD's +0xc
def walk(td):
    d = P[td]
    S = set(d['cols']) | set(v for v in d['vals'] if v)
    q = d['bca'] - 0x18
    while q in S:
        q -= 0x18
    return q
walk205 = set()
for td in P:
    q = walk(td)
    if q in COLS:
        continue
    t = rd32(q)
    if t and sec_of(t) in ('.rdata', '.data') and (cstr_at(t + 8) or b'').startswith(b'.?A'):
        walk205.add(td)
print('set sizes: chained=%d dword14_record=%d regressed=%d walk_nonCOL=%d'
      % (len(chained), len(d14), len(regr), len(walk205)))
print('chained locators belong to %d distinct TDs' % len(set(COLS[p_]['td'] for p_ in chained)))
ck('S1a chained locator set == dword14-record locator set', chained == d14,
   'chained=%d d14=%d sym_diff=%d' % (len(chained), len(d14), len(chained ^ d14)))
td14 = set(COLS[p_]['td'] for p_ in d14)
tdext = set(COLS[p_]['td'] for p_ in chained)
print('TD sets: d14=%d chained=%d ; equal=%s' % (len(td14), len(tdext), td14 == tdext))
ck('S1b the 205 TD (class) set == the 205 regressed classes', td14 == regr,
   'sym_diff=%d' % len(td14 ^ regr))
ck('S1c the 205 TD set == the walk205 set', td14 == walk205,
   'sym_diff=%d ; walk205=%d' % (len(td14 ^ walk205), len(walk205)))

# S2: following record's pTD equals locator's TD?
same = 0; diff = []
for p_ in d14:
    tdl = COLS[p_]['td']
    r = rd32(p_ + 0x14)
    tdr = rd32(r)
    if tdr == tdl:
        same += 1
    elif len(diff) < 6:
        diff.append((hex(p_), COLS[p_]['name'][:30], hex(tdl), hex(tdr),
                     (cstr_at(tdr + 8) or b'?').decode('latin1')[:30] if tdr else '?'))
print('S2 following record has the same TD as the locator: %d / %d ; diff=%s' % (same, len(d14), diff[:4]))
ck('S2 first record after a chained locator belongs to the same class', same == len(d14),
   '%d/%d' % (same, len(d14)))

# S3: non-chained locators: the dword at +0x14
z = collections.Counter()
for p_ in COLS:
    v = rd32(p_ + 0x14)
    if p_ in d14:
        continue
    z['zero' if v == 0 else ('other' if v not in allb else 'rec')] += 1
ck('S3 every non-chained locator is followed by a zero dword', z['other'] == 0 and z['rec'] == 0, '%s' % dict(z))

# S4: chained locator is the class's LAST COL?
last = 0; notlast = []
for p_ in d14:
    td = COLS[p_]['td']
    if max(P[td]['cols']) == p_:
        last += 1
    elif len(notlast) < 5:
        notlast.append((hex(p_), P[td]['name'][:30], hex(max(P[td]['cols']))))
ck('S4 a chained locator is always the class\'s last COL', last == len(d14), '%d/%d %s' % (last, len(d14), notlast))
print('\nFAILS=%d / %d' % (sum(1 for t, c, e in R if not c), len(R)))
for t, c, e in R:
    if not c:
        print('  FAILED:', t, e)
