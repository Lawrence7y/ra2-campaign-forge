"""R241 m18: close the three loose ends from m16/m17 with corrected conventions.

Correction 1 (m16 T1 bug): under the m15 convention, B(X) ascending equals REVERSED(vals[:k]);
m16 compared it against vals[:k] directly.  Re-test properly.
Correction 2 (m17 F6): formatting bug.
New test 3 (m17 F5 follow-up): numContainedBases of a record should equal (num-1) of the base's
OWN CHD when that base has its own COL; for pure interfaces (no COL) the value is inherited from
the declaring class chain.  Quantify both populations.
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

B = {}
for td, d in P.items():
    L = []; x = d['bca'] - 0x18
    while slot_ok(x) and x in allb:
        L.append(x); x -= 0x18
    B[td] = L[::-1]            # ascending address

R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, '|', e)

# C1 corrected
c1 = 0; bad = []
for td, d in P.items():
    k = len(B[td])
    if k == 0:
        c1 += 1; continue
    exp = d['vals'][:k][::-1]
    if exp == B[td]:
        c1 += 1
    elif len(bad) < 6:
        bad.append((d['name'][:30], k, [hex(x) for x in B[td]], [hex(x) for x in exp]))
print('C1 block == reversed(first k slots): %d/%d bad=%s' % (c1, len(P), bad[:4]))
ck('C1 block is the FIRST k BCA slots in reverse address order', not bad, 'bad=%d' % len(bad))

# C2: ncont chain inside block — ascending address, ncont descends by 1
c2 = 0; bad2 = []
for td, L in B.items():
    if len(L) < 2:
        c2 += 1; continue
    nc = [rd32(x + 4) for x in L]
    if all(nc[i + 1] == nc[i] - 1 for i in range(len(nc) - 1)):
        c2 += 1
    elif len(bad2) < 6:
        bad2.append((P[td]['name'][:30], nc))
print('C2 block ncont descends by 1 per 0x18: %d/954 bad=%s' % (c2, bad2[:4]))
ck('C2 ncont descends by exactly 1 along the block', not bad2, 'bad=%d' % len(bad2))

# C3: ncont of slot0 == num-1 ?
c3 = sum(1 for td in P if P[td]['vals'] and P[td]['vals'][0] and rd32(P[td]['vals'][0] + 4) == P[td]['num'] - 1)
print('C3 classes with ncont(slot0) == num-1: %d / 954' % c3)

# C4: ncont of a record vs the base's own CHD num
have = collections.Counter(); ex = []
for td, d in P.items():
    for v in d['vals']:
        if not v:
            continue
        T = rd32(v); nc = rd32(v + 4)
        if T in P:
            have['base_has_COL'] += 1
            if nc == P[T]['num'] - 1:
                have['eq_num_minus_1'] += 1
            elif len(ex) < 8:
                ex.append((P[td]['name'][:22], P[T]['name'][:22], nc, P[T]['num']))
        else:
            have['base_no_COL'] += 1
print('C4 slot refs: %s' % dict(have))
print('   mismatches (referrer, base, ncont, base_num): %s' % ex)

# C5: for records of bases with their own COL, does ncont ever exceed base num-1?
over = sum(1 for td, d in P.items() for v in d['vals'] if v and rd32(v) in P
           and rd32(v + 4) > P[rd32(v)]['num'] - 1)
print('C5 refs whose ncont exceeds the base own (num-1): %d' % over)

# C6: F6 rerun (mdisp non-decreasing along BCA)
f6 = 0; f6bad = []
for td, d in P.items():
    ms = [rd32(v + 8) for v in d['vals'] if v]
    if all(ms[i] <= ms[i + 1] for i in range(len(ms) - 1)):
        f6 += 1
    elif len(f6bad) < 5:
        f6bad.append((P[td]['name'][:28], ms))
print('C6 classes with non-decreasing mdisp along BCA: %d/954' % f6)
print('   bad samples:', f6bad)

# C7: mdisp(slot i) equals the offset of the base interface in the OBJECT — compare with the
# COL list mdisp set of the base when the base has COLs
c7 = 0; c7n = 0
for td, d in P.items():
    for v in d['vals']:
        if not v:
            continue
        T = rd32(v); ms = rd32(v + 8)
        if T in col_md if False else False:
            pass
        if T in COLofTD:
            c7n += 1
            if ms in set(rd32(p_ + 4) for p_ in COLofTD[T]):
                c7 += 1
print('C7 slot refs whose mdisp equals one of the base\'s own COL mdisp: %d / %d' % (c7, c7n))
print('\nFAILS=%d / %d' % (sum(1 for t, c, e in R if not c), len(R)))
