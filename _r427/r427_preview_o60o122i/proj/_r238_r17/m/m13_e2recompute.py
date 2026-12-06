"""R238 m13: independent recomputation of R238-E2's nine claims (rule D).
Each claim is recomputed from scratch with an implementation kept deliberately different
(TD set built from .?A strings, COL predicate on the string VA rather than on the
COL+0xc->.?A test used by E2 was checked too).
"""
import sys, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r237_r17')
import lib
R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, e)
DATA = lib.DATA
segs = []
for n, sva, vs, raw, rs, base in lib.SECS:
    if rs and n in ('.rdata', '.data'):
        segs.append((base, base + rs))
def in_rd(va):
    return any(a <= va < b for a, b in segs)
# TD set: .?A strings
tds = {}
pos = 0
while True:
    i = DATA.find(b'.?A', pos)
    if i < 0:
        break
    pos = i + 1
    va = None
    for n, sva, vs, raw, rs, base in lib.SECS:
        if raw <= i < raw + rs:
            va = base + (i - raw); break
    if va is None or not in_rd(va):
        continue
    tds[va - 8] = va
print('TD candidates from .?A strings:', len(tds))
COLS = {}
for va in range(min(segs[0][0], segs[1][0]), max(segs[0][1], segs[1][1]), 4):
    if not in_rd(va):
        continue
    if lib.dword(va) != 0:
        continue
    td = lib.dword(va + 0xc)
    if td not in tds:
        continue
    chd = lib.dword(va + 0x10)
    if not chd or not in_rd(chd):
        continue
    num = lib.dword(chd + 8)
    if not num or not (1 <= num <= 64):
        continue
    if lib.dword(chd + 0xc) is None:
        continue
    COLS[va] = dict(td=td, mdisp=lib.dword(va + 4), chd=chd, num=num, bca=lib.dword(chd + 0xc))
print('COL found:', len(COLS))
COLofTD = collections.defaultdict(list)
for p, c in COLS.items():
    COLofTD[c['td']].append(p)
print('TD with COL:', len(COLofTD))
ck('E2-T1 COL 1214 / TD 954', len(COLS) == 1214 and len(COLofTD) == 954, '%d/%d' % (len(COLS), len(COLofTD)))

adj = sum(1 for p, c in COLS.items() if c['chd'] + 0x10 == p)
sig = sum(1 for p, c in COLS.items() if lib.dword(c['chd']) == 0)
back = sum(1 for p, c in COLS.items() if lib.dword(c['chd'] + 0x10) == p)
print('E2-T2 chd+0x10==col %d/1214 ; dword(chd)==0 %d ; dword(chd+0x10)==col %d' % (adj, sig, back))
ck('E2-T2 954 adjacency', adj == 954, '%d' % adj)
ck('E2-T2 chd sig 0 -> 1214', sig == 1214, '%d' % sig)
ck('E2-T2 back-pointer 0', back == 0, '%d' % back)

d = collections.Counter()
for p, c in COLS.items():
    d[c['chd'] - (c['bca'] + 4 * c['num'])] += 1
print('E2-T3 pad histogram (all 1214 COLs):', dict(sorted(d.items())))
ck('E2-T3 {4:393,8:821}', dict(d) == {4: 393, 8: 821}, str(dict(sorted(d.items()))))

def bcd_ok(q):
    td = lib.dword(q)
    if td not in tds:
        return False
    nc = lib.dword(q + 4)
    if nc is None or not (0 <= nc <= 64):
        return False
    if lib.dword(q + 0xc) != 0xffffffff:
        return False
    return True
tot = 0; okb = 0
for p, c in COLS.items():
    for i in range(c['num']):
        q = lib.dword(c['bca'] + 4 * i)
        tot += 1
        if q and bcd_ok(q):
            okb += 1
print('E2-T4 BCA entries %d, BCD-shaped %d' % (tot, okb))
ck('E2-T4 5302/5302', tot == 5302 and okb == 5302, '%d/%d' % (tot, okb))

cov = 0
for td, v in COLofTD.items():
    prim = [p for p in v if COLS[p]['mdisp'] == 0]
    if len(prim) != 1:
        continue
    c = COLS[prim[0]]
    got = set(lib.dword(c['bca'] + 4 * i) and lib.dword(lib.dword(c['bca'] + 4 * i) + 8) for i in range(c['num']))
    if set(COLS[p]['mdisp'] for p in v) <= got:
        cov += 1
print('E2-T5 coverage 954 expected:', cov)
ck('E2-T5 954/954', cov == 954, '%d' % cov)

selfh = collections.Counter()
for td, v in COLofTD.items():
    prim = [p for p in v if COLS[p]['mdisp'] == 0][0]
    c = COLS[prim]
    n = sum(1 for i in range(c['num']) if lib.dword(lib.dword(c['bca'] + 4 * i)) == td)
    selfh[n] += 1
print('E2-T6 self-reference histogram:', dict(sorted(selfh.items())))
ck('E2-T6 {1:954}', dict(selfh) == {1: 954}, str(dict(sorted(selfh.items()))))

nh = collections.Counter(len(v) for v in COLofTD.values())
print('E2-T7 nCOL histogram:', dict(sorted(nh.items())))
ck('E2-T7 histogram', dict(nh) == {1: 860, 2: 10, 3: 6, 4: 76, 5: 1, 7: 1}, str(dict(sorted(nh.items()))))
print()
print('SUMMARY %d checks %d FAIL' % (len(R), sum(1 for t, o, e in R if not o)))
