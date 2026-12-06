"""R238 m8: exact geometry of the RTTI tail triple {BCA, CHD, COL} across all 1214 COLs.
Facts to establish (numbers, not guesses):
  S1 (chd - bca - 4*num) histogram      -> where the CHD sits relative to the BCA
  S2 (col - chd) histogram              -> where the COL sits relative to the CHD
  S3 (bca - col) / 4 mod alignment      -> BCA position relative to the COL
  S4 for single-COL TDs vs multi-COL: is the geometry identical?
Controls
  X1 read chd from col+0x14 -> S2 collapses
  X2 treat bca as byte-array base (stride 0x10 not 4) -> S1 offset explodes
"""
import sys, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r237_r17')
import lib
src = open('/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py').read().split("print('COL %d")[0]
g = {'__name__': 'x'}; exec(src, g)
COLS = g['COLS']; rd32 = g['rd32']; cstr_at = g['cstr_at']; sec_of = g['sec_of']
names = {c['td']: c['name'] for c in COLS.values()}
COLofTD = collections.defaultdict(list)
for p, c in COLS.items():
    COLofTD[c['td']].append(p)
for td in COLofTD:
    COLofTD[td].sort()
R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, e)

s1 = collections.Counter(); s2 = collections.Counter(); s3 = collections.Counter()
bad_chd = 0; bad_num = 0
for p, c in COLS.items():
    chd = rd32(p + 0x10)
    if not chd or sec_of(chd) not in ('.rdata', '.data'):
        bad_chd += 1; continue
    num = rd32(chd + 8); bca = rd32(chd + 0xc)
    if not num or not bca or num > 64 or sec_of(bca) not in ('.rdata', '.data'):
        bad_num += 1; continue
    s1[chd - bca - 4 * num] += 1
    s2[p - chd] += 1
    s3[(bca + 4 * num) - p] += 1
print('bad_chd %d bad_num %d' % (bad_chd, bad_num))
print('S1 (chd - bca - 4*num) histogram:', dict(sorted(s1.items())))
print('S2 (col - chd) histogram:', dict(sorted(s2.items())))
print('S3 (bca+4num - col) histogram:', dict(sorted(s3.items())))
ck('S1 single value', len(s1) == 1, str(dict(s1)))
ck('S2 single value', len(s2) == 1, str(dict(s2)))
ck('S2 == 0x10', set(s2) == {0x10}, str(set(s2)))

# single vs multi split
for tag, sel in (('nCOL==1', [t for t, v in COLofTD.items() if len(v) == 1]),
                 ('nCOL>1', [t for t, v in COLofTD.items() if len(v) > 1])):
    h = collections.Counter()
    for td in sel:
        for p in COLofTD[td]:
            chd = rd32(p + 0x10); num = rd32(chd + 8); bca = rd32(chd + 0xc)
            h[p - chd] += 1
    print('%s (col-chd):' % tag, dict(sorted(h.items())))

# X1
x1 = sum(1 for p in COLS if rd32(p + 0x14) and rd32(rd32(p + 0x14) + 8) and rd32(rd32(p + 0x14) + 0x10) == p)
ck('X1 col+0x14 not the CHD link', x1 == 0, '%d' % x1)
# X2
x2 = collections.Counter()
for p in COLS:
    chd = rd32(p + 0x10); num = rd32(chd + 8); bca = rd32(chd + 0xc)
    x2[chd - bca - 0x18 * num] += 1
print('X2 (chd - bca - 0x18*num) histogram size:', len(x2))
ck('X2 0x10 stride is the right one', len(x2) > 1, '%d distinct' % len(x2))

# do the BCA arrays of distinct TDs ever overlap?
spans = []
for td, v in COLofTD.items():
    for p in v:
        chd = rd32(p + 0x10); num = rd32(chd + 8); bca = rd32(chd + 0xc)
        spans.append((bca, bca + 4 * num, td, p))
spans.sort()
ov = sum(1 for k in range(len(spans) - 1) if spans[k][1] > spans[k + 1][0])
print('BCA array spans: %d, overlaps: %d' % (len(spans), ov))
same_td_shared = collections.Counter()
for td in COLofTD:
    s = set()
    for p in COLofTD[td]:
        chd = rd32(p + 0x10); bca = rd32(chd + 0xc); num = rd32(chd + 8)
        s.add((bca, num))
    same_td_shared[len(s)] += 1
print('distinct (bca,num) per TD histogram:', dict(sorted(same_td_shared.items())))
print()
print('SUMMARY %d checks %d FAIL' % (len(R), sum(1 for t, o, e in R if not o)))
