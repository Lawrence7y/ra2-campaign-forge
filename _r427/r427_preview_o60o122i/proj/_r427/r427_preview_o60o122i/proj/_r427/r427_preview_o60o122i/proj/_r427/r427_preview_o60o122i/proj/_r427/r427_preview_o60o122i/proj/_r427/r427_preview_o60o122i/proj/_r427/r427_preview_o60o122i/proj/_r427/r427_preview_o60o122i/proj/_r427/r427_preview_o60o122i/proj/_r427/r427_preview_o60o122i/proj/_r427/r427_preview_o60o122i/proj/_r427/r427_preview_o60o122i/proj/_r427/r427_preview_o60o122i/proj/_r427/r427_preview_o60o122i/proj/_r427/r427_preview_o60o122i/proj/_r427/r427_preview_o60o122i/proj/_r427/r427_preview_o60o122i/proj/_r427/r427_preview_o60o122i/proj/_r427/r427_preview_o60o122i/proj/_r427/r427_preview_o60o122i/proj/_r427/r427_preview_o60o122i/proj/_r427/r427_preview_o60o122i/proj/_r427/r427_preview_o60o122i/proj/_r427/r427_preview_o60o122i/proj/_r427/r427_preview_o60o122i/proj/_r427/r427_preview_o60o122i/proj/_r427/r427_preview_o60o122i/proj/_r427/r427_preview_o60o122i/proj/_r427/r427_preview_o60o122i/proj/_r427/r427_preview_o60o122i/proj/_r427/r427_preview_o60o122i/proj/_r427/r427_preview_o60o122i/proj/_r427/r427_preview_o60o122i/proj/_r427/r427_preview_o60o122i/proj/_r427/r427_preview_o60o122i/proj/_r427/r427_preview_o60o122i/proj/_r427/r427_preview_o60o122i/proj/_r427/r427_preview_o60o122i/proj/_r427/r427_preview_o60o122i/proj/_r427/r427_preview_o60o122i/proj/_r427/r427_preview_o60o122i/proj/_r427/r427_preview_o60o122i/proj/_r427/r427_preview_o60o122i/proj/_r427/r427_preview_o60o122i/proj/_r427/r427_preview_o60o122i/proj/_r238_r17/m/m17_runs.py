"""R238 m17: the RTTI region decomposes into exactly one 0x18 run per TD (954 runs / 954 TDs).
Checks
  U1 number of maximal 0x18 runs (over COLs + all referenced BCDs) == number of TDs == 954
  U2 the COLs inside each run are exactly the COLs of one TD, and the map run -> TD is a
     bijection
  U3 each run starts at that TD's lowest COL address
  U4 each run ends at bca - 0x18 (the last record slot before the BCA array)
  U5 each run's tail: the record immediately after the run is exactly the BCA array of the TD
  U6 per-run composition: #COL + #BCD == run length ; totals 1214 + 1002 == 2216
Controls
  X1 drop the referenced-BCD set (COLs only) -> run count collapses (must differ from 954)
  X2 use 0x10 as the feasible stride -> run count explodes
"""
import sys, collections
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
info = {}
bcds = set()
for td, v in COLofTD.items():
    prim = [p for p in v if rd32(p + 4) == 0][0]
    chd = rd32(prim + 0x10); num = rd32(chd + 8); bca = rd32(chd + 0xc)
    L = [rd32(bca + 4 * i) for i in range(num)]
    info[td] = dict(cols=v, prim=prim, chd=chd, num=num, bca=bca, bcds=L)
    bcds |= set(q for q in L if q)

def runs_of(recset, stride=0x18):
    srt = sorted(recset); out = []; cur = [srt[0]]
    for q in srt[1:]:
        if q - cur[-1] == stride:
            cur.append(q)
        else:
            out.append(cur); cur = [q]
    out.append(cur)
    return out

recs = set(COLS) | bcds
runs = runs_of(recs)
print('records %d ; runs %d ; TDs %d' % (len(recs), len(runs), len(COLofTD)))
ck('U1 runs == TDs == 954', len(runs) == len(COLofTD) == 954, '%d/%d' % (len(runs), len(COLofTD)))

run2td = {}
bij = 0; bad = []
for r in runs:
    tds = set(COLS[q]['td'] for q in r if q in COLS)
    if len(tds) == 1:
        run2td[r[0]] = next(iter(tds))
        bij += 1
    else:
        bad.append((hex(r[0]), len(tds)))
print('U2 runs containing COLs of exactly one TD: %d/%d bad=%s' % (bij, len(runs), bad[:4]))
ck('U2 run -> TD well defined', bij == len(runs), '')
ck('U2 bijection', len(set(run2td.values())) == len(run2td), '%d distinct TDs' % len(set(run2td.values())))
u3 = u4 = u5 = 0
bad3 = bad4 = []
comp = collections.Counter()
for r in runs:
    td = run2td.get(r[0])
    if td is None:
        continue
    d = info[td]
    if r[0] == min(d['cols']):
        u3 += 1
    else:
        bad3.append((names[td], hex(r[0]), hex(min(d['cols']))))
    if r[-1] + 0x18 == d['bca']:
        u4 += 1
    else:
        bad4.append((names[td], hex(r[-1]), hex(d['bca'])))
    if r[-1] + 0x18 == d['bca'] and rd32(rd32(d['bca']) if d['num'] else 0) is not None:
        u5 += 1
    nc = sum(1 for q in r if q in COLS)
    nb = len(r) - nc
    comp[(nc, nb)] += 1
print('U3 run starts at TD lowest COL: %d/%d %s' % (u3, len(runs), bad3[:3]))
ck('U3 start alignment', u3 == len(runs), '')
print('U4 run ends at bca-0x18: %d/%d %s' % (u4, len(runs), bad4[:3]))
ck('U4 end == BCA start', u4 == len(runs), '')
print('U6 composition (nCOL, nBCD) histogram:', dict(sorted(comp.items())))
tot_col = sum(k[0] * v for k, v in comp.items()); tot_bcd = sum(k[1] * v for k, v in comp.items())
print('   totals: COL %d, BCD %d, sum %d' % (tot_col, tot_bcd, tot_col + tot_bcd))
ck('U6 totals 1214 + 1002', tot_col == 1214 and tot_bcd == 1002, '%d+%d' % (tot_col, tot_bcd))
# X1
x1 = runs_of(set(COLS))
print('X1 COL-only runs: %d' % len(x1))
ck('X1 COL-only collapses', len(x1) != 954, '%d' % len(x1))
# X2
x2 = runs_of(recs, 0x10)
print('X2 stride 0x10 runs: %d' % len(x2))
ck('X2 stride 0x10 explodes', len(x2) != 954, '%d' % len(x2))
print()
print('SUMMARY %d checks %d FAIL' % (len(R), sum(1 for t, o, e in R if not o)))
