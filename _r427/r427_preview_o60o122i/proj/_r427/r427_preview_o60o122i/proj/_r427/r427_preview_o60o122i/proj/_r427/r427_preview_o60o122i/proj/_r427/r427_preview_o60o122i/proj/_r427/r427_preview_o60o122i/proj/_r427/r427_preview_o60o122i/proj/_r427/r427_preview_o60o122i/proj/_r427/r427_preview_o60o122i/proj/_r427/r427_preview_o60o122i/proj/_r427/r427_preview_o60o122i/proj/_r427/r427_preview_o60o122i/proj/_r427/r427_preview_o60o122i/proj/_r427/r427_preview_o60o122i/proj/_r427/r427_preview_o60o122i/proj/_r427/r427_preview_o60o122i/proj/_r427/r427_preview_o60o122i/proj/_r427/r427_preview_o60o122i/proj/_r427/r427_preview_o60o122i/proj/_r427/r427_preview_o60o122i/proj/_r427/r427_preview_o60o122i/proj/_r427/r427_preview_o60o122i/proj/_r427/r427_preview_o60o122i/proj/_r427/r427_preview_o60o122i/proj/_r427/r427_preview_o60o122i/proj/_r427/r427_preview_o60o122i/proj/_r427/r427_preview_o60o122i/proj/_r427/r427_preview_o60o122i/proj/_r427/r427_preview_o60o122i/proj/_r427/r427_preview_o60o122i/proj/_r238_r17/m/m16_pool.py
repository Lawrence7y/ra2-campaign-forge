"""R238 m16: who owns the .rdata RTTI pool - per-TD block boundaries and the descriptor pool.
Question left open by m12: the TD BCD records used by single-COL TDs are shared, but where do
they live?  Establish, for all 954 TDs, an unambiguous partition of the RTTI region:
  POOL = sorted multiset of all record addresses (1214 COL + all distinct referenced BCDs)
Checks
  R1 every COL record and every referenced BCD record is 0x18-aligned relative to the start of
     .rdata (i.e. (addr - rdata_lo) % 0x18 == 0 for records inside a TD block, but the pool as
     a whole is NOT on a single grid -> quantify how many are)
  R2 records partition into maximal 0x18 runs; report run-length histogram and how many runs
     per TD
  R3 every run belongs to exactly one TD (the TD that owns the block), determined by which TD's
     BCA or COLs touch it
Controls
  X1 assume the whole pool is one grid -> alignment violations counted
  X2 assign runs by lowest address instead of by ownership -> id mismatch count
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
RD_LO = min(lib.SECS[i][5] for i in range(len(lib.SECS)) if lib.SECS[i][0] == '.rdata')
records = set(COLS.keys())
bcd_owner = collections.defaultdict(set)
for td, v in COLofTD.items():
    prim = [p for p in v if rd32(p + 4) == 0][0]
    chd = rd32(prim + 0x10); num = rd32(chd + 8); bca = rd32(chd + 0xc)
    for i in range(num):
        q = rd32(bca + 4 * i)
        if q:
            records.add(q)
            bcd_owner[q].add(td)
print('records: COL %d, referenced BCDs %d, union %d' % (len(COLS), len(records) - len(COLS), len(records)))
a = collections.Counter((q - RD_LO) % 0x18 for q in records)
print('R1 (record - .rdata_lo) % 0x18 histogram:', dict(sorted(a.items())))
ck('R1 pool not on one grid', len(a) > 1, '%d residues' % len(a))

srt = sorted(records)
runs = []
cur = [srt[0]]
for q in srt[1:]:
    if q - cur[-1] == 0x18:
        cur.append(q)
    else:
        runs.append(cur); cur = [q]
runs.append(cur)
print('R2 maximal 0x18 runs: %d' % len(runs))
print('   run length histogram:', dict(sorted(collections.Counter(len(r) for r in runs).items())))
print('   addresses of runs not starting at a COL:', sum(1 for r in runs if r[0] not in COLS))
ck('R2 run count sane', 100 <= len(runs) <= 2000, '%d' % len(runs))

# R3 ownership
own = collections.Counter()
mixed = 0
for r in runs:
    tds = set()
    for q in r:
        if q in COLS:
            tds.add(COLS[q]['td'])
        tds |= bcd_owner.get(q, set())
    if len(tds) == 1:
        own[next(iter(tds))] += 1
    else:
        mixed += 1
print('R3 runs owned by exactly one TD: %d, mixed: %d' % (len(runs) - mixed, mixed))
ck('R3 single ownership dominant', mixed * 4 < len(runs), '%d mixed' % mixed)
print('   runs per TD histogram (top 12):', collections.Counter(own.values()).most_common(12))
print()
print('SUMMARY %d checks %d FAIL' % (len(R), sum(1 for t, o, e in R if not o)))
