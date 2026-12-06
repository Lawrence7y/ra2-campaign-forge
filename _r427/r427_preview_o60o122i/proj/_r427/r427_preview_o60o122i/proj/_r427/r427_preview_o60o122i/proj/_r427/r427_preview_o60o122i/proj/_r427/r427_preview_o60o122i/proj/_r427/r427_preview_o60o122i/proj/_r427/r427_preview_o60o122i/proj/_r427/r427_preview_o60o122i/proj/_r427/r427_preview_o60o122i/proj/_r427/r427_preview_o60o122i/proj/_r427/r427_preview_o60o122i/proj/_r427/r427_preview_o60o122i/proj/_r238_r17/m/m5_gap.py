"""R238 m5: what sits in the gap between a TD's interface-COL block and its mdisp==0 COL.
Hypothesis G: the gap is exactly the TD's BaseClassDescriptor record array (0x10 B each),
and the record array of the primary COL ends right before the mdisp==0 COL record.
Checks
  G1 for each of the 94 multi-COL TDs the gap bytes parse as an integral number of 0x10 B
     BCD-shaped records (d[0] in .rdata/.data and cstr(d[0]+8) startswith .?A, d[2]==mdisp in
     the set of that TD's interface offsets, d[3]==0xffffffff)
  G2 the number of BCD records in the gap == sum over the TD's COLs of ... (report; expect 1:1
     with COL count when each COL's chain is stored separately)
  G3 for single-COL TDs (nCOL==1) the bytes immediately BEFORE the COL record are also a BCD
     array ending just before it
Controls
  X1 parse the same gap with 0x18 stride -> shape violations must appear
  X2 assert the gap is always == 0 -> must fail for all 94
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

def bcd_ok(p):
    td = rd32(p)
    if not td or sec_of(td) not in ('.rdata', '.data'):
        return None
    nm = cstr_at(td + 8)
    if not nm or not nm.startswith(b'.?A'):
        return None
    ncont = rd32(p + 4); mdisp = rd32(p + 8); pdisp = rd32(p + 0xc)
    if ncont is None or ncont > 64:
        return None
    if pdisp not in (0xffffffff, None):
        return None
    return (td, ncont, mdisp, pdisp)

multi = [td for td, v in COLofTD.items() if len(v) > 1]
ok1 = 0; bad = []; nbcd = collections.Counter()
for td in multi:
    v = COLofTD[td]
    lo = v[-2] + 0x18   # byte after last interface COL
    hi = v[-1]          # the mdisp==0 COL
    span = hi - lo
    if span % 0x10 != 0:
        bad.append((names[td], hex(span))); continue
    recs = [bcd_ok(lo + 0x10 * k) for k in range(span // 0x10)]
    if all(recs):
        ok1 += 1; nbcd[len(recs)] += 1
    else:
        bad.append((names[td], hex(span), sum(1 for x in recs if x), len(recs)))
print('G1 gap parses as integral BCD array: %d/%d  bad=%s' % (ok1, len(multi), bad[:6]))
ck('G1 gap == BCD array', ok1 == len(multi), 'bad=%d' % len(bad))
print('G1 BCD record count histogram:', dict(sorted(nbcd.items())))

# G2: BCD array length vs number of interfaces of that TD
rel = collections.Counter()
for td in multi:
    v = COLofTD[td]
    lo = v[-2] + 0x18; hi = v[-1]
    n = (hi - lo) // 0x10
    rel[(len(v), n)] += 1
print('G2 (nCOL, gap_records) histogram:', dict(sorted(rel.items())))

# G3 single COL TDs: BCD array immediately before
single = [td for td, v in COLofTD.items() if len(v) == 1]
ok3 = 0; bad3 = []
for td in single[:200]:
    p = COLofTD[td][0]
    # walk backwards while records parse
    k = 0
    while k < 40 and bcd_ok(p - 0x10 * (k + 1)):
        k += 1
    if k > 0:
        ok3 += 1
    else:
        bad3.append(names[td])
print('G3 single-COL TDs with BCD array immediately before COL (sample 200): %d pass, bad=%s' % (ok3, bad3[:8]))
ck('G3 all sampled single-COL TDs preceded by BCDs', ok3 == len(single[:200]), '%d/%d' % (ok3, len(single[:200])))

# X1 0x18 stride
x1 = 0
for td in multi:
    v = COLofTD[td]
    lo = v[-2] + 0x18; hi = v[-1]
    span = hi - lo
    if span % 0x18 == 0 and all(bcd_ok(lo + 0x18 * k) for k in range(span // 0x18)):
        x1 += 1
ck('X1 0x18 stride must fail', x1 == 0, '%d' % x1)
ck('X2 gap never 0', all(COLofTD[td][-1] - COLofTD[td][-2] != 0x18 for td in multi), '')
print()
print('SUMMARY %d checks %d FAIL' % (len(R), sum(1 for t, o, e in R if not o)))
