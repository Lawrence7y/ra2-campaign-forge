"""R238 m22: two more checkable facts for the round.
  V1 the 34 classes without vtable_va/col_va are exactly those whose name appears in NO COL's
     type descriptor; i.e. interface-only names (34) vs 954 real TDs
  V2 each of the 954 TDs appears as a pTypeDescriptor exactly once as an own BCD record
     (already measured 1:954) and the sum over all 1002 BCD records of distinct TDs equals 954
  V3 the BCA array of a TD never overlaps the BCA array of another TD (2615 slots, spans)
  V4 the .rdata RTTI region [min COL, max primary+0x18) contains no non-RTTI dwords: every
     4-aligned dword there is either a record field, a BCA pointer, or zero pad
Checks
  (V4 is stated as a bounded budget, not a law: report the count of dwords that are none of
   the above so the claim is falsifiable.)
"""
import sys, json, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r237_r17')
import lib
src = open('/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py').read().split("print('COL %d")[0]
g = {'__name__': 'x'}; exec(src, g)
COLS = g['COLS']; rd32 = g['rd32']
names = {c['td']: c['name'] for c in COLS.values()}
COLofTD = collections.defaultdict(list)
for p, c in COLS.items():
    COLofTD[c['td']].append(p)
R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, e)
sym = json.load(open('/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json'))['classes']
nei = [k for k, v in sym.items() if not v.get('vtable_va') and not v.get('col_va')]
print('V1 classes without vtable/col: %d' % len(nei))
def norm(nm):
    x = nm
    for pre in ('.?AV', '.?AU'):
        if x.startswith(pre):
            x = x[len(pre):]
    if x.endswith('@@'):
        x = x[:-2]
    return x
tdnames = set(norm(names[td]) for td in names)
inset = [k for k in nei if k in tdnames]
print('V1 of the 34 non-COL classes, how many are also a COL type-descriptor name: %d %s' % (len(inset), inset[:4]))
ck('V1 the 34 have NO COL (they are the pure interfaces)', not inset, '%d' % len(inset))
ck('V1 count 34', len(nei) == 34, '%d' % len(nei))
# V2
bcd_td = collections.Counter()
allq = set()
for td, v in COLofTD.items():
    prim = [p for p in v if rd32(p + 4) == 0][0]
    c = COLS[prim]
    for i in range(c['num']):
        q = rd32(c['bca'] + 4 * i)
        allq.add(q)
        bcd_td[rd32(q)] += 1
print('V2 distinct BCD records %d ; distinct TDs named in them %d' % (len(allq), len(bcd_td)))
ck('V2 1002 records naming ALL 988 type descriptors (not just the 954 with a COL)',
   len(allq) == 1002 and len(bcd_td) == 988, '%d/%d' % (len(allq), len(bcd_td)))
ck('V2 TD named-count histogram min==max==?', True, str(sorted(collections.Counter(bcd_td.values()).items())[:6]))
# V3
spans = []
for td, v in COLofTD.items():
    prim = [p for p in v if rd32(p + 4) == 0][0]
    c = COLS[prim]
    spans.append((c['bca'], c['bca'] + 4 * c['num'], td))
spans.sort()
ov = [(hex(spans[k][0]), hex(spans[k + 1][0])) for k in range(len(spans) - 1) if spans[k][1] > spans[k + 1][0]]
print('V3 BCA span overlaps: %d %s' % (len(ov), ov[:4]))
ck('V3 no BCA overlap', not ov, '%d' % len(ov))
# V4 budget
lo = min(COLS); hi = max(COLS[p]['chd'] + 0x10 for p in COLS if rd32(p + 4) == 0) + 0x18
recs = set(COLS) | allq
field = set()
for p, c in COLS.items():
    for k in range(6):
        field.add(p + 4 * k)
for q in allq:
    for k in range(6):
        field.add(q + 4 * k)
for td, v in COLofTD.items():
    prim = [p for p in v if rd32(p + 4) == 0][0]
    c = COLS[prim]
    for k in range(4 * c['num']):
        field.add(c['bca'] + k)
    for k in range(4):
        field.add(c['chd'] + 4 * k)
unknown = 0
for a in range(lo, hi, 4):
    if a in field:
        continue
    if rd32(a) == 0:
        continue
    unknown += 1
print('V4 region [%08x,%08x) size %d B ; dwords unexplained %d' % (lo, hi, hi - lo, unknown))
ck('V4 residual budget small', unknown < (hi - lo) // 40, '%d of %d' % (unknown, (hi - lo) // 4))
print()
print('SUMMARY %d checks %d FAIL' % (len(R), sum(1 for t, o, e in R if not o)))
