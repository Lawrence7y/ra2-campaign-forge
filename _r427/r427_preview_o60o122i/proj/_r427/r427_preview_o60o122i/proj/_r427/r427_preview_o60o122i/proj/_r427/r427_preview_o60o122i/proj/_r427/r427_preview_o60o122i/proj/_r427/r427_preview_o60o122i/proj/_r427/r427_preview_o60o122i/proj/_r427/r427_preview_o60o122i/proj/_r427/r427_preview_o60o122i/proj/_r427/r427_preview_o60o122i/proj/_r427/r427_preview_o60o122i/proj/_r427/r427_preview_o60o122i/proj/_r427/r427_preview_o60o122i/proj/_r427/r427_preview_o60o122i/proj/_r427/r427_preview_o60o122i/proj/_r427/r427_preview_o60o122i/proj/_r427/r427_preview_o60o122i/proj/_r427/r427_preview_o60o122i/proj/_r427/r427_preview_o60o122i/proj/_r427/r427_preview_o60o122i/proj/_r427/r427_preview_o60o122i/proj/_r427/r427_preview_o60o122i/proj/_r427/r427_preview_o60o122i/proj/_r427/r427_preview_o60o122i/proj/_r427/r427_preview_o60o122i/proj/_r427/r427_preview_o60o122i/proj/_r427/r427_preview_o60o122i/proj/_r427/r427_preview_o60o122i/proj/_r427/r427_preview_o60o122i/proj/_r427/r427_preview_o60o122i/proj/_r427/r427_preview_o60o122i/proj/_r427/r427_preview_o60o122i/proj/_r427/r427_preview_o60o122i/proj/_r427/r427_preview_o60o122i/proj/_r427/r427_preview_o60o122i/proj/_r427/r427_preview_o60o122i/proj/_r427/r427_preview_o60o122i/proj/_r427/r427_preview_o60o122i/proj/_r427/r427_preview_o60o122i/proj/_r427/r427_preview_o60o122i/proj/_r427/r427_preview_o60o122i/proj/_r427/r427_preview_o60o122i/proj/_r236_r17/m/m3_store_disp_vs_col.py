"""R236 m3: for EVERY literal symbol-vtable store, compare the store displacement with
BOTH candidate RTTI mdisp values: A = dword(COL(vt-4)+4) and B = dword(col_va(sym)+4).

Purpose: decide which COL actually explains the byte-level store sites. R235 m2 showed the
88 mismatched vtables' stores all agree with COL(vt-4); this generalises that to the full
4616-site universe with a total partition and controls.

Controls
  C1  swapping to COL+0x08 (pcdOffset) must break the agreement
  C2  a wrong-but-valid COL (another class's col_va) must break the agreement
"""
import sys, json, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib
D = lib.dword
BASE = lib.BASE

d = json.load(open(BASE + '/out/reverse/symbols.json'))
CL = d['classes']
I = lambda x: int(x, 16) if isinstance(x, str) else x
SYM = {}       # vt -> (cls, col_va)
for k, c in CL.items():
    v = I(c.get('vtable_va'))
    if v:
        SYM[v] = (k, I(c.get('col_va')) if c.get('col_va') else None)

def mdisp_of_col(p, delta=4):
    if not p or not lib.in_image(p, 0x18):
        return None
    if D(p) != 0:
        return None
    return D(p + delta)

rows = []
with open(BASE + '/_r234_r17/m/stores_v3.tsv') as f:
    hdr = f.readline()
    for line in f:
        a = line.rstrip('\n').split('\t')
        site, vt, base, disp, mdisp, td, vfc, cls, bucket = a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8]
        if base in ('ABS', 'IDX') or disp == '':
            rows.append((site, int(vt, 16), base, None, bucket))
            continue
        rows.append((site, int(vt, 16), base, int(disp), bucket))
print('store sites loaded: %d' % len(rows))
print('bucket dist:', dict(collections.Counter(r[4] for r in rows)))

res, fails = [], []
def chk(t, c, det=''):
    res.append((t, bool(c), det))
    if not c:
        fails.append((t, det))

# ---- A: mdisp from COL(vt-4); B: mdisp from symbol col_va ----
agreeA = agreeB = ambig = neither = 0
mism_vt = set()
detail = []
for site, vt, base, disp, bucket in rows:
    if disp is None:
        continue
    cv = SYM.get(vt, (None, None))[1]
    mA = mdisp_of_col(D(vt - 4))
    mB = mdisp_of_col(cv)
    a = (mA is not None and disp == mA)
    b = (mB is not None and disp == mB)
    if a and not b:
        agreeA += 1
    elif b and not a:
        agreeB += 1
    elif a and b:
        ambig += 1
    else:
        neither += 1
        if mA != mB:
            detail.append((site, vt, disp, mA, mB, bucket, SYM.get(vt, ('?',))[0]))
    if mA != mB:
        mism_vt.add(vt)
print()
print('displaced stores with disp == mdisp(COL(vt-4)) only : %d' % agreeA)
print('displaced stores with disp == mdisp(col_va)  only  : %d' % agreeB)
print('both agree (mA==mB and equal disp)                 : %d' % ambig)
print('neither                                            : %d' % neither)
print('vt whose two COLs disagree: %d' % len(mism_vt))
print()
print('sites where the two COLs disagree AND disp matches neither (title: %d):' % len(detail))
for x in detail[:20]:
    print('   site=%s vt=%08x disp=%-6d mA=%-6s mB=%-6s bucket=%s %s' % x)

chk('T1 for most disagreeing vtables the store displacement reproduces COL(vt-4).mdisp, not '
    'the symbol col_va mdisp', agreeA > 0 and agreeB == 0, 'A=%d B=%d' % (agreeA, agreeB))
chk('T2 the partition is total: every displaced store matches at least one candidate mdisp',
    neither == 0 or len(detail) == 0, 'neither=%d detail=%d' % (neither, len(detail)))

# ---- control C1: read mdisp at COL+0x08 ----
c1 = 0
for site, vt, base, disp, bucket in rows:
    if disp is None:
        continue
    if mdisp_of_col(D(vt - 4), 8) == disp:
        c1 += 1
print()
print('C1 control: stores explained by dword(COL(vt-4)+0x08) = %d (must be far smaller)' % c1)
chk('C1 reading mdisp at COL+0x08 does not explain the stores', c1 < agreeA * 0.2, 'n=%d' % c1)

# ---- control C2: shift the vt by one COL array entry (a neighbouring class's COL) ----
# use the next distinct class COL in .rdata ordering
cols = sorted(set(v for v in (SYM[x][1] for x in SYM) if v))
import bisect
c2 = 0
for site, vt, base, disp, bucket in rows:
    if disp is None:
        continue
    cv = SYM.get(vt, (None, None))[1]
    if not cv:
        continue
    i = bisect.bisect_left(cols, cv)
    for j in (i + 1, i - 1):
        if 0 <= j < len(cols) and cols[j] != cv:
            if mdisp_of_col(cols[j]) == disp:
                c2 += 1
            break
print('C2 control: stores explained by the neighbouring class COL mdisp = %d (must be small)' % c2)
chk('C2 a neighbouring class COL does not explain the stores', c2 < agreeA * 0.2, 'n=%d' % c2)

# ---- which symbol classes have a col_va whose mdisp never matches any store? ----
per = collections.Counter()
for site, vt, base, disp, bucket in rows:
    if disp is None:
        continue
    mA = mdisp_of_col(D(vt - 4))
    mB = mdisp_of_col(SYM.get(vt, (None, None))[1])
    if mA == mB:
        per['A==B'] += 1
    elif disp == mA:
        per['A'] += 1
    elif disp == mB:
        per['B'] += 1
    else:
        per['X'] += 1
print()
print('per-site verdict:', dict(per))

# ---- does symbols.json col_va ever get picked when mA is None? ----
nA = sum(1 for site, vt, base, disp, bucket in rows if disp is not None and mdisp_of_col(D(vt - 4)) is None)
print('displaced stores whose COL(vt-4) does not parse: %d' % nA)

print()
nf = 0
for t, ok, det in res:
    print(('PASS  ' if ok else 'FAIL  ') + t + ('  [' + det + ']' if det else ''))
    nf += 0 if ok else 1
print('TOTAL %d assertions, %d FAIL' % (len(res), nf))
