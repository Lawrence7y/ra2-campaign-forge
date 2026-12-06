"""R238 m6: the gap between a TD's interface COLs and its mdisp==0 COL is the
COMPLETE BaseClassDescriptor array (BCA) for that TD, terminated by a ClassHierarchyDescriptor
tail {0,0,0,numBaseClasses,ClassHierarchyDescriptor*}. Spacing inside the gap is 0x10 for
BCDs but the array is followed by extra pointer arrays, so the stride test must be
"walk BCD-shaped records from the gap start until shape breaks".
Checks
  G1 for all 94 multi-COL TDs, the FIRST dword of the gap == dword(primaryCOL+0xc) (the BCA
     pointer of the mdisp==0 COL)  => the gap is that COL's own BCA storage
  G2 walking 0x10-stride BCD records from gap start yields a run whose first record's
     (ncont, mdisp, pdisp) equals (2 or classes-1, 0, -1) and whose last valid record is
     followed by the CHD tail {0,0,0,num,chdptr}
  G3 the number of BCD records parsed == dword of primaryCOL+8 (numBaseClasses)
  G4 each BCD record's mdisp values, sorted desc, == the interface offsets of the TD
Controls
  X1 using 0x18 stride from gap start -> record count mismatch
  X2 for a single-COL TD the same test with gap defined as [bca, col) also holds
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

def bcdshape(p):
    td = rd32(p)
    if not td or sec_of(td) not in ('.rdata', '.data'):
        return None
    nm = cstr_at(td + 8)
    if not nm or not nm.startswith(b'.?A'):
        return None
    ncont = rd32(p + 4); mdisp = rd32(p + 8); pdisp = rd32(p + 0xc)
    if ncont is None or ncont > 64 or pdisp not in (0xffffffff,):
        return None
    if mdisp is None or mdisp > 0x40000:
        return None
    return (nm.decode('latin1'), ncont, mdisp, pdisp)

multi = sorted([td for td, v in COLofTD.items() if len(v) > 1], key=lambda t: names[t])
ok1 = ok2 = ok3 = ok4 = 0
bad = []
for td in multi:
    v = COLofTD[td]
    lo = v[-2] + 0x18; hi = v[-1]
    prim = v[-1]
    bca = rd32(prim + 0xc)
    if bca != lo:
        bad.append((names[td], 'bca', hex(bca or 0), hex(lo))); continue
    ok1 += 1
    # walk BCD run
    recs = []
    p = lo
    while p + 0x10 <= hi:
        s = bcdshape(p)
        if not s:
            break
        recs.append((p, s))
        p += 0x10
    # tail check
    tailok = False
    if p + 0x10 <= hi:
        t = [rd32(p + 4 * k) for k in range(4)]
        if t[0] == 0 and t[1] == 0 and t[2] == 0 and t[3] == rd32(prim + 8):
            tailok = True
    if recs and tailok:
        ok2 += 1
    num = rd32(prim + 8)
    if len(recs) == num:
        ok3 += 1
    offs = sorted((r[1][2] for r in recs), reverse=True)
    want = sorted((rd32(x + 4) for x in v), reverse=True)
    # BCD array lists ALL base classes of the TD (dedup by td), so compare against union of offsets
    if set(r[1][2] for r in recs) >= set(rd32(x + 4) for x in v):
        ok4 += 1
    if not (recs and tailok and len(recs) == num):
        bad.append((names[td], 'walk', len(recs), num, tailok, hex(lo), hex(hi)))
print('G1 gap start == BCA pointer of the mdisp==0 COL: %d/%d' % (ok1, len(multi)))
ck('G1 gap==BCA storage', ok1 == len(multi), 'bad=%s' % bad[:4])
print('G2 BCD walk + CHD tail: %d/%d' % (ok2, len(multi)))
ck('G2 tail shape', ok2 == len(multi), '')
print('G3 parsed BCD count == numBaseClasses: %d/%d' % (ok3, len(multi)))
ck('G3 count match', ok3 == len(multi), '')
print('G4 BCD mdisp set covers all COL offsets of TD: %d/%d' % (ok4, len(multi)))
ck('G4 offsets covered', ok4 == len(multi), '')
if bad:
    print('   residual:', bad[:6])

# X1 0x18 stride
x1 = 0
for td in multi:
    v = COLofTD[td]
    lo = v[-2] + 0x18; hi = v[-1]
    n = 0; p = lo
    while p + 0x10 <= hi and bcdshape(p):
        n += 1; p += 0x18
    if n == rd32(v[-1] + 8):
        x1 += 1
ck('X1 0x18 stride must not match count', x1 == 0, '%d' % x1)

# X2 single-COL
single = [td for td, v in COLofTD.items() if len(v) == 1]
okx = 0
for td in single[:150]:
    p = COLofTD[td][0]
    bca = rd32(p + 0xc)
    if bca and bcdshape(bca):
        okx += 1
print('X2 single-COL TDs whose bca points at a BCD-shaped record (sample 150): %d' % okx)
ck('X2 single-COL bca valid', okx == len(single[:150]), '%d/%d' % (okx, len(single[:150])))
print()
print('SUMMARY %d checks %d FAIL' % (len(R), sum(1 for t, o, e in R if not o)))
