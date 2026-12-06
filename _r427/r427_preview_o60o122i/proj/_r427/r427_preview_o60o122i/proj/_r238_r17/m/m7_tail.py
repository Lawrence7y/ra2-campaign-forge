"""R238 m7: image-wide law for the tail of every CompleteObjectLocator block.
Model (derived from the raw dump of .?AVAircraftClass@@):
    ... [BCD record 0x18] x numBaseClasses ...  (interleaved on the same 0x18 grid with the
    TD's *interface* COLs)
    [BaseClassArray: numBaseClasses x dword pointers to those BCDs]
    [ClassHierarchyDescriptor 0x10: signature, attributes, numBaseClasses, pBaseClassArray]
    [CompleteObjectLocator 0x18 of the *primary* (mdisp==0) vtable]
Checks
  T1 for every one of the 1214 COLs: chd = dword(col+0x10); num = dword(chd+8);
     bca = dword(chd+0xc); then  bca + 4*num == chd  and  chd + 0x10 == col
  T2 every BCA entry points to a BCD-shaped record (td name starts .?A, ncont<=64,
     pdisp == -1) inside .rdata/.data
  T3 for each TD the set of mdisp over its own BCD array == the set of COL offsets of that TD
  T4 BCD records of each TD live on the same 0x18 grid; the TD block = maximal run, going
     down from the CHD, of grid positions that are either that TD's COL or one of its BCDs
Controls
  X1 wrong CHD slot (col+0x14) must break T1 for all
  X2 num read from col+8 instead of chd+8 must break T1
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

def bcd(p):
    td = rd32(p)
    if not td or sec_of(td) not in ('.rdata', '.data'):
        return None
    nm = cstr_at(td + 8)
    if not nm or not nm.startswith(b'.?A'):
        return None
    ncont = rd32(p + 4); mdisp = rd32(p + 8); pdisp = rd32(p + 0xc)
    if ncont is None or ncont > 64 or pdisp != 0xffffffff:
        return None
    if mdisp is None or mdisp > 0x40000:
        return None
    return (td, ncont, mdisp)

# T1
ok = 0; bad = []
for p in COLS:
    chd = rd32(p + 0x10)
    if not chd:
        bad.append((names[COLS[p]['td']], hex(p), 'nochd')); continue
    num = rd32(chd + 8); bca = rd32(chd + 0xc)
    if num is None or bca is None or num > 64:
        bad.append((names[COLS[p]['td']], hex(p), 'num', num)); continue
    if bca + 4 * num == chd and chd + 0x10 == p:
        ok += 1
    else:
        bad.append((names[COLS[p]['td']], hex(p), hex(bca), num, hex(chd), hex(p)))
print('T1 [BCA num*4][CHD 0x10][COL] adjacency: %d/%d' % (ok, len(COLS)))
ck('T1 tail adjacency law', ok == len(COLS), 'bad=%s' % bad[:4])

# X1 wrong chd slot
x1 = sum(1 for p in COLS if rd32(p + 0x14) and rd32(rd32(p + 0x14) + 0x10) == p)
ck('X1 col+0x14 is not the CHD link', x1 == 0, '%d' % x1)
# X2 num from col+8
x2 = sum(1 for p in COLS if rd32(p + 8) and rd32(p + 0x10) and rd32(rd32(p + 0x10) + 0xc) + 4 * (rd32(p + 8) or 0) == rd32(p + 0x10))
ck('X2 col+8 is not numBaseClasses', x2 == 0, '%d' % x2)

# T2 / T3 per TD (using the primary COL's array)
ok2 = ok3 = 0; bad2 = []; bad3 = []
for td, v in COLofTD.items():
    prim = None
    for p in v:
        if rd32(p + 4) == 0:
            prim = p
    if prim is None:
        bad2.append((names[td], 'noprim')); continue
    chd = rd32(prim + 0x10); num = rd32(chd + 8); bca = rd32(chd + 0xc)
    recs = []
    for k in range(num):
        q = rd32(bca + 4 * k)
        s = bcd(q)
        if not s:
            recs.append(None)
        else:
            recs.append((q, s))
    if all(recs):
        ok2 += 1
    else:
        bad2.append((names[td], sum(1 for x in recs if x), num))
    offs = set(rd32(p + 4) for p in v)
    got = set(s[2] for _, s in recs if s)
    if offs <= got:
        ok3 += 1
    else:
        bad3.append((names[td], sorted(offs), sorted(got)[:40]))
print()
print('T2 all BCA entries are BCD-shaped: %d/%d' % (ok2, len(COLofTD)))
ck('T2 BCA entries valid', ok2 == len(COLofTD), 'bad=%s' % bad2[:4])
print('T3 BCD mdisp set covers every COL offset: %d/%d' % (ok3, len(COLofTD)))
ck('T3 coverage', ok3 == len(COLofTD), 'bad=%s' % bad3[:3])

# T4 block run
ok4 = 0; bad4 = []
for td, v in COLofTD.items():
    prim = [p for p in v if rd32(p + 4) == 0][0]
    chd = rd32(prim + 0x10); num = rd32(chd + 8); bca = rd32(chd + 0xc)
    want = set(v) | set(rd32(bca + 4 * k) for k in range(num))
    # walk down the 0x18 grid from bca-0x18
    p = bca - 0x18
    seen = set()
    while True:
        if p in COLS and COLS[p]['td'] == td:
            seen.add(p)
        elif bcd(p):
            seen.add(p)
        else:
            break
        p -= 0x18
    # walk up from bca-0x18..: also BCA array itself is not on the grid necessarily
    if seen == want:
        ok4 += 1
    else:
        bad4.append((names[td], len(seen), len(want), len(want - seen), len(seen - want)))
print('T4 block run down the 0x18 grid from BCA == own COLs + own BCDs: %d/%d' % (ok4, len(COLofTD)))
ck('T4 block identity', ok4 == len(COLofTD), 'bad=%s' % bad4[:4])
print()
print('SUMMARY %d checks %d FAIL' % (len(R), sum(1 for t, o, e in R if not o)))
