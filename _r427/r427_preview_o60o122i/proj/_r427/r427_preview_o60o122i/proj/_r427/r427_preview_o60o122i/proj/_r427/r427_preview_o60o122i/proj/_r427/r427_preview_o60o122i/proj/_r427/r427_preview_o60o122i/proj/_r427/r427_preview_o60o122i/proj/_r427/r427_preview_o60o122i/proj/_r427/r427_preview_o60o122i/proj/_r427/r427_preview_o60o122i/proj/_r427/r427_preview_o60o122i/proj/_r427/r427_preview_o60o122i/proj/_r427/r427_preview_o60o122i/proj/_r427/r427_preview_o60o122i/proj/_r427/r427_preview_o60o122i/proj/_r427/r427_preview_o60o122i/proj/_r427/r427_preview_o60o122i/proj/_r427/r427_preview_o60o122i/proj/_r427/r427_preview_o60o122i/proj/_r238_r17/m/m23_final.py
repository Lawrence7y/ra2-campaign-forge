"""R238 m23: consolidated round record with strict V4 + all load-bearing numbers reprinted
from the same live computation, so the four-file text can be filled without transcription.
"""
import sys, json, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r237_r17')
import lib
src = open('/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py').read().split("print('COL %d")[0]
g = {'__name__': 'x'}; exec(src, g)
COLS = g['COLS']; CL = g['CL']; rd32 = g['rd32']; runlen = g['runlen']
names = {c['td']: c['name'] for c in COLS.values()}
COLofTD = collections.defaultdict(list)
for p, c in COLS.items():
    COLofTD[c['td']].append(p)
for td in COLofTD:
    COLofTD[td].sort()
R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, e)
allq = set(); prim_of = {}
for td, v in COLofTD.items():
    prim = [p for p in v if rd32(p + 4) == 0][0]
    prim_of[td] = prim
    c = COLS[prim]
    for i in range(c['num']):
        allq.add(rd32(c['bca'] + 4 * i))
lo = min(COLS); hi = max(COLS[p]['chd'] + 0x10 for p in prim_of.values()) + 0x18
field = set()
for p in COLS:
    for k in range(6):
        field.add(p + 4 * k)
for q in allq:
    for k in range(6):
        field.add(q + 4 * k)
for td, prim in prim_of.items():
    c = COLS[prim]
    for k in range(4 * c['num']):
        field.add(c['bca'] + k)
    for k in range(4):
        field.add(c['chd'] + 4 * k)
unknown = [a for a in range(lo, hi, 4) if a not in field and rd32(a) != 0]
print('V4 strict: RTTI region [%08x,%08x) %d B = %d dwords ; dwords NOT covered and non-zero: %d %s'
      % (lo, hi, hi - lo, (hi - lo) // 4, len(unknown), [hex(x) for x in unknown[:6]]))
ck('V4 STRICT the RTTI region is fully accounted for (no unexplained dword)', not unknown, '%d' % len(unknown))
print()
print('=== load-bearing numbers ===')
print('COL %d ; TD %d ; referenced BCD records %d ; distinct TDs named %d'
      % (len(COLS), len(COLofTD), len(allq), len(set(rd32(q) for q in allq))))
print('nCOL histogram', dict(sorted(collections.Counter(len(v) for v in COLofTD.values()).items())))
# run blocks
def isbcd(q):
    t = rd32(q)
    if not t:
        return False
    nm = lib.cstr(t + 8, 200)
    return bool(nm and nm.startswith(b'.?A')) and (rd32(q + 0xc) == 0xffffffff)
shapes = collections.Counter()
empty = 0
ownbcd = set()
for td, v in COLofTD.items():
    c = COLS[prim_of[td]]; refpub = set(rd32(c['bca'] + 4 * i) for i in range(c['num']))
    block = []; q = c['bca'] - 0x18
    while True:
        if q in COLofTD[td]:
            block.append('C')
        elif isbcd(q) and q in refpub:
            block.append('B'); ownbcd.add(q)
        else:
            break
        q -= 0x18
        if len(block) > 400:
            break
    block.reverse(); s = ''.join(block)
    shapes[s] += 1
    if not s:
        empty += 1
print('block shape histogram (top 12):', shapes.most_common(12))
print('TDs with an empty own block: %d ; BCD records that appear as an own record: %d'
      % (empty, len(ownbcd)))
# Loco triple
loco = sorted([t for t in names if names[t].endswith('LocomotionClass@@')], key=lambda t: names[t])
ps = set(); i0 = set()
for td in loco:
    L = sorted(CL[td]); ps.add(rd32([x for x in L if x[0] == 0][0][3])); i0.add(rd32([x for x in L if x[0] == 4][0][3]))
print('Locomotion: 12 TDs ; primary slot0 distinct %d ; ILo slot0 distinct %d' % (len(ps), len(i0)))
sym = json.load(open('/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json'))['classes']
hv = lambda v: int(v, 16) if isinstance(v, str) else v
print('symbols: %d classes, %d with both fields, %d neither'
      % (len(sym), sum(1 for v in sym.values() if v.get('vtable_va') and v.get('col_va')),
         sum(1 for v in sym.values() if not v.get('vtable_va') and not v.get('col_va'))))
print('dword(vt-4) != col_va: %d' % sum(1 for v in sym.values() if v.get('vtable_va') and rd32(hv(v['vtable_va']) - 4) != hv(v['col_va'])))
print()
print('SUMMARY %d checks %d FAIL' % (len(R), sum(1 for t, o, e in R if not o)))
