"""R238 m1: root-cause of symbols.json vtable_va selection.
Hypothesis H: ra2re/rtti.py picks, per TD, the position (over ALL COLs of that TD and ALL
literal storage positions of those COLs) with the LONGEST .text-pointer run; col_va is the
TD's LOWEST COL.  If H holds, the 12 Locomotion classes' vtable_va points at the
ILocomotion subobject table (mdisp=4, runlen 50) while col_va still names the primary
COL (mdisp=0) -> the two fields of one record are not a matched pair.
Checks
  C1 symbols count / with_vtable / with_col
  C2 for each TD: argmax over (col,pos) of runlen; report chosen vt, ties, and whether it
     equals symbols.vtable_va
  C3 col_va == min(COL of TD) for all
  C4 dword(vtable_va-4) == col_va  -> how many mismatch (expect 88 per R236)
  C5 the 12 Locomotion rows: primary runlen vs interface runlen, argmax class
Controls
  X1 rebuild runlen with a strict "target in .text and target != 0" predicate -> same
  X2 permute the candidate order (reverse) -> tie flips counted (exposes order dependence)
"""
import sys, json, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r237_r17')
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r237_r17/m')
import lib
src = open('/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py').read().split("print('COL %d")[0]
g = {'__name__': 'x'}
exec(src, g)
COLS = g['COLS']; VTS = g['VTS']; runlen = g['runlen']; rd32 = g['rd32']; CL = g['CL']
names = {c['td']: c['name'] for c in COLS.values()}
R = []
def ck(tag, cond, extra=''):
    R.append((tag, bool(cond), extra))
    print(('PASS' if cond else 'FAIL'), tag, extra)

sym = json.load(open('/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json'))
cls = sym['classes']
def hv(v):
    if isinstance(v, str):
        return int(v, 16)
    return v
print('symbols classes', len(cls))

# --- C1
with_vt = [(k, v) for k, v in cls.items() if v.get('vtable_va')]
with_col = [(k, v) for k, v in cls.items() if v.get('col_va')]
print('C1 with_vtable=%d with_col=%d' % (len(with_vt), len(with_col)))
ck('C1 with_vtable==with_col==954, total classes 988', len(with_vt) == len(with_col) == 954 and len(cls) == 988, '%d/%d/%d' % (len(with_vt), len(with_col), len(cls)))

# --- COL of each TD
COLofTD = collections.defaultdict(list)
for p, c in COLS.items():
    COLofTD[c['td']].append(p)
for td in COLofTD:
    COLofTD[td].sort()

# --- literal storage positions of a value inside the image (all sections, like _scan_for_values)
pos = collections.defaultdict(list)
for p, c in COLS.items():
    pat = p.to_bytes(4, 'little')
    i = 0
    while True:
        i = lib.DATA.find(pat, i)
        if i < 0:
            break
        pos[p].append(i)
        i += 1
# map file offset -> va
segr = []
for n, sva, vs, raw, rs, base in lib.SECS:
    if rs:
        segr.append((raw, raw + rs, base - raw))
segr.sort()
import bisect
_s = [x[0] for x in segr]
def off2va(off):
    i = bisect.bisect_right(_s, off) - 1
    if i < 0:
        return None
    a, b, d = segr[i]
    if a <= off < b:
        return off + d
    return None

def argmax_run(td, order_rev=False, strict=False):
    best = None
    cands = []
    for col in COLofTD[td]:
        for off in pos[col]:
            va = off2va(off)
            if va is None:
                continue
            vt = va + 4
            if strict:
                if lib.sec_of(vt) != '.rdata' and lib.sec_of(vt) != '.data':
                    continue
            cands.append((vt, runlen(vt), col))
    if order_rev:
        cands = cands[::-1]
    for vt, rl, col in cands:
        if best is None or rl > best[1]:
            best = (vt, rl, col)
    return best, cands

# --- C2
hit = 0; miss = []; ties = 0
for k, v in with_vt:
    vt_sym = hv(v['vtable_va'])
    td = hv(v['type_descriptor_va'])
    best, cands = argmax_run(td)
    if best is None:
        miss.append((k, 'nocol'))
        continue
    mx = best[1]
    nmax = sum(1 for c in cands if c[1] == mx)
    if nmax > 1:
        ties += 1
    if best[0] == vt_sym:
        hit += 1
    else:
        miss.append((k, '%08x' % vt_sym, '%08x' % best[0], best[1]))
print('C2 longest-run rule reproduces symbols.vtable_va: %d/%d  ties=%d' % (hit, len(with_vt), ties))
print('   misses:', miss[:8], 'n=', len(miss))
ck('C2 exact 954-relevant reproduction', hit == len(with_vt), 'miss=%d' % len(miss))

# --- C2b: reverse order -> how many change
diff_rev = 0
for k, v in with_vt:
    vt_sym = hv(v['vtable_va'])
    td = hv(v['type_descriptor_va'])
    b1, _ = argmax_run(td)
    b2, _ = argmax_run(td, order_rev=True)
    if b1 and b2 and b1[0] != b2[0]:
        diff_rev += 1
print('C2b order sensitivity (reverse scan) changed picks: %d' % diff_rev)

# --- C3 col_va == lowest COL
bad3 = []
for k, v in with_col:
    td = hv(v['type_descriptor_va'])
    lo = min(COLofTD.get(td, [0]))
    if hv(v['col_va']) != lo:
        bad3.append((k, v['col_va'], '%08x' % lo))
print('C3 col_va == lowest COL of TD: %d/%d bad=%s' % (len(with_col) - len(bad3), len(with_col), bad3[:6]))
ck('C3 lowest COL rule', len(bad3) == 0)

# --- C4 dword(vt-4) != col_va
bad4 = []
for k, v in with_vt:
    vt = hv(v['vtable_va']); col = hv(v['col_va'])
    d = lib.dword(vt - 4)
    if d != col:
        bad4.append((k, '%08x' % vt, '%08x' % col, '%08x' % (d or 0)))
print('C4 dword(vtable_va-4) != col_va: %d' % len(bad4))
print('   sample:', bad4[:6])
ck('C4 R236 88 reproduced', len(bad4) == 88, 'n=%d' % len(bad4))
print('   of the 88, mdisp(dword(vt-4)) histogram:', collections.Counter(lib.dword(lib.dword(x[1]) if False else (int(x[1],16)-4)) for x in bad4) if False else '')
print('   of the 88, mdisp(dword(vt-4)) values:', dict(collections.Counter(lib.dword(lib.dword(int(x[1],16)-4)+4) for x in bad4)))

# --- C5 Locomotion detail
print()
print('C5 the 12 Locomotion rows (symbol vt vs primary vt):')
loco = [(k, v) for k, v in with_vt if k.endswith('LocomotionClass') and not k.startswith('?$')]
ck5 = 0
for k, v in sorted(loco):
    td = hv(v['type_descriptor_va'])
    vt_sym = hv(v['vtable_va'])
    col_low = min(COLofTD[td])
    # primary vtable = the one whose COL mdisp == 0
    prim = [(off, ifc, ns, vtv) for (off, ifc, ns, vtv) in CL[td] if off == 0]
    primvt = prim[0][3] if prim else None
    print('   %-26s sym_vt=%08x run=%d | primary vt=%s run=%s | nCOL=%d'
          % (k, vt_sym, runlen(vt_sym), '%08x' % primvt if primvt else '?',
             runlen(primvt) if primvt else '?', len(COLofTD[td])))
    if primvt and runlen(vt_sym) > runlen(primvt):
        ck5 += 1
ck('C5 12/12 sym vt is longer than primary', ck5 == 12, '%d' % ck5)

# --- X1 strict predicate
hit_s = 0
for k, v in with_vt[:200]:
    td = hv(v['type_descriptor_va']); vt_sym = hv(v['vtable_va'])
    b, _ = argmax_run(td, strict=True)
    if b and b[0] == vt_sym:
        hit_s += 1
print('X1 strict rdata/data predicate on 200 sample: %d/200' % hit_s)
ck('X1 same under strict predicate', hit_s == 200)

print()
print('SUMMARY %d checks, %d FAIL' % (len(R), sum(1 for t, o, e in R if not o)))
