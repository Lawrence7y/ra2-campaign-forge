# c_census.py -- independent rebuild of MSVC RTTI COL/vtable census (R275-C audit)
# A1 / A2 / A3 / A4 / A5
import struct, json
from collections import defaultdict, Counter

IMG = 'ra2bench/gamemd.exe'
B = open(IMG, 'rb').read()
# section table: name, VA, vsize, raw, rawsize
SECS = [('.text', 0x401000, 0x3df38d, 0x1000, 0x3e0000),
        ('.rdata', 0x7e1000, 0x30074, 0x3e1000, 0x31000),
        ('.data', 0x812000, 0x367be4, 0x412000, 0x6c000),
        ('.rsrc', 0xb7a000, 0x18128, 0x47e000, 0x19000),
        ('.detour', 0xb93000, 0x2718, 0x497000, 0x3000)]
TIVFT = 0x7f9594

def sec_of(va):
    for nm, base, vsz, raw, rsz in SECS:
        if base <= va < base + vsz:
            d = va - base
            if d + 4 > rsz:
                return nm, None          # virtual tail, not file-backed
            return nm, raw + d
    return None, None

_dwc = {}
def dw(va):
    if va in _dwc:
        return _dwc[va]
    nm, o = sec_of(va)
    v = None
    if o is not None and o + 4 <= len(B):
        v = struct.unpack_from('<I', B, o)[0]
    _dwc[va] = v
    return v

def in_sec(va, name):
    for nm, base, vsz, raw, rsz in SECS:
        if nm == name:
            return base <= va < base + vsz
    return False

def cstr(va, maxn=256):
    nm, o = sec_of(va)
    if o is None:
        return None
    e = B.find(b'\0', o, min(o + maxn, len(B)))
    if e < 0:
        return None
    try:
        s = B[o:e].decode('ascii')
    except Exception:
        return None
    return s

def printable(s):
    return s != '' and all(32 <= ord(c) < 127 for c in s)

def aligned_vas():
    """all 4-byte-aligned VAs in image that are file-backed (4 readable bytes)"""
    out = []
    for nm, base, vsz, raw, rsz in SECS:
        end = base + min(vsz, rsz)
        va = (base + 3) & ~3
        while va + 4 <= end:
            out.append(va)
            va += 4
    return out

VAS = aligned_vas()
print('A0 image bytes=%d  aligned scannable VAs=%d' % (len(B), len(VAS)))
print('A0 type_info vftable const dword[0x%x]=0x%x  sec=%s' % (TIVFT, dw(TIVFT), sec_of(TIVFT)[0]))

# ---------- A1 : COL census ----------
COLS = []
for c in VAS:
    if dw(c) != 0:
        continue
    td = dw(c + 0xc)
    if td is None:
        continue
    if dw(td) != TIVFT:
        continue
    nmstr = cstr(td + 8)
    if nmstr is None or not printable(nmstr):
        continue
    if not (nmstr.startswith('.?AV') or nmstr.startswith('.?AU')):
        continue
    COLS.append((c, td, nmstr))
print('A1 COL count = %d' % len(COLS))

COLSET = set(c for c, _, _ in COLS)
COLBYVA = {c: (td, nm) for c, td, nm in COLS}

VT = []
for v in VAS:
    # dword[V-4] must BE (point at) one of the COLs found above
    if dw(v - 4) not in COLSET:
        continue
    f0 = dw(v)
    if f0 is None or not in_sec(f0, '.text'):
        continue
    VT.append(v)
print('A1 vtable-candidate count = %d' % len(VT))
print('A1 debug: first 5 COLs ' + ' '.join('0x%x/0x%x/%s' % (c, td, nm) for c, td, nm in COLS[:5]))
print('A1 debug: first 5 VTs ' + ' '.join('0x%x' % v for v in VT[:5]))
# sanity: how many COLs have NO vtable right after them
nowt = [c for c, _, _ in COLS if c + 4 not in set(VT)]
print('A1 COLs with no vtable at col+4 = %d' % len(nowt))

# ---------- A2 : group by type_info name ----------
byname = defaultdict(list)
for v in VT:
    col = dw(v - 4)          # dword[V-4] = COL address (MSVC x86 RTTI)
    td, nm = COLBYVA[col]
    byname[nm].append(v)
print('A2 distinct class names among VT = %d' % len(byname))
hist = Counter(len(vs) for vs in byname.values())
print('A2 histogram vtable-count per name = ' + ' '.join('%d:%d' % (k, hist[k]) for k in sorted(hist)))
print('A2 sum check = %d' % sum(k * n for k, n in hist.items()))

# ---------- A3 / A4 / A5 : symbols.json ----------
S = json.load(open('out/reverse/symbols.json'))
CL = S['classes']
recs = [r for r in CL.values() if r.get('vtable_va')]
SV = set(int(r['vtable_va'], 16) for r in recs)
print('A3 symbols.json records with vtable_va = %d, distinct vtable_va = %d' % (len(recs), len(SV)))
VTS = set(VT)
print('A3 |sym - measured| = %d ; |measured - sym| = %d' % (len(SV - VTS), len(VTS - SV)))
print('A3 extra-in-sym sample: ' + ' '.join('0x%x' % x for x in sorted(SV - VTS)[:10]))
print('A3 missing-in-sym sample: ' + ' '.join('0x%x' % x for x in sorted(VTS - SV)[:10]))

# vfunc equality
bad = []
badshift = []
tot = 0
for r in recs:
    vt = int(r['vtable_va'], 16)
    vf = [int(x, 16) for x in r['vfuncs']]
    tot += len(vf)
    got = [dw(vt + 4 * i) for i in range(len(vf))]
    if got != vf:
        bad.append(vt)
    got2 = [dw(vt + 4 + 4 * i) for i in range(len(vf))]
    if got2 == vf:
        badshift.append(vt)
print('A3 vfunc dword compare: records=%d dwords=%d mismatched records=%d' % (len(recs), tot, len(bad)))
print('A3 CONTROL shifted-by-4 : records that DO match when vt shifted +4 = %d (expect 0)' % len(badshift))
if bad:
    print('A3 mismatch sample: ' + ' '.join('0x%x' % x for x in bad[:8]))

# A4 : col_va vs dword[vt-4]
fam = defaultdict(list)   # name -> [colva]
bynameCOL = defaultdict(list)
for c, td, nm in COLS:
    bynameCOL[nm].append(c)
# family = all COLs sharing the same type descriptor va
bytd = defaultdict(list)
for c, td, nm in COLS:
    bytd[td].append(c)

mis = []
for r in recs:
    vt = int(r['vtable_va'], 16)
    cv = int(r['col_va'], 16)
    adj = dw(vt - 4)
    if adj != cv:
        mis.append((r['name'], vt, cv, adj))
print('A4 records with dword[vt-4] != col_va : %d' % len(mis))
offdist = Counter()
for nm, vt, cv, adj in mis:
    offdist[dw(cv + 4)] += 1
print('A4 offset field distribution of those col_va = ' + ' '.join('%d:%d' % (k, offdist[k]) for k in sorted(offdist)))
print('A4 their dword[vt-4] offset field dist = ' + ' '.join('%d:%d' % (k, v) for k, v in sorted(Counter(dw(adj + 4) for nm, vt, cv, adj in mis).items())))
# is col_va the min-address COL of the name family?
minviol = []
minviol_td = []
for nm, vt, cv, adj in mis:
    f = bynameCOL.get(nm)
    if not f or cv != min(f):
        minviol.append((nm, cv, sorted(f)[:4] if f else None))
    td = dw(cv + 0xc)
    ft = bytd.get(td)
    if not ft or cv != min(ft):
        minviol_td.append(nm)
print('A4 of those, col_va == min-addr COL of same-NAME family: %d/%d (violations %d)' % (len(mis) - len(minviol), len(mis), len(minviol)))
print('A4 of those, col_va == min-addr COL of same-type_descriptor family: %d/%d (violations %d)' % (len(mis) - len(minviol_td), len(mis), len(minviol_td)))
if minviol:
    print('A4 name-family violation sample: ' + str(minviol[:5]))
# CONTROL: among all 954, col_va == min-addr COL of its family?
ok_name = 0
ok_td = 0
for r in recs:
    cv = int(r['col_va'], 16)
    f = bynameCOL.get(r['name'])
    if f and cv == min(f):
        ok_name += 1
    ft = bytd.get(dw(cv + 0xc))
    if ft and cv == min(ft):
        ok_td += 1
print('A4 CONTROL all %d records: col_va == min-addr COL (name family) = %d ; (type_descriptor family) = %d' % (len(recs), ok_name, ok_td))

# A5 : offset monotone decreasing with vtable VA, max-vt = 0
viol = []
for nm, vs in sorted(byname.items()):
    vs = sorted(vs)
    offs = [dw(v - 4 + 4) for v in vs]
    if len(vs) < 2:
        continue
    mono = all(offs[i] > offs[i + 1] for i in range(len(offs) - 1))
    zero_at_max = offs[-1] == 0
    if not (mono and zero_at_max):
        viol.append((nm, [hex(v) for v in vs], offs, mono, zero_at_max))
print('A5 families with >=2 vtables = %d ; violations = %d' % (sum(1 for vs in byname.values() if len(vs) >= 2), len(viol)))
for nm, vs, offs, mono, z in viol:
    print('A5 VIOL %-40s mono=%s zeroAtMax=%s vt=%s off=%s' % (nm[:40], mono, z, ','.join(vs), offs))
# how many families have max-vt offset == 0
zc = sum(1 for nm, vs in byname.items() if len(vs) >= 2 and dw(max(vs) - 4 + 4) == 0)
print('A5 families(>=2) whose max-addr vtable COL offset==0 : %d / %d' % (zc, sum(1 for vs in byname.values() if len(vs) >= 2)))
# families whose COL count > vtable count (COL exists but no vtable)
extra = [(nm, len(bynameCOL[nm]), len(byname.get(nm, []))) for nm in bynameCOL if len(bynameCOL[nm]) != len(byname.get(nm, []))]
print('A5 families where #COL != #vtable : %d ; sample %s' % (len(extra), extra[:6]))
print('A5 total COLs=%d total VT=%d  COL-with-vtable-adjacent=%d' % (len(COLS), len(VT), len(VT)))

json.dump({'COLS': COLS, 'VT': VT}, open('_r275/c_census.json', 'w'))
print('DUMP _r275/c_census.json cols=%d vt=%d' % (len(COLS), len(VT)))
