#!/usr/bin/env python3
# R275-D audit items A1 + A2 - read only, streaming, no detail disasm
import hashlib, json, struct, collections

P = '/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
data = open(P, 'rb').read()
SZ = len(data)
print('sha256', hashlib.sha256(data).hexdigest(), 'size', SZ)

# file-backed VA ranges (VA, VA_end, file_off)
SEG = [
    (0x401000, 0x401000 + 0x3e0000, 0x1000,   '.text'),
    (0x7e1000, 0x7e1000 + 0x31000,  0x3e1000, '.rdata'),
    (0x812000, 0x812000 + 0x6c000,  0x412000, '.data'),
    (0xb7a000, 0xb7a000 + 0x19000,  0x47e000, '.rsrc'),
    (0xb93000, 0xb93000 + 0x3000,   0x497000, '.detour'),
]
TEXT_LO, TEXT_HI = 0x401000, 0x401000 + 0x3df38d

def foff(va):
    for lo, hi, off, _n in SEG:
        if lo <= va < hi:
            return off + (va - lo)
    return None

def rd32(va):
    o = foff(va)
    if o is None or o + 4 > SZ:
        return None
    return struct.unpack_from('<I', data, o)[0]

def rdstr(va, maxlen=200):
    o = foff(va)
    if o is None:
        return None
    e = data.find(b'\x00', o, min(o + maxlen, SZ))
    if e < 0:
        return None
    return data[o:e]

def is_name(b):
    if not (2 <= len(b) <= 199):
        return False
    for c in b:
        if not (0x20 <= c <= 0x7e):
            return False
    if b[0:1] in (b' ', b'\x00'):
        return False
    # MSVC mangled / plain identifier
    return b[0:1] == b'?' or (chr(b[0]).isalpha() or b[0:1] in (b'_', b'.', b'$', b'@'))

def scan_col(magic):
    """4-byte aligned scan of .rdata + .data for COL pattern."""
    cols = {}
    for lo_va, va_end, fo_off, nm in ((0x7e1000, 0x7e1000 + 0x30074, 0x3e1000, '.rdata'),
                                      (0x812000, 0x812000 + 0x6c000, 0x412000, '.data')):
        n = (min(va_end, lo_va + 0x6c000 if nm == '.data' else va_end) - lo_va) // 4
        for i in range(n):
            va = lo_va + 4 * i
            o = fo_off + 4 * i
            sig = struct.unpack_from('<I', data, o)[0]
            if sig != 0:
                continue
            td = struct.unpack_from('<I', data, o + 0xc)[0]
            if rd32(td) != magic:
                continue
            nb = rdstr(td + 8)
            if nb is None or not is_name(nb):
                continue
            cols[va] = (td, nb.decode('ascii'), struct.unpack_from('<I', data, o + 4)[0])
    return cols

def scan_vt(cols):
    """4-byte aligned scan of .rdata + .data for vtable starts."""
    vts = {}
    for lo_va, va_end, fo_off, nm in ((0x7e1000, 0x7e1000 + 0x30074, 0x3e1000, '.rdata'),
                                      (0x812000, 0x812000 + 0x6c000, 0x412000, '.data')):
        cnt = (min(va_end, lo_va + 0x6c000 if nm == '.data' else va_end) - lo_va) // 4
        for i in range(cnt):
            va = lo_va + 4 * i
            o = fo_off + 4 * i
            p = struct.unpack_from('<I', data, o)[0]
            if not (TEXT_LO <= p < TEXT_HI):
                continue
            prev = struct.unpack_from('<I', data, o - 4)[0] if i > 0 else None
            if prev in cols:
                vts[va] = (prev, p)
    return vts

print('\n== A1 census (magic 0x7f9594) ==')
cols = scan_col(0x7f9594)
vts = scan_vt(cols)
print('COL count:', len(cols))
print('vtable count:', len(vts))
names = collections.Counter(c[1] for c in cols.values())
print('distinct COL names:', len(names))
print('distinct vtable-owner(COL) names:', len(set(cols[v[0]][1] for v in vts.values())))
print('distinct vtable names(via vt-4 COL):', len(set(cols[v[0]][1] for v in vts.values())))
byseg = collections.Counter()
def segname(va):
    for lo, hi, off, nm in SEG:
        if lo <= va < hi: return nm
    return '?'
for c in cols: byseg['COL ' + segname(c)] += 1
for v in vts: byseg['VT ' + segname(v)] += 1
print('by segment:', dict(byseg))
print('magic at td+0 pattern check: 0x%x' % 0x7f9594)
# names sample
print('sample COL:', [ (hex(k), cols[k][1], 'off=%#x'%cols[k][2]) for k in list(cols)[:3] ])
print('top names:', names.most_common(5))

print('\n== A1 reverse control: magic 0x7f9598 ==')
cols2 = scan_col(0x7f9598)
vts2 = scan_vt(cols2)
print('COL count:', len(cols2), 'vtable count:', len(vts2))

print('\n== A2 pairing law ==')
S = json.load(open('/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json'))
classes = S['classes']
withvt = [c for c in classes.values() if c.get('vtable_va') and c.get('col_va')]
print('symbols classes total', len(classes), 'with vtable_va+col_va', len(withvt))
eq = ne = 0
ne_rows = []
for c in withvt:
    vt = int(c['vtable_va'], 16); col = int(c['col_va'], 16)
    back = rd32(vt - 4)
    if back == col: eq += 1
    else:
        ne += 1
        ne_rows.append((c['name'], vt, col, back))
print('vt-4 == col_va :', eq, ' unequal:', ne)
dist_col = collections.Counter(cols[va][2] for va in cols)
print('col offset field (COL+4) dist over all COL: top', dist_col.most_common(6), 'distinct', len(dist_col))
d1 = collections.Counter()
d2 = collections.Counter()
backnotcol = 0
for nm, vt, col, back in ne_rows:
    if col in cols: d1[cols[col][2]] += 1
    else: d1['col-not-in-scan'] += 1
    if back is not None and back in cols: d2[cols[back][2]] += 1
    else: d2['backptr-not-a-COL'] += 1; backnotcol += 1
print('A2 unequal col_va offset-field dist:', dict(d1))
print('A2 unequal vt-4 offset-field dist:', dict(d2), 'backptr not COL:', backnotcol)
print('sample unequal rows:', [(n, hex(vt), hex(cv), hex(b) if b else None) for n, vt, cv, b in ne_rows[:5]])

print('\n== A2 reverse control: is col_va == min-address COL of same name family? ==')
fam = collections.defaultdict(list)
for va, (td, nm, off) in cols.items():
    fam[nm].append(va)
fammin = {nm: min(vs) for nm, vs in fam.items()}
hit = miss = notfound = 0
miss_rows = []
for c in withvt:
    nm = c['name']; col = int(c['col_va'], 16)
    if nm not in fammin:
        notfound += 1; miss_rows.append((nm, 'name-absent', hex(col)))
    elif fammin[nm] == col:
        hit += 1
    else:
        miss += 1; miss_rows.append((nm, hex(col), hex(fammin[nm]), len(fam[nm])))
print('col_va == family-min COL :', hit, '/', len(withvt), ' miss', miss, ' name-not-in-COL-scan', notfound)
print('multi-COL families:', sum(1 for v in fam.values() if len(v) > 1), 'max family size', max(len(v) for v in fam.values()))
print('miss sample:', miss_rows[:6])
print('total COL in scan', len(cols), 'families', len(fam))
