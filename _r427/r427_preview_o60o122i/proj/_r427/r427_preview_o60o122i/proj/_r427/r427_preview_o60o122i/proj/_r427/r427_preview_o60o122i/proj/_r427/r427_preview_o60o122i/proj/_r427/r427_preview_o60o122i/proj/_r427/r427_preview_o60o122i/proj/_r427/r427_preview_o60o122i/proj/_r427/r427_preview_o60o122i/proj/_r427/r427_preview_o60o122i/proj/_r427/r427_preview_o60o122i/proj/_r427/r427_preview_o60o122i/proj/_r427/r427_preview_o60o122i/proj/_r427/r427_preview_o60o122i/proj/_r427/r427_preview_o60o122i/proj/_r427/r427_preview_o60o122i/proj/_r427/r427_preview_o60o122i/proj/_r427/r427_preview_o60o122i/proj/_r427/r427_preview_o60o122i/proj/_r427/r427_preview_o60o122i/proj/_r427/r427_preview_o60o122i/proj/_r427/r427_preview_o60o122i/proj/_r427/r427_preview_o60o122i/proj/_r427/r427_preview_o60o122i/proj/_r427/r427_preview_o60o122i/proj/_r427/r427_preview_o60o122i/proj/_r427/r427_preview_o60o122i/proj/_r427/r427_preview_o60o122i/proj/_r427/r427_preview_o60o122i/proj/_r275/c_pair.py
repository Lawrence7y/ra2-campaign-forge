# c_pair.py -- A4 / A5 : col_va pairing and offset-field monotonic law
import struct, json
from collections import defaultdict, Counter

IMG = 'ra2bench/gamemd.exe'
B = open(IMG, 'rb').read()
SECS = [('.text', 0x401000, 0x3df38d, 0x1000, 0x3e0000),
        ('.rdata', 0x7e1000, 0x30074, 0x3e1000, 0x31000),
        ('.data', 0x812000, 0x367be4, 0x412000, 0x6c000),
        ('.rsrc', 0xb7a000, 0x18128, 0x47e000, 0x19000),
        ('.detour', 0xb93000, 0x2718, 0x497000, 0x3000)]
TIVFT = 0x7f9594

def sec_of(va):
    for nm, base, vsz, raw, rsz in SECS:
        if base <= va < base + vsz:
            if va - base + 4 > rsz:
                return nm, None
            return nm, raw + (va - base)
    return None, None

def dw(va):
    if va is None:
        return None
    nm, o = sec_of(va)
    if o is None or o + 4 > len(B):
        return None
    return struct.unpack_from('<I', B, o)[0]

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

def in_sec(va, name):
    for nm, base, vsz, raw, rsz in SECS:
        if nm == name:
            return base <= va < base + vsz
    return False

c = json.load(open('_r275/c_census.json'))
COLS = [(x[0], x[1], x[2]) for x in c['COLS']]
VT = c['VT']
COLSET = set(x[0] for x in COLS)
COLBYVA = {x[0]: (x[1], x[2]) for x in COLS}

def norm(nm):
    s = nm
    for p in ('.?AV', '.?AU'):
        if s.startswith(p):
            s = s[len(p):]
    if s.endswith('@@'):
        s = s[:-2]
    return s

# family = same type_info (type_descriptor VA); equivalently same raw name
bytd = defaultdict(list)
for cv, td, nm in COLS:
    bytd[td].append(cv)
for td in bytd:
    bytd[td].sort()
FAMOF = {}
for td, lst in bytd.items():
    for cv in lst:
        FAMOF[cv] = td
print('A4+ COLs=%d  distinct type_info families=%d' % (len(COLS), len(bytd)))
print('A4+ family size histogram = ' + ' '.join('%d:%d' % (k, v) for k, v in sorted(Counter(len(l) for l in bytd.values()).items())))
# positional order of each COL within its family
POS = {}
for td, lst in bytd.items():
    for i, cv in enumerate(lst):
        POS[cv] = i
print('A4+ first(offset-field) value of each family, distribution = ' +
      ' '.join('%d:%d' % (k, v) for k, v in sorted(Counter(dw(bytd[t][0] + 4) for t in bytd).items())))

S = json.load(open('out/reverse/symbols.json'))
CL = S['classes']
recs = [r for r in CL.values() if r.get('vtable_va')]

# ---- A4 ----
mis = []
for r in recs:
    vt = int(r['vtable_va'], 16)
    cv = int(r['col_va'], 16)
    adj = dw(vt - 4)
    if adj != cv:
        mis.append((r['name'], vt, cv, adj))
print('A4 records where dword[vt-4] != col_va : %d / %d' % (len(mis), len(recs)))
print('A4 their dword[vt-4] offset-field dist = ' +
      ' '.join('%d:%d' % (k, v) for k, v in sorted(Counter(dw(a + 4) for _, _, _, a in mis).items())))
print('A4 their col_va offset-field dist = ' +
      ' '.join('%d:%d' % (k, v) for k, v in sorted(Counter(dw(cv + 4) for _, _, cv, _ in mis).items())))
minat = 0
minviol = []
for nm, vt, cv, adj in mis:
    lst = bytd[FAMOF[cv]]
    if cv == lst[0]:
        minat += 1
    else:
        minviol.append((nm, hex(cv), [hex(x) for x in lst]))
print('A4 of those %d, col_va == min-addr COL of its type_info family : %d (violations %d)' % (len(mis), minat, len(minviol)))
print('A4 of those %d, dword[vt-4] == max-addr COL of family : %d' % (len(mis), sum(1 for _, _, _, a in mis if a == bytd[FAMOF[a]][-1])))
print('A4 of those %d, dword[vt-4] offset field == 0 : %d' % (len(mis), sum(1 for _, _, _, a in mis if dw(a + 4) == 0)))
if minviol:
    print('A4 minviol ' + str(minviol[:5]))
# CONTROL over all 954: is col_va always the min-addr COL of its family?
ctrl_min = sum(1 for r in recs if int(r['col_va'], 16) == bytd[FAMOF[int(r['col_va'], 16)]][0])
print('A4 CONTROL all %d records: col_va == min-addr COL of its family = %d' % (len(recs), ctrl_min))
print('A4 CONTROL all %d records: dword[vt-4] == max-addr COL of its family = %d' % (
    len(recs), sum(1 for r in recs if dw(int(r['vtable_va'], 16) - 4) == bytd[FAMOF[dw(int(r['vtable_va'], 16) - 4)]][-1])))
# negative control: shift the min-claim test by one element
print('A4 CONTROL2 (falsifier) records whose col_va == family[-1] (max) = %d (expect small)' % (
    sum(1 for r in recs if int(r['col_va'], 16) == bytd[FAMOF[int(r['col_va'], 16)]][-1])))

# ---- A5 ----
byname = defaultdict(list)
for v in VT:
    cv = dw(v - 4)
    byname[COLBYVA[cv][1]].append(v)
multi = {k: sorted(v) for k, v in byname.items() if len(v) >= 2}
print('A5 families with >=2 vtables : %d' % len(multi))
bad = []
for nm, vs in multi.items():
    offs = [dw(dw(v - 4) + 4) for v in vs]
    mono = all(offs[i] > offs[i + 1] for i in range(len(offs) - 1))
    z = offs[-1] == 0
    if not (mono and z):
        bad.append((norm(nm), [hex(v) for v in vs], offs, mono, z))
print('A5 violators (mono-decreasing desc over ascending vt AND max-vt offset==0) : %d' % len(bad))
for b in bad:
    print('A5 VIOL %-30s mono=%s zeroMax=%s vt=%s off=%s' % (b[0][:30], b[3], b[4], ','.join(b[1]), b[2]))
# breakdown: how many violate monotonic only / zero-at-max only
mono_bad = [b for b in bad if not b[3]]
z_bad = [b for b in bad if not b[4]]
print('A5 of violators: monotonicity broken = %d ; max-vt offset != 0 = %d' % (len(mono_bad), len(z_bad)))
print('A5 monotonicity-only violators: ' + str([b[0] for b in bad if (not b[3]) and b[4]]))
print('A5 zero-at-max-only violators: ' + str([b[0] for b in bad if b[3] and (not b[4])]))
# control: is offset field ever != 0 at max-vt at all?
print('A5 control: families(>=2) with max-vt offset==0 : %d / %d' % (
    sum(1 for nm, vs in multi.items() if dw(dw(vs[-1] - 4) + 4) == 0), len(multi)))

# also: full 1214 - do offsets within a family form the set {0, 4, 12, 24, ...}?
allofs = Counter()
for td, lst in bytd.items():
    for cv in lst:
        allofs[dw(cv + 4)] += 1
print('A5 ALL COL offset-field value histogram = ' + ' '.join('%d:%d' % (k, v) for k, v in sorted(allofs.items()))[:600])
