# c_law4.py -- A6 definitive test: displacement-difference invariant + anomaly inspection
import subprocess, struct, json, re
from collections import defaultdict, Counter

IMG = 'ra2bench/gamemd.exe'
B = open(IMG, 'rb').read()
SECS = [('.text', 0x401000, 0x3df38d, 0x1000, 0x3e0000),
        ('.rdata', 0x7e1000, 0x30074, 0x3e1000, 0x31000),
        ('.data', 0x812000, 0x367be4, 0x412000, 0x6c000),
        ('.rsrc', 0xb7a000, 0x18128, 0x47e000, 0x19000),
        ('.detour', 0xb93000, 0x2718, 0x497000, 0x3000)]

def sec_of(va):
    for nm, base, vsz, raw, rsz in SECS:
        if base <= va < base + vsz:
            if va - base + 4 > rsz:
                return nm, None
            return nm, raw + (va - base)
    return None, None

def dw(va):
    nm, o = sec_of(va)
    if o is None or o + 4 > len(B):
        return None
    return struct.unpack_from('<I', B, o)[0]

def cstr(va):
    nm, o = sec_of(va)
    if o is None:
        return None
    e = B.find(b'\0', o, o + 300)
    try:
        return B[o:e].decode('ascii')
    except Exception:
        return None

C = json.load(open('_r275/c_census.json'))
COLS = [tuple(x) for x in C['COLS']]
COLSET = set(x[0] for x in COLS)
VT = C['VT']
VTSET = set(VT)
NAME = {x[0]: x[2] for x in COLS}

# family by type_descriptor
bytd = defaultdict(list)
for cv, td, nm in COLS:
    bytd[td].append(cv)
for td in bytd:
    bytd[td].sort()
FAMOF = {}
for td, lst in bytd.items():
    for cv in lst:
        FAMOF[cv] = td
def famname(td):
    return NAME[bytd[td][0]]

print('=== A6-0 : families whose COL +4 fields are NOT small slot displacements ===')
bad_fam = []
for td, lst in sorted(bytd.items(), key=lambda kv: kv[1][0]):
    offs = [dw(c + 4) for c in lst]
    if any(o > 0x100 for o in offs):
        bad_fam.append((famname(td), [hex(c) for c in lst], offs, [hex(dw(c)) for c in lst]))
print('families with some COL offset > 0x100 : %d' % len(bad_fam))
for b in bad_fam:
    print('  %-30s COLs=%s offs=%s +0=%s' % (b[0][:30], b[1], b[2], b[3]))

print()
print('=== A6-0b : per-family offset vectors (all 94 multi-VT families) ===')
multi = []
for td, lst in bytd.items():
    if len(lst) >= 2:
        multi.append((famname(td), lst, [dw(c + 4) for c in lst]))
for nm, lst, offs in sorted(multi, key=lambda x: x[1][0]):
    dt = [offs[i] - offs[i + 1] for i in range(len(offs) - 1)]
    print('  %-28s n=%d off=%s delta=%s' % (nm[:28], len(lst), offs, dt))

# ---- objdump instruction stream ----
re_line = re.compile(r'^\s*([0-9a-f]+):\t([a-z][a-z0-9]*)\s*(.*)$')
re_mem = re.compile(r'^(-?0x[0-9a-f]+)?\((%[a-z]{3})\)$')
re_imm = re.compile(r'^\$0x([0-9a-f]+)$')
insn = []
for line in subprocess.Popen(['i686-w64-mingw32-objdump', '-d', '--no-show-raw-insn', IMG],
                             stdout=subprocess.PIPE, text=True, bufsize=1 << 20).stdout:
    m = re_line.match(line)
    if m:
        va = int(m.group(1), 16)
        if 0x401000 <= va < 0x401000 + 0x3df38d:
            insn.append((va, (m.group(2) + ' ' + m.group(3).strip()).strip()))

stores = []
for (va, t) in insn:
    if not t.startswith('mov'):
        continue
    ops = t.split(' ', 1)[1] if ' ' in t else ''
    if ',' not in ops:
        continue
    a, b = [x.strip() for x in ops.split(',', 1)]
    mi = re_imm.match(a)
    if not mi:
        continue
    mm = re_mem.match(b)
    if not mm:
        continue
    stores.append((va, mm.group(2), int(mm.group(1), 16) if mm.group(1) else 0, int(mi.group(1), 16)))
vst = [s for s in stores if s[3] in VTSET]
stv = set(s[3] for s in vst)
print()
print('A6-1 store-imm sites=%d ; VT-storing sites=%d ; distinct VTs stored=%d / %d' % (
    len(stores), len(vst), len(stv), len(VTSET)))

def off_of(vt):
    c = dw(vt - 4)
    return dw(c + 4) if c in COLSET else None
def fam_of_vt(vt):
    c = dw(vt - 4)
    return FAMOF.get(c) if c in COLSET else None

# law L1: absolute, disp == off (only valid when base reg == object base)
l1_ok = [s for s in vst if s[2] == off_of(s[3])]
print('A6-2 L1 (disp == COL.offset) per-site : %d / %d = %.1f%%' % (len(l1_ok), len(vst), 100.0 * len(l1_ok) / len(vst)))
print('A6-2 L1 base-reg breakdown of passes : %s' % str(Counter(s[1] for s in l1_ok).most_common(6)))

# law L2: within same family + same base reg + same 4KB page, pairwise ddisp == doff
recs = []
for (va, reg, disp, im) in vst:
    f = fam_of_vt(im)
    if f is None:
        continue
    recs.append((va, reg, disp, off_of(im), im, f))
grp = defaultdict(list)
for r in recs:
    grp[(r[1], r[5], r[0] >> 12)].append(r)
pairs = okp = 0
fail = []
for k, rs in grp.items():
    for i in range(len(rs)):
        for j in range(i + 1, len(rs)):
            a, b = rs[i], rs[j]
            if a[2] == b[2]:
                continue
            pairs += 1
            if a[2] - b[2] == a[3] - b[3]:
                okp += 1
            else:
                fail.append((a, b))
print('A6-3 L2 (ddisp == doff, same family+basereg+page) : %d / %d = %.1f%%' % (
    okp, pairs, 100.0 * okp / max(1, pairs)))
for a, b in fail[:12]:
    print('   L2 FAIL 0x%x/0x%x reg=%s fam=%s | disp %d vs %d ; off %d vs %d ; imm 0x%x / 0x%x' % (
        a[0], b[0], a[1], famname(a[5])[:20], a[2], b[2], a[3], b[3], a[4], b[4]))
print('A6-3 L2 distinct violator families : %s' % str(sorted(set(famname(f[0][5]) for f in fail))[:25]))

# law L3: the max-address vtable of every family has offset 0, and it is stored at the smallest
# displacement in each (family, basereg, page) group it appears in.
print()
print('A6-4 L3: in each group, is the 0-offset vtable the one stored at min displacement?')
g_ok = g_bad = 0
for k, rs in grp.items():
    if k[0] == '%esp':
        pass
    dmin = min(r[2] for r in rs)
    cands = [r for r in rs if r[2] == dmin]
    if any(r[3] == 0 for r in cands):
        g_ok += 1
    else:
        g_bad += 1
print('A6-4 groups=%d ; min-disp store is the 0-offset vtable : %d ; otherwise %d' % (len(grp), g_ok, g_bad))

# VT-level verdict: a VT satisfies A6 if there exists a site with disp == off
ok_v = set(s[3] for s in l1_ok)
print()
print('A6-5 VT-level: VTs with >=1 exact site = %d / %d stored (%d measured total)' % (
    len(ok_v), len(stv), len(VTSET)))
print('A6-5 VTs never stored by mov-imm : %d' % len(VTSET - stv))
print('A6-5 VTs stored but never exact : %d' % len(stv - ok_v))
ne = sorted(stv - ok_v)
print('A6-5 list: ' + ', '.join('%s@0x%x' % (NAME.get(dw(v - 4), '?')[:26], v) for v in ne[:40]))

# VT-level verdict under L2 instead
ok_l2 = set()
badset = set()
for k, rs in grp.items():
    ds = Counter(r[2] - r[3] for r in rs)
    if ds.most_common(1)[0][1] == len(rs):
        for r in rs:
            ok_l2.add(r[4])
    else:
        for r in rs:
            badset.add(r[4])
print('A6-6 VT-level under L2 (all its groups internally consistent) : ok=%d bad=%d' % (
    len(ok_l2 & stv), len((stv - ok_l2))))
print('A6-6 L2-bad list: ' + ', '.join(NAME.get(dw(v - 4), '?')[:26] for v in sorted(stv - ok_l2)[:40]))
