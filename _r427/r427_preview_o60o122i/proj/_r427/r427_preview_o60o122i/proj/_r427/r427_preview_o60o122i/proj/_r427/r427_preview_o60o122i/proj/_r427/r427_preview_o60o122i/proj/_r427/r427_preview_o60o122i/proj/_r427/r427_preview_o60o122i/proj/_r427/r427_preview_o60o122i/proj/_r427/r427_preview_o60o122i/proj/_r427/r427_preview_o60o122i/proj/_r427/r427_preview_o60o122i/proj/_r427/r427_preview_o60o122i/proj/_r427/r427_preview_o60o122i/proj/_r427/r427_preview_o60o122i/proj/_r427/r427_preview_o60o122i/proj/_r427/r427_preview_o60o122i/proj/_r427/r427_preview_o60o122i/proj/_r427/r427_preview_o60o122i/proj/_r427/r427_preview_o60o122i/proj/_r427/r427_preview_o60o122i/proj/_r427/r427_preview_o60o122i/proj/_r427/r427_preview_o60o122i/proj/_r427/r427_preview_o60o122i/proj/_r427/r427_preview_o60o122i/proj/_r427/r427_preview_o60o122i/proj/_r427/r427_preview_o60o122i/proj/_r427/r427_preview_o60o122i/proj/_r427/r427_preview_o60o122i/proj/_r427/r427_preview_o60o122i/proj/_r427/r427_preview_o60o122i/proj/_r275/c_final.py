# c_final.py -- decisive checks: A4 residual 6, A6 counterexample hunt, A6 %eax pre-offset proof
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
VTSET = set(C['VT'])
NAME = {x[0]: x[2] for x in COLS}
bytd = defaultdict(list)
for cv, td, nm in COLS:
    bytd[td].append(cv)
for td in bytd:
    bytd[td].sort()
FAMOF = {}
for td, lst in bytd.items():
    for cv in lst:
        FAMOF[cv] = td

SYM = json.load(open('out/reverse/symbols.json'))['classes']
recs = [r for r in SYM.values() if r.get('vtable_va')]

print('=== A4 residual: the 88 mismatches, split by dword[vt-4] offset field ===')
odd = []
for r in recs:
    vt = int(r['vtable_va'], 16)
    cv = int(r['col_va'], 16)
    adj = dw(vt - 4)
    if adj == cv:
        continue
    fo = dw(adj + 4)
    if fo != 0:
        odd.append((r['name'], hex(vt), hex(cv), hex(adj), dw(cv + 4), fo))
print('mismatches whose adjacent COL offset != 0 : %d' % len(odd))
for o in odd:
    print('  %-24s vt=%s col_va=%s adj=%s (off_colva=%d, off_adj=%d)' % o)
print()
print('=== A4: are those 6 explained by RTTI/vtable layout? dump bytes around each ===')
for o in odd:
    vt = int(o[1], 16)
    print('-- %s vt=%s' % (o[0], o[1]))
    for va in (vt - 12, vt - 8, vt - 4, vt, vt + 4):
        v = dw(va)
        tag = ''
        if v in COLSET:
            tag = 'COL off=%d %s' % (dw(v + 4), (NAME.get(v) or '')[:34])
        elif v in VTSET:
            tag = 'VT'
        print('   0x%x: 0x%08x %s' % (va, v, tag))

# --- A6: counterexample hunt ---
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
            insn.append((va, m.group(2), m.group(3).strip()))

stores = []
for (va, mn, ops) in insn:
    if not mn.startswith('mov') or ',' not in ops:
        continue
    a, b = [x.strip() for x in ops.split(',', 1)]
    mi = re_imm.match(a)
    mm = re_mem.match(b)
    if mi and mm:
        stores.append((va, mm.group(2), int(mm.group(1), 16) if mm.group(1) else 0, int(mi.group(1), 16)))
vst = [s for s in stores if s[3] in VTSET]

def off_of(vt):
    c = dw(vt - 4)
    return dw(c + 4) if c in COLSET else None

# non-stack sites only (object-relative): base reg != %esp
nonstack = [s for s in vst if s[1] != '%esp']
ex = [s for s in nonstack if s[2] == off_of(s[3])]
nx = [s for s in nonstack if s[2] != off_of(s[3])]
print()
print('=== A6 decisive: object-relative (base != %%esp) sites ===')
print('total=%d exact(disp==off)=%d not-exact=%d' % (len(nonstack), len(ex), len(nx)))
print('A6 counterexamples where COL.offset != 0 AND disp != off :')
ce = [s for s in nx if off_of(s[3]) != 0]
for s in ce:
    print('  0x%x %s disp=%d imm=0x%x off=%d %s' % (s[0], s[1], s[2], s[3], off_of(s[3]), (NAME.get(dw(s[3] - 4)) or '?')))
print('count = %d' % len(ce))
print('A6 not-exact nonstack sites with COL.offset == 0 : %d  (expected: interior pointers / temps)' % len([s for s in nx if off_of(s[3]) == 0]))

# all sites, off != 0
alloff = [s for s in vst if off_of(s[3]) != 0]
print('A6 sites writing a non-zero-offset vtable : %d ; exact = %d ; not exact = %d' % (
    len(alloff), len([s for s in alloff if s[2] == off_of(s[3])]), len([s for s in alloff if s[2] != off_of(s[3])])))
for s in alloff:
    if s[2] != off_of(s[3]):
        print('   NX 0x%x %s disp=%d imm=0x%x off=%d' % (s[0], s[1], s[2], s[3], off_of(s[3])))

# --- %eax = %esi + 4 at InfantryClass ctor ---
print()
print('=== A6 pre-offset evidence: InfantryClass ctor 0x517a90..0x517ae6 ===')
for (va, mn, ops) in insn:
    if 0x517a90 <= va <= 0x517ae6:
        print('  0x%x  %-8s %s' % (va, mn, ops))

# --- 3 constructor walks required by the card ---
print()
print('=== A6 constructor walk: AbstractClass 0x410170 ===')
for (va, mn, ops) in insn:
    if 0x410170 <= va < 0x4101b8:
        print('  0x%x  %-8s %s' % (va, mn, ops))
print('=== A6 constructor walk: BuildingClass 0x43b700 ===')
for (va, mn, ops) in insn:
    if 0x43b700 <= va < 0x43b740:
        print('  0x%x  %-8s %s' % (va, mn, ops))
print('=== A6 constructor walk: InfantryClass 0x517ab0 ===')
for (va, mn, ops) in insn:
    if 0x517ab0 <= va < 0x517ae6:
        print('  0x%x  %-8s %s' % (va, mn, ops))

# --- HouseClass 7-vtable family: ctor evidence for the 24-gap ---
print()
print('=== A6 HouseClass family offsets and store sites ===')
print('offsets by ascending vtable: ', [(hex(v), dw(dw(v - 4) + 4)) for v in sorted(x for x in VTSET if (NAME.get(dw(x - 4)) or '') == '.?AVHouseClass@@')])
print('store sites for HouseClass vtables:')
for s in vst:
    if (NAME.get(dw(s[3] - 4)) or '') == '.?AVHouseClass@@':
        print('   0x%x %s disp=%-6d imm=0x%x off=%d' % (s[0], s[1], s[2], s[3], off_of(s[3])))
