# c_law3.py -- A6 definitive: per-store strict test + per-constructor instruction listing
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
COLS = set(x[0] for x in C['COLS'])
VT = C['VT']
VTSET = set(VT)

# ---- raw structure dump for the AbstractClass region (ground truth by eye) ----
print('=== raw 0x7e1f20..0x7e1fd8 (vtable/COL adjacency) ===')
for va in range(0x7e1f20, 0x7e1fd8, 4):
    v = dw(va)
    tag = ''
    if v in COLS:
        tag = 'COL off=%d name=%s' % (dw(v + 4), cstr(dw(v + 0xc) + 8))
    elif v in VTSET:
        tag = 'VT'
    print('0x%x: 0x%08x  %s' % (va, v, tag))

# ---- objdump parse ----
re_line = re.compile(r'^\s*([0-9a-f]+):\t([a-z][a-z0-9]*)\s*(.*)$')
re_mem = re.compile(r'^(-?0x[0-9a-f]+)?\((%[a-z]{3}(?:,%[a-z]{3},\d)?)\)$')
re_imm = re.compile(r'^\$0x([0-9a-f]+)$')

insn = []   # (va, text)
for line in subprocess.Popen(['i686-w64-mingw32-objdump', '-d', '--no-show-raw-insn', IMG],
                             stdout=subprocess.PIPE, text=True, bufsize=1 << 20).stdout:
    m = re_line.match(line)
    if m:
        va = int(m.group(1), 16)
        if 0x401000 <= va < 0x401000 + 0x3df38d:
            insn.append((va, m.group(2) + ' ' + m.group(3).strip()))
print('parsed instructions = %d' % len(insn))
IDX = {va: i for i, (va, _) in enumerate(insn)}

stores = []
for (va, t) in insn:
    if not t.startswith('mov'):
        continue
    mn, _, ops = t.partition(' ')
    if ',' not in ops:
        continue
    a, b = [x.strip() for x in ops.split(',', 1)]
    mi = re_imm.match(a)
    if not mi:
        continue
    mm = re_mem.match(b)
    if not mm:
        continue
    disp = int(mm.group(1), 16) if mm.group(1) else 0
    stores.append((va, mm.group(2), disp, int(mi.group(1), 16)))
vst = [s for s in stores if s[3] in VTSET]
print('A6 store-imm sites total=%d ; storing a VT=%d ; distinct VTs stored=%d' % (
    len(stores), len(vst), len(set(s[3] for s in vst))))

def off_of(vt):
    c = dw(vt - 4)
    return (dw(c + 4) if c in COLS else None), c

strict_ok, strict_bad, nocol = 0, [], 0
for (va, reg, disp, im) in vst:
    off, c = off_of(im)
    if off is None:
        nocol += 1
        continue
    if disp == off:
        strict_ok += 1
    else:
        strict_bad.append((va, reg, disp, im, off))
print('A6 STRICT disp == COL.offset : ok=%d bad=%d nocol=%d' % (strict_ok, len(strict_bad), nocol))
print('A6 strict-violation base regs: ' + str(Counter(x[1] for x in strict_bad).most_common(8)))
print('A6 strict-violation (disp,off) pairs top: ' + str(Counter((x[2], x[4]) for x in strict_bad).most_common(10)))

def fname_of(va):
    off, c = off_of(va)
    return cstr(dw(c + 0xc) + 8) if c in COLS else '?'

print('A6 strict violations, first 25:')
for x in strict_bad[:25]:
    print('  0x%x %s disp=%d imm=0x%x off=%d %s' % (x[0], x[1], x[2], x[3], x[4], fname_of(x[3])))

# ---- per-constructor windows: cluster by nearest 0xCC padding boundary ----
print()
print('=== named constructor windows (instruction-level) ===')
def show(lo, hi, title):
    print('--- %s  0x%x..0x%x ---' % (title, lo, hi))
    for (va, t) in insn:
        if lo <= va < hi:
            extra = ''
            m = re.search(r'\$0x([0-9a-f]+),(-?0x[0-9a-f]+)?\(', t)
            if m:
                v = int(m.group(1), 16)
                if v in VTSET:
                    off, c = off_of(v)
                    d = int(m.group(2), 16) if m.group(2) else 0
                    extra = '    <== VT off=%s %s  %s' % (off, fname_of(v), 'OK' if d == off else 'MISMATCH')
            print('  0x%x  %-40s%s' % (va, t, extra))

show(0x410170, 0x4101b8, 'AbstractClass ctor (card suggestion)')
show(0x43b6d0, 0x43b760, 'BuildingClass ctor region (card suggestion)')
show(0x517ab0 if True else 0, 0x517b60, 'InfantryClass ctor region (card suggestion)')

# ---- VT-level law ----
okv = set()
for (va, reg, disp, im) in vst:
    off, c = off_of(im)
    if off is not None and disp == off:
        okv.add(im)
badset = set(s[3] for s in vst) - okv
print()
print('A6 VT-level strict: stored VTs=%d satisfied=%d unsatisfied=%d' % (len(set(s[3] for s in vst)), len(okv), len(badset)))
print('A6 unsatisfied VTs (name, #stores, disps, offs):')
agg = defaultdict(list)
for (va, reg, disp, im) in vst:
    if im in badset:
        off, c = off_of(im)
        agg[im].append((disp, off))
for im in sorted(badset):
    print('  0x%x %-55s %s' % (im, fname_of(im), agg[im][:6]))
