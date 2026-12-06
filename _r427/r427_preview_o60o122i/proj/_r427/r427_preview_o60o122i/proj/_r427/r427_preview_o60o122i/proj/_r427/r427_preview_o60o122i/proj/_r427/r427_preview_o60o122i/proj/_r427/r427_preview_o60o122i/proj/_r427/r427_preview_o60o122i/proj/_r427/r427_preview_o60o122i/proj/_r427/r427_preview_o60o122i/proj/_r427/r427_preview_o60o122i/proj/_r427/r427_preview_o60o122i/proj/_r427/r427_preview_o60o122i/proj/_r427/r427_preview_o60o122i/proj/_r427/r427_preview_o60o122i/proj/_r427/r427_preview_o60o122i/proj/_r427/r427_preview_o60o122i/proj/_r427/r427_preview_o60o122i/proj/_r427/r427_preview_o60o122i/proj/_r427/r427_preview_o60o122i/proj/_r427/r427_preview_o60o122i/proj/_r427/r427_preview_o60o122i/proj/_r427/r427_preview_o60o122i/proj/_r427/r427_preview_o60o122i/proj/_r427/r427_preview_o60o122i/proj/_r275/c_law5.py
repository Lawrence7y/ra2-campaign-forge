# c_law5.py -- A6 final: resolve base-register origin for every non-exact VT store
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

re_line = re.compile(r'^\s*([0-9a-f]+):\t([a-z][a-z0-9]*)\s*(.*)$')
re_mem = re.compile(r'^(-?0x[0-9a-f]+)?\((%[a-z]{3})\)$')
re_imm = re.compile(r'^\$0x([0-9a-f]+)$')
re_lea = re.compile(r'^(-?0x[0-9a-f]+)?\((%[a-z]{3})\),\s*(%[a-z]+)$')
re_addsub = re.compile(r'^\$0x([0-9a-f]+),\s*(%[a-z]+)$')
re_movrr = re.compile(r'^(%[a-z]+),\s*(%[a-z]+)$')

insn = []
for line in subprocess.Popen(['i686-w64-mingw32-objdump', '-d', '--no-show-raw-insn', IMG],
                             stdout=subprocess.PIPE, text=True, bufsize=1 << 20).stdout:
    m = re_line.match(line)
    if m:
        va = int(m.group(1), 16)
        if 0x401000 <= va < 0x401000 + 0x3df38d:
            insn.append((va, m.group(2), m.group(3).strip()))
print('instructions parsed = %d' % len(insn))
IDX = {va: i for i, (va, _, _) in enumerate(insn)}

stores = []
for i, (va, mn, ops) in enumerate(insn):
    if not mn.startswith('mov'):
        continue
    if ',' not in ops:
        continue
    a, b = [x.strip() for x in ops.split(',', 1)]
    mi = re_imm.match(a)
    if not mi:
        continue
    mm = re_mem.match(b)
    if not mm:
        continue
    stores.append((i, va, mm.group(2), int(mm.group(1), 16) if mm.group(1) else 0, int(mi.group(1), 16)))
vst = [s for s in stores if s[4] in VTSET]
print('VT direct mov-imm stores = %d ; distinct VTs = %d' % (len(vst), len(set(s[4] for s in vst))))

def off_of(vt):
    c = dw(vt - 4)
    return dw(c + 4) if c in COLSET else None

def resolve(i, reg, depth=0):
    """walk backwards in the same basic block; return (kind, delta) for reg's constant part"""
    seen = set()
    j = i - 1
    steps = 0
    while j >= 0 and steps < 60:
        va, mn, ops = insn[j]
        steps += 1
        if mn in ('ret', 'retq', 'jmp', 'int3') or mn.startswith('j') or mn in ('call', 'calll'):
            return ('barrier', 0)
        m = re_lea.match(ops)
        if m and mn == 'lea':
            d = int(m.group(1), 16) if m.group(1) else 0
            if m.group(3) == reg:
                return ('lea', d)
        m = re_addsub.match(ops)
        if m and mn in ('add', 'sub'):
            if m.group(2) == reg:
                v = int(m.group(1), 16)
                return ('add' if mn == 'add' else 'sub', v if mn == 'add' else -v)
        m = re_movrr.match(ops)
        if m and mn.startswith('mov'):
            if m.group(2) == reg:
                src = m.group(1)
                r2 = resolve(j, src, depth + 1) if depth < 3 else ('barrier', 0)
                if r2[0] in ('lea', 'add', 'sub'):
                    return r2
                return ('mov', 0)
        if reg in ops.split(',')[-1]:
            return ('other', 0)
        j -= 1
    return ('none', 0)

exact = 0
expl = Counter()
detail = []
for (i, va, reg, disp, im) in vst:
    off = off_of(im)
    if off is None:
        expl['noCOL'] += 1
        continue
    if disp == off:
        exact += 1
        expl['exact'] += 1
        continue
    k, d = resolve(i, reg)
    explained = False
    if k in ('lea', 'add', 'sub') and d != 0:
        if disp + d == off:
            expl['preoffset_ok'] += 1
            explained = True
        elif disp - d == off:
            expl['preoffset_ok'] += 1
            explained = True
        else:
            expl['preoffset_miss'] += 1
    else:
        expl['unresolved_' + k] += 1
    detail.append((va, reg, disp, im, off, k, d, explained))

print('A6 site-level: exact=%d  pre-offset-base explained=%d  pre-offset-miss=%d  unresolved=%s' % (
    expl['exact'], expl['preoffset_ok'], expl['preoffset_miss'],
    {k: v for k, v in expl.items() if k.startswith('unresolved')}))
print('A6 site-level totals: %d' % len(vst))

# VT-level
okv = set()
for (i, va, reg, disp, im) in vst:
    off = off_of(im)
    if off is None:
        continue
    if disp == off:
        okv.add(im)
        continue
    k, d = resolve(i, reg)
    if k in ('lea', 'add', 'sub') and (disp + d == off or disp - d == off):
        okv.add(im)
stv = set(s[4] for s in vst)
print()
print('A6 VT-level (site-exact OR pre-offset-base explained): %d / %d stored' % (len(okv & stv), len(stv)))
print('A6 VT-level unsatisfied = %d' % len(stv - okv))
for v in sorted(stv - okv):
    rows = [(hex(s[1]), s[2], s[3], off_of(s[4]), resolve(s[0], s[2])) for s in vst if s[4] == v]
    print('  0x%x %-40s off=%-5d sites=%s' % (v, (NAME.get(dw(v - 4)) or '?')[:40], off_of(v), rows[:4]))
print()
print('A6 VTs never stored by mov-imm = %d (of 1214)' % (len(VTSET - stv)))
# alternative store pattern for those: mov $imm,%reg ... mov %reg,disp(%base)
alt = {}
for i, (va, mn, ops) in enumerate(insn):
    if not mn.startswith('mov'):
        continue
    if ',' not in ops:
        continue
    a, b = [x.strip() for x in ops.split(',', 1)]
    mi = re_imm.match(a)
    mm = re_mem.match(b)
    if mi and not mm:
        v = int(mi.group(1), 16)
        if v in VTSET and v not in stv:
            alt.setdefault(v, []).append((va, b))
print('A6 of those, loaded into a register via mov $imm,%%reg : %d' % len(alt))
print('A6 never appearing as any immediate operand = %d' % len([v for v in VTSET if v not in stv and v not in alt]))
