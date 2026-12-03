#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R293CK/CL lead recalc. One-pass evidence, positive and negative controls."""
import hashlib, json, os, re
import pefile

ROOT = '/home/t628/projects/ra2-campaign-forge'
TSV = ROOT + '/_r281_lead/insn.tsv'
EXE = ROOT + '/ra2bench/gamemd.exe'
SYM = ROOT + '/out/reverse/symbols.json'
OUT = ROOT + '/_r293/r293ck/lead_recalc.txt'

rows = []
with open(TSV, encoding='utf-8', errors='replace') as fh:
    for line in fh:
        p = line.rstrip('\n').split('\t')
        if len(p) >= 4:
            try:
                rows.append((int(p[0], 16), p[1], p[2], p[3]))
            except ValueError:
                pass
by = {a: (b, m, o) for a, b, m, o in rows}
pe = pefile.PE(EXE, fast_load=True)


def raw(va, n):
    for s in pe.sections:
        base = pe.OPTIONAL_HEADER.ImageBase + s.VirtualAddress
        if base <= va < base + max(s.Misc_VirtualSize, s.SizeOfRawData):
            off = s.PointerToRawData + (va - base)
            return pe.__data__[off:off + n]
    return b''


def body(lo, hi):
    return [(a, b, m, o) for a, b, m, o in rows if lo <= a < hi]


def first_ret_body(start):
    bd = []
    idx = None
    for i, r in enumerate(rows):
        if r[0] == start:
            idx = i
            break
    if idx is None:
        return bd
    for a, b, m, o in rows[idx:]:
        bd.append((a, b, m, o))
        if m == 'ret':
            break
    return bd


def direct_callers(target):
    out = []
    for a, b, m, o in rows:
        if m == 'call' and re.fullmatch(r'0x[0-9a-f]+', o):
            if int(o, 16) == target:
                out.append(a)
    return out


lines = []
add = lines.append
add('R293CK/CL LEAD RECALC')
add('corpus rows=' + str(len(rows)))
add('insn.tsv sha256=' + hashlib.sha256(open(TSV, 'rb').read()).hexdigest()[:12])
add('gamemd.exe sha256=' + hashlib.sha256(open(EXE, 'rb').read()).hexdigest()[:12])

add('=== Q1 eight direct 0x7eed20 write sites ===')
writes = []
for a, b, m, o in rows:
    if m == 'mov' and o.startswith('dword ptr [0xabfda0],'):
        writes.append((a, b, o))
writes.sort()
add('direct writes to 0xabfda0 total=' + str(len(writes)))
add('immediate 0x7eed20 count=' + str(sum(1 for a, b, o in writes if o.endswith('0x7eed20'))))
add('immediate 0x7eed40 count=' + str(sum(1 for a, b, o in writes if o.endswith('0x7eed40'))))
for a, b, o in writes:
    add('%08x %s %s' % (a, b, o))
sites = [0x5d5af1, 0x5d5e45, 0x5d5ea5, 0x5d5f01, 0x5d604d, 0x5d60a0, 0x5d6181, 0x5d61d4]
for s in sites + [0x5d5b28]:
    pos = next(i for i, r in enumerate(rows) if r[0] == s)
    bd = []
    for a, b, m, o in rows[pos:]:
        bd.append((a, b, m, o))
        if m == 'ret':
            break
    calls = [o for x, b, m, o in bd if m == 'call']
    target_hits = [t for t in ('0x7c8e17', '0x7c8b3d', '0x5d86d0', '0x5d89f0') if t in calls]
    add('site=%08x insns=%d end=%08x calls=%s allocator_or_init_hits=%s' %
        (s, len(bd), bd[-1][0], ','.join(calls), ','.join(target_hits) if target_hits else 'NONE'))

add('=== Q1 allocator and initializer chains ===')
for lo, hi, name in [(0x7c8e17, 0x7c8e25, 'alloc_thunk'), (0x7c9442, 0x7c946e, 'alloc_inner'),
                     (0x7c8b3d, 0x7c8b48, 'free_thunk'), (0x7c93e8, 0x7c9422, 'free_inner')]:
    bd = body(lo, hi)
    add('%s %08x..%08x insns=%d calls=%s' %
        (name, lo, hi - 1, len(bd), ','.join(o for a, b, m, o in bd if m == 'call')))
for t in [0x7c8e17, 0x7c9442, 0x7c946e, 0x7c8b3d, 0x7c93e8, 0x7c978a, 0x5d86d0]:
    v = direct_callers(t)
    add('callers %08x=%d first=%s' % (t, len(v), ','.join(hex(x) for x in v[:8])))
init = body(0x5d86d0, 0x5d872b)
add('init_5d86d0 insns=%d ret=%s' % (len(init), [(hex(a), b) for a, b, m, o in init if m == 'ret']))
add('init_vptr_writes=' + str([(hex(a), b) for a, b, m, o in init if m == 'mov' and o.startswith('dword ptr [esi]')]))
add('init_capacity_count=' + str([(hex(a), b, o) for a, b, m, o in init if '[esi + 0x14]' in o or '[esi + 0x10]' in o]))
for a in [0x5d874a, 0x5d8751, 0x5d8752, 0x5d8795, 0x5d8798, 0x5d8799, 0x5d8700, 0x5d8703, 0x5d8704]:
    add('chain %08x %s %s %s' % ((a,) + by[a]))

add('=== Q2 two slot2 bodies ===')
for lo, hi, name in [(0x5d8730, 0x5d87e0, 'derived'), (0x5d8590, 0x5d863c, 'base')]:
    bd = body(lo, hi)
    add('%s insns=%d first=%08x last=%08x' % (name, len(bd), bd[0][0], bd[-1][0]))
    add('%s rets=%s' % (name, [(hex(a), b) for a, b, m, o in bd if m == 'ret']))
    add('%s calls=%s' % (name, [(hex(a), o) for a, b, m, o in bd if m == 'call']))
    add('%s plus10=%s' % (name, [(hex(a), b, o) for a, b, m, o in bd if '[esi + 0x10]' in o]))
    add('%s plus14=%s' % (name, [(hex(a), b, o) for a, b, m, o in bd if '[esi + 0x14]' in o]))
    add('%s stream=%s' % (name, ' | '.join('%06x:%s:%s:%s' % r for r in bd)))

classes = json.load(open(SYM, encoding='utf-8'))['classes']
for va in ('007EED20', '007EED40'):
    names = [n for n, c in classes.items() if c.get('vtable_va') == va]
    add('symbol vtable %s names=%s entries=%s' % (va, names, [classes[n] for n in names]))
for va in [0x7eed1c, 0x7eed3c]:
    r = raw(va, 32)
    add('vtable %08x bytes=%s slots=%s' % (va, r.hex(), [hex(int.from_bytes(r[i:i + 4], 'little')) for i in range(0, 32, 4)]))

text = [s for s in pe.sections if s.Name.rstrip(b'\0') == b'.text'][0]
exe = open(EXE, 'rb').read()
lo, hi = text.PointerToRawData, text.PointerToRawData + text.SizeOfRawData
for tgt in [0x5d8730, 0x5d8590, 0x5d86d0]:
    rh = []
    for i in range(lo, hi - 5):
        if exe[i] in (0xe8, 0xe9):
            rel = int.from_bytes(exe[i + 1:i + 5], 'little', signed=True)
            src = 0x400000 + text.VirtualAddress + (i - lo)
            if src + 5 + rel == tgt:
                rh.append(hex(src))
    lh = [hex(a) for a, b, m, o in rows if m in ('call', 'jmp') and o == hex(tgt)]
    add('edges %08x raw=%d lite=%d sites=%s' % (tgt, len(rh), len(lh), ','.join(rh + lh)))
for va in [0x7c8e17, 0x7c9442, 0x7c8b3d, 0x7c93e8, 0x5d86d0, 0x5d8730, 0x5d8590]:
    add('pe %08x %s' % (va, raw(va, 32).hex()))

add('=== controls and self-check ===')
checks = [
    ('positive 5d5af1 write', by.get(0x5d5af1, ('', '', ''))[0] == 'c705a0fdab0020ed7e00'),
    ('positive 5d5b28 write', by.get(0x5d5b28, ('', '', ''))[0] == 'c705a0fdab0040ed7e00'),
    ('positive 5d86d0 one caller', len(direct_callers(0x5d86d0)) == 1 and direct_callers(0x5d86d0)[0] == 0x5d7d08),
    ('positive derived plus10', any('[esi + 0x10]' in o for a, b, m, o in body(0x5d8730, 0x5d87e0))),
    ('negative base plus10', not any('[esi + 0x10]' in o or '[esi + 0x14]' in o for a, b, m, o in body(0x5d8590, 0x5d863c))),
    ('negative derived direct edges', len(direct_callers(0x5d8730)) == 0),
    ('negative base direct edges', len(direct_callers(0x5d8590)) == 0),
    ('negative eight sites no derived-allocator', all(not any(o in ('0x7c8e17', '0x7c8b3d', '0x5d86d0') for a2, b2, m2, o in first_ret_body(s)) for s in sites)),
]
for name, ok in checks:
    add('%s %s' % ('PASS' if ok else 'FAIL', name))
txt = '\n'.join(lines) + '\n'
assert '`' not in txt and '\r' not in txt
os.makedirs(os.path.dirname(OUT), exist_ok=True)
open(OUT, 'w', encoding='utf-8', newline='\n').write(txt)
print(txt)
print('OUTPUT', OUT, 'lines', len(lines) + 1, 'backticks', txt.count('`'), 'CR', txt.count('\r'))
