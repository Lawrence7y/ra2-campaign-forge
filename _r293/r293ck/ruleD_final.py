#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R293 rule-D recalculation of audit disputes. One pass, positive and negative controls."""
import hashlib, os, re
import pefile

ROOT = '/home/t628/projects/ra2-campaign-forge'
TSV = ROOT + '/_r281_lead/insn.tsv'
EXE = ROOT + '/ra2bench/gamemd.exe'
OUT = ROOT + '/_r293/r293ck/ruleD_final.txt'
rows = []
with open(TSV, encoding='utf-8', errors='replace') as fh:
    for line in fh:
        p = line.rstrip('\n').split('\t')
        if len(p) >= 4:
            try:
                rows.append((int(p[0], 16), p[1], p[2], p[3]))
            except ValueError:
                pass
idx = {r[0]: i for i, r in enumerate(rows)}
by = {r[0]: (r[1], r[2], r[3]) for r in rows}


def window(start, stop):
    return [r for r in rows if start <= r[0] < stop]


def full_from(start, maxn=80):
    out = []
    pos = idx.get(start)
    if pos is None:
        return out
    for r in rows[pos:]:
        out.append(r)
        if len(out) >= maxn:
            break
        if r[2] == 'ret' and len(out) > 1:
            pass
    return out


def callers(target):
    return [a for a, b, m, o in rows if m == 'call' and o == hex(target)]


lines = []
add = lines.append
add('R293 RULE D FINAL RECHECK')
add('rows=%d insn_sha=%s exe_sha=%s' %
    (len(rows), hashlib.sha256(open(TSV, 'rb').read()).hexdigest()[:12],
     hashlib.sha256(open(EXE, 'rb').read()).hexdigest()[:12]))

add('=== D1 0x5d89f0 full body and allocator reach ===')
bd89 = window(0x5d89f0, 0x5d8a40)
rets89 = [(hex(a), b) for a, b, m, o in bd89 if m == 'ret']
calls89 = [(hex(a), o) for a, b, m, o in bd89 if m == 'call']
add('body_5d89f0 insns=%d rets=%s calls=%s' % (len(bd89), rets89, calls89))
for a, b, m, o in bd89:
    add('%08x %s %s %s' % (a, b, m, o))
add('D1 verdict=%s' % ('CONFIRMED_AUDIT' if len(rets89) == 2 and ('0x7c8e17',) in [(o,) for a, o in calls89] else 'NOT_CONFIRMED'))

add('=== D2 0x7c93e8 full body ===')
bd93 = window(0x7c93e8, 0x7c9440)
rets93 = [(hex(a), b) for a, b, m, o in bd93 if m == 'ret']
calls93 = [(hex(a), o) for a, b, m, o in bd93 if m == 'call']
add('body_7c93e8 insns=%d rets=%s calls=%s' % (len(bd93), rets93, calls93))
for a, b, m, o in bd93:
    add('%08x %s %s %s' % (a, b, m, o))
add('D2 verdict=%s' % ('CONFIRMED_AUDIT' if len(rets93) == 2 and any('[0x7e127c]' in o for a, b, m, o in bd93) else 'NOT_CONFIRMED'))

add('=== D3 0xabfda0 classification ===')
imm20 = [a for a, b, m, o in rows if m == 'mov' and o == 'dword ptr [0xabfda0], 0x7eed20']
imm40 = [a for a, b, m, o in rows if m == 'mov' and o == 'dword ptr [0xabfda0], 0x7eed40']
regw = [a for a, b, m, o in rows if m == 'mov' and o == 'dword ptr [0xabfda0], edi']
addrld = [a for a, b, m, o in rows if m == 'mov' and o in ('eax, 0xabfda0', 'ecx, 0xabfda0')]
memrd = [a for a, b, m, o in rows if m == 'mov' and o in ('eax, dword ptr [0xabfda0]', 'edx, dword ptr [0xabfda0]')]
add('imm20=%d %s' % (len(imm20), ','.join(hex(a) for a in imm20)))
add('imm40=%d %s' % (len(imm40), ','.join(hex(a) for a in imm40)))
add('regw=%d %s' % (len(regw), ','.join(hex(a) for a in regw)))
add('addrld=%d %s' % (len(addrld), ','.join(hex(a) for a in addrld)))
add('memrd=%d %s' % (len(memrd), ','.join(hex(a) for a in memrd)))
add('D3 verdict=%s' % ('CONFIRMED_AUDIT' if (len(imm20), len(imm40), len(regw), len(addrld), len(memrd)) == (8, 1, 8, 10, 2) else 'NOT_CONFIRMED'))

add('=== D4 reg-write source loads ===')
for site in [0x5d5f3d, 0x5d79f5, 0x5d7a20, 0x5d7e58]:
    add('%08x %s %s %s' % ((site,) + by.get(site, ('', '', ''))))
add('D4 verdict=%s' % ('CONFIRMED_AUDIT' if all(by.get(a, ('', '', ''))[2].endswith('0x7eed20') for a in [0x5d5f3d, 0x5d79f5, 0x5d7a20, 0x5d7e58]) else 'NOT_CONFIRMED'))

add('=== D5 loop back-edge segment around 0x5d6048 ===')
for a, b, m, o in window(0x5d6020, 0x5d6060):
    add('%08x %s %s %s' % (a, b, m, o))
add('D5 verdict=%s' % ('CONFIRMED_AUDIT' if (0x5d6048 in by and by[0x5d6048][2] == '0x5d89f0') else 'NOT_CONFIRMED'))

add('=== D6 PE bytes for disputed windows ===')
pe = pefile.PE(EXE, fast_load=True)


def raw(va, n):
    for s in pe.sections:
        base = pe.OPTIONAL_HEADER.ImageBase + s.VirtualAddress
        if base <= va < base + max(s.Misc_VirtualSize, s.SizeOfRawData):
            off = s.PointerToRawData + (va - base)
            return pe.__data__[off:off + n]
    return b''


for va in [0x5d89f0, 0x7c93e8, 0x5d6048, 0x5d8a25]:
    add('%08x %s' % (va, raw(va, 24).hex()))

add('=== positive and negative controls ===')
checks = [
    ('D1 5d89f0 two rets', len(rets89) == 2),
    ('D1 5d89f0 allocator call', ('0x7c8e17',) in [(o,) for a, o in calls89]),
    ('D2 7c93e8 two rets', len(rets93) == 2),
    ('D2 7c93e8 indirect free', any('[0x7e127c]' in o for a, b, m, o in bd93)),
    ('D3 counts', (len(imm20), len(imm40), len(regw), len(addrld), len(memrd)) == (8, 1, 8, 10, 2)),
    ('D4 four source loads', all(by.get(a, ('', '', ''))[2].endswith('0x7eed20') for a in [0x5d5f3d, 0x5d79f5, 0x5d7a20, 0x5d7e58])),
    ('D5 backedge call', 0x5d6048 in by and by[0x5d6048][2] == '0x5d89f0'),
    ('negative slot2 zero callers', len(callers(0x5d8730)) == 0 and len(callers(0x5d8590)) == 0),
]
for name, ok in checks:
    add('%s %s' % ('PASS' if ok else 'FAIL', name))
txt = '\n'.join(lines) + '\n'
assert '`' not in txt and '\r' not in txt
os.makedirs(os.path.dirname(OUT), exist_ok=True)
open(OUT, 'w', encoding='utf-8', newline='\n').write(txt)
print(txt)
print('OUTPUT', OUT, 'lines', len(lines) + 1, 'PASS', sum(1 for n, ok in checks if ok), 'FAIL', sum(1 for n, ok in checks if not ok))
