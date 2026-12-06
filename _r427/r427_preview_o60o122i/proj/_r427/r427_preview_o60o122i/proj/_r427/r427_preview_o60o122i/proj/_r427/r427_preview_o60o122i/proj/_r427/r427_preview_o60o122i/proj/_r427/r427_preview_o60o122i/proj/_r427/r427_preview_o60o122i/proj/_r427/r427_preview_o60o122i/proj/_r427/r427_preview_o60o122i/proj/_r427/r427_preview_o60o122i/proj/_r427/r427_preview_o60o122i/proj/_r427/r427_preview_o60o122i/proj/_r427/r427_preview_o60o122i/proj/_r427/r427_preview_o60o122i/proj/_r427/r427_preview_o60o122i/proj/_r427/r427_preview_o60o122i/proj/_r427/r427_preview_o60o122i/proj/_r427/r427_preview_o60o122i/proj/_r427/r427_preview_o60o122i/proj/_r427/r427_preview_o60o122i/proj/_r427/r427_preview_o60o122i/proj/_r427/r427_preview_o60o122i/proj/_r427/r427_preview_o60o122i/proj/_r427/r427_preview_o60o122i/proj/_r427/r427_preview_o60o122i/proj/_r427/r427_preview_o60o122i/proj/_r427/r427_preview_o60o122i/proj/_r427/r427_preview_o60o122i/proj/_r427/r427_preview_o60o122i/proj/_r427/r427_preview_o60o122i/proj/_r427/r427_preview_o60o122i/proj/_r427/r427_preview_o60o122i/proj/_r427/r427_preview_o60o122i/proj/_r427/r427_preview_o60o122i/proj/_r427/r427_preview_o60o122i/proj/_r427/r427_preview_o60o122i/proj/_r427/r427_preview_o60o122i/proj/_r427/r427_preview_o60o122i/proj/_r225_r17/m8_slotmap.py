#!/usr/bin/env python3
"""R225 M8: four-host slot maps + LCType id structure (runs of 7/7/12/12),
byte-level anchors, and the slot-order rotation finding."""
import sys, re
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L
from collections import Counter

EXP_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
REGS = frozenset('eax ebx ecx edx esi edi ebp'.split())
BASEREG = frozenset('esb eslint'.split())
SITE_T = 0x7daf28
fails = []
def ck(n, c, d=''):
    print(('PASS ' if c else 'FAIL ') + n + ((' | ' + str(d)) if d != '' else ''))
    if not c: fails.append(n)

def is_mem(op):
    o = op.strip()
    return ('[' in o) or o.startswith(('byte ', 'word ', 'dword '))

def simulate(entry, site):
    p, stack, regs, guard = entry, [], {}, 0
    while p < site:
        i = L._insn(p)
        if i is None: return None
        m, o = i.mnemonic, i.op_str
        if m == 'push':
            v = o.strip()
            if v not in ('esi', 'edi', 'ebx', 'ebp'):
                for _ in range(5):
                    if v in regs: v = regs[v]
                    else: break
            stack.append(v)
        elif m == 'pop':
            if not stack: return None
            v = stack.pop()
            if o.strip() in REGS: regs[o.strip()] = v
        elif m == 'add' and o.startswith('esp, 0x'):
            n = int(o.split('0x')[1], 16) // 4
            stack = stack[:max(0, len(stack) - n)]
        elif m == 'lea' and o.startswith('esp, [esp - 0x'):
            n = int(o.split('- 0x')[1].rstrip(']'), 16) // 4
            stack = stack[:max(0, len(stack) - n)]
        elif m == 'lea' and '[' in o:
            d, s = o.split(', ', 1)
            if d.strip() in REGS: regs[d.strip()] = s.strip()
        elif m in ('mov', 'movzx', 'movsx') and ', ' in o:
            d, s = o.split(', ', 1)
            if d.strip() in REGS:
                regs[d.strip()] = (regs.get(s.strip(), s.strip()) if not is_mem(s) else s.strip())
        elif m == 'xor' and ', ' in o:
            d, s = o.split(', ', 1)
            if d.strip() == s.strip(): regs[d.strip()] = '0'
        p = i.address + i.size
        guard += 1
        if guard > 8000: return None
    return stack

def analyze(host, base='esi'):
    body = L.cfg(host, cap=8000)
    addrs = {i.address for i in body}
    sites = [s for s in sorted(L.find_e8_calls_all_text(SITE_T)) if s in addrs]
    movers = [(i.address, i.mnemonic, i.op_str) for i in body
              if i.mnemonic in ('add', 'sub') and i.op_str.split(',')[0].strip() == base]
    bases = {base}
    for i in body:
        if i.mnemonic == 'mov' and i.op_str.startswith(base + ', '):
            bases.add(i.op_str.split(', ', 1)[1].strip()); break
    rows = []
    for s in sites:
        st = simulate(host, s)
        if not st or len(st) < 4:
            rows.append((s, None, None, None, None)); continue
        a1, a2, a3, a4 = st[-1], st[-2], st[-3], st[-4]
        acc = 0
        for a, mn, o in movers:
            if a >= s: break
            v = int(o.split('0x')[1], 16)
            acc += v if mn == 'add' else -v
        off = None
        if a4 in bases: off = acc
        else:
            a2s = a4.replace('dword ptr ', '').replace('word ptr ', '').replace('byte ptr ', '').strip()
            mo = re.match(r'^\[esi(?: \+ (?:0x)?([0-9a-f]+))?\]$', a2s)
            if mo: off = acc + (int(mo.group(1), 16) if mo.group(1) else 0)
        rows.append((s, a1, a2, a3, a4, off))
    return body, rows

print("sha256", L.SHA, L.SHA == EXP_SHA)

print("\n=== I1: 0x7d6146 slot -> id map (43 contiguous dwords) ===")
_, R1 = analyze(0x7d6146)
m = {r[5]: int(r[3], 16) for r in R1 if r[5] is not None}
print("  slots:", len(m))
order = sorted(m)
print("  slot->id:", " ".join('%x:%x' % (k, m[k]) for k in order))
ck("I1a 43 slots, all resolved, contiguous 0x0..0xa8 step 4",
   order == list(range(0, 0xac, 4)) and len(m) == 43, (len(m), hex(order[0]), hex(order[-1])))
blocks = {
    'A 0x0..0x18 (7)': [m[k] for k in range(0x0, 0x1c, 4)],
    'B 0x1c (1)': [m[0x1c]],
    'C 0x20..0x34 (6)': [m[k] for k in range(0x20, 0x38, 4)],
    'D 0x38..0x64 (12)': [m[k] for k in range(0x38, 0x68, 4)],
    'E 0x68..0x94 (12)': [m[k] for k in range(0x68, 0x98, 4)],
    'F 0x98..0x9c (2)': [m[0x98], m[0x9c]],
    'G 0xa0..0xa4 (2)': [m[0xa0], m[0xa4]],
    'H 0xa8 (1)': [m[0xa8]],
}
for k, v in blocks.items():
    print("  %-20s %s" % (k, " ".join('0x%x' % x for x in v)))
ck("I1b week block = 14 slots = 7 abbrev days rotated + day7 + 6 days",
   sorted([m[k] for k in list(range(0, 0x1c, 4)) + [0x1c] + list(range(0x20, 0x38, 4))]) == list(range(0x2a, 0x38)),
   sorted(hex(x) for x in [m[k] for k in list(range(0, 0x1c, 4)) + [0x1c] + list(range(0x20, 0x38, 4))]))
ck("I1c month blocks are exact runs 0x38..0x43 and 0x44..0x4f",
   sorted(m[k] for k in range(0x38, 0x68, 4)) == list(range(0x44, 0x50)) and
   sorted(m[k] for k in range(0x68, 0x98, 4)) == list(range(0x38, 0x44)),
   (sorted(hex(m[k]) for k in range(0x38, 0x68, 4)), sorted(hex(m[k]) for k in range(0x68, 0x98, 4))))
ck("I1d tail slots = 0x28,0x29,0x1f,0x20,0x1003",
   (m[0x98], m[0x9c], m[0xa0], m[0xa4], m[0xa8]) == (0x28, 0x29, 0x1f, 0x20, 0x1003),
   (hex(m[0x98]), hex(m[0x9c]), hex(m[0xa0]), hex(m[0xa4]), hex(m[0xa8])))
ck("I1e slot 0 is NOT the smallest id (rotation exists)", m[0] != min(m.values()), hex(m[0]))

print("\n=== I2: other three hosts' slot maps ===")
for host, base in ((0x7d6624, 'esi'), (0x7d68fb, 'esi'), (0x7d6aa2, 'eax')):
    body, R = analyze(host, base)
    print("  host %s (%d sites):" % (hex(host), len(R)))
    for s, a1, a2, a3, a4, off in R:
        print("     %08x id=%-6s flag=%-2s lcid=%-22s arg4=%-18s off=%s" %
              (s, a3, a1, a2, a4, ('0x%x' % off) if off is not None else 'NA'))

print("\n=== I3: LCType numeric structure over all 62 ids ===")
allids = sorted({int(r[3], 16) for R in (analyze(h, b)[1] for h, b in
                ((0x7d6146, 'esi'), (0x7d6624, 'esi'), (0x7d68fb, 'esi'), (0x7d6aa2, 'eax'))) for r in R})
print("  ids(%d): %s" % (len(allids), " ".join('0x%x' % x for x in allids)))
runs = []
cur = [allids[0]]
for x in allids[1:]:
    if x == cur[-1] + 1:
        cur.append(x)
    else:
        runs.append(cur); cur = [x]
runs.append(cur)
print("  consecutive runs:", [(hex(r[0]), hex(r[-1]), len(r)) for r in runs])

print("\n=== I4: byte anchors ===")
anchors = [
    (0x7d614b, 'movzx eax,[0xb7853e]'), (0x7d6152, 'movzx ecx,[0xb78540]'),
    (0x7d6170, 'lea ecx,[esi+4]'), (0x7d6178, 'push 1'), (0x7d6179, ''),
    (0x7d6473, 'add esi,0xa8'), (0x7d6485, 'call lctype 0x1003'),
    (0x7d6a04, 'add esi,0x2f'), (0x7d6a0f, 'call lctype 0x53'),
    (0x7d691e, 'first site of 0x7d68fb'),
]
for a, note in anchors:
    i = L._insn(a)
    print("  %08x %-24s %s %-24s %s" % (a, i.bytes.hex(), i.mnemonic, i.op_str, note))

print("\n=== CONTROLS ===")
ck("P1 sha256", L.SHA == EXP_SHA)
ck("P2 62 ids distinct", len(allids) == 62, len(allids))
ck("N1 0x7d6146 slot count != 42 and != 44", len(m) not in (42, 44), len(m))
ck("N2 E8 -> 0x7daf29 == 0", len(L.find_e8_calls_all_text(0x7daf29)) == 0)
print("\nFAILS:", fails if fails else "none")
