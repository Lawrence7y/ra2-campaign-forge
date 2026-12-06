#!/usr/bin/env python3
"""R225 M14: per-category init-guard globals family (0xb782a4 / 0xb782a8 / 0xb782ac
/ 0xb782b0 / 0xb782b4) - static values, reader/writer split, and the six
category init function heads."""
import sys
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L
from collections import Counter

EXP_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
fails = []
def ck(n, c, d=''):
    print(('PASS ' if c else 'FAIL ') + n + ((' | ' + str(d)) if d != '' else ''))
    if not c: fails.append(n)

print("sha256", L.SHA, L.SHA == EXP_SHA)

GUARDS = [0xb782a0, 0xb782a4, 0xb782a8, 0xb782ac, 0xb782b0, 0xb782b4]
print("\n=== M1: guard globals ===")
lo, hi = L.TLO, L.THI
o0 = L.off_of(lo); blob = L._DATA[o0:o0 + (hi - lo)]
def all_refs(g):
    """all little-endian 4-byte occurrences of g anywhere in .text, mapped to the
    instruction that starts (at most 1 byte earlier) at that spot."""
    needle = (g & 0xffffffff).to_bytes(4, 'little')
    out = []
    k = blob.find(needle)
    while k >= 0:
        va = lo + k
        for back in range(0, 4):
            i = L._insn(va - back) if va - back >= lo else None
            if i and i.address <= va < i.address + i.size:
                out.append((i.address, i.mnemonic + ' ' + i.op_str,
                            'W' if i.address + i.size >= va + 4 and i.op_str.split(',')[0].strip().startswith(('dword ptr [0x', 'byte ptr [0x')) else 'R'))
                break
        k = blob.find(needle, k + 1)
    return out

for g in GUARDS:
    refs = all_refs(g)
    d = L.dword(g)
    print("  %08x static=%-6s refs=%-3d %s" % (g, hex(d), len(refs), refs))

print("\n=== M2: six category init heads (first 4 insns) ===")
for name, fn in (('LC_ALL', 0x7ce046), ('LC_COLLATE', 0x7d6ce7), ('LC_CTYPE', 0x7d6aa2),
                 ('LC_MONETARY', 0x7d6830), ('LC_NUMERIC', 0x7d6624), ('LC_TIME', 0x7d60b5)):
    a = fn
    head = []
    for _ in range(5):
        i = L._insn(a)
        if i is None: break
        head.append('%s %s' % (i.mnemonic, i.op_str)); a = i.address + i.size
    print("  %-12s %08x  %s" % (name, fn, ' ; '.join(head)))

print("\n=== M3: guard -> category mapping ===")
mapping = {}
for name, fn in (('LC_CTYPE', 0x7d6aa2), ('LC_MONETARY', 0x7d6830), ('LC_NUMERIC', 0x7d6624), ('LC_TIME', 0x7d60b5)):
    b = L.cfg(fn, cap=4000)
    gs = sorted({m.group(0) for i in b for m in [__import__('re').search(r'0xb78[0-9a-f]{3}', i.op_str)] if m})
    print("  %-12s %s" % (name, gs))
    mapping[name] = gs
ck("M3a each of the four categories reads exactly one distinct 0xb782xx guard",
   len({tuple(v) for v in mapping.values()}) == 4, mapping)

print("\n=== CONTROLS ===")
ck("P1 sha256", L.SHA == EXP_SHA)
ck("N1 all six guards lie in .data", all(L.sec_of(g) == '.data' for g in GUARDS), [L.sec_of(g) for g in GUARDS])
ck("N2 guard globals are 4 apart", all(GUARDS[i + 1] - GUARDS[i] == 4 for i in range(len(GUARDS) - 1)))
print("\nFAILS:", fails if fails else "none")
