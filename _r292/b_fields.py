#!/usr/bin/env python3
# R292-B compact evidence script. Sources: _r281_lead/insn.tsv, _r287b/lib.py.
# Positive evidence: enumerate allocation pairs, descriptor field writes, field access sites.
# Negative controls: (1) all push 0x85 to call 0x7c8e17 pairs are listed; (2) global write sites
# are distinguished from descriptor fields by their base operand, not by offset alone.
import re, sys, collections
sys.path.insert(0, '_r287b')
import lib
P = '_r281_lead/insn.tsv'
R = []
for ln in open(P, encoding='utf-8', errors='replace'):
    p = ln.rstrip('\n').split('\t', 3)
    if len(p) == 4:
        try: R.append((int(p[0], 16), p[1], p[2], p[3]))
        except ValueError: pass

def fmt(r): return '%08x  %-18s  %s %s' % r

# --- anti-control: every push 0x85 paired with a nearby allocator call ---
pairs = []
for i, r in enumerate(R):
    if r[2] == 'push' and r[3] == '0x85':
        for j in range(i + 1, i + 8):
            if R[j][2] == 'call' and R[j][3] == '0x7c8e17':
                pairs.append((i, j)); break
            if R[j][2] == 'ret': break
print('=== ANTI-CONTROL 1: push 0x85 -> call 0x7c8e17 ===')
print('total_push85=%d total_alloc_calls=%d pairs=%d' % (
    sum(1 for r in R if r[2] == 'push' and r[3] == '0x85'),
    sum(1 for r in R if r[2] == 'call' and r[3] == '0x7c8e17'), len(pairs)))
for i, j in pairs:
    seg = R[j:j + 100]
    ctor = any(q[2] == 'call' and q[3] == '0x53ecb0' for q in seg[:90])
    print('push=%08x call=%08x ctor28=%s' % (R[i][0], R[j][0], ctor))
    if ctor:
        for q in seg[:90]:
            if re.search(r'dword ptr \[(e[a-d]x|e[sd]i) \+ 0x(4b|53|73|4f|57|5b|5f|63|67|6b|6f)\]', q[3], re.I):
                print('   ', fmt(q))

# --- positive: exact field access sites, grouped by offset ---
print('\n=== FIELD ACCESS SITES (exact single-offset access only) ===')
for off in (0x4b, 0x4f, 0x53, 0x57, 0x5b, 0x5f, 0x63, 0x67, 0x6b, 0x6f, 0x73):
    rx = re.compile(r'dword ptr \[[^]]+ \+ 0x%02x\]' % off, re.I)
    hits = [r for r in R if rx.search(r[3]) and 0x400000 <= r[0] < 0x800000]
    print('\n+0x%02x n=%d' % (off, len(hits)))
    for r in hits: print(' ', fmt(r))

# --- positive: global write sites with source operands ---
print('\n=== GLOBAL EXACT WRITES ===')
for g in ('a8b380', 'a8b394', 'a8b3ac'):
    rx = re.compile(r'\[0x%s\]' % g, re.I)
    print('\n0x%s' % g)
    for i, r in enumerate(R):
        if rx.search(r[3]) and r[2] in ('mov', 'inc', 'add', 'sub'):
            m = re.search(r'\[0x%s\],\s*(\w+)' % g, r[3], re.I)
            src = m.group(1) if m else '-'
            print(' %08x %s %s src=%s' % (r[0], r[1], r[3], src))
            # immediate string literal in the preceding 10 instructions
            strs = []
            for q in R[max(0, i - 10):i + 1]:
                if q[2] in ('push', 'mov', 'lea'):
                    m2 = re.search(r'0x(8[0-9a-f]{5})', q[3], re.I)
                    if m2:
                        va = int(m2.group(1), 16)
                        d = lib.rd(va, 64)
                        s = ''
                        for c in d:
                            if 32 <= c < 127: s += chr(c)
                            else: break
                        if s: strs.append('%08x=%r' % (va, s))
            if strs: print('     literals:', ' '.join(sorted(set(strs))))

# --- self-tests ---
assert len(R) == 1392706, 'unexpected ledger row count'
assert len([r for r in R if r[2] == 'push' and r[3] == '0x85']) == 30
assert len(pairs) == 29
assert any(r[0] == 0x5b70ea and r[3] == 'dword ptr [esi + 0x4b], eax' for r in R)
assert any(r[0] == 0x687f2d and r[3] == 'dword ptr [ecx + 0x4b], -3' for r in R)
assert any(r[0] == 0x5b70f6 and r[3] == 'dword ptr [esi + 0x73], ebx' for r in R)
print('\nSELFTEST PASS rows=%d pairs=%d' % (len(R), len(pairs)))
