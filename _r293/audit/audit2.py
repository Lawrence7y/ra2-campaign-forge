#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R293-C audit stage 2: object identity of 0xabfda0, vptr evidence, +0x28 membership test.

Two passes over insn.tsv. Small PE windows. No backticks in output.
"""
import re
import pefile

TSV = '_r281_lead/insn.tsv'
EXE = 'ra2bench/gamemd.exe'
IB = 0x400000
OUT = '_r293/audit/audit2.txt'
L = []
def e(s=''):
    L.append(s)

pe = pefile.PE(EXE, fast_load=True)
def pe_bytes(va, n):
    return pe.get_data(va - IB, n)
def dwords(va, n):
    b = pe_bytes(va, n * 4)
    return [int.from_bytes(b[i*4:i*4+4], 'little') for i in range(n)] if b else []
secs = [(''.join(chr(c) for c in s.Name).rstrip('\x00'), IB + s.VirtualAddress,
         IB + s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData)) for s in pe.sections]
def sec_of(va):
    for nm, lo, hi in secs:
        if lo <= va < hi:
            return nm
    return 'NONE'

TOK = re.compile(r'0x([0-9a-fA-F]+)')
def toks(ops):
    return [int(x, 16) for x in TOK.findall(ops)]

# ---------- pass 1 ----------
SLOT_RANGES = {
    'slot0': (0x5d8900, 0x5d8947), 'slot1': (0x5d8550, 0x5d858c),
    'slot2': (0x5d8730, 0x5d87de), 'slot3': (0x5d8110, 0x5d813a),
    'slot4': (0x5d87e0, 0x5d8804), 'slot5': (0x5d8140, 0x5d8159),
    'slot6': (0x5d8160, 0x5d816b),
}
body_addrs = set()
for lo, hi in SLOT_RANGES.values():
    for a in range(lo, hi + 1):
        body_addrs.add(a)

refs_a0 = []            # index into global list, with context
glob_hist = {}          # addr in abfd00..abfe00 -> count
win = {}                # rows of ctor window
prev_lines = []
jump_in = []            # (src addr, mnem, target)
newsizes = []           # push imm ; call alloc
allrows_count = 0
ROW = []                # we need contexts: keep rolling buffer of last 10 parsed rows

def rowiter():
    with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
        for lineno, line in enumerate(f, 1):
            p = line.rstrip('\n').split('\t')
            if len(p) != 4:
                continue
            try:
                a = int(p[0], 16)
            except ValueError:
                continue
            yield lineno, a, p[1], p[2], p[3]

for lineno, a, b, mn, op in rowiter():
    allrows_count += 1
    tk = toks(op)
    for t in tk:
        if 0xabfd00 <= t < 0xabfe00:
            glob_hist[t] = glob_hist.get(t, 0) + 1
    if 0xabfda0 in tk:
        refs_a0.append((lineno, a, b, mn, op, list(prev_lines)))
    if mn.startswith('j'):
        for t in tk:
            if t in body_addrs:
                jump_in.append((a, mn, t))
    if mn == 'call' and op.strip() == '0x7c8e17' and prev_lines:
        pl = prev_lines[-1]
        newsizes.append((hex(a), pl[1], pl[2], pl[3]))
    if 0x5d5900 <= a <= 0x5d6300:
        win[a] = (lineno, b, mn, op)
    prev_lines.append((hex(a), b, mn, op))
    if len(prev_lines) > 10:
        prev_lines.pop(0)

e('===== A0 object identity of 0xabfda0 (vptr evidence) =====')
e('PE dwords 0x7eed14..0x7eed60 (step 4):')
d = dwords(0x7eed14, 20)
for i, v in enumerate(d):
    e('   [0x%x] = 0x%x' % (0x7eed14 + i*4, v))
e('dword[0x7eed1c] = 0x%x' % d[2])
col = dwords(0x806f28, 6)
e('COL at 0x806f28: signature=0x%x offset=0x%x cdOffset=0x%x pTD=0x%x pCD=0x%x  sec=%s' %
  (col[0], col[1], col[2], col[3], col[4], sec_of(0x806f28)))
e('bytes 0x806f38: ' + pe_bytes(0x806f38, 8).hex())
e('class name at pTD 0x%x + 8:' % col[3])
try:
    nm = pe_bytes(col[3] + 8, 40)
    e('   raw=' + nm.hex())
    e('   ascii=' + ''.join(chr(c) if 32 <= c < 127 else '.' for c in nm))
except Exception as ex:
    e('   read failed %s' % ex)
e('PE dword[0x7eed20] = 0x%x  (object vptr target per mov [0xabfda0],0x7eed20)' % dwords(0x7eed20, 1)[0])
e('PE dword[0x7eed40] = 0x%x  (second vptr written to 0xabfda0 at 0x5d5b28)' % dwords(0x7eed40, 1)[0])
e('PE dwords 0x7eed40..0x7eed70: ' + ' '.join('0x%x' % x for x in dwords(0x7eed40, 12)))
e('PE dwords 0x7eed20..0x7eed40: ' + ' '.join('0x%x' % x for x in dwords(0x7eed20, 8)))
e('PE dword[0x7eed1c] COL ptr = 0x%x ; PE dword[0x7eed3c] = 0x%x ; 0x7eed4c = 0x%x' %
  (dwords(0x7eed1c, 1)[0], dwords(0x7eed3c, 1)[0], dwords(0x7eed4c, 1)[0]))
e('PE dword[0x7eed08]=0x%x  dword[0x7eed10]=0x%x (as float pairs)' % (dwords(0x7eed08,1)[0], dwords(0x7eed10,1)[0]))
e('')

e('===== A0b vptr stores into 0xabfda0 and thiscall pattern (context of all 29 refs) =====')
for lineno, a, b, mn, op, ctx in refs_a0:
    e('line=%d addr=0x%x %-18s %-6s %s' % (lineno, a, b, mn, op))
    for c in ctx[-3:]:
        e('      prev 0x%s %-18s %-6s %s' % (c[0][2:], c[1], c[2], c[3]))
e('')

e('===== A0c global footprint histogram 0xabfd00..0xabfdff =====')
for k in sorted(glob_hist):
    e('   0x%x  n=%d  delta_vs_base=%s' % (k, glob_hist[k],
      ('+0x%x' % (k - 0xabfda0)) if k >= 0xabfda0 else ('-0x%x' % (0xabfda0 - k))))
e('')

e('===== A0d ctor window 0x5d5900..0x5d6300 (vptr init and allocation size) =====')
for a in sorted(win):
    ln, b, mn, op = win[a]
    e('   0x%x %-18s %-6s %s' % (a, b, mn, op))
e('')

e('===== A0e operator-new call sites and preceding push imm (size candidates) =====')
for t in newsizes:
    e('   0x%s %-18s %-6s %s' % t)
e('')

e('===== A6b external jump targets landing inside slot bodies =====')
for a, mn, t in jump_in:
    src_in = any(lo <= a <= hi for lo, hi in SLOT_RANGES.values())
    e('   0x%x %s -> 0x%x  source_inside_some_body=%s' % (a, mn, t, src_in))
e('total jump targets into slot bodies = %d' % len(jump_in))
e('')

# ---------- pass 2: bodies of thiscall targets ----------
e('===== A0f thiscall targets following mov ecx,0xabfda0 -> do they touch [this+0x28]? =====')
# gather targets: need next rows after each ref; do a sequential pass keeping window
targets = set()
win2 = {}
ref_addrs = {r[1] for r in refs_a0}
seq = []
for lineno, a, b, mn, op in rowiter():
    if 0x5d5900 <= a <= 0x5d6300:
        win2[a] = (lineno, b, mn, op)
for lineno, a, b, mn, op, ctx in refs_a0:
    if op.strip() != '0xabfda0' and 'mov ecx, 0xabfda0' not in ('%s %s' % (mn, op)):
        continue
    nxt = [x for x in sorted(win2) if a < x <= a + 24]
    for x in nxt[:4]:
        ln, bb, m2, o2 = win2[x]
        e('   0x%x mov ecx,0xabfda0 -> 0x%x %-16s %-6s %s' % (a, x, bb, m2, o2))
        if m2 == 'call':
            for t in toks(o2):
                targets.add(t)
        if m2 not in ('call', 'mov', 'sub', 'add'):
            break
e('collected thiscall targets = %s' % [hex(t) for t in sorted(targets)])

# scan bodies of targets for +0x28 accesses
R28 = re.compile(r'\[\s*(?:e[abcds]x|e[sd]i|ebp)\s*\+\s*0x28\s*\]', re.I)
hits = []
ranges = []
for t in sorted(targets):
    ranges.append((t, t + 0x300))
for lineno, a, b, mn, op in rowiter():
    for lo, hi in ranges:
        if lo <= a <= hi:
            if R28.search(op):
                hits.append((hex(a), b, mn, op))
            break
e('+0x28 register-relative accesses inside thiscall targets = %d' % len(hits))
for h in hits[:40]:
    e('   0x%s %-18s %-6s %s' % h)
e('')

with open(OUT, 'w', encoding='utf-8') as f:
    f.write('\n'.join(L) + '\n')
print('\n'.join(L))
print('WROTE', OUT)
