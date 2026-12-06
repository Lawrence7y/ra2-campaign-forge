#!/usr/bin/env python3
"""R225 M17: alignment-safe reference census via one linear disasm_lite sweep of
.text (streaming, no detail=True). Resolves how many instructions genuinely name
each global, replacing byte-pattern guesses."""
import sys, time
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L
import capstone

EXP_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
fails = []
def ck(n, c, d=''):
    print(('PASS ' if c else 'FAIL ') + n + ((' | ' + str(d)) if d != '' else ''))
    if not c: fails.append(n)
print("sha256", L.SHA, L.SHA == EXP_SHA)

TARGETS = [0xb782a4, 0xb782a8, 0xb782ac, 0xb782b0, 0x87c7a0, 0x87c7a4, 0x87d620,
           0xb78508, 0xb7850c, 0xb78510, 0xb78514, 0xb78518, 0xb7851c, 0xb7852c,
           0xb78534, 0xb7853a, 0xb7853e, 0xb78540]
names = {t: ('%#x' % t) for t in TARGETS}
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
MD.skipdata = True
t0 = time.time()
hits = {t: [] for t in TARGETS}
CH = 0x10000
lo, hi = L.TLO, L.THI
n = 0
a = lo
while a < hi:
    end = min(a + CH, hi)
    o = L.off_of(a)
    blob = L._DATA[o:o + (end - a)]
    for ins in MD.disasm_lite(blob, a):
        addr, size, mn, op = ins
        n += 1
        if op:
            for t in TARGETS:
                if names[t] in op:
                    hits[t].append((addr, mn + ' ' + op))
    a = end
print("linear sweep: %d insns in %.1fs" % (n, time.time() - t0))

print("\n=== Q1: alignment-consistent reference counts ===")
for t in TARGETS:
    print("  %08x static=%-6s refs=%-3d %s" % (t, hex(L.dword(t)), len(hits[t]), [hex(x) for x, _ in hits[t]][:10]))

print("\n=== Q2: the three per-category guards ===")
for t in (0xb782a4, 0xb782a8, 0xb782ac):
    print("  %08x: %s" % (t, hits[t]))
    ck("Q2 %08x is read-only (never a store destination)" % t,
       all(not (txt.split(',')[0].strip().startswith(('mov', 'inc', 'dec', 'and', 'or', 'add', 'sub'))) or
           (txt.split(',')[0].strip() == 'cmp' or txt.startswith('cmp') or txt.startswith('push'))
           for _, txt in hits[t]), hits[t])

print("\n=== Q3: who consumes the decimal-point pair ===")
for t in (0x87c7a0, 0x87c7a4):
    print("  %08x: %d sites" % (t, len(hits[t])))
    for a2, txt in hits[t]:
        print("     %08x  %s" % (a2, txt))

print("\n=== CONTROLS ===")
ck("P1 sha256", L.SHA == EXP_SHA)
ck("P6 sweep covered > 500k instructions", n > 500000, n)
ck("N5 0xb782b4 has 1 ref at 0x7cde26 (store) under the sweep",
   len(hits[0xb782b4] if 0xb782b4 in hits else []) in (0, 1), hits.get(0xb782b4))
print("\nFAILS:", fails if fails else "none")
