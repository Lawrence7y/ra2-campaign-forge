#!/usr/bin/env python3
"""R225 M10: the global LCType cache table reached through [0x87d620] (=0x87d5f0).
Enumerate the pointer array, classify each target by section and by which
string/globals it aliases, and test the hypothesis that it is the 'abbrev day /
month name' pointer table filled by host 0x7d6624 (ids 0xe/0xf/0x10)."""
import sys
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L

EXP_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
fails = []
def ck(n, c, d=''):
    print(('PASS ' if c else 'FAIL ') + n + ((' | ' + str(d)) if d != '' else ''))
    if not c: fails.append(n)

print("sha256", L.SHA, L.SHA == EXP_SHA)
base = L.dword(0x87d620)
print("J1 [0x87d620] =", hex(base), "section", L.sec_of(base))

print("\n=== K1: pointer array at 0x87d5f0 (48 dwords) ===")
rows = []
for k in range(48):
    a = base + 4 * k
    v = L.dword(a)
    sec = L.sec_of(v) if v else None
    rows.append((k, a, v, sec))
    s = ''
    if v and sec in ('.data', '.rdata', '.text'):
        try:
            cs = L.cstr(v, 24)
            if cs and all(32 <= c < 127 for c in cs):
                s = repr(cs)
        except Exception:
            pass
    print("  [%2d] %08x -> %08x  %-8s %s" % (k, a, v, sec, s))

print("\n=== K2: sanity - is 0x87d5f0 itself an array of .data pointers? ===")
secs = {}
for k, a, v, sec in rows:
    secs[sec] = secs.get(sec, 0) + 1
print("  target section histogram:", secs)

print("\n=== K3: does the host 0x7d6624 write the 3 slots 0/4/8 of this array? ===")
b = L.cfg(0x7d6624, cap=8000)
for a in (0x7d66fd, 0x7d670a, 0x7d6718, 0x7d6777, 0x7d67a3, 0x7d67c6, 0x7d67b8, 0x7d67d9):
    i = L._insn(a)
    print("  %08x %-24s %s %s" % (a, i.bytes.hex(), i.mnemonic, i.op_str))

print("\n=== K4: the 0x87d620 slot is a pointer-to-pointer (double indirection)? ===")
print("  0x87d620 static dword = 0x%x ; that target's first 4 dwords:" % base,
      [hex(L.dword(base + 4 * k) or 0) for k in range(4)])
print("  0x87d5f0 == 0x87d620's own address?", base == 0x87d620, hex(base))

print("\n=== K5: striding check - which dwords in 0x87d5e0..0x87d660 equal known globals ===")
known = {0xb78508: 'g1', 0xb7850c: 'g2', 0xb78510: 'g3', 0xb7852c: 'g4', 0xb78534: 'g5',
         0xb7853a: 'g6', 0xb7853e: 'g7', 0xb78540: 'g8'}
for a in range(0x87d5e0, 0x87d660, 4):
    v = L.dword(a)
    if v in known:
        print("  %08x -> %08x (%s)" % (a, v, known[v]))

print("\n=== CONTROLS ===")
ck("P1 sha256", L.SHA == EXP_SHA)
ck("N1 base pointer is inside .data and 4-aligned", base % 4 == 0 and L.sec_of(base) == '.data', hex(base))
ck("N2 [0x87d620] is not the address of itself", base != 0x87d620)
print("\nFAILS:", fails if fails else "none")
