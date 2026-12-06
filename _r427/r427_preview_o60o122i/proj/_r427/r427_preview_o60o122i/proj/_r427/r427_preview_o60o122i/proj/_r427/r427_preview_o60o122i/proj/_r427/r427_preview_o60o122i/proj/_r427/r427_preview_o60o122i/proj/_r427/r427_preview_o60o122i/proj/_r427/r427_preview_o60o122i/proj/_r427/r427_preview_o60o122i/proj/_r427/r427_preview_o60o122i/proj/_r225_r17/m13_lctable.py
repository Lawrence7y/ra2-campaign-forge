#!/usr/bin/env python3
"""R225 M13: the .data locale-category table at 0x87c480 (stride 12) that owns all
four LCType-bridge hosts. Derives entries, verifies the init function of each
category contains the corresponding E8 caller of 0x7daf28."""
import sys
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L

EXP_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
fails = []
def ck(n, c, d=''):
    print(('PASS ' if c else 'FAIL ') + n + ((' | ' + str(d)) if d != '' else ''))
    if not c: fails.append(n)

print("sha256", L.SHA, L.SHA == EXP_SHA)

ROWS = 8
print("\n=== L1: table at 0x87c480, stride 12 (name / default ptr / init fn) ===")
ents = []
for k in range(ROWS):
    a = 0x87c480 + 12 * k
    nm, dp, fn = L.dword(a), L.dword(a + 4), L.dword(a + 8)
    s = None
    if nm and L.sec_of(nm):
        try:
            b = L.cstr(nm, 20)
            if b and all(32 <= c < 127 for c in b):
                s = b.decode()
        except Exception:
            pass
    print("  [%d] %08x name=%08x %-14s default=%08x fn=%08x" % (k, a, nm or 0, s, dp or 0, fn or 0))
    ents.append((a, s, dp, fn))

print("\n=== L2: which of the six real fn pointers contain LCType-bridge E8 sites? ===")
sites = sorted(L.find_e8_calls_all_text(0x7daf28))
for a, s, dp, fn in ents:
    if not fn or L.sec_of(fn) != '.text':
        continue
    st = L.stats(fn)
    inside = [x for x in sites if fn <= x < fn + st.get('bytes', 0) + 1]
    print("  %-12s fn=%08x insns=%-4s bytes=%-4s rets=%s bridge_sites=%d %s" %
          (s, fn, st.get('insns'), st.get('bytes'), st.get('rets'), len(inside),
           [hex(x) for x in inside][:4]))

print("\n=== L3: containment check of the 4 documented hosts inside those fn bodies ===")
for host in (0x7d6146, 0x7d6624, 0x7d68fb, 0x7d6aa2):
    for a, s, dp, fn in ents:
        if not fn or L.sec_of(fn) != '.text':
            continue
        st = L.stats(fn)
        hi = fn + st.get('bytes', 0)
        if fn <= host <= hi:
            print("  host %08x inside fn %08x (%s)  [%08x..%08x]" % (host, fn, s, fn, hi))
            break
    else:
        print("  host %08x NOT inside any table fn" % host)

print("\n=== L4: table readers ===")
for a, s, dp, fn in ents[:3]:
    print("  %08x (%s) dword refs: %d %s" % (a, s, len(L.refs_dword(a)), [hex(x - 1) for x in L.refs_dword(a)][:6]))
lo, hi = L.TLO, L.THI
o0 = L.off_of(lo); blob = L._DATA[o0:o0 + (hi - lo)]
for base in (0x87c480, 0x87c48c, 0x87c498):
    needle = base.to_bytes(4, 'little')
    hits = []
    k = blob.find(needle)
    while k >= 0:
        hits.append(lo + k - 1); k = blob.find(needle, k + 1)
    print("  base 0x%x disp hits: %d %s" % (base, len(hits), [hex(x) for x in hits][:6]))
    for x in hits[:4]:
        i = L._insn(x)
        if i: print("     %08x %-18s %s %s" % (i.address, i.bytes.hex(), i.mnemonic, i.op_str))

print("\n=== L5: default locale record 0x87c370 ===")
print("  sec:", L.sec_of(0x87c370), " first 6 dwords:", [hex(L.dword(0x87c370 + 4 * k) or 0) for k in range(6)])

print("\n=== L6: the CALLER of 0x7d6146 sits inside 0x7d60b5 (LC_TIME entry) ===")
print("  0x7d60d9 in body of 0x7d60b5?", 0x7d60b5 <= 0x7d60d9 < 0x7d60b5 + L.stats(0x7d60b5)['bytes'],
      L.stats(0x7d60b5))
print("  0x7d6851 in body of 0x7d6830?", 0x7d6830 <= 0x7d6851 < 0x7d6830 + L.stats(0x7d6830)['bytes'],
      L.stats(0x7d6830))

print("\n=== CONTROLS ===")
ck("P1 sha256", L.SHA == EXP_SHA)
ck("P2 six category names all resolve to C locale category strings",
   [s for a, s, dp, fn in ents[:6]] == ['LC_ALL', 'LC_COLLATE', 'LC_CTYPE', 'LC_MONETARY', 'LC_NUMERIC', 'LC_TIME'],
   [s for a, s, dp, fn in ents[:6]])
ck("P3 LC_ALL default ptr is 0 (the only null default)", ents[0][2] == 0 and all(e[2] == 0x87c370 for e in ents[1:6]),
   [hex(e[2] or 0) for e in ents[:6]])
ck("N1 stride-12 assumption breaks at index 6 (0x87c4c8 is a different table)",
   L.sec_of(L.dword(0x87c4c8)) == '.rdata' and L.cstr(L.dword(0x87c4c8), 20) not in (b'LC_ALL',),
   L.cstr(L.dword(0x87c4c8), 20))
ck("N2 all six fn pointers are inside .text", all(L.sec_of(e[3]) == '.text' for e in ents[:6]),
   [hex(e[3]) for e in ents[:6]])
print("\nFAILS:", fails if fails else "none")
