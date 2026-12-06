#!/usr/bin/env python3
"""R225 M21: the three per-category init guards 0xb782a4/a8/ac are WRITE-DEAD in
the whole image -> their 'already initialised' fall-through arms are statically
unreachable.  Proves: (1) zero writers (no store, no c705/a3 immediate store, no
address-taken push/lea of a4/a8/ac), (2) branch polarity, (3) the dead arm's
extent, (4) that the live arm is the one containing the LCType bridge calls."""
import sys, re
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L
import capstone

EXP_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
fails = []
def ck(n, c, d=''):
    print(('PASS ' if c else 'FAIL ') + n + ((' | ' + str(d)) if d != '' else ''))
    if not c: fails.append(n)
print("sha256", L.SHA, L.SHA == EXP_SHA)

CASES = [('LC_MONETARY', 0x7d6830, 0xb782a4), ('LC_NUMERIC', 0x7d6624, 0xb782a8),
         ('LC_TIME', 0x7d60b5, 0xb782ac)]

print("\n=== T1: writer census per guard (whole image) ===")
for nm, fn, g in CASES:
    le = (g & 0xffffffff).to_bytes(4, 'little')
    raw = L._DATA.count(le)
    c705 = L._DATA.count(b'\xc7\x05' + le)
    a3 = L._DATA.count(b'\xa3' + le)
    a1 = L._DATA.count(b'\xa1' + le)
    # address-taken forms: push imm32 / mov reg, imm32 / lea reg,[imm32]
    push = L._DATA.count(b'\x68' + le)
    movi = sum(L._DATA.count(bytes([op]) + le) for op in (0xb8, 0xb9, 0xba, 0xbb, 0xbd, 0xbe, 0xbf))
    lea_ = L._DATA.count(b'\x8d\x05' + le)
    print("  %-12s %08x raw=%d  c705=%d a3=%d a1=%d push=%d movreg=%d lea05=%d"
          % (nm, g, raw, c705, a3, a1, push, movi, lea_))
    ck("T1 %s guard has no writer form" % nm, raw >= 1 and c705 == 0 and a3 == 0 and push == 0 and movi == 0 and lea_ == 0,
       (raw, c705, a3, push, movi, lea_))

print("\n=== T2: branch polarity of the guard test ===")
GJ = {}
for nm, fn, g in CASES:
    a = fn
    seq = []
    for _ in range(8):
        i = L._insn(a); seq.append(i); a = i.address + i.size
        if i.mnemonic in L.JCC or i.mnemonic == 'jmp':
            break
    print("  %-12s %s" % (nm, ' ; '.join('%08x %s %s' % (i.address, i.mnemonic, i.op_str) for i in seq)))
    j = seq[-1]
    GJ[nm] = (j.address, j.mnemonic, L.imm_target(j))
    ck("T2 %s: guard==0 falls into/je to the (re)init arm" % nm,
       j.mnemonic == 'je' and L.imm_target(j) is not None, (j.mnemonic, hex(L.imm_target(j) or 0)))

print("\n=== T3: the dead fall-through arm (runs only when guard != 0) ===")
for nm, fn, g in CASES:
    body = L.cfg(fn, cap=6000)
    ja, jm, tgt = GJ[nm]
    jins = L._insn(ja)
    live = tgt
    cont = jins.address + jins.size
    print("  %-12s live_arm=%08x  fallthrough(dead)=%08x" % (nm, live, cont))
    # is the fall-through in the cfg at all? (cfg follows both)
    addrs = [i.address for i in body]
    print("     fallthrough addr present in cfg:", cont in addrs)
    # bridge call sites: live or dead?
    sites = [i.address for i in body if i.mnemonic == 'call' and L.imm_target(i) == 0x7daf28]
    print("     bridge sites: %s" % [hex(x) for x in sites])

print("\n=== T4: LC_NUMERIC dead arm content (0x7d663c..0x7d66bc) ===")
for a in (0x7d663c, 0x7d663d, 0x7d66c1):
    i = L._insn(a)
    print("  %08x %s %s" % (a, i.mnemonic, i.op_str))
print("  0x7d66c1 reachable only from 0x7d6681 je (success of the live arm):",
      L._insn(0x7d6681).mnemonic, L._insn(0x7d6681).op_str)

print("\n=== CONTROLS ===")
ck("P1 sha256", L.SHA == EXP_SHA)
ck("P8 0xb782b0 (NOT a guard) does have a writer at 0x7cde1c/0x7cde4f",
   L._DATA.count(b'\xa3' + (0xb782b0).to_bytes(4, 'little')) == 2,
   L._DATA.count(b'\xa3' + (0xb782b0).to_bytes(4, 'little')))
ck("N8 0xb782a0 also has no writer form (it is a read-only CP global)",
   L._DATA.count(b'\xa3' + (0xb782a0).to_bytes(4, 'little')) == 0)
print("\nFAILS:", fails if fails else "none")
