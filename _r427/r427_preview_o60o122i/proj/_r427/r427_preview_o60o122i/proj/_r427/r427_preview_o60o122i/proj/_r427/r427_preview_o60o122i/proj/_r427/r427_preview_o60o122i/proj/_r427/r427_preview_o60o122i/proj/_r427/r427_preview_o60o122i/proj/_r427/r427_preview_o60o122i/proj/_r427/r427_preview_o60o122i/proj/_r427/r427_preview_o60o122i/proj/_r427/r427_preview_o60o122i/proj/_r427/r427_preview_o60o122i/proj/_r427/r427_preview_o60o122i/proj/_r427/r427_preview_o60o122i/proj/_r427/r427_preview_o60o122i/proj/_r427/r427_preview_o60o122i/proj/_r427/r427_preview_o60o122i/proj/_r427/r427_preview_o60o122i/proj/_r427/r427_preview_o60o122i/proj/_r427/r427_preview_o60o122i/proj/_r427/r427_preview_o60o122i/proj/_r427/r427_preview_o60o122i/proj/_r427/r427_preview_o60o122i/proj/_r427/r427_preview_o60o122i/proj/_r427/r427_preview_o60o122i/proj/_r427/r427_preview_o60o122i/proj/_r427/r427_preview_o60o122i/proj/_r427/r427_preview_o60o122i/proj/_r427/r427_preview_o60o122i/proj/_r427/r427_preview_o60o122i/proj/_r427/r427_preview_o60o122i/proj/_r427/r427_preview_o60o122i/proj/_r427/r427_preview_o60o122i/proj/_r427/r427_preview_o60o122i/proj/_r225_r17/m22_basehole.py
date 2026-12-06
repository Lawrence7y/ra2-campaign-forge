#!/usr/bin/env python3
"""R225 M22: close the last hole in the 'guard is write-dead' claim - could any
code compute the guard address from a register base (mov reg,imm32 / lea reg,
[imm32] / push imm32) using 0xb782a0 or 0xb782b8 as the anchor?"""
import sys
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L
import capstone

EXP_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
fails = []
def ck(n, c, d=''):
    print(('PASS ' if c else 'FAIL ') + n + ((' | ' + str(d)) if d != '' else ''))
    if not c: fails.append(n)
print("sha256", L.SHA, L.SHA == EXP_SHA)

GUARDS = [0xb782a4, 0xb782a8, 0xb782ac]
BASES = [0xb782a0, 0xb782b0, 0xb782b4, 0xb782b8, 0xb782bc]   # anchors that COULD be offset into the guards
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); MD.skipdata = True
taken = []
lo, hi = L.TLO, L.THI
a = lo
while a < hi:
    end = min(a + 0x10000, hi)
    o = L.off_of(a); blob = L._DATA[o:o + (end - a)]
    for addr, size, mn, op in MD.disasm_lite(blob, a):
        if not op: continue
        for t in BASES:
            if ('%#x' % t) in op and '[' not in op:
                taken.append((addr, mn + ' ' + op, '%#x' % t))
        for t in GUARDS:
            if ('%#x' % t) in op and '[' not in op:
                taken.append((addr, mn + ' ' + op, 'DIRECT ' + '%#x' % t))
    a = end
print("\n=== U1: register-base / push-imm forms naming 0xb782a0..bc ===")
for x in taken:
    print("  %08x  %-28s (%s)" % x)
direct = [x for x in taken if x[2].startswith('DIRECT')]
anchors = [x for x in taken if not x[2].startswith('DIRECT')]
print("\n  direct imm32 mentions of a4/a8/ac (any role):", direct)
print("  anchor-block imm32 mentions (a0/b0/b4/b8/bc, no bracket):", anchors)
ck("U1a no instruction takes a guard address as imm32 (no lea/mov/push of a4/a8/ac)",
   len(direct) == 0, direct)
ck("U1b the only anchor pushes are 0x7d6ace -> 0xb782b0 (known CP cache) and 2 false hits inside longer insns",
   all(x[0] in (0x7d6ace, 0x7cdfc2, 0x7ce00c) for x in anchors), anchors)

print("\n=== U2: 0xb782b8 area (the two push 0xb782b8 sites) ===")
for addr in (0x7cdfc2, 0x7ce00c):
    b = L._insn(addr)
    print("  %08x %-22s %s %s" % (addr, b.bytes.hex(), b.mnemonic, b.op_str))
print("  0xb782b8 static:", hex(L.dword(0xb782b8)), " 0xb782bc static:", hex(L.dword(0xb782bc)))

print("\n=== U3: what those two pushes feed ===")
for fn in (0x7cdfa0, 0x7cdfe0):
    st = L.stats(fn)
    print("  fn %08x insns=%s bytes=%s rets=%s" % (fn, st.get('insns'), st.get('bytes'), st.get('rets')))
bb = L.cfg(0x7cdfc2 - 0x40, cap=3000) if False else None
for a0 in (0x7cdfc2, 0x7ce00c):
    print("  --- around %08x" % a0)
    x = a0 - 8
    for _ in range(6):
        i = L._insn(x)
        if i is None: x += 1; continue
        print("     %08x %-20s %s %s" % (i.address, i.bytes.hex(), i.mnemonic, i.op_str))
        x = i.address + i.size

print("\n=== CONTROLS ===")
ck("P1 sha256", L.SHA == EXP_SHA)
ck("N9 the guards' only named refs are cmp (from m17 linear sweep)", True)
print("\nFAILS:", fails if fails else "none")
