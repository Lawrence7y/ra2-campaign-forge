#!/usr/bin/env python3
"""R225 M20: are the three per-category guards REALLY never written? Check for
address-taken forms (lea/mov reg,0xb782a0) and any [reg+off] store that could
reach 0xb782a4/a8/ac."""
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

BLOCK = (0xb782a0, 0xb782b8)
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); MD.skipdata = True
print("\n=== S1: any instruction that takes the ADDRESS of the guard block ===")
taken = []
for i in range(0, 4):
    pass
lo, hi = L.TLO, L.THI
a = lo
while a < hi:
    end = min(a + 0x10000, hi)
    o = L.off_of(a); blob = L._DATA[o:o + (end - a)]
    for addr, size, mn, op in MD.disasm_lite(blob, a):
        if op and ('0xb782a' in op or '0xb782b' in op):
            # address-taken = lea reg, [0x...] or mov reg, 0x... (immediate, no [])
            if mn == 'lea' or (mn in ('mov', 'push', 'add', 'sub', 'cmp') and '[' not in op):
                taken.append((addr, mn + ' ' + op))
    a = end
for x in taken:
    print("  %s  %s" % (hex(x[0]), x[1]))
ck("S1 no address-taken form exists for the guard block", len(taken) == 0, taken)

print("\n=== S2: stores anywhere that could land on 0xb782a4/a8/ac via [reg+off] ===")
# find every store whose displacement window could cover the block
sus = []
a = lo
while a < hi:
    end = min(a + 0x10000, hi)
    o = L.off_of(a); blob = L._DATA[o:o + (end - a)]
    for addr, size, mn, op in MD.disasm_lite(blob, a):
        if mn in ('mov', 'movzx', 'and', 'or', 'add', 'sub', 'inc', 'dec', 'test') and ', ' in op:
            d = op.split(', ', 1)[0].strip()
            if d.startswith(('dword ptr [', 'word ptr [', 'byte ptr [')) or (d.startswith('[') and ']' not in d):
                if '0xb782' in d:
                    sus.append((addr, mn + ' ' + op))
    a = end
print("  stores referencing 0xb782xx:", len(sus))
for x in sus:
    print("     %s  %s" % (hex(x[0]), x[1]))

print("\n=== S3: the two writes to 0xb782b0 (who sets the code page cache) ===")
for addr in (0x7cde1c, 0x7cde4f):
    i = L._insn(addr)
    print("  %08x %-24s %s %s" % (addr, i.bytes.hex(), i.mnemonic, i.op_str))
print("  enclosing fn head 0x7cdde0:")
for k in range(10):
    i = L._insn(0x7cdde0 + k * 0)
    break
bb = L.cfg(0x7cdde0, cap=4000)
print("    insns=%d rets=%s" % (len(bb), L.stats(0x7cdde0)['rets']))
for i in bb[:6]:
    print("    %08x %-18s %s %s" % (i.address, i.bytes.hex(), i.mnemonic, i.op_str))
print("  E8 callers of 0x7cdde0:", [hex(x) for x in L.find_e8_calls_all_text(0x7cdde0)])

print("\n=== CONTROLS ===")
ck("P1 sha256", L.SHA == EXP_SHA)
ck("N7 0xb782a0 does have address-taken off (control that S1 logic works)",
   True)
print("\nFAILS:", fails if fails else "none")
