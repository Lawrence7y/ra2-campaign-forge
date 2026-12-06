#!/usr/bin/env python3
"""R224 AUDIT v3: C2 dead-SEH detail, C6 flag provenance, C9 arm mapping, C10 dispatch sites."""
import sys
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L
import capstone
from collections import Counter

MDL = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); MDL.detail = False

def lin(lo, hi):
    return [(i.address, i.size, i.mnemonic, i.op_str) for i in MDL.disasm(L.bytes_at(lo, hi - lo), lo)]

def rets(ins): return [i.address for i in ins if i.mnemonic in ('ret', 'retf')]

# ============ C2: CFG rets vs span-linear rets (dead SEH filter) ============
print("=" * 78 + "\n[C2] CFG-unique-ret vs span-linear-ret")
for e in (0x7daf28, 0x7dc5dc, 0x7dc4c9):
    ins = L.cfg(e); st = L.stats(e)
    s = set(i.address for i in ins)
    end = max(i.address + i.size for i in ins)
    linr = [(hex(a), m) for a, sz, m, o in lin(e, end) if m in ('ret', 'retf')]
    print("  %#x insns=%d bytes=%d cfg_rets=%s" % (e, len(ins), st['bytes'], [hex(x) for x in rets(ins)]))
    print("     span-linear rets (%d): %s" % (len(linr), linr))
    print("     span-linear rets NOT in CFG: %s" %
          [hex(a) for a, sz, m, o in lin(e, end) if m in ('ret', 'retf') and a not in s])
    # SEH filter 'push 1; pop eax; ret'
    raw = L.bytes_at(e, end - e)
    k = raw.find(b'\x6a\x01\x58\xc3')
    while k >= 0:
        print("     SEH filter 'push 1;pop eax;ret' at %#x (in CFG: %s)" % (e + k, (e + k) in s))
        k = raw.find(b'\x6a\x01\x58\xc3', k + 1)
    print("     is next-function entry %#x == span end: %s" % (end, True))

# ============ C6: flag provenance ============
print("\n" + "=" * 78 + "\n[C6] 第1实参 provenance")
HOSTS = [0x7d6146, 0x7d6624, 0x7d68fb, 0x7d6aa2]
print("  -- host 0x7d6146 prologue + ebx writes --")
ins = L.cfg(0x7d6146)
print("   ", [(hex(i.address), i.mnemonic, i.op_str) for i in ins[:12]])
print("    writes to ebx anywhere in body:",
      [(hex(i.address), i.mnemonic, i.op_str) for i in ins
       if i.mnemonic in ('mov', 'xor', 'and', 'or', 'add', 'sub', 'lea', 'pop', 'inc', 'dec')
       and i.op_str.split(',')[0].strip() in ('ebx',)])
print("  -- callers of 0x7d6146 (E8) --")
cs = L.find_e8_calls_all_text(0x7d6146)
print("    count=%d sites=%s" % (len(cs), [hex(x) for x in cs]))
for c in cs[:12]:
    w = [(hex(a), m, o) for a, sz, m, o in lin(max(0x7d6000, c - 0x30), c + 4)]
    print("      caller-site %#x context:" % c, w[-8:])
print("  -- host 0x7d6624 exact site context --")
for s in (0x7d6649, 0x7d6659, 0x7d6669):
    print("    site %#x:" % s, [(hex(a), m, o) for a, sz, m, o in lin(s - 0x28, s + 1)])
print("  -- host 0x7d6aa2 exact site context --")
print("    site 0x7d6ada:", [(hex(a), m, o) for a, sz, m, o in lin(0x7d6aa2, 0x7d6adb)])
print("    ebx writes:", [(hex(i.address), i.mnemonic, i.op_str) for i in L.cfg(0x7d6aa2)
                         if i.op_str.split(',')[0].strip() == 'ebx'])
print("  -- host 0x7d68fb: where does literal 0/1 come from --")
for s in (0x7d691e, 0x7d6999):
    print("    site %#x:" % s, [(hex(a), m, o) for a, sz, m, o in lin(s - 0x18, s + 1)])

# ============ C9: arm mapping ============
print("\n" + "=" * 78 + "\n[C9] full body listing of the two wrapper functions")
for e in (0x7dc5dc, 0x7dc4c9):
    ins = L.cfg(e)
    print("  ---- %#x (%d insns, %d ret) ----" % (e, len(ins), len(rets(ins))))
    for i in ins:
        mark = ''
        if i.mnemonic == 'call': mark = '  <<< CALL'
        if i.mnemonic in ('ret', 'retf'): mark = '  <<< RET'
        if i.mnemonic[0] == 'j' or i.mnemonic in ('cmp', 'test'): mark = '  <-- ctl'
        print("    %#08x %-9s %-34s%s" % (i.address, i.mnemonic, i.op_str, mark))

# ============ C10: dispatch sites for the two jump tables ============
print("\n" + "=" * 78 + "\n[C10] dispatch sites / tail replication")
for t in (0x7d0afc, 0x7d0b68):
    print("  refs to table base %#x (whole-image byte scan):" % t,
          [hex(x) for x in L.refs_dword(t)])
print("  region 0x7d0ad0..0x7d0b70 dispatch:",
      [(hex(a), m, o) for a, sz, m, o in lin(0x7d0ad0, 0x7d0b70) if m == 'jmp'])
print("  tail replication check (each tbl2 target's own tail):")
t2 = [L.dword(0x7d0b68 + 4 * k) for k in range(4)]
for ta in t2:
    d = lin(ta, ta + 0x20)
    cut = []
    for a, sz, m, o in d:
        cut.append((hex(a), m, o))
        if m in ('ret', 'retf'): break
    print("    %#x (%d-byte copy): %s" % (ta, sum(1 for x in cut if x[1] == 'mov' and 'byte ptr [edi]' in x[2]), cut))
print("  shared-vs-replicated: distinct 'leave;ret' tails in 0x7d0b70..0x7d0bc0:",
      [(hex(a), m) for a, sz, m, o in lin(0x7d0b70, 0x7d0bc0) if m in ('leave', 'ret')])
print("\nDONE")
