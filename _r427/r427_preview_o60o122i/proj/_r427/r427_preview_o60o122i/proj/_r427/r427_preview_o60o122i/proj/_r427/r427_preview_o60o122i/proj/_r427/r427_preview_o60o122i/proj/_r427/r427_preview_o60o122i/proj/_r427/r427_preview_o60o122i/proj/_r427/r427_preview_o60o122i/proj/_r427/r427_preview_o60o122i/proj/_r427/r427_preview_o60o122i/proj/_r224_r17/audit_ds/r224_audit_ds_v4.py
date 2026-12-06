#!/usr/bin/env python3
"""R224 AUDIT v4: C6 provenance closure, C7 full 0x7daf28 body, C13 0x7cfe1c probe,
C14 CFG-vs-span, C4 key-type recheck."""
import sys
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L
import capstone
from collections import Counter, defaultdict

MDL = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); MDL.detail = False
def lin(lo, hi):
    return [(i.address, i.size, i.mnemonic, i.op_str) for i in MDL.disasm(L.bytes_at(lo, hi - lo), lo)]
def rets(ins): return [i.address for i in ins if i.mnemonic in ('ret', 'retf')]

# ---------- C4 recheck ----------
print("=" * 78 + "\n[C4] recheck with int keys")
sites = sorted(L.find_e8_calls_all_text(0x7daf28))
HOSTS = [0x7d6146, 0x7d6624, 0x7d68fb, 0x7d6aa2]
cnt = Counter()
for s in sites:
    for e in reversed(HOSTS):
        if e <= s and s in set(i.address for i in L.cfg(e)):
            cnt[e] += 1; break
print("  measured:", {hex(k): v for k, v in cnt.items()}, "total", sum(cnt.values()))
print("  == {0x7d6146:43,0x7d6624:3,0x7d68fb:15,0x7d6aa2:1}:",
      dict(cnt) == {0x7d6146: 43, 0x7d6624: 3, 0x7d68fb: 15, 0x7d6aa2: 1})

# ---------- C7: full 0x7daf28 body ----------
print("\n" + "=" * 78 + "\n[C7] full body 0x7daf28 (123 insns)")
for i in L.cfg(0x7daf28):
    print("   %#08x %-9s %s" % (i.address, i.mnemonic, i.op_str))

# ---------- C6: provenance of arg1 ==========
print("\n" + "=" * 78 + "\n[C6] arg1 provenance, host 0x7d6146 head")
print("  ", [(hex(a), m, o) for a, sz, m, o in lin(0x7d6146, 0x7d6190)])
print("   linear-prev-ret entry candidates 0x7d6100..0x7d6190:",
      [hex(a + sz) for a, sz, m, o in lin(0x7d6100, 0x7d6190) if m in ('ret', 'retf', 'int3')])
print("   is 0x7d6146 reachable by other E8:", [hex(x) for x in L.find_e8_calls_all_text(0x7d6146)])
print("   predecessors into 0x7d6177 / 0x7d616f (branch targets in body):")
ins = L.cfg(0x7d6146)
tg = Counter(i.op_str for i in ins if i.mnemonic.startswith('j') and i.op_str.startswith('0x'))
for k in ('0x7d616f', '0x7d6177', '0x7d617c'):
    print("     targets == %s : %s" % (k, [v for t, v in tg.items() if t == k]))

print("  -- does any pre-site write reach ebx=0 or 1 in 0x7d6146? --")
first_site = 0x7d617c
pre = [i for i in ins if i.address < first_site]
print("     pre-site ebx-affecting insns:",
      [(hex(i.address), i.mnemonic, i.op_str) for i in pre
       if 'ebx' in i.op_str])
print("     NOTE: 'push ebx' in prologue?", any(i.mnemonic == 'push' and i.op_str == 'ebx'
                                                 for i in ins[:20]))

print("\n  -- host 0x7d6aa2: is ebx==0 at site 0x7d6ada on ALL paths? --")
ins2 = L.cfg(0x7d6aa2)
print("     branch targets that land in [0x7d6ac7,0x7d6ada]:")
for i in ins2:
    if i.mnemonic.startswith('j') and i.op_str.startswith('0x'):
        t = int(i.op_str, 16)
        if 0x7d6ac7 <= t <= 0x7d6ada:
            print("       %#x %s %s" % (i.address, i.mnemonic, i.op_str))
print("     ebx defs before 0x7d6ada:",
      [(hex(i.address), i.mnemonic, i.op_str) for i in ins2
       if i.address < 0x7d6ada and i.op_str.split(',')[0].strip() == 'ebx'
       and i.mnemonic in ('mov', 'xor', 'and', 'or', 'add', 'sub', 'lea', 'pop', 'inc', 'dec')])

print("\n  -- host 0x7d68fb literal 0/1 sites: LCType list --")
for s, lt in ((0x7d691e, 0x15), (0x7d692e, 0x14), (0x7d693e, 0x16), (0x7d694e, 0x17),
              (0x7d6961, 0x18), (0x7d6979, 0x50), (0x7d6989, 0x51),
              (0x7d6999, 0x1a), (0x7d69ac, 0x19), (0x7d69bc, 0x54), (0x7d69cc, 0x55),
              (0x7d69dc, 0x56), (0x7d69ef, 0x57), (0x7d69ff, 0x52), (0x7d6a0f, 0x53)):
    ctx = [(hex(a), m, o) for a, sz, m, o in lin(s - 5, s)]
    print("     site %#x LCType=%#x  prev: %s" % (s, lt, ctx))

# ---------- C13: 0x7cfe1c probe ----------
print("\n" + "=" * 78 + "\n[C13] is 0x7cfe1c a function entry?")
print("   bytes/insns 0x7cfe0c..0x7cfe40:",
      [(hex(a), m, o) for a, sz, m, o in lin(0x7cfe0c, 0x7cfe40)])
print("   call 0x7cfe1c targets (E8):", [hex(x) for x in L.find_e8_calls_all_text(0x7cfe1c)])
print("   stats(0x7cfe1c):", L.stats(0x7cfe1c))
print("   ret at 0x7cfe1b belongs to 0x7cfb13 CFG:", 0x7cfe1b in
      set(i.address for i in L.cfg(0x7cfb13)))
print("   CFG(0x7cfb13) contains 0x7cfe1c:", 0x7cfe1c in set(i.address for i in L.cfg(0x7cfb13)))
print("   raw bytes at 0x7cfbdf:", L.bytes_at(0x7cfbdf, 5).hex(),
      "-> rel32", int.from_bytes(L.bytes_at(0x7cfbe0, 4), 'little', signed=True),
      "target", hex((0x7cfbdf + 5 + int.from_bytes(L.bytes_at(0x7cfbe0, 4), 'little', signed=True)) & 0xffffffff))

# ---------- C14: CFG-body vs span-linear ----------
print("\n" + "=" * 78 + "\n[C14] CFG-body vs linear-span operand hits")
for e in (0x7cf7e8, 0x7cfb13, 0x7cffc8):
    ins = L.cfg(e); end = max(i.address + i.size for i in ins)
    cov = sum(i.size for i in ins)
    mdd = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); mdd.detail = True
    def count(seq):
        n = 0; sl = []
        for i in seq:
            for op in i.operands:
                if op.type == capstone.x86.X86_OP_MEM and op.mem.disp and 0xb78b80 <= op.mem.disp <= 0xb78bb0 and (op.mem.disp - 0xb78b80) % 4 == 0:
                    n += 1; sl.append((i.address, op.mem.disp)); break
        return n, sl
    n1, s1 = count(ins)
    linseq = list(mdd.disasm(L.bytes_at(e, end - e), e))
    n2, s2 = count(linseq)
    print("   %#x span=%d covered_by_CFG=%d gap=%d ; cfg_hits=%d span_hits=%d" %
          (e, end - e, cov, end - e - cov, n1, n2))
    if n1 != n2:
        print("      diff sites:", sorted(set(hex(a) for a, d in s1) ^ set(hex(a) for a, d in s2)))
    print("      slots:", dict(Counter(hex(d) for a, d in s1)))

# ---------- extra: 0x7daf28 param roles ----------
print("\n" + "=" * 78 + "\n[X] 0x7daf28 param usage")
ins = L.cfg(0x7daf28)
for i in ins:
    if '[ebp + 8]' in i.op_str or '[ebp + 0xc]' in i.op_str or '[ebp + 0x10]' in i.op_str or '[ebp + 0x14]' in i.op_str:
        print("   %#x %-8s %s" % (i.address, i.mnemonic, i.op_str))
print("\nDONE")
