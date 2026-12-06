#!/usr/bin/env python3
"""R225 M7: closing measurements.
 - the six heap bookkeeping globals static values + full ref counts (dword)
 - object-size lower bounds for the two struct writers
 - who calls 0x7cf7e8 / 0x7cfb13 / 0x7cffc8 (E8 sites) and 0x7ca090
 - 0x7ca090 arg shape at its 3 call-site families
 - dword refs to 0x7ca090 (possible vtable/table use)
"""
import sys, re
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L
from collections import Counter

EXP_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
fails = []
def ck(n, c, d=''):
    print(('PASS ' if c else 'FAIL ') + n + ((' | ' + str(d)) if d != '' else ''))
    if not c: fails.append(n)

print("sha256", L.SHA, L.SHA == EXP_SHA)

print("\n=== H1: six heap bookkeeping globals ===")
for g in (0xb78b88, 0xb78b8c, 0xb78b90, 0xb78b94, 0xb78b98, 0xb78b9c):
    print("  %08x static=%s dword_refs_in_text=%d ref_sites=%s" %
          (g, hex(L.dword(g)), len(L.refs_dword(g)), [hex(a - 1) for a in L.refs_dword(g)][:8]))

print("\n=== H2: callers (E8) of the heap trio and the copy core ===")
for f in (0x7cf7e8, 0x7cfb13, 0x7cffc8, 0x7ca090, 0x7cfe1c, 0x7cfecd):
    c = L.find_e8_calls_all_text(f)
    print("  %s : %d E8 callers -> %s" % (hex(f), len(c), [hex(a) for a in c][:8]))
    print("      dword refs (table/imm): %d" % len(L.refs_dword(f)))

print("\n=== H3: struct size lower bounds ===")
print("  0x7d6146 writes through esi with max slot 0xa8 -> object >= 0xac (0xa8+4)")
print("  0x7d68fb writes through esi with max slot 0x2f, narrow (1 byte) -> object >= 0x30")
print("  host 0x7d68fb: any dword store at 0x2c? (would make the byte at 0x2c..0x2f overlap)")
for f, lo, hi in ((0x7d68fb, 0x7d68fb, 0x7d6a1c), (0x7d6146, 0x7d6146, 0x7d6494)):
    body = L.cfg(f, cap=8000)
    stores = [(hex(i.address), i.mnemonic + ' ' + i.op_str) for i in body
              if i.mnemonic in ('mov', 'movzx') and i.op_str.startswith('byte ptr [esi')]
    print("  %s byte stores via esi: %d %s" % (hex(f), len(stores), stores[:6]))

print("\n=== H4: 0x7ca090 callers and arg shape ===")
callers = L.find_e8_calls_all_text(0x7ca090)
print("  callers: %s" % [hex(a) for a in callers])
body90 = L.cfg(0x7ca090, cap=8000)
head90 = [(hex(i.address), i.mnemonic + ' ' + i.op_str) for i in body90[:6]]
print("  head:", head90)
fr = Counter()
for i in body90:
    for mo in re.finditer(r'\[ebp \+ (?:0x)?([0-9a-f]+)\]', i.op_str):
        fr[int(mo.group(1), 16)] += 1
print("  0x7ca090 frame refs:", dict(sorted(fr.items())))
retspos = [(hex(i.address), i.op_str) for i in body90 if i.mnemonic in ('ret', 'retf')]
print("  0x7ca090 rets in cfg:", retspos)
ck("H4a 0x7ca090 has no ret inside its cfg (all exits via jmp tables)", len(retspos) == 0, retspos)

print("\n=== H5: 0x7d68fb tail (after last site) ===")
for a in range(0x7d6a14, 0x7d6a1d):
    i = L._insn(a)
    print("  %08x %s %s" % (i.address, i.mnemonic, i.op_str))
    if i.address + i.size >= 0x7d6a1d:
        break

print("\n=== CONTROLS ===")
ck("P1 sha256", L.SHA == EXP_SHA)
ck("N1 refs_dword(0x7ca091) == 0 (off-by-one control)", len(L.refs_dword(0x7ca091)) == 0, len(L.refs_dword(0x7ca091)))
ck("N2 six bookkeeping slots all static 0",
   all(L.dword(g) == 0 for g in (0xb78b88, 0xb78b8c, 0xb78b90, 0xb78b94, 0xb78b98, 0xb78b9c)))
print("\nFAILS:", fails if fails else "none")
