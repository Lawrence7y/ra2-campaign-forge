#!/usr/bin/env python3
"""R223 m2: terminate/exit chain detail + memmove jump-table folding + string/IAT resolution."""
import sys, pefile
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L

PE = pefile.PE(L.PATH, fast_load=True)
PE.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
IAT = {i.address: (i.name.decode() if i.name else 'ord%d' % i.ordinal)
       for e in PE.DIRECTORY_ENTRY_IMPORT for i in e.imports}

print("== IAT resolve ==")
for s in (0x7e11a8, 0x7e11a0, 0x7e12cc, 0x7e11f4, 0x7e11e4, 0x7e1214, 0x7e124c):
    print("  %08x -> %s" % (s, IAT.get(s)))

print("\n== strings ==")
for s in (0x7f9c14, 0x7f9c3c, 0x83f318, 0x7f9c58, 0x7f9c5c, 0x7f9bec, 0x7f998c, 0x822050):
    print("  %08x -> %r" % (s, L.cstr(s, 120)))

print("\n== .data window 0x87c290..0x87c2f8 (dwords) ==")
for va in range(0x87c290, 0x87c2f8 + 4, 4):
    print("  %08x = %08x" % (va, L.dword(va)))

print("\n== 0x7cc9ad stats/head ==")
s = L.stats(0x7cc9ad); print(" ", {k: s.get(k) for k in ('insns','bytes','ret','rets','first','last')})
a = 0x7cc9ad
for _ in range(20):
    i = L._insn(a)
    if i is None: break
    print("   %08x %-20s %s %s" % (a, L.bytes_at(a, i.size).hex(), i.mnemonic, i.op_str))
    a += i.size

print("\n== 0x7dae9f stats/head ==")
s = L.stats(0x7dae9f); print(" ", {k: s.get(k) for k in ('insns','bytes','ret','rets','first','last')})
a = 0x7dae9f
for _ in range(24):
    i = L._insn(a)
    if i is None: break
    print("   %08x %-20s %s %s" % (a, L.bytes_at(a, i.size).hex(), i.mnemonic, i.op_str))
    a += i.size

print("\n== table 0x87cba8: code / string / cstr ==")
for k in range(18):
    va = 0x87cba8 + k * 8
    code = L.dword(va); sp = L.dword(va + 4)
    print("  [%2d] code=0x%-4x str=%08x %r" % (k, code, sp, L.cstr(sp, 100)))

print("\n== 0x7d0a20 full body via jump tables ==")
TABLES = {
    0x7d0a80: [L.dword(0x7d0a80 + 4 * k) for k in range(4)],
    0x7d0afc: [L.dword(0x7d0afc + 4 * k) for k in range(8)],
    0x7d0b68: [L.dword(0x7d0b68 + 4 * k) for k in range(4)],
    0x7d0b78: [L.dword(0x7d0b78 + 4 * k) for k in range(8)],
    0x7d0d00: [L.dword(0x7d0d00 + 4 * k) for k in range(16)],
}
for b, v in TABLES.items():
    print("  table %08x -> %s" % (b, " ".join("%08x" % x for x in v)))

seed = [0x7d0a20]
for b, vals in TABLES.items():
    for v in vals:
        if 0x7d0a20 <= v < 0x7d0d60:
            seed.append(v)
seen = {}
stack = list(seed)
while stack:
    a = stack.pop()
    while 0x7d0a20 <= a < 0x7d0d60:
        if a in seen: break
        i = L._insn(a)
        if i is None: break
        seen[a] = i
        mn = i.mnemonic
        if mn in ('ret', 'retf'): break
        if mn == 'jmp':
            if i.op_str.startswith('0x'):
                a = int(i.op_str, 16); continue
            if '[' in i.op_str and '*4 +' in i.op_str:
                base = int(i.op_str.split('+')[-1].strip().rstrip(']'), 16)
                for v in TABLES.get(base, []):
                    if 0x7d0a20 <= v < 0x7d0d60: stack.append(v)
            break
        if mn in L.JCC and i.op_str.startswith('0x'):
            stack.append(int(i.op_str, 16))
        a += i.size
ins = [seen[k] for k in sorted(seen)]
print("  total insns=%d span=%d rets=%s" % (len(ins), ins[-1].address + ins[-1].size - 0x7d0a20,
      [hex(x.address) for x in ins if x.mnemonic.startswith('ret')]))
for i in ins:
    print("   %08x %-20s %s %s" % (i.address, L.bytes_at(i.address, i.size).hex(), i.mnemonic, i.op_str))
