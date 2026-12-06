#!/usr/bin/env python3
"""R223 m5: memmove jump-table complete enumeration, block census, return-value proof,
.reloc presence, CP immediate byte re-verify, sibling of 0x7d5f31 at 0x7d6084."""
import sys, pefile
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L

BASE = '/home/t628/projects/ra2-campaign-forge'
PE = pefile.PE(L.PATH, fast_load=True)
PE.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
IAT = {i.address: (i.name.decode() if i.name else 'ord%d' % i.ordinal)
       for e in PE.DIRECTORY_ENTRY_IMPORT for i in e.imports}

print("sha256", L.SHA)
print("sections:", [(n, hex(v), vs, raw, rsz) for n, v, vs, raw, rsz in L.SECS])
print("dirs: reloc entry =", PE.OPTIONAL_HEADER.DATA_DIRECTORY[5].VirtualAddress,
      "size =", PE.OPTIONAL_HEADER.DATA_DIRECTORY[5].Size,
      "| base_reloc stripped? loaded at imagebase only")

mm = 0x7d0a20
TAB = {}
for base, cnt in ((0x7d0a80, 4), (0x7d0afc, 8), (0x7d0b68, 4), (0x7d0b78, 8),
                  (0x7d0cb0, 4), (0x7d0c08, 4), (0x7d0d00, 4)):
    TAB[base] = [L.dword(base + 4 * k) for k in range(cnt)]
    print("table %08x cnt=%d -> %s" % (base, cnt, [hex(v) for v in TAB[base]]))

def tables_in(s):
    out = []
    if '[' in s and '*4 +' in s:
        b = int(s.split('+')[-1].strip().rstrip(']'), 16)
        out = TAB.get(b, [])
    return out

seen = {}
stack = [mm]
while stack:
    a = stack.pop()
    while True:
        if a in seen or not (mm <= a < 0x7d0d60):
            break
        i = L._insn(a)
        if i is None:
            break
        seen[a] = i
        mn = i.mnemonic
        if mn in ('ret', 'retf'):
            break
        if mn == 'jmp':
            if i.op_str.startswith('0x'):
                a = int(i.op_str, 16); continue
            stack.extend([v for v in tables_in(i.op_str) if mm <= v < 0x7d0d60])
            break
        if mn in L.JCC and i.op_str.startswith('0x'):
            stack.append(int(i.op_str, 16))
        a = i.address + i.size
ins = [seen[k] for k in sorted(seen)]
rets = [i for i in ins if i.mnemonic.startswith('ret')]
print("\nmemmove: insns=%d span=%d rets=%d" % (len(ins), ins[-1].address + ins[-1].size - mm, len(rets)))
print("rets:", [hex(i.address) for i in rets])

# return-value proof: for each ret, find the instruction writing eax before it
def prevs(addr, k=6):
    out = []
    idx = [i.address for i in ins].index(addr)
    for j in range(max(0, idx - k), idx):
        out.append((ins[j].address, ins[j].mnemonic, ins[j].op_str))
    return out
for r in rets:
    print("  ret %08x  prev: %s" % (r.address, prevs(r.address, 5)))

# backward path markers
print("\nbackward markers: 0x7d0a34 cmp edi,esi / 0x7d0a36 jbe / 0x7d0a38 cmp edi,eax / 0x7d0a3a jb 0x7d0bb8")
print("  0x7d0bb8:", L._insn(0x7d0bb8).mnemonic, L._insn(0x7d0bb8).op_str, L.bytes_at(0x7d0bb8, 7).hex())
print("  0x7d0bd3 std:", L._insn(0x7d0bd3).mnemonic, L.bytes_at(0x7d0bd3, 1).hex(), "| cld 0x7d0bd6:", L.bytes_at(0x7d0bd6, 1).hex())

# block census (leader = entry u jcc target u sequential successor u table target)
leaders = {mm}
for i in ins:
    if i.mnemonic in L.JCC and i.op_str.startswith('0x'):
        leaders.add(int(i.op_str, 16))
    if i.mnemonic in ('jmp',):
        leaders.update(v for v in tables_in(i.op_str) if mm <= v < 0x7d0d60)
        if i.op_str.startswith('0x'):
            leaders.add(int(i.op_str, 16))
    if i.address + i.size in seen:
        leaders.add(i.address + i.size)
print("\nblocks =", len(leaders))

print("\n== CP immediates re-verify (raw bytes) ==")
for a in (0x7d4631, 0x7d4637, 0x7d463a, 0x7d463b, 0x7d463d, 0x7d463e, 0x7d463f, 0x7d4641,
          0x7d4658, 0x7d4661, 0x7d4663, 0x7d4667, 0x7d466e):
    i = L._insn(a)
    print("  %08x %-16s %s %s" % (a, L.bytes_at(a, i.size).hex(), i.mnemonic, i.op_str))
print("  calls in 0x7d461e body:", [(hex(i.address), i.op_str) for i in L.cfg(0x7d461e)
                                    if i.mnemonic == 'call'])

print("\n== sibling 0x7d6084 (4th ref to 0x87cba8) ==")
s = L.stats(0x7d6084); print(" ", {k: s.get(k) for k in ('insns', 'bytes', 'ret', 'rets', 'first', 'last')})
a = 0x7d6084
for _ in range(40):
    i = L._insn(a)
    if i is None:
        break
    note = ""
    if 'dword ptr [0x7e' in i.op_str:
        slot = int(i.op_str.split('[')[1].rstrip(']'), 16)
        note = "   ; " + str(IAT.get(slot))
    print("   %08x %-20s %s %s%s" % (a, L.bytes_at(a, i.size).hex(), i.mnemonic, i.op_str, note))
    a += i.size
