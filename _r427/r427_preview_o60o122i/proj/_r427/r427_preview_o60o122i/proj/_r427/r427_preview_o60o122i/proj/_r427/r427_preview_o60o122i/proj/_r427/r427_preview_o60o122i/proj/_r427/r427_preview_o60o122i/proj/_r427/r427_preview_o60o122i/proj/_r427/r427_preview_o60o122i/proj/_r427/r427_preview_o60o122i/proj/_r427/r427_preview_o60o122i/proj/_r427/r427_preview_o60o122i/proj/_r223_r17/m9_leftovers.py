#!/usr/bin/env python3
"""R223 m9: R217 leftovers — 0x7d6146 LCTYPE table semantics, 0x7d3401/_exit_core lock relation,
0x6be0cb cleanup sequence. Read-only measurement."""
import sys, pefile
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L

PE = pefile.PE(L.PATH, fast_load=True)
PE.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
IAT = {i.address: (i.name.decode() if i.name else 'ord%d' % i.ordinal)
       for e in PE.DIRECTORY_ENTRY_IMPORT for i in e.imports}

def body(lo, n, tag):
    print("\n--- %s @ %s ---" % (tag, hex(lo)))
    a = lo
    for _ in range(n):
        i = L._insn(a)
        if i is None:
            print("  %08x <bad>" % a); return
        note = ""
        if 'dword ptr [0x7e' in i.op_str:
            slot = int(i.op_str.split('[')[1].rstrip(']'), 16)
            note = "   ; " + str(IAT.get(slot))
        print("  %08x %-22s %s %s%s" % (a, L.bytes_at(a, i.size).hex(), i.mnemonic, i.op_str, note))
        a += i.size

print("sha256", L.SHA)
print("\n== 0x7d6146 stats ==")
s = L.stats(0x7d6146); print(" ", {k: s.get(k) for k in ('insns', 'bytes', 'ret', 'rets', 'first', 'last')})
body(0x7d6146, 70, "0x7d6146")

print("\n== 0x7d3401 stats ==")
s = L.stats(0x7d3401); print(" ", {k: s.get(k) for k in ('insns', 'bytes', 'ret', 'rets', 'first', 'last')})
body(0x7d3401, 40, "0x7d3401")

print("\n== 0x6be0cb stats ==")
s = L.stats(0x6be0cb); print(" ", {k: s.get(k) for k in ('insns', 'bytes', 'ret', 'rets', 'first', 'last')})
body(0x6be0cb, 40, "0x6be0cb")

print("\n== E8 callers ==")
for t in (0x7d6146, 0x7d3401, 0x6be0cb):
    print("  %s -> %s" % (hex(t), [hex(x) for x in L.find_e8_calls_all_text(t)]))

print("\n== lock id at 0x7d3401 ==")
print("  bytes 0x7d3400..0x7d3410:", L.bytes_at(0x7d3400, 16).hex())
