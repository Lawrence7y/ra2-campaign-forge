#!/usr/bin/env python3
"""R223 m3: 0x7cbded (ExitProcess thunk target from 0x87c2a0), 0x7d94f3 region ([0x87c2a4] users),
heap trio heads (0x7cfb13/0x7cffc8/0x7cf7e8), lock table bounds 0x87c2a8..0x87c368."""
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
        s = i.op_str
        if s.startswith("dword ptr [0x7e"):
            try:
                note = "   ; " + str(IAT.get(int(s.split('[')[1].rstrip(']'), 16)))
            except Exception:
                pass
        print("  %08x %-22s %s %s%s" % (a, L.bytes_at(a, i.size).hex(), i.mnemonic, s, note))
        a += i.size

print("sha256", L.SHA)
print("\n== 0x87c2a0 target body 0x7cbded ==")
s = L.stats(0x7cbded); print(" ", {k: s.get(k) for k in ('insns', 'bytes', 'ret', 'rets', 'first', 'last')})
body(0x7cbded, 40, "0x7cbded")

print("\n== refs to 0x7cbded (E8) ==", [hex(x) for x in L.find_e8_calls_all_text(0x7cbded)])
print("== dword refs 0x7cbded ==", [hex(x) for x in L.refs_dword(0x7cbded)])

print("\n== 0x7d94f3 / 0x7d9576 surroundings ([0x87c2a4] users) ==")
body(0x7d94e0, 40, "0x7d94e0")
body(0x7d9570, 24, "0x7d9570")

print("\n== heap trio stats ==")
for t in (0x7cfb13, 0x7cffc8, 0x7cf7e8, 0x7c9430, 0x7c93e8):
    s = L.stats(t)
    print("  %s insns=%d bytes=%s ret=%s rets=%s" % (hex(t), s['insns'], s.get('bytes'), s.get('ret'), s.get('rets')))

print("\n== manifest constants ==")
for v in (0xb78b9c, 0x87c584, 0xb782c4, 0xb782c8, 0xb782cc, 0xb78230):
    print("  %s static=%s refs=%d" % (hex(v), L.dword(v), len(L.refs_dword(v))))

print("\n== lock table zero-run 0x87c2a8..0x87c368 ==")
nz = [hex(v) for v in range(0x87c2a8, 0x87c368, 4) if L.dword(v)]
print("  nonzero slots:", nz)
print("  span dwords:", (0x87c368 - 0x87c2a8) // 4)
