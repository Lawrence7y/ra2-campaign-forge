#!/usr/bin/env python3
"""R223 m1: full-body measurement of the round's targets.
- 0x7cd917 / 0x7cd93c / 0x7cd960 / 0x7cd989 (terminate chain entries)
- 0x7d5ef8 (exit helper) / 0x7d5f31 (message/code dispatcher)
- 0x7d0a20 (memmove-like copy with 4 jump tables)
- 0x7d461e (wide->narrow env sync)
No detail=True over whole .text; per-address _insn only."""
import sys, pefile
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L

PE = pefile.PE(L.PATH, fast_load=True)
PE.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
IAT = {i.address: (i.name.decode() if i.name else 'ord%d' % i.ordinal)
       for e in PE.DIRECTORY_ENTRY_IMPORT for i in e.imports}

def body(lo, n, tag):
    print("\n--- %s @ %s (%d) ---" % (tag, hex(lo), n))
    a = lo
    for _ in range(n):
        i = L._insn(a)
        if i is None:
            print("  %08x <bad>" % a); return
        print("  %08x %-22s %s %s" % (a, L.bytes_at(a, i.size).hex(), i.mnemonic, i.op_str))
        a += i.size

def stats(t):
    s = L.stats(t)
    print("stats %s: insns=%d bytes=%s ret=%s rets=%s first=%s last=%s"
          % (hex(t), s['insns'], s.get('bytes'), s.get('ret'), s.get('rets'), s.get('first'), s.get('last')))
    return s

print("sha256", L.SHA)
for t in (0x7cd917, 0x7cd93c, 0x7cd960, 0x7cd989, 0x7d5ef8, 0x7d5f31, 0x7d0a20, 0x7d461e):
    stats(t)

body(0x7cd917, 10, "0x7cd917")
body(0x7cd93c, 10, "0x7cd93c")
body(0x7cd960, 11, "0x7cd960")
body(0x7cd989, 30, "0x7cd989 head")
body(0x7d5ef8, 18, "0x7d5ef8")
body(0x7d5f31, 100, "0x7d5f31 full")
body(0x7d461e, 58, "0x7d461e full")

print("\n=== message-code table 0x87cba8 stride 8 until 0x87cc38 (n=%d) ===" % ((0x87cc38-0x87cba8)//8))
for k in range((0x87cc38 - 0x87cba8) // 8):
    va = 0x87cba8 + k * 8
    print("  [%2d] %08x code=0x%-6x val=%08x" % (k, va, L.dword(va), L.dword(va + 4)))

print("\n=== IAT slots ===")
for slot in (0x87c2a0, 0x7e1214, 0x7e124c, 0x87c2a4, 0x87c2ec, 0x87c2dc, 0x87c2cc, 0x87c2ac):
    print("  %08x -> %s" % (slot, IAT.get(slot)))

print("\n=== 0x7d0a20 dispatch tables (16 dwords each) ===")
for base in (0x7d0a80, 0x7d0afc, 0x7d0b68, 0x7d0b78):
    vals = [L.dword(base + 4 * k) for k in range(16)]
    inbody = [0x7d0a20 <= v < 0x7d0c08 for v in vals]
    print("  table %08x:" % base)
    print("    vals:", " ".join("%08x" % v for v in vals))
    print("    in_body:", "".join('1' if b else '0' for b in inbody), "all_in=", all(inbody))

print("\n=== E8 callers ===")
for t in (0x7cd917, 0x7cd93c, 0x7cd960, 0x7cd989, 0x7d5ef8, 0x7d5f31, 0x7d0a20, 0x7d461e, 0x7d0d00):
    print("  %s -> %s" % (hex(t), [hex(x) for x in L.find_e8_calls_all_text(t)]))

print("\n=== dword-ref census ===")
for v in (0x87c2a0, 0xb78230, 0x87c2a4, 0xb78500, 0x87cba8, 0x87cc38):
    print("  %s -> n=%d %s static=%s" % (hex(v), len(L.refs_dword(v)),
          [hex(x) for x in L.refs_dword(v)][:20], L.dword(v)))
