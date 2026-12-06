#!/usr/bin/env python3
"""R223 m8: lock-id census (push imm before call 0x7cd9f5 / 0x7cda56), 0xb781ec ref stations,
0x7cbe1c full body, 0x7d6084 users, wide-putenv hunt."""
import sys, pefile
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L

PE = pefile.PE(L.PATH, fast_load=True)
PE.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
IAT = {i.address: (i.name.decode() if i.name else 'ord%d' % i.ordinal)
       for e in PE.DIRECTORY_ENTRY_IMPORT for i in e.imports}

print("sha256", L.SHA)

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

print("\n== 0x7cd9f5 / 0x7cda56 stats ==")
for t in (0x7cd9f5, 0x7cda56):
    s = L.stats(t)
    print("  %s insns=%d bytes=%s ret=%s rets=%s" % (hex(t), s['insns'], s.get('bytes'), s.get('ret'), s.get('rets')))

print("\n== lock-id census: call sites -> preceding push imm ==")
for fn in (0x7cd9f5, 0x7cda56):
    sites = L.find_e8_calls_all_text(fn)
    print("\n  callers of %s: n=%d" % (hex(fn), len(sites)))
    rows = []
    for s in sites:
        # walk back up to 12 bytes to find push imm8 6a XX
        found = None
        for back in range(1, 13):
            a = s - back
            b = L.bytes_at(a, 2)
            if len(b) == 2 and b[0] == 0x6a:
                found = (a, b[1])
                break
        rows.append((s, found))
        print("    %08x  prevpush=%s" % (s, (hex(found[0]) + " id=0x%02x" % found[1]) if found else "NONE"))
    ids = {}
    for s, f in rows:
        if f:
            ids.setdefault(f[1], []).append(hex(s))
    print("    id -> sites:", {("0x%02x" % k): v for k, v in sorted(ids.items())})

print("\n== refs to 0xb781ec / 0xb781e4 (station list, context) ==")
for v in (0xb781ec, 0xb781e4):
    st = L.refs_dword(v)
    print("\n  %s n=%d" % (hex(v), len(st)))
    for s in st:
        # find instruction boundary: try s-0, s-1, s-2 as instruction start
        for back in (0, 1, 2, 3):
            i = L._insn(s - back)
            if i and i.address <= s < i.address + i.size:
                print("    disp@%08x  insn %08x %-22s %s %s" % (s, i.address, L.bytes_at(i.address, i.size).hex(),
                                                                i.mnemonic, i.op_str))
                break
        else:
            print("    disp@%08x  <no insn boundary found>" % s)

print("\n== 0x7cbe1c full body ==")
s = L.stats(0x7cbe1c); print(" stats:", {k: s.get(k) for k in ('insns', 'bytes', 'ret', 'rets', 'first', 'last')})
body(0x7cbe1c, 110, "0x7cbe1c")

print("\n== 0x7cbded / 0x7cbdfe / 0x7cbe0d wrappers ==")
for t in (0x7cbded, 0x7cbdfe, 0x7cbe0d):
    s = L.stats(t)
    print("  %s insns=%d bytes=%s rets=%s" % (hex(t), s['insns'], s.get('bytes'), s.get('rets')))

print("\n== 0x7d6084 users ==", [hex(x) for x in L.find_e8_calls_all_text(0x7d6084)],
      "dword refs:", [hex(x) for x in L.refs_dword(0x7d6084)])

print("\n== 0x7d3374 head (allocator used near 0x7d6084) ==")
s = L.stats(0x7d3374); print(" stats:", {k: s.get(k) for k in ('insns', 'bytes', 'ret', 'rets')})
body(0x7d3374, 14, "0x7d3374")
