#!/usr/bin/env python3
"""R223 m0 recon: stats + linear disasm of R222 next-todo targets.
Targets: 0x7cd917 / 0x7d5ef8 / 0x7d5f31 (terminate-error chain) ;
         0x7cfb13 / 0x7cffc8 / 0x7cf7e8 (heap mgmt) ;
         0x7d0a20 (copy semantics) ; 0x7d461e (wide->narrow, CP source).
No detail=True on whole .text: per-address _insn only."""
import sys
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L

TARGETS = [0x7cd917, 0x7d5ef8, 0x7d5f31, 0x7cfb13, 0x7cffc8, 0x7cf7e8, 0x7d0a20, 0x7d461e]

print("sha256:", L.SHA)
for t in TARGETS:
    s = L.stats(t)
    print("\n=== %s stats:" % hex(t), {k: s.get(k) for k in ('insns', 'bytes', 'ret', 'rets', 'first', 'last')})

def dump(lo, n, tag):
    print("\n--- dump %s (%d insns) ---" % (tag, n))
    a = lo
    for _ in range(n):
        i = L._insn(a)
        if i is None:
            print("  %08x  <undecodable>" % a); break
        print("  %08x  %-24s %s %s" % (a, L.bytes_at(a, i.size).hex(), i.mnemonic, i.op_str))
        a += i.size

for lo, n, tag in [(0x7d0a20, 60, '0x7d0a20 copy'),
                   (0x7cd917, 56, '0x7cd917 terminate'),
                   (0x7d5ef8, 30, '0x7d5ef8'),
                   (0x7d5f31, 30, '0x7d5f31'),
                   (0x7d461e, 60, '0x7d461e wide->narrow'),
                   (0x7cfb13, 30, '0x7cfb13 head'),
                   (0x7cffc8, 30, '0x7cffc8 head'),
                   (0x7cf7e8, 30, '0x7cf7e8 head')]:
    dump(lo, n, tag)

print("\n=== E8 callers of 0x7d0a20 / 0x7cd917 / 0x7d5ef8 / 0x7d5f31 / 0x7cfb13 / 0x7cffc8 / 0x7cf7e8 / 0x7d461e / 0x7da9cd")
for t in (0x7d0a20, 0x7cd917, 0x7d5ef8, 0x7d5f31, 0x7cfb13, 0x7cffc8, 0x7cf7e8, 0x7d461e, 0x7da9cd):
    print("  %s -> %s" % (hex(t), [hex(x) for x in L.find_e8_calls_all_text(t)]))

print("\n=== dword refs 0x87c2a0 / 0x87c584 / 0xb782c4 / 0xb782c8")
for v in (0x87c2a0, 0x87c584, 0xb782c4, 0xb782c8):
    print("  %s -> %s  static=%s" % (hex(v), [hex(x) for x in L.refs_dword(v)], L.dword(v)))
