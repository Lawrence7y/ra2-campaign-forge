#!/usr/bin/env python3
"""R223 m7: heap trio structural signature — segment/block header grammar proof.
For each of 0x7cfb13 (275/777), 0x7cffc8 (259/758), 0x7cf7e8 (264/811):
  - field offsets touched (via [reg+disp] after ebp-frame params)
  - the 0x20 / 0x3f / 0x40 bucket constants
  - writes to 0xb78b88 / 0xb78b90 / 0xb78b94 / 0xb78b98 (region bookkeeping)
No detail=True on whole .text."""
import sys
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L

print("sha256", L.SHA)

print("\n== bookkeeping globals ==")
for v in (0xb78b88, 0xb78b90, 0xb78b94, 0xb78b98, 0xb78b9c):
    print("  %s static=%08x refs=%d %s" % (hex(v), L.dword(v), len(L.refs_dword(v)),
          [hex(x) for x in L.refs_dword(v)]))

def scan(t, name):
    ins = L.cfg(t)
    print("\n### %s %s insns=%d bytes=%d" % (name, hex(t), len(ins), ins[-1].address + ins[-1].size - t))
    # constant census
    from collections import Counter
    c = Counter()
    for i in ins:
        for tok in i.op_str.replace(',', ' ').split():
            if tok.startswith('0x') and len(tok) <= 6:
                c[tok] += 1
    print("  imm census:", c.most_common(14))
    # globals touched
    g = Counter()
    for i in ins:
        if '[' in i.op_str:
            for part in i.op_str.split('[')[1:]:
                body = part.split(']')[0]
                if '+' in body:
                    tail = body.split('+')[-1].strip()
                    if tail.startswith('0x') and len(tail) > 6:
                        g[tail] += 1
                elif body.startswith('0x') and len(body) > 6:
                    g[body] += 1
    print("  globals:", sorted(g.items(), key=lambda kv: -kv[1])[:16])
    # stores to globals (mov [glob], xx)
    st = [(hex(i.address), i.mnemonic, i.op_str) for i in ins
          if i.mnemonic == 'mov' and i.op_str.split(',')[0].strip().startswith('dword ptr [0x')
          and len(i.op_str.split(',')[0].strip()) > 12]
    print("  global stores:", st)
    return ins

a = scan(0x7cfb13, "0x7cfb13")
b = scan(0x7cffc8, "0x7cffc8")
c = scan(0x7cf7e8, "0x7cf7e8")

print("\n== arg-count evidence: first 24 insns with line detail ==")
for t in (0x7cfb13, 0x7cffc8, 0x7cf7e8):
    print("\n--- %s ---" % hex(t))
    a = t
    for _ in range(24):
        i = L._insn(a)
        if i is None:
            break
        print("  %08x %-20s %s %s" % (a, L.bytes_at(a, i.size).hex(), i.mnemonic, i.op_str))
        a += i.size
