#!/usr/bin/env python3
"""R225 deepseek audit - pass 1: structural verification (C1,C5,C8,C10,C11,C12,C14,C15 part)."""
import sys
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L

print("sha256", L.SHA)

ENTRIES = [0x7d6146, 0x7d68fb, 0x7d6a1d, 0x7d6624, 0x7d6aa2, 0x7daf28,
           0x7cf7e8, 0x7cfb13, 0x7cffc8, 0x7cfe1c, 0x7cfecd, 0x7ca090]

CF = {}
print("\n=== A: stats (library defaults) ===")
for e in ENTRIES:
    ins = L.cfg(e)
    CF[e] = ins
    if not ins:
        print(f"{e:#x}: EMPTY")
        continue
    rets = [i.address for i in ins if i.mnemonic in ("ret", "retf")]
    span = ins[-1].address + ins[-1].size - e
    ssum = sum(i.size for i in ins)
    print(f"{e:#x}: insns={len(ins)} span={span} sum_bytes={ssum} nret={len(rets)} "
          f"rets={[hex(x) for x in rets]} last={ins[-1].address:#x} {ins[-1].mnemonic} {ins[-1].op_str}")

print("\n=== B: E8-site scan + instruction-boundary check ===")
TGT = 0x7daf28
all_sites = L.find_e8_calls_all_text(TGT)
print(f"whole-.text E8->{TGT:#x}: {len(all_sites)} sites")
print("  " + " ".join(hex(s) for s in all_sites))

# boundary check: build global set of instruction starts by walking each host CFG
for host in (0x7d6146, 0x7d68fb, 0x7d6aa2, 0x7d6624):
    ins = CF[host]
    lo, hi = host, ins[-1].address + ins[-1].size
    bound = set(i.address for i in ins)
    inbody = [s for s in all_sites if lo <= s < hi]
    notbound = [s for s in inbody if s not in bound]
    opcodes = set(L.bytes_at(s, 1) for s in inbody)
    print(f"  host {host:#x} [{lo:#x},{hi:#x}) rawscan={len(inbody)} not_on_insn_boundary={[hex(x) for x in notbound]} opcodes={opcodes}")

print("\n=== C: per-function call inventory (direct vs indirect) ===")
for e in ENTRIES:
    ins = CF[e]
    calls = [i for i in ins if i.mnemonic == "call"]
    direct = [i for i in calls if i.op_str.startswith("0x")]
    indirect = [i for i in calls if not i.op_str.startswith("0x")]
    print(f"{e:#x}: calls={len(calls)} direct={len(direct)} indirect={len(indirect)}")
    for i in indirect:
        print(f"    indirect {i.address:#x} call {i.op_str}")

print("\n=== D: E8 callers (raw scan, whole .text) for key targets ===")
for t in (0x7cf7e8, 0x7cfb13, 0x7cffc8, 0x7cfe1c, 0x7cfecd, 0x7d6a1d):
    s = L.find_e8_calls_all_text(t)
    print(f"  {t:#x}: n={len(s)} {[hex(x) for x in s]}")
    print(f"      refs_dword({t:#x})={len(L.refs_dword(t))} {[hex(x) for x in L.refs_dword(t)]}")

print("\n=== E: six heap globals static values ===")
for g in (0xb78b88, 0xb78b8c, 0xb78b90, 0xb78b94, 0xb78b98, 0xb78b9c):
    print(f"  {g:#x} = {L.dword(g)!r}  (raw {L.bytes_at(g,4).hex()})")

def window_hits(entry, globals_set):
    """instruction-level operand match limited to the CFG body"""
    ins = CF[entry]
    hits = []
    for i in ins:
        for g in globals_set:
            if f"{g:#x}" in i.op_str:
                hits.append((i.address, g, f"{i.mnemonic} {i.op_str}"))
    return hits

print("\n=== F: instruction-level refs to heap window inside each CFG body ===")
GS = set((0xb78b88, 0xb78b8c, 0xb78b90, 0xb78b94, 0xb78b98, 0xb78b9c))
for e in (0x7cf7e8, 0x7cfb13, 0x7cffc8):
    h = window_hits(e, GS)
    print(f"  {e:#x}: insn-level sites={len(h)}")
    for a, g, t in h:
        print(f"     {a:#x} {g:#x}  {t}")

print("\n=== G: frame refs ([ebp+N]) inside CFG ===")
import re
def frame_refs(entry):
    out = {}
    for i in CF[entry]:
        for m in re.finditer(r"\[ebp \+ (0x[0-9a-f]+)\]", i.op_str):
            k = int(m.group(1), 16)
            out[k] = out.get(k, 0) + 1
    return out
for e in (0x7ca090, 0x7cfe1c, 0x7cfecd):
    print(f"  {e:#x}: {frame_refs(e)}")

print("\n=== H: 0x7ca090 linear probe from entry ===")
a = 0x7ca090
n = 0
last = None
while n < 200:
    i = L._insn(a)
    if i is None:
        break
    n += 1
    last = i
    if i.mnemonic in ("ret", "retf"):
        break
    a = i.address + i.size
print(f"  linear insns={n} last={last.address:#x} {last.mnemonic} {last.op_str}")
print(f"  cfg(0x7ca090) insns={len(CF[0x7ca090])} last={CF[0x7ca090][-1].address:#x} "
      f"{CF[0x7ca090][-1].mnemonic} {CF[0x7ca090][-1].op_str}")

print("\n=== I: 0x7d6a1d body detail ===")
for i in CF[0x7d6a1d]:
    tag = ""
    if i.mnemonic == "cmp":
        tag = "  <== CMP"
    print(f"  {i.address:#x} {i.bytes_.hex() if hasattr(i,'bytes_') else ''} {i.mnemonic} {i.op_str}{tag}")

print("\n=== J: bytes around 0x7d6a04..0x7d6a20 (C7 anchor) ===")
print("  " + L.bytes_at(0x7d6a04, 0x1c).hex())
a = 0x7d6a04
while a < 0x7d6a20:
    i = L._insn(a)
    if i is None:
        break
    print(f"  {i.address:#x} {i.bytes_.hex()} {i.mnemonic} {i.op_str}")
    a = i.address + i.size

print("\n=== K: 0x7daf28 tail (calling convention) ===")
for i in CF[0x7daf28][-6:]:
    print(f"  {i.address:#x} {i.bytes_.hex()} {i.mnemonic} {i.op_str}")
