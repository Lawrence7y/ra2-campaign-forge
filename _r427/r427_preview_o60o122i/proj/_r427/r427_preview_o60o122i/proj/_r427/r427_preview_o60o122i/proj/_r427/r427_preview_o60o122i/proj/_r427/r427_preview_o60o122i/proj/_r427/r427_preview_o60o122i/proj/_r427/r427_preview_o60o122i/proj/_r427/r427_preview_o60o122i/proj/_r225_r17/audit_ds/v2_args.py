#!/usr/bin/env python3
"""R225 deepseek audit - pass 2: call-site argument windows + stack simulation."""
import sys, re
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L

print("sha256", L.SHA)
TGT = 0x7daf28

def body(entry):
    ins = L.cfg(entry)
    return ins, {i.address: k for k, i in enumerate(ins)}

def window(entry, site, back=6):
    ins, idx = body(entry)
    k = idx.get(site)
    if k is None:
        return None
    return ins[max(0, k - back):k + 1]

print("\n=== A: raw argument window before every E8->0x7daf28 in host 0x7d6146 ===")
ins6146, idx6146 = body(0x7d6146)
sites6146 = [i.address for i in ins6146 if i.mnemonic == "call" and i.op_str == hex(TGT)]
print(f"  count={len(sites6146)}")
for s in sites6146:
    w = window(0x7d6146, s, back=5)
    print(f"  site {s:#x}:")
    for i in w:
        print(f"      {i.address:#x} {i.bytes.hex():<16} {i.mnemonic} {i.op_str}")

print("\n=== B: raw argument window before every E8->0x7daf28 in host 0x7d68fb ===")
ins6, idx6 = body(0x7d68fb)
sites6 = [i.address for i in ins6 if i.mnemonic == "call" and i.op_str == hex(TGT)]
print(f"  count={len(sites6)}")
for s in sites6:
    w = window(0x7d68fb, s, back=5)
    print(f"  site {s:#x}:")
    for i in w:
        print(f"      {i.address:#x} {i.bytes.hex():<16} {i.mnemonic} {i.op_str}")

print("\n=== C: non-lctype calls inside host bodies (the 16th call in 0x7d68fb) ===")
for i in ins6:
    if i.mnemonic == "call" and i.op_str != hex(TGT):
        print(f"  0x7d68fb body: {i.address:#x} call {i.op_str}")
for i in ins6146:
    if i.mnemonic == "call" and i.op_str != hex(TGT):
        print(f"  0x7d6146 body: {i.address:#x} call {i.op_str}")

print("\n=== D: full frame refs ([ebp+N] decimal or hex) ===")
def frame_refs(entry):
    out = {}
    for i in L.cfg(entry):
        for m in re.finditer(r"\[ebp \+ (0x[0-9a-f]+|\d+)\]", i.op_str):
            k = int(m.group(1), 16) if m.group(1).startswith("0x") else int(m.group(1))
            out.setdefault(k, []).append(i.address)
    return out
for e in (0x7ca090, 0x7cfe1c, 0x7cfecd, 0x7d6a1d):
    fr = frame_refs(e)
    print(f"  {e:#x}: keys={sorted(fr)}  detail={ {hex(k):[hex(x) for x in v] for k,v in fr.items()} }")

print("\n=== E: 0x7d6624 arg windows (C15) ===")
ins6624, _ = body(0x7d6624)
sites6624 = [i.address for i in ins6624 if i.mnemonic == "call" and i.op_str == hex(TGT)]
print(f"  lctype sites={len(sites6624)} {[hex(s) for s in sites6624]}")
for s in sites6624:
    for i in window(0x7d6624, s, back=5):
        print(f"      {i.address:#x} {i.bytes.hex():<16} {i.mnemonic} {i.op_str}")

print("\n=== F: 0x7d6aa2 arg window (the extra flag=0 site id 0x1004) ===")
insaa2, _ = body(0x7d6aa2)
sitesaa2 = [i.address for i in insaa2 if i.mnemonic == "call" and i.op_str == hex(TGT)]
for s in sitesaa2:
    for i in window(0x7d6aa2, s, back=5):
        print(f"      {i.address:#x} {i.bytes.hex():<16} {i.mnemonic} {i.op_str}")

print("\n=== G: 0x7daf28 prologue (arg layout) ===")
for i in L.cfg(0x7daf28)[:14]:
    print(f"  {i.address:#x} {i.bytes.hex():<16} {i.mnemonic} {i.op_str}")
