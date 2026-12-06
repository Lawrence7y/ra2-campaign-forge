#!/usr/bin/env python3
"""R225 deepseek audit - pass 3: independent arg simulation over all 62 sites + BSS + esi base."""
import sys, re
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L

print("sha256", L.SHA)
TGT = 0x7daf28
HOSTS = [0x7d6146, 0x7d6624, 0x7d68fb, 0x7d6aa2]

def sim_args(ins, site_idx):
    """Push-simulation backwards from a call: returns list of pushed operands in push order."""
    pushed = []
    k = site_idx - 1
    n = 0
    while k >= 0 and n < 8:
        i = ins[k]
        if i.mnemonic == "push":
            pushed.append((i.address, i.op_str, i.mnemonic))
        elif i.mnemonic in ("pop", "mov", "or", "and", "xor", "add", "sub", "test", "cmp",
                            "lea", "inc", "dec", "neg", "not", "shl", "shr", "jmp"):
            pass
        else:
            break
        k -= 1
        n += 1
    return list(reversed(pushed))

# collect esi base establishment
print("\n=== A: esi provenance in each host body ===")
for h in HOSTS:
    ins = L.cfg(h)
    for i in ins:
        if re.search(r"\besi\b", i.op_str) and i.mnemonic in ("mov", "lea", "add", "sub"):
            print(f"  {h:#x}  {i.address:#x} {i.bytes.hex():<20} {i.mnemonic} {i.op_str}")

print("\n=== B: full 62-site table (own simulation) ===")
rows = []
for h in HOSTS:
    ins = L.cfg(h)
    for k, i in enumerate(ins):
        if i.mnemonic == "call" and i.op_str == hex(TGT):
            pushed = sim_args(ins, k)
            imm_id = None
            for a, op, mn in pushed:
                if mn == "push" and re.fullmatch(r"0x[0-9a-f]+", op):
                    imm_id = int(op, 16)
            flag = None
            # 4th arg = flag: the push immediately before call
            if pushed:
                flag = pushed[-1][1]
            rows.append((h, i.address, len(pushed), [p[1] for p in pushed], imm_id, flag))

print(f"  total sites={len(rows)}")
for h, a, n, ops, imm, flag in rows:
    print(f"  {h:#x} {a:#x} nargs={n} id={imm if imm is None else hex(imm)} flag={flag} ops={ops}")

print("\n=== C: flag split (0 / 1 / other) ===")
from collections import Counter
fl = Counter()
for h, a, n, ops, imm, flag in rows:
    fl[flag] += 1
print("  ", dict(fl))
ids1 = [imm for h, a, n, ops, imm, flag in rows if flag == "1"]
ids0 = [imm for h, a, n, ops, imm, flag in rows if flag == "0"]
print(f"  flag=1 ids ({len(ids1)}): {[hex(x) for x in sorted(ids1)]}")
print(f"  flag=0 ids ({len(ids0)}): {[hex(x) for x in sorted(ids0)]}")
print(f"  flag=1 distinct={len(set(ids1))} flag=0 distinct={len(set(ids0))}")

print("\n=== D: 0x7d6146 slot resolution (esi base + add esi tracking) ===")
ins = L.cfg(0x7d6146)
base_off = 0
for k, i in enumerate(ins):
    m = re.match(r"add esi, (0x[0-9a-f]+)", f"{i.mnemonic} {i.op_str}")
    if m:
        base_off += int(m.group(1), 16)
        print(f"  add esi at {i.address:#x} -> running base offset {base_off:#x}")
    if i.mnemonic == "call" and i.op_str == hex(TGT):
        arg = ins[k - 1]
        # walk back to find the push that supplies arg4 (push order: arg4 first)
        pushed = sim_args(ins, k)
        arg4 = pushed[0][1]
        if arg4 == "esi":
            off = base_off
        else:
            mm = re.match(r"esi \+ (0x[0-9a-f]+)", arg4)
            off = base_off + int(mm.group(1), 16) if mm else None
        print(f"    site {i.address:#x} arg4={arg4!r} -> slot {off if off is None else hex(off)}")

print("\n=== E: BSS / section check for heap window (C13 nuance) ===")
for nm, v, vs, raw, rsz in L.SECS:
    print(f"  {nm:<10} va={v:#x} vsize={vs:#x} rawptr={raw:#x} rawsize={rsz:#x} raw_end={(raw+rsz):#x}")
for g in (0xb78b88, 0xb78b8c, 0xb78b90, 0xb78b94, 0xb78b98, 0xb78b9c):
    o = L.off_of(g)
    print(f"  {g:#x}: sec={L.sec_of(g)} file_off={o} bytes_in_file={len(L.bytes_at(g,4))} value={L.dword(g)}")

print("\n=== F: 0x7d68fb site 0x7d6a0f esi base check ===")
ins = L.cfg(0x7d68fb)
for i in ins:
    if re.match(r"(mov|lea|add|sub) esi", f"{i.mnemonic} {i.op_str}") or "esi" in i.op_str and i.mnemonic in ("add", "sub"):
        print(f"  {i.address:#x} {i.bytes.hex():<20} {i.mnemonic} {i.op_str}")

print("\n=== G: 0x7d68fb tail correct decode (m7 H5 control) ===")
a = 0x7d6a0f
for _ in range(10):
    i = L._insn(a)
    print(f"  {i.address:#x} {i.bytes.hex():<16} {i.mnemonic} {i.op_str}")
    if i.mnemonic in ("ret", "retf"):
        break
    a = i.address + i.size
