#!/usr/bin/env python3
"""R225 audit pass 7: authoritative 62-site argument table (debt-aware) + controls."""
import sys, re
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L

print("sha256", L.SHA)
TGT = 0x7daf28
HOSTS = [0x7d6146, 0x7d6624, 0x7d68fb, 0x7d6aa2]

def args4(ins, k):
    """Return (arg1,arg2,arg3,arg4) pushed for the call at index k, debt-aware."""
    seq, debt = [], 0
    j = k - 1
    while j >= 0 and len(seq) < 4:
        i = ins[j]
        mn, op = i.mnemonic, i.op_str
        if mn == "pop":
            debt += 1
        elif mn == "push":
            if debt:
                debt -= 1
            else:
                seq.append(op)
        elif mn == "add" and op.startswith("esp"):
            break
        elif mn in ("mov", "lea", "or", "and", "xor", "test", "cmp", "inc", "dec", "sub"):
            pass
        else:
            break
        j -= 1
    return tuple(seq) if len(seq) == 4 else None

def const_at(ins, k, reg):
    """Value of reg just before index k. Tracks 'push imm / pop reg' idiom."""
    pending = []        # stack of pushed immediates (innermost last)
    val = None
    snapshot = None     # value of reg at its most recent push
    for i in ins[:k]:
        mn, op = i.mnemonic, i.op_str
        if mn == "push":
            pending.append(num(op))
            if op == reg:
                snapshot = val
        elif mn == "pop":
            v = pending.pop() if pending else None
            if op == reg:
                val = v
        elif mn == "xor" and len(set(x.strip() for x in op.split(","))) == 1 and \
                op.split(",")[0].strip() == reg:
            val = 0
        elif mn == "mov" and op.split(",")[0].strip() == reg:
            src = op.split(",", 1)[1].strip()
            val = int(src, 16) if re.fullmatch(r"0x[0-9a-f]+", src) else None
        elif mn in ("or", "and", "add", "sub", "inc", "dec", "shl", "shr") and \
                op.split(",")[0].strip() == reg:
            val = None
        if mn in ("ret", "retf"):
            pending = []
    return snapshot

def num(t):
    """Parse a Capstone immediate operand rendered as hex (0x..) or decimal."""
    t = t.strip()
    if re.fullmatch(r"0x[0-9a-f]+", t):
        return int(t, 16)
    if re.fullmatch(r"\d+", t):
        return int(t, 10)
    return None

ALL = []
print("=== A: authoritative 62-site argument table ===")
for h in HOSTS:
    ins = L.cfg(h)
    print(f"  --- host {h:#x} ---")
    for k, i in enumerate(ins):
        if i.mnemonic == "call" and i.op_str == hex(TGT):
            a = args4(ins, k)
            if a is None:
                print(f"    {i.address:#x} ARG-PARSE-FAIL")
                ALL.append((h, i.address, None, None, None))
                continue
            a1, a2, a3, a4 = a
            idv = int(a3, 16) if re.fullmatch(r"0x[0-9a-f]+", a3) else None
            if num(a1) in (0, 1):
                flag = num(a1)
            else:
                flag = const_at(ins, k, a1)
            ALL.append((h, i.address, idv, flag, a4))
            print(f"    {i.address:#x} arg1={a1:<5} flag={flag}  arg2={a2:<20} id={idv if idv is None else hex(idv)}  arg4={a4}")

print(f"\n  total={len(ALL)}")
f1 = [r for r in ALL if r[3] == 1]
f0 = [r for r in ALL if r[3] == 0]
fu = [r for r in ALL if r[3] not in (0, 1)]
print(f"  flag=1: {len(f1)}   flag=0: {len(f0)}   unresolved: {[hex(r[1]) for r in fu]}")
print(f"  C9 flag split 53/9 -> {len(f1)}/{len(f0)}  match={len(f1)==53 and len(f0)==9}")
ids0 = sorted(r[2] for r in f0)
print(f"  flag=0 ids: {[hex(x) for x in ids0]}")
exp0 = set([0x19, 0x1a] + list(range(0x52, 0x58)) + [0x1004])
print(f"  C9 flag=0 set == {{0x19,0x1a,0x52..0x57,0x1004}}: {set(ids0)==exp0}")
ids1 = sorted(r[2] for r in f1)
print(f"  flag=1 ids n={len(ids1)} distinct={len(set(ids1))}")
print(f"  all distinct ids = {len(set(ids1)|set(ids0))} / 62")

print("\n=== B: C6 exact sets (host 0x7d68fb) ===")
h6 = [r for r in ALL if r[0] == 0x7d68fb]
s0 = set(r[2] for r in h6 if r[3] == 0)
s1 = set(r[2] for r in h6 if r[3] == 1)
print(f"  flag=0 ids {sorted(hex(x) for x in s0)}")
print(f"    == {{0x19,0x1a,0x52,0x53,0x54,0x55,0x56,0x57}}: {s0==set([0x19,0x1a]+list(range(0x52,0x58)))}")
print(f"  flag=1 ids {sorted(hex(x) for x in s1)}")
print(f"    == {{0x14..0x18,0x50,0x51}}: {s1==set(list(range(0x14,0x19))+[0x50,0x51])}")
print(f"  15 distinct: {len(s0|s1)==15}  overlap={s0&s1}")

print("\n=== C: C15 host 0x7d6624 arg1 + arg4 ===")
for h, a, idv, flag, a4 in ALL:
    if h == 0x7d6624:
        print(f"  {a:#x} id={idv:#x} flag={flag} arg4={a4}")

print("\n=== D: CONTROLS ===")
print(f"  E8->0x7daf28 total          = {len(L.find_e8_calls_all_text(0x7daf28))}")
print(f"  E8->0x7daf29 (off-by-one)   = {len(L.find_e8_calls_all_text(0x7daf29))}")
print(f"  E8->0x7d68fc                = {len(L.find_e8_calls_all_text(0x7d68fc))}")
print(f"  E8->0x7d6a1d                = {len(L.find_e8_calls_all_text(0x7d6a1d))}")
print(f"  E8->0x7d6a1c                = {len(L.find_e8_calls_all_text(0x7d6a1c))}")

print("\n=== E: callee 0x7daf28 convention ===")
t = L.cfg(0x7daf28)
print(f"  ret encodings = {[i.bytes.hex() for i in t if i.mnemonic=='ret']} (c3 = no imm => cdecl)")
print(f"  add esp inside callee = {[hex(i.address) for i in t if i.mnemonic=='add' and i.op_str.startswith('esp')]}")
print("  => caller must clean stack (hosts do: add esp,0x30 / 0x34 / 0x10)")
for h in HOSTS:
    ins = L.cfg(h)
    print(f"  {h:#x} add esp: {[ (hex(i.address), i.op_str) for i in ins if i.mnemonic=='add' and i.op_str.startswith('esp')]}")
