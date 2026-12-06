#!/usr/bin/env python3
"""R225 deepseek audit - pass 4: eax temp resolution -> full slot table for 0x7d6146 (C2,C4)."""
import sys, re
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L

print("sha256", L.SHA)
TGT = 0x7daf28

def resolve_arg4(ins, k):
    """k = index of the call. arg4 is the FIRST push (deepest). Resolve eax/esi/edi/ebp temps."""
    # find the deepest push of the 4-push group
    pushes = []
    j = k - 1
    while j >= 0:
        i = ins[j]
        if i.mnemonic == "push":
            pushes.append(i)
            if len(pushes) == 4:
                break
        j -= 1
    if len(pushes) != 4:
        return None, None, pushes
    arg4 = pushes[-1]           # deepest push = 4th arg
    # walk back from arg4 to find the last def of its source register
    reg = arg4.op_str.strip()
    if not re.fullmatch(r"[a-z]+", reg):
        return arg4, reg, pushes    # already a memory/imm operand
    for m in range(j - 1, -1, -1):
        ins_m = ins[m]
        if ins_m.mnemonic in ("mov", "lea", "add"):
            parts = ins_m.op_str.split(",", 1)
            if len(parts) == 2 and parts[0].strip() == reg:
                return arg4, parts[1].strip(), pushes
    return arg4, None, pushes

ins = L.cfg(0x7d6146)
idx = {i.address: n for n, i in enumerate(ins)}

print("=== A: 0x7d6146 full slot table (independent resolution) ===")
rows = []
base = 0
for k, i in enumerate(ins):
    if i.mnemonic == "add" and re.match(r"esi, (0x[0-9a-f]+)", i.op_str):
        base += int(re.match(r"esi, (0x[0-9a-f]+)", i.op_str).group(1), 16)
    if i.mnemonic == "call" and i.op_str == hex(TGT):
        arg4, src, pushes = resolve_arg4(ins, k)
        # 2nd push = arg2 = id
        arg2 = pushes[-2] if len(pushes) >= 2 else None
        lcid = pushes[-3] if len(pushes) >= 3 else None
        flag = pushes[-4] if len(pushes) >= 4 else None
        off = None
        s2 = (src or "").strip().strip("[]")
        if s2 == "esi":
            off = base
        else:
            mm = re.match(r"esi \+ (0x[0-9a-f]+)$", s2)
            if mm:
                off = base + int(mm.group(1), 16)
        rows.append((i.address, arg2.op_str if arg2 else "?", off, arg4.op_str, src,
                     lcid.op_str if lcid else "?", flag.op_str if flag else "?"))

# normalise id to int
rows = [(a, int(idv, 16) if idv.startswith("0x") else None, off, arg4, src, lcid, flag)
        for a, idv, off, arg4, src, lcid, flag in rows]

for a, idv, off, arg4, src, lcid, flag in rows:
    offs_s = "None " if off is None else hex(off)
    print(f"  {a:#x} id={'-' if idv is None else hex(idv):<8} off={offs_s:<6} "
          f"arg4={arg4:<22} resolved={str(src):<22} lcid={lcid:<20} flag={flag}")

offs = [r[2] for r in rows]
print(f"\n  resolved={sum(1 for o in offs if o is not None)}/{len(rows)}")
print(f"  distinct offsets={len(set(offs))}")
print(f"  sorted: {[hex(o) for o in sorted(x for x in offs if x is not None)]}")
expected = set([0x0] + list(range(4, 0xa4 + 1, 4)) + [0xa8])
got = set(o for o in offs if o is not None)
print(f"  set == {{0}} u {{4..0xa4 step4}} u {{0xa8}}: {got == expected}  missing={[hex(x) for x in sorted(expected-got)]} extra={[hex(x) for x in sorted(got-expected)]}")
from collections import Counter
c = Counter(offs)
print(f"  slot 0x0 uses={c[0x0]}  slot 0xa8 uses={c[0xa8]}")
print(f"  slots used more than once: {[(hex(k),v) for k,v in c.items() if v>1 and k is not None]}")

print("\n=== B: slot -> id map (C4) ===")
m = {off: idv for a, idv, off, *_ in rows if off is not None}
for off in sorted(m):
    print(f"  {off:#04x} -> {m[off]:#x}")

def check(name, offs_list, expect):
    got = [m.get(o) for o in offs_list]
    expect = [int(x, 16) if isinstance(x, str) else x for x in expect]
    ok = got == expect
    print(f"  {'PASS' if ok else 'FAIL'} {name}: got={got} expect={expect}")
    return ok

print("\n=== C: C4 sub-claims ===")
ok = []
ok.append(check("slot 0x0 -> 0x37", [0x0], ["0x37"]))
ok.append(check("slot 0x04..0x18 -> 0x31..0x36",
                list(range(4, 0x1c, 4)), ["0x31", "0x32", "0x33", "0x34", "0x35", "0x36"]))
ok.append(check("slot 0x1c -> 0x30", [0x1c], ["0x30"]))
ok.append(check("slot 0x20..0x34 -> 0x2a..0x2f",
                list(range(0x20, 0x38, 4)), ["0x2a", "0x2b", "0x2c", "0x2d", "0x2e", "0x2f"]))
ok.append(check("slot 0x38..0x64 -> 0x44..0x4f",
                list(range(0x38, 0x68, 4)), [hex(x) for x in range(0x44, 0x50)]))
ok.append(check("slot 0x68..0x94 -> 0x38..0x43",
                list(range(0x68, 0x98, 4)), [hex(x) for x in range(0x38, 0x44)]))
ok.append(check("slot 0x98,0x9c,0xa0,0xa4,0xa8 -> 0x28,0x29,0x1f,0x20,0x1003",
                [0x98, 0x9c, 0xa0, 0xa4, 0xa8], ["0x28", "0x29", "0x1f", "0x20", "0x1003"]))
print(f"  ALL C4 sub-claims: {all(ok)}")

print("\n=== D: C3 id set ===")
ids = [idv for a, idv, off, *_ in rows]
idset = set(ids)
expect3 = set([0x1f, 0x20, 0x1003] + list(range(0x28, 0x50)))
print(f"  distinct={len(idset)} (sites={len(ids)})")
print(f"  set == expected: {idset == expect3}")
print(f"  missing={[hex(x) for x in sorted(expect3-idset)]} extra={[hex(x) for x in sorted(idset-expect3)]}")
print(f"  0x28..0x4f present={len([x for x in range(0x28,0x50) if x in idset])}/40")
