#!/usr/bin/env python3
"""R225 audit pass 5: push/pop-aware arg sim, callee cleanup, 0x7ca090 scope, flag provenance."""
import sys, re
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L

print("sha256", L.SHA)
TGT = 0x7daf28
HOSTS = [0x7d6146, 0x7d6624, 0x7d68fb, 0x7d6aa2]

def args_at(ins, k, want=6):
    """push/pop aware: a push consumed by a following pop is not an argument."""
    seq = []          # [arg1, arg2, ...] in push order
    debt = 0
    j = k - 1
    while j >= 0 and len(seq) < want:
        i = ins[j]
        if i.mnemonic == "pop":
            debt += 1
        elif i.mnemonic == "push":
            if debt > 0:
                debt -= 1
            else:
                seq.append((i.address, i.op_str))
        elif i.mnemonic == "add" and i.op_str.startswith("esp"):
            break
        elif i.mnemonic in ("mov", "lea", "or", "and", "xor", "test", "cmp", "inc", "dec"):
            pass
        else:
            break
        j -= 1
    return seq   # [arg1, arg2, arg3, arg4, (host reg saves...)]

print("=== A: callee 0x7daf28 cleanup convention ===")
for i in L.cfg(0x7daf28):
    if i.mnemonic in ("ret", "retf"):
        print(f"  {i.address:#x} bytes={i.bytes.hex()} {i.mnemonic} {i.op_str!r}")

print("\n=== B: 0x7d6624 full site windows with push/pop-aware args (C15 anomaly) ===")
ins = L.cfg(0x7d6624)
for k, i in enumerate(ins):
    if i.mnemonic == "call" and i.op_str == hex(TGT):
        a = args_at(ins, k)
        print(f"  site {i.address:#x} live push seq={[(hex(x),o) for x,o in a]}")
        print(f"     -> arg1={a[0][1] if a else None} arg4={a[3][1] if len(a)>=4 else None} nargs={len(a)} extra_after_4={[x[1] for x in a[4:]]}")
print("  body around 0x7d663c-0x7d6670:")
for i in ins:
    if 0x7d6630 <= i.address <= 0x7d6670:
        print(f"    {i.address:#x} {i.bytes.hex():<20} {i.mnemonic} {i.op_str}")

print("\n=== C: 0x7d6aa2 flag provenance (C9 9th flag=0 site) ===")
ins = L.cfg(0x7d6aa2)
for k, i in enumerate(ins):
    if i.mnemonic == "call" and i.op_str == hex(TGT):
        a = args_at(ins, k)
        print(f"  site {i.address:#x} seq={[(hex(x),o) for x,o in a]}")
for i in ins:
    if re.match(r"(mov|xor|pop|or|and) +ebx", f"{i.mnemonic} {i.op_str}") or (i.mnemonic == "push" and i.op_str == "1"):
        print(f"  ebx setup: {i.address:#x} {i.bytes.hex():<16} {i.mnemonic} {i.op_str}")

print("\n=== D: 0x7d6146 slot table, push/pop aware (C2/C4 final) ===")
ins = L.cfg(0x7d6146)
base = 0
rows = []
for k, i in enumerate(ins):
    if i.mnemonic == "add" and re.match(r"esi, 0x", i.op_str):
        base += int(i.op_str.split(",")[1].strip(), 16)
    if i.mnemonic == "call" and i.op_str == hex(TGT):
        a = args_at(ins, k)
        assert len(a) >= 4, (hex(i.address), a)
        arg1, arg2, arg3, arg4 = [x[1] for x in a[:4]]
        idv = int(arg3, 16)   # arg3 carries the LCType immediate
        src = arg4
        # resolve register provenance backwards
        if not re.search(r"\[", arg4):
            reg = arg4
            for m in range(k - 1, -1, -1):
                im = ins[m]
                if im.mnemonic in ("mov", "lea", "add") and im.op_str.split(",")[0].strip() == reg:
                    src = im.op_str.split(",", 1)[1].strip()
                    break
                    # only first def
        src = src.strip()
        if src.startswith("["):
            src = src[1:-1] if src.endswith("]") else src[1:]
        if src == "esi":
            off = base                      # esi is the object base ([ebp+8] on entry)
        elif re.match(r"esi \+ (0x)?[0-9a-f]+$", src):
            v = src.split("+")[1].strip()
            off = base + int(v, 16)
        elif re.match(r"dword ptr \[ebp \+ 8", src):
            off = 0                          # esi explicitly reloaded from [ebp+8]
        elif re.match(r"0x[0-9a-f]+$", src):
            off = int(src, 16)               # running "add esi, imm" base
        else:
            off = None
        rows.append((i.address, idv, off, arg4, src))

print(f"  sites={len(rows)}")
for a, idv, off, arg4, src in rows:
    o = "None" if off is None else hex(off)
    print(f"  {a:#x} id={idv:#06x} slot={o:<6} arg4={arg4:<6} src={src}")
offs = [r[2] for r in rows]
print(f"  resolved {sum(1 for o in offs if o is not None)}/{len(rows)} distinct={len(set(offs))}")
exp = set([0] + list(range(4, 0xa5, 4)) + [0xa8])
got = set(offs)
print(f"  set=={{0}}u{{4..0xa4}}u{{0xa8}}: {got==exp}  n={len(got)}")
from collections import Counter
c = Counter(offs)
print(f"  slot 0x0 count={c[0]} slot 0xa8 count={c[0xa8]}")
print(f"  id distinct={len(set(r[1] for r in rows))}")
expids = set([0x1f, 0x20, 0x1003] + list(range(0x28, 0x50)))
gotids = set(r[1] for r in rows)
print(f"  C3 ids == {len(expids)} expected: {gotids==expids} missing={[hex(x) for x in sorted(expids-gotids)]} extra={[hex(x) for x in sorted(gotids-expids)]}")
m = {r[2]: r[1] for r in rows if r[2] is not None}
print("  slot->id:", " ".join(f"{k:x}:{v:x}" for k, v in sorted(m.items())))

print("\n=== E: C4 grouped check ===")
def chk(name, slots, want):
    g = [m.get(s) for s in slots]
    print(f"  {'PASS' if g==want else 'FAIL'} {name}: {[hex(x) if x is not None else None for x in g]}")
chk("0x0->0x37", [0], [0x37])
chk("0x4..0x18->0x31..0x36", list(range(4, 0x1c, 4)), list(range(0x31, 0x37)))
chk("0x1c->0x30", [0x1c], [0x30])
chk("0x20..0x34->0x2a..0x2f", list(range(0x20, 0x38, 4)), list(range(0x2a, 0x30)))
chk("0x38..0x64->0x44..0x4f", list(range(0x38, 0x68, 4)), list(range(0x44, 0x50)))
chk("0x68..0x94->0x38..0x43", list(range(0x68, 0x98, 4)), list(range(0x38, 0x44)))
chk("0x98,9c,a0,a4,a8", [0x98, 0x9c, 0xa0, 0xa4, 0xa8], [0x28, 0x29, 0x1f, 0x20, 0x1003])

print("\n=== F: 0x7ca090 scope - frame refs over wider region 0x7ca090..0x7ca3a0 ===")
wide = {}
for va in range(0x7ca090, 0x7ca3a0):
    pass
a = 0x7ca090
n = 0
while a < 0x7ca3a0 and n < 900:
    i = L._insn(a)
    if i is None:
        a += 1
        continue
    n += 1
    for mm in re.finditer(r"\[ebp \+ (0x[0-9a-f]+)\]", i.op_str):
        wide.setdefault(int(mm.group(1), 16), []).append(i.address)
    if i.mnemonic in ("ret", "retf") and a > 0x7ca280:
        pass
    a = i.address + i.size
print(f"  linear-decoded {n} insns over 0x7ca090..0x7ca3a0")
print(f"  [ebp+N] keys in wide region: {sorted(hex(k) for k in wide)}")
for k in sorted(wide):
    print(f"    +{k:#x}: {[hex(x) for x in wide[k]]}")
