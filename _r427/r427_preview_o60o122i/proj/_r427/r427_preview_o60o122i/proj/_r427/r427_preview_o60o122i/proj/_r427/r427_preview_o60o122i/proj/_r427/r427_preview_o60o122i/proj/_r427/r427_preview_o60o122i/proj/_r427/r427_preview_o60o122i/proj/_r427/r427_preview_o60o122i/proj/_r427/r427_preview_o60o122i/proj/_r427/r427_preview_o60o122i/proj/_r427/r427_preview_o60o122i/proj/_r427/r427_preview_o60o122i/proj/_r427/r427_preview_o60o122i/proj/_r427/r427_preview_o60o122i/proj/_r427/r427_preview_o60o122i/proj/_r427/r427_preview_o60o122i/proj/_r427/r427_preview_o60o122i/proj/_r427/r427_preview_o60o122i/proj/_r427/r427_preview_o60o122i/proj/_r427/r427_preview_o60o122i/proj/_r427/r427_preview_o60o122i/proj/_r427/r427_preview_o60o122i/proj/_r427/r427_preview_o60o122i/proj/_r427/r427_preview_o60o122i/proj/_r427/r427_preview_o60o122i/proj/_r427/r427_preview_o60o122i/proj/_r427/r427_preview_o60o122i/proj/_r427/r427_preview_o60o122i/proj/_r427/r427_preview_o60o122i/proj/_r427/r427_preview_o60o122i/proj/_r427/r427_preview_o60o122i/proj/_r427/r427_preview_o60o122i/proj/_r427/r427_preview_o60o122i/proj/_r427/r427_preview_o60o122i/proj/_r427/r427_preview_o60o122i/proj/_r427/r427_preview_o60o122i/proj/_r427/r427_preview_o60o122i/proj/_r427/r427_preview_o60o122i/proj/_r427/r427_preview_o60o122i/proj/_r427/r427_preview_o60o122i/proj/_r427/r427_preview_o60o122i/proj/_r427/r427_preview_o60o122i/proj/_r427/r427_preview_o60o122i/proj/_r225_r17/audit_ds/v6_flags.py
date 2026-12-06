#!/usr/bin/env python3
"""R225 audit pass 6: flag provenance -> C9 split; controls; misalignment evidence."""
import sys, re
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L

print("sha256", L.SHA)
TGT = 0x7daf28
HOSTS = [0x7d6146, 0x7d6624, 0x7d68fb, 0x7d6aa2]

def flag_register_values(ins):
    """Track ebx/ebp constant values (push-imm/pop-reg idiom)."""
    vals = {}
    for i in ins:
        if i.mnemonic == "push" and re.fullmatch(r"0x[0-9a-f]+", i.op_str):
            vals["_pending"] = (int(i.op_str, 16), i.address)
        elif i.mnemonic == "pop" and "_pending" in vals:
            vals[i.op_str] = vals.pop("_pending")
        elif i.mnemonic == "xor" and i.op_str.split(",")[0] == i.op_str.split(",")[1].strip():
            vals[i.op_str.split(",")[0].strip()] = (0, i.address)
        elif i.mnemonic == "push" and i.op_str == "1":
            vals["_pending"] = (1, i.address)
        elif i.mnemonic == "push" and i.op_str == "0":
            vals["_pending"] = (0, i.address)
    return vals

tot1, tot0, other = [], [], []
print("=== A: per-host flag resolution (C9) ===")
for h in HOSTS:
    ins = L.cfg(h)
    consts = flag_register_values(ins)
    sites = [i for i in ins if i.mnemonic == "call" and i.op_str == hex(TGT)]
    n1 = n0 = 0
    detail = []
    for s in sites:
        k = ins.index(s)
        flag = ins[k - 1].op_str            # deepest push of the 4-arg group
        if flag in ("0x1", "1"):
            v = 1
        elif flag == "0x0" or flag == "0":
            v = 0
        elif flag in consts:
            v = consts[flag][0]
        else:
            v = None
        detail.append((s.address, flag, v))
        if v == 1:
            n1 += 1; tot1.append(s.address)
        elif v == 0:
            n0 += 1; tot0.append(s.address)
        else:
            other.append(s.address)
    print(f"  {h:#x}: sites={len(sites)} flag1={n1} flag0={n0} consts={ {k:(v[0]) for k,v in consts.items() if k!='_pending'} }")
    for a, f, v in detail[:3]:
        print(f"      e.g. {a:#x} push {f} -> flag={v}")
print(f"  TOTAL flag1={len(tot1)} flag0={len(tot0)} unknown={[hex(x) for x in other]} sum={len(tot1)+len(tot0)+len(other)}")

print("\n=== B: flag=0 id set (C9) ===")
ids0, ids1 = [], []
for h in HOSTS:
    ins = L.cfg(h)
    for k, i in enumerate(ins):
        if i.mnemonic == "call" and i.op_str == hex(TGT):
            flag = ins[k - 1].op_str
            idv = int(ins[k - 3].op_str, 16)
            ins_ = L.cfg(h)
            # find flag value
            consts = flag_register_values(ins_)
            v = 1 if flag in ("0x1", "1") else 0 if flag in ("0x0", "0") else consts.get(flag, (None,))[0]
            (ids1 if v == 1 else ids0).append(idv)
print(f"  flag=0 ids: {[hex(x) for x in sorted(ids0)]}")
print(f"    == {{0x19,0x1a,0x52..0x57,0x1004}}: {set(ids0)==set([0x19,0x1a]+list(range(0x52,0x58))+[0x1004])}")
print(f"  flag=1 ids n={len(ids1)} distinct={len(set(ids1))}")
print(f"  all 62 distinct ids={len(set(ids0+ids1))}")

print("\n=== C: CONTROLS ===")
print(f"  E8->0x7daf29 (off-by-one) = {len(L.find_e8_calls_all_text(0x7daf29))}")
print(f"  E8->0x7d68fc = {len(L.find_e8_calls_all_text(0x7d68fc))}")
print(f"  E8->0x7d6a1c = {len(L.find_e8_calls_all_text(0x7d6a1d-1))}")
print(f"  refs_dword(0x7cf7e8+1) = {len(L.refs_dword(0x7cf7e9))}")

print("\n=== D: 0x7d6a1d cmp inventory + span past ret ===")
ins = L.cfg(0x7d6a1d)
cmps = [i for i in ins if i.mnemonic == "cmp"]
print(f"  cmp count={len(cmps)}")
for i in cmps:
    print(f"    {i.address:#x} {i.bytes.hex():<14} cmp {i.op_str}")
print(f"  last insn {ins[-1].address:#x} {ins[-1].mnemonic} {ins[-1].op_str}")
print(f"  unique ret at 0x7d6a3c; span to last = {ins[-1].address+ins[-1].size-0x7d6a1d} bytes; ret offset = {0x7d6a3d-0x7d6a1d}")

print("\n=== E: m7 H5 misalignment evidence (0x7d68fb tail) ===")
a = 0x7d6a14
while a <= 0x7d6a1c:
    i = L._insn(a)
    print(f"  correct {i.address:#x} {i.bytes.hex():<10} {i.mnemonic} {i.op_str}")
    a = i.address + i.size
print(f"  bytes 0x7d6a14..0x7d6a1d = {L.bytes_at(0x7d6a14,9).hex()}")
print("  note: 83c430 = add esp,0x30 (3 bytes) so next insn starts 0x7d6a17, not 0x7d6a15")

print("\n=== F: callee 0x7daf28 convention (cdecl) ===")
t = L.cfg(0x7daf28)
print(f"  ret bytes={[i.bytes.hex() for i in t if i.mnemonic=='ret']} (no imm => cdecl)")
print(f"  any 'add esp' inside callee: {[hex(i.address) for i in t if i.mnemonic=='add' and i.op_str.startswith('esp')]}")
print("  arg slots: [ebp+8]=flag [ebp+0xc]=lcid [ebp+0x10]=id [ebp+0x14]=dest")
