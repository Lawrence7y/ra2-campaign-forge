#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Lead independent recalc for R291D cards A/B. One script, all assertions."""
import re, struct, hashlib, bisect
import pefile

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = ROOT + "/_r281_lead/insn.tsv"
EXE = ROOT + "/ra2bench/gamemd.exe"
IB = 0x400000
ok = []
fail = []
def check(name, cond, detail=""):
    (ok if cond else fail).append(name)
    print(("PASS " if cond else "FAIL ") + name + (" | " + str(detail) if detail else ""))

# corpus sha + line count
h = hashlib.sha256()
lines = []
with open(TSV, "rb") as fh:
    for ln in fh:
        h.update(ln)
        lines.append(ln.decode("utf-8", "replace").rstrip("\n"))
check("corpus_sha", h.hexdigest().startswith("3677ef4c"), h.hexdigest()[:8])
check("corpus_lines", len(lines) == 1392706, len(lines))

exe_data = open(EXE, "rb").read()
pe = pe = pefile.PE(EXE, fast_load=True)
check("exe_sha", hashlib.sha256(exe_data).hexdigest().startswith("73201cc0"))
check("image_base", pe.OPTIONAL_HEADER.ImageBase == IB)

# Parse lines once
addrs = []
mnems = []
ops = []
byteses = []
for ln in lines:
    p = ln.split("\t")
    if len(p) != 4:
        continue
    addrs.append(int(p[0], 16)); byteses.append(p[1]); mnems.append(p[2]); ops.append(p[3])
def idx_of(addr):
    j = bisect.bisect_left(addrs, addr)
    return j if j < len(addrs) and addrs[j] == addr else -1

# --- Card A recalc: base loads ---
loads = []
pat_load = re.compile(r"^mov\s+([a-z]{3}), 0xabfda0$")
pat_lea = re.compile(r"^lea\s+([a-z]{3}), \[0xabfda0\]$")
for i, (m, o) in enumerate(zip(mnems, ops)):
    s = (m + " " + o).strip()
    z = pat_load.fullmatch(s) or pat_lea.fullmatch(s)
    if z:
        loads.append((i, addrs[i], byteses[i], z.group(1), m, o))
check("T1_base_loads_10", len(loads) == 10, [hex(x[1]) for x in loads])
check("T1_pos_5d7d03_ecx", any(x[1] == 0x5d7d03 and x[3] == "ecx" for x in loads))
i_neg = idx_of(0x5d5ec7)
check("T1_neg_5d5ec7_not_load", i_neg >= 0 and not any(x[0] == i_neg for x in loads),
      (mnems[i_neg], ops[i_neg]) if i_neg >= 0 else "missing")

# Auxiliary marker bytes from PE (small window only)
def va2off(va):
    for s in pe.sections:
        vs = IB + s.VirtualAddress
        if vs <= va < vs + s.Misc_VirtualSize:
            return s.PointerToRawData + (va - vs), s
    return None, None
def raw(va, n=16):
    off, s = va2off(va)
    if off is None: return b""
    return exe_data[off:min(off + n, off + s.SizeOfRawData - (off - s.PointerToRawData))]
for addr, prefix, label in [
    (0x5d58ec, "dd1dc8fdab00", "T3_pos_5d58ec_bytes"),
    (0x5d5fe6, "394828", "T3_neg_5d5fe6_cmp_bytes"),
    (0x5d7d03, "b9a0fdab00", "T3_pos_5d7d03_load_bytes"),
    (0x5d8713, "c70620ed7e00", "T3_vtable_write_bytes")]:
    rb = raw(addr, 16).hex()
    check(label, rb.startswith(prefix), rb)

# Verify no [reg+0x28] write inside base-load bodies (card A core claim)
# Reconstruct card A's function boundary method: starts = file start + direct call targets + instruction after each ret (skipping pad).
ret_idx = [i for i, m in enumerate(mnems) if m.startswith("ret")]
call_tgts = set()
for o in ops:
    z = re.fullmatch(r"0x([0-9a-f]+)", o.strip())
    if z: call_tgts.add(int(z.group(1), 16))
PAD = {"nop", "int3", "db", "align"}
starts = {0}
for t in call_tgts:
    j = bisect.bisect_left(addrs, t)
    if j < len(addrs) and addrs[j] == t: starts.add(j)
for r in ret_idx:
    k = r + 1
    while k < len(addrs) and mnems[k] in PAD: k += 1
    if k < len(addrs): starts.add(k)
starts = sorted(starts)
def body_of(i):
    a = bisect.bisect_right(starts, i) - 1
    b = bisect.bisect_right(starts, i)
    s = starts[a] if a >= 0 else 0
    e = starts[b] if b < len(starts) else len(addrs)
    # Card A uses the LAST ret in the span as body end.
    rets_in = [r for r in ret_idx if s <= r < e]
    e = rets_in[-1] if rets_in else e - 1
    return s, e

WRITE_MN = {"mov","movsx","movzx","add","sub","inc","dec","xor","or","and","adc","sbb","shl","shr","sar","rol","ror","neg","not","imul","fst","fstp","fist","fistp","stos","stosb","stosw","stosd"}
DEST_MEM28 = re.compile(r"^(?:(?:dword|qword|word|byte|fword|tbyte|oword) ptr )?\[[^\]]*\+ 0x28\]$")
hits = []
for i,(m,o) in enumerate(zip(mnems,ops)):
    dest = o.split(",",1)[0].strip()
    if DEST_MEM28.fullmatch(dest) and m in WRITE_MN:
        hits.append((i, addrs[i], m, o, "+ 0x28" in o))
raw_writes = len(hits)
# filter to base-load bodies and matching reg
filtered = []
for li, la, lb, reg, m, o in loads:
    s, e = body_of(li)
    for i, a, mm, oo, _ in hits:
        if s <= i < e:
            dest = oo.split(",",1)[0].strip()
            inner = dest[dest.index("[")+1:dest.index("]")]
            base = inner.split(" ",1)[0] if " " in inner else None
            if base == reg:
                filtered.append((hex(la), hex(a), mm, oo))
check("T2_raw_mem28_writes_corpus", raw_writes > 0, raw_writes)
check("T2_filtered_pointer_writes_0", len(filtered) == 0, filtered[:5])
# positive control: 0x5d7d03 body contains call 0x5d86d0
li = idx_of(0x5d7d03)
s, e = body_of(li)
has_call = any(addrs[i] == 0x5d7d08 and mnems[i] == "call" and "0x5d86d0" in ops[i] for i in range(s, e))
check("T2_pos_call_5d86d0_in_body", has_call, (hex(s), hex(e)))
# negative control: 0x5d8713 outside all bodies? (used as instruction outside loaded bodies)
in_any = any(body_of(li2)[0] <= idx_of(0x5d8713) < body_of(li2)[1] for li2,_,_,_,_,_ in loads)
check("T2_neg_5d8713_outside_all", not in_any)

# Card A: leaf body 0x5d58e0..0x5d58f2 no base load
li = idx_of(0x5d58e0); s, e = body_of(li)
leaf_loads = [hex(addrs[i]) for i in range(s,e) if pat_load.fullmatch((mnems[i]+" "+ops[i]).strip()) or pat_lea.fullmatch((mnems[i]+" "+ops[i]).strip())]
check("T4_leaf_no_base_load", len(leaf_loads) == 0, leaf_loads)

# --- Card B recalc: RTTI/COL ---
def sec_for(va):
    for s in pe.sections:
        vs = IB + s.VirtualAddress
        if vs <= va < vs + s.Misc_VirtualSize:
            return s
    return None
def read_va(va, n):
    s = sec_for(va)
    if s is None: return b""
    off = s.PointerToRawData + (va - (IB + s.VirtualAddress))
    avail = s.SizeOfRawData - (off - s.PointerToRawData)
    return exe_data[off:off + min(n, max(0, avail))]

t1 = read_va(0x806f28, 20)
dws = list(struct.unpack("<5I", t1))
check("T1_806f28_bytes", t1.hex() == "000000000000000000000000f0078300186f8000", t1.hex())
check("T1_first_dword_zero_not_valid", dws[0] == 0)
check("T1_dword3_0x8307f0", dws[3] == 0x8307f0, hex(dws[3]))
check("T1_dword4_0x806f18", dws[4] == 0x806f18, hex(dws[4]))
# T2: name at 0x8307f0
td = read_va(0x8307f0, 64)
check("T2_type_descriptor_name", b"?AV?$DynamicVectorClass@PAVMultiplayerGameMode@@@@" in td, td[:64])
# T3: correct section (.data, not .rdata) and name count global
s806f28 = sec_for(0x806f28).Name.rstrip(b"\x00").decode()
s8307f0 = sec_for(0x8307f0).Name.rstrip(b"\x00").decode() if sec_for(0x8307f0) else "NONE"
check("T3_COL_section_rdata", s806f28 == ".rdata", s806f28)
check("T3_name_section_data", s8307f0 in (".data", ".rdata"), s8307f0)
# T4: no link to vtable in +/-0x100
window = read_va(0x806f28 - 0x100, 0x200)
vals = [struct.unpack_from("<I", window, k)[0] for k in range(0, len(window)-3, 4)]
check("T4_no_vtable_link_near", 0x7eed20 not in vals and 0x7eed1c not in vals, [hex(v) for v in vals if v in (0x7eed20,0x7eed1c)])
vt = read_va(0x7eed1c, 32)
check("T4_vftable_minus1", struct.unpack_from("<I", vt, 0)[0] == 0x806f28, vt.hex())
check("T4_vftable_slots", [hex(x) for x in struct.unpack_from("<7I", vt, 4)] == ["0x5d8900","0x5d8550","0x5d8730","0x5d8110","0x5d87e0","0x5d8140","0x5d8160"])
# Supplemental: valid pTD-first COL at 0x806ef0
colc = read_va(0x806ef0, 20)
cvals = struct.unpack("<5I", colc)
check("SUPP_valid_COL_806ef0", cvals[0] == 0x8307f0 and cvals[1] == 1 and cvals[2] == 0 and cvals[3] == 0xffffffff, [hex(x) for x in cvals])
check("SUPP_806f28_not_806ef0", 0x806ef0 not in dws)

print("\nSUMMARY: PASS=%d FAIL=%d" % (len(ok), len(fail)))
if fail: print("FAILED:", fail)
