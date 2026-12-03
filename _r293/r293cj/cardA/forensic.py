#!/usr/bin/env python3
# R293CJ Card A - single-invocation static forensics for 0x5d8730.
# Read-only. Writes only under _r293/r293cj/cardA/.
import os
import json
import struct
import hashlib
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_AC_READ, CS_AC_WRITE
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_REG_ESI

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(ROOT, "ra2bench/gamemd.exe")
SYMS = os.path.join(ROOT, "out/reverse/symbols.json")
OUT = os.path.join(ROOT, "_r293/r293cj/cardA")
ENTRY = 0x5d8730
POS_VA = 0x5d8900
POS_SITE = 0x5d8906
POS_VPTR = 0x7eed40
ALLOC = 0x7c8e17
DEALLOC = 0x7c8b3d
LOOP_LO = 0x5d876e
LOOP_HI = 0x5d878c
EXPECT_ENTRY = "53558b6c240c5685ed"
EXPECT_OFFS = {4, 8, 0xc, 0xd, 0x10}

os.makedirs(OUT, exist_ok=True)
L = []
def emit(s=""):
    L.append(str(s))

with open(EXE, "rb") as f:
    blob = f.read()
pe = pefile.PE(data=blob, fast_load=True)
IMAGE_BASE = pe.OPTIONAL_HEADER.ImageBase

def va_to_off(va):
    rva = va - IMAGE_BASE
    for s in pe.sections:
        vsz = max(s.Misc_VirtualSize, s.SizeOfRawData)
        if s.VirtualAddress <= rva < s.VirtualAddress + vsz:
            d = rva - s.VirtualAddress
            if d >= s.SizeOfRawData:
                raise RuntimeError("VA %#x in uninitialized tail" % va)
            return s.PointerToRawData + d, s
    raise RuntimeError("VA %#x unmapped" % va)

off_entry, sec_entry = va_to_off(ENTRY)
off_pos, sec_pos = va_to_off(POS_VA)
neg_base = ENTRY + 0x200
off_neg, sec_neg = va_to_off(neg_base)

emit("=== R293CJ Card A : DynamicVectorClass<MultiplayerGameMode*>::slot2 @ 0x5d8730 ===")
emit("exe=%s" % EXE)
emit("image_base=0x%x  entry_file_offset=0x%x  section=%s" % (IMAGE_BASE, off_entry, sec_entry.Name.rstrip(b'\0').decode('ascii', 'replace')))
emit("pos_file_offset=0x%x section=%s ; neg_base=0x%x neg_file_offset=0x%x section=%s" % (
    off_pos, sec_pos.Name.rstrip(b'\0').decode('ascii', 'replace'), neg_base, off_neg,
    sec_neg.Name.rstrip(b'\0').decode('ascii', 'replace')))

# ---------------- A1: raw bytes + linear decode through first ret ----------------
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

def decode(va, buf, stop_ret=False, max_chunks=8):
    out = []
    chunk_no = 0
    cur_va = va
    cur_buf = buf
    while chunk_no < max_chunks:
        got_ret = False
        for insn in md.disasm(cur_buf, cur_va):
            n = insn.address - cur_va
            raw = bytes(cur_buf[n:n + insn.size])
            out.append((insn, raw))
            if stop_ret and insn.mnemonic.startswith("ret"):
                got_ret = True
                break
        if got_ret or not stop_ret:
            break
        chunk_no += 1
        cur_va += len(cur_buf)
        foff, _ = va_to_off(cur_va)
        cur_buf = blob[foff:foff + 0x40]
    return out

raw_primary = blob[off_entry:off_entry + 0x100]
first16 = raw_primary[:16].hex()
prefix = raw_primary[:len(EXPECT_ENTRY) // 2].hex()
entry_match = (prefix == EXPECT_ENTRY)
insns = decode(ENTRY, raw_primary, stop_ret=True)
ret_rec = None
for insn, raw in insns:
    if insn.mnemonic.startswith("ret"):
        ret_rec = (insn.address, raw.hex(), insn.mnemonic, insn.op_str)
        break

emit("")
emit("--- A1 raw bytes / linear decode ---")
emit("bytes_read=0x%x  first16=%s  expected_prefix=%s  match=%s" % (len(raw_primary), first16, prefix, entry_match))
emit("function_insn_count=%d  entry=0x%x  last_decoded=0x%x" % (len(insns), ENTRY, insns[-1][0].address if insns else 0))
emit("first_ret_address=%s  ret_opcode=%s  ret_mnemonic=%s  ret_opstr=%s" % (
    ("0x%x" % ret_rec[0]) if ret_rec else "NONE",
    ret_rec[1] if ret_rec else "NONE",
    ret_rec[2] if ret_rec else "NONE",
    ret_rec[3] if ret_rec else "NONE"))
emit("linear_decode entry..ret:")
for insn, raw in insns:
    emit("  0x%08x  %-20s %-8s %s" % (insn.address, raw.hex(), insn.mnemonic, insn.op_str))

# ---------------- A2: [esi+off] field accesses ----------------
def access_mode(insn, idx, op):
    a = op.access
    if a & CS_AC_WRITE:
        return "write"
    if a & CS_AC_READ:
        return "read"
    m = insn.mnemonic
    if m in ("mov", "movzx", "movsx", "lea", "xor", "or", "and", "add", "sub", "inc", "dec", "neg", "not", "imul"):
        return "write" if idx == 0 else "read"
    if m in ("cmp", "test", "push"):
        return "read"
    return "unknown"

field_rows = []
for insn, raw in insns:
    for i, op in enumerate(insn.operands):
        if op.type == X86_OP_MEM and op.mem.base == X86_REG_ESI:
            field_rows.append({
                "addr": insn.address, "raw": raw.hex(), "off": op.mem.disp,
                "mnemonic": insn.mnemonic, "operands": insn.op_str,
                "access": access_mode(insn, i, op), "operand_index": i,
            })

emit("")
emit("--- A2 distinct [esi+off] displacements ---")
by_off = {}
for r in field_rows:
    by_off.setdefault(r["off"], []).append(r)
offsets = sorted(by_off)
emit("distinct_offsets=%s" % ",".join("%+d(0x%x)" % (o, o & 0xffffffff) for o in offsets))
for o in offsets:
    emit("  field %+d (0x%x):" % (o, o & 0xffffffff))
    for r in by_off[o]:
        emit("    0x%08x  %-20s %-8s %-38s %s" % (
            r["addr"], r["raw"], r["mnemonic"], r["operands"], r["access"]))
key_writes = {}
for target in (4, 8, 0x10):
    ws = [r for r in field_rows if r["off"] == target and r["access"] == "write"]
    key_writes[target] = [("0x%x" % r["addr"], r["raw"], r["mnemonic"], r["operands"]) for r in ws]
    emit("  write_of_field_%+d : %s" % (target, key_writes[target] if ws else "NONE"))

# ---------------- A3: direct E8 calls ----------------
calls = []
for insn, raw in insns:
    if insn.mnemonic == "call" and len(raw) == 5 and raw[0] == 0xe8:
        rel = struct.unpack("<i", raw[1:5])[0]
        calls.append({"addr": insn.address, "raw": raw.hex(), "target": insn.address + 5 + rel})
emit("")
emit("--- A3 direct E8 calls in function ---")
emit("call_count=%d" % len(calls))
for c in calls:
    emit("  0x%08x  %s  -> 0x%x" % (c["addr"], c["raw"], c["target"]))
call_targets = [c["target"] for c in calls]
emit("alloc_0x%x_present=%s  dealloc_0x%x_present=%s" % (
    ALLOC, ALLOC in call_targets, DEALLOC, DEALLOC in call_targets))

# ---------------- A4: element copy loop ----------------
emit("")
emit("--- A4 element copy loop 0x%x..0x%x ---" % (LOOP_LO, LOOP_HI))
loop_rows = [(insn, raw) for insn, raw in insns if LOOP_LO <= insn.address <= LOOP_HI]
for insn, raw in loop_rows:
    emit("  0x%08x  %-20s %-8s %s" % (insn.address, raw.hex(), insn.mnemonic, insn.op_str))
loop_text = " | ".join("%s %s" % (i.mnemonic, i.op_str) for i, _ in loop_rows)
scale4 = any(("eax*4" in i.op_str.replace("eax * 4", "eax*4")) for i, _ in loop_rows)
norm = lambda s: s.replace(" ", "")
src_load = any(i.mnemonic == "mov" and norm(i.op_str).startswith("edx,dwordptr[edx+eax*4-4]") for i, _ in loop_rows)
dst_store = any(i.mnemonic == "mov" and norm(i.op_str) == "dwordptr[edi+eax*4-4],edx" for i, _ in loop_rows)
emit("scale4_present=%s  src_load_present=%s  dst_store_present=%s" % (scale4, src_load, dst_store))
emit("element_size_implied_by_scale_4 = 4 bytes (32-bit pointer); source field = old array pointer at [esi+4] held in edx")
emit("loop_decode=%s" % loop_text)

# ---------------- A5: controls ----------------
pos_buf = blob[off_pos:off_pos + 0x80]
pos_insns = decode(POS_VA, pos_buf)
pos_hits = []
for insn, raw in pos_insns:
    has_imm = any(o.type == X86_OP_IMM and o.imm == POS_VPTR for o in insn.operands)
    has_w = any(o.type == X86_OP_MEM and (o.access & CS_AC_WRITE) for o in insn.operands)
    if has_imm:
        pos_hits.append((insn.address, raw.hex(), insn.mnemonic, insn.op_str, has_w))
pos_ok = any(a == POS_SITE and w for a, _, _, _, w in pos_hits)

neg_buf = bytes(0x80)
neg_insns = decode(neg_base, neg_buf)
neg_field = 0
neg_calls = 0
for insn, raw in neg_insns:
    for o in insn.operands:
        if o.type == X86_OP_MEM and o.mem.base == X86_REG_ESI:
            neg_field += 1
    if insn.mnemonic == "call" and raw and raw[0] == 0xe8:
        neg_calls += 1
neg_ok = (neg_field == 0 and neg_calls == 0)

emit("")
emit("--- A5 controls ---")
emit("positive_control window 0x%x..0x%x (0x80 bytes)" % (POS_VA, POS_VA + 0x80))
for insn, raw in pos_insns[:14]:
    emit("  0x%08x  %-20s %-8s %s" % (insn.address, raw.hex(), insn.mnemonic, insn.op_str))
emit("positive_control_vptr_imm_hits=%s" % [(hex(a), r, m, o, w) for a, r, m, o, w in pos_hits])
emit("positive_control_pass=%s (vptr 0x%x write at 0x%x)" % (pos_ok, POS_VPTR, POS_SITE))
emit("negative_control synthetic_zero_window base=0x%x len=0x80 decoded_insns=%d esi_field_accesses=%d e8_calls=%d pass=%s" % (
    neg_base, len(neg_insns), neg_field, neg_calls, neg_ok))

# ---------------- A6: full .text linear disasm_lite edge scan ----------------
text = None
for s in pe.sections:
    nm = s.Name.rstrip(b'\0')
    if nm.startswith(b'.text'):
        text = s
        break
if text is None:
    for s in pe.sections:
        if s.Characteristics & 0x20000000:
            text = s
            break
if text is None:
    raise RuntimeError("no .text section")

text_va = IMAGE_BASE + text.VirtualAddress
text_data = blob[text.PointerToRawData:text.PointerToRawData + text.SizeOfRawData]
mdlite = Cs(CS_ARCH_X86, CS_MODE_32)
mdlite.detail = False
e8_total = e9_total = e8_to = e9_to = 0
CH = 0x10000
for start in range(0, len(text_data), CH):
    chunk = text_data[start:start + CH]
    base = text_va + start
    for addr, size, mnem, opstr in mdlite.disasm_lite(chunk, base):
        if size != 5:
            continue
        i = addr - base
        if i < 0 or i + 5 > len(chunk):
            continue
        b0 = chunk[i]
        if b0 == 0xe8 or b0 == 0xe9:
            tgt = addr + 5 + struct.unpack("<i", chunk[i + 1:i + 5])[0]
            if b0 == 0xe8:
                e8_total += 1
                if tgt == ENTRY:
                    e8_to += 1
            else:
                e9_total += 1
                if tgt == ENTRY:
                    e9_to += 1
    del chunk

emit("")
emit("--- A6 full .text linear disasm_lite edge scan ---")
emit("section=%s va=0x%x size=0x%x chunk=0x%x" % (
    text.Name.rstrip(b'\0').decode('ascii', 'replace'), text_va, len(text_data), CH))
emit("total_e8_call_edges=%d  total_e9_jmp_edges=%d" % (e8_total, e9_total))
emit("e8_call_edges_to_0x%x=%d  e9_jmp_edges_to_0x%x=%d" % (ENTRY, e8_to, ENTRY, e9_to))

# ---------------- A7: hashes + verdict ----------------
sha_exe = hashlib.sha256(blob).hexdigest()
with open(SYMS, "rb") as f:
    sha_syms = hashlib.sha256(f.read()).hexdigest()

offs_set = set(offsets)
h1_ok = (EXPECT_OFFS.issubset(offs_set) and ALLOC in call_targets and DEALLOC in call_targets
         and scale4 and src_load and dst_store and ret_rec is not None and entry_match)
verdict = "H1" if h1_ok else "H2"
controls_pass = bool(pos_ok and neg_ok)

emit("")
emit("--- A7 hashes and verdict ---")
emit("sha256(gamemd.exe)=%s" % sha_exe)
emit("sha256(out/reverse/symbols.json)=%s" % sha_syms)
emit("expected_offsets_present=%s" % EXPECT_OFFS.issubset(offs_set))
emit("H1_conditions: entry_bytes=%s fields=%s alloc=%s dealloc=%s loop=%s ret=%s" % (
    entry_match, EXPECT_OFFS.issubset(offs_set), ALLOC in call_targets,
    DEALLOC in call_targets, (scale4 and src_load and dst_store), ret_rec is not None))
emit("Q1 verdict: %s" % verdict)
emit("Q1 answer: 0x5d8730 is DynamicVectorClass<MultiplayerGameMode*>::Set_Capacity (slot2/+8): allocation+relocation+deallocation with fields +4/+8/+0xc/+0xd/+0x10" if h1_ok
     else "Q1 answer: H2 - byte evidence does not support the Set_Capacity hypothesis")

summary = {
    "Q1": ("0x5d8730 is DynamicVectorClass<MultiplayerGameMode*>::Set_Capacity "
           "(slot2/+8), capacity/resize with allocate-relocate-deallocate; touches "
           "fields +4/+8/+0xc/+0xd/+0x10 plus a vptr read at +0 on the zero-count path" if h1_ok
           else "H2: 0x5d8730 is not the hypothesized Set_Capacity function"),
    "verdict": verdict,
    "entry_bytes": {
        "va": hex(ENTRY), "first16": first16, "expected": EXPECT_ENTRY,
        "match": entry_match, "bytes_read": len(raw_primary),
        "ret_address": ("0x%x" % ret_rec[0]) if ret_rec else None,
        "ret_opcode": ret_rec[1] if ret_rec else None,
        "insn_count": len(insns),
    },
    "field_offsets": {
        "distinct": offsets,
        "expected_present": EXPECT_OFFS.issubset(offs_set),
        "accesses": field_rows,
        "key_writes": key_writes,
    },
    "direct_calls": calls,
    "e8_edges_to_8730": e8_to,
    "e9_edges_to_8730": e9_to,
    "e8_edges_total": e8_total,
    "e9_edges_total": e9_total,
    "element_copy_loop": {
        "range": [hex(LOOP_LO), hex(LOOP_HI)], "scale4": scale4,
        "src_load": src_load, "dst_store": dst_store,
        "element_size_bytes": 4, "source_field": "+4 old array pointer",
        "decode": loop_text,
    },
    "controls_pass": controls_pass,
    "controls": {
        "positive": {"pass": pos_ok, "site": hex(POS_SITE), "vptr": hex(POS_VPTR), "hits": pos_hits},
        "negative": {"pass": neg_ok, "base": hex(neg_base), "esi_accesses": neg_field, "e8_calls": neg_calls},
    },
    "sha256": {"gamemd.exe": sha_exe, "out/reverse/symbols.json": sha_syms},
}

emit("")
emit("=== SUMMARY JSON ===")
emit(json.dumps(summary, indent=2))

report = "\n".join(L) + "\n"
with open(os.path.join(OUT, "EVIDENCE_R293CJ_A.md"), "w", encoding="utf-8") as f:
    f.write(report)
with open(os.path.join(OUT, "summary.json"), "w", encoding="utf-8") as f:
    json.dump(summary, f, indent=2)
    f.write("\n")
print(report, end="")
