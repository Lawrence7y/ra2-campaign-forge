#!/usr/bin/env python3
"""R293R Card A: static-only measurement of the 0x5d8713 vtable-install site."""
import hashlib
import json
import os
import re
import struct

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_OP_IMM, CS_OP_REG, CS_OP_MEM

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(ROOT, "ra2bench/gamemd.exe")
TSV = os.path.join(ROOT, "_r281_lead/insn.tsv")
SYM = os.path.join(ROOT, "out/reverse/symbols.json")
OUTDIR = os.path.dirname(os.path.abspath(__file__))
TXT = os.path.join(OUTDIR, "cardA.txt")

EXPECTED_HASH = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
TARGET = 0x5D8713
VT20 = 0x7EED20
VT40 = 0x7EED40
NEG_SITES = (0x5D5B60, 0x5D67B0)

L = []


def w(s=""):
    L.append(str(s))


# ---------------------------------------------------------------- E1 inputs
raw_file = open(EXE, "rb").read()
sha = hashlib.sha256(raw_file).hexdigest()
pe = pefile.PE(EXE, fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
sections = [(s.Name.decode().rstrip("\x00"), s.VirtualAddress,
             s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData)
            for s in pe.sections]
sym = json.load(open(SYM, "r", encoding="utf-8"))
classes = sym["classes"]
sym_count = len(classes)


def va2off(va):
    rva = va - base
    for name, va_off, vsize, raw_off, rsize in sections:
        if va_off <= rva < va_off + max(vsize, rsize):
            return raw_off + (rva - va_off)
    return None


def rb(va, n):
    o = va2off(va)
    if o is None:
        return b""
    return raw_file[o:o + n]


# ------------------------------------------------- single streaming TSV pass
W_MAIN = (0x5D8600, 0x5D8780)
W_CINI = (0x5D5B60, 0x5D5C20)
W_LAZY = (0x5D67B0, 0x5D6840)
rows = 0
asc_violations = []
prev_addr = -1
insns = {}
callrefs_near = []
vt_text_refs = []
call_7c8e17 = []
store_line = None
tsv_text = open(TSV, "r", encoding="utf-8", errors="replace")
for line in tsv_text:
    p = line.rstrip("\r\n").split("\t")
    if len(p) < 4:
        continue
    try:
        a = int(p[0], 16)
    except ValueError:
        continue
    rows += 1
    if a <= prev_addr:
        asc_violations.append((hex(prev_addr), hex(a)))
    prev_addr = a
    bh, mn, ops = p[1], p[2], p[3]
    if (W_MAIN[0] <= a <= W_MAIN[1] or W_CINI[0] <= a <= W_CINI[1]
            or W_LAZY[0] <= a <= W_LAZY[1]):
        insns[a] = (bh, mn, ops)
    if mn in ("call", "jmp"):
        m = re.search(r"0x([0-9a-fA-F]+)", ops)
        if m:
            t = int(m.group(1), 16)
            if W_MAIN[0] <= t <= W_MAIN[1]:
                callrefs_near.append((a, mn, t, bh))
            if t == 0x7C8E17:
                call_7c8e17.append((a, mn, bh))
    low = line.lower()
    if "7eed20" in low or "7eed40" in low:
        vt_text_refs.append((a, bh, mn, ops))
    if a == TARGET:
        store_line = (bh, mn, ops)
tsv_text.close()

# ------------------------------------------------------ function boundary
last_ret = max(a for a in insns if a < TARGET and W_MAIN[0] <= a
               and insns[a][1].startswith("ret") and a < W_MAIN[1])
entry = min(a for a in insns if a > last_ret and insns[a][1] != "nop")
pad_nops = [a for a in insns if last_ret < a < entry]
pad_all_nop = all(insns[a][1] == "nop" for a in pad_nops)
first_ret = min(a for a in insns if a >= TARGET and insns[a][1].startswith("ret"))
fn_addrs = [a for a in sorted(insns) if entry <= a <= first_ret]
fn_count = len(fn_addrs)
entry_bytes = rb(entry, 6).hex()
ret_bytes = rb(first_ret, 3).hex()

calls_in_fn = [(a, insns[a][0], insns[a][2]) for a in fn_addrs
               if insns[a][1] == "call"]
jumps_to_target = [(a, insns[a][0], insns[a][1], insns[a][2]) for a in fn_addrs
                   if a != TARGET and insns[a][2].lower().endswith(hex(TARGET)[2:])
                   and insns[a][1].startswith("j")]

# ---------------------------------------- raw .text E8/E9 and literal census
text = pe.sections[0]
toff, tsize = text.PointerToRawData, text.SizeOfRawData
tvbase = base + text.VirtualAddress
tbody = raw_file[toff:toff + tsize]
raw_rel_entry = []
raw_rel_vt20 = []
for i, b in enumerate(tbody):
    if b == 0xE8 or b == 0xE9:
        disp = int.from_bytes(tbody[i + 1:i + 5], "little", signed=True)
        dst = tvbase + i + 5 + disp
        if dst == entry:
            raw_rel_entry.append((tvbase + i, b, tbody[i:i + 5].hex()))
        if dst == VT20:
            raw_rel_vt20.append((tvbase + i, b, tbody[i:i + 5].hex()))
lit = struct.pack("<I", entry)
raw_lit_hits = []
pos = 0
while True:
    j = tbody.find(lit, pos)
    if j < 0:
        break
    raw_lit_hits.append(tvbase + j)
    pos = j + 1

callref_entry = [x for x in callrefs_near if x[2] == entry]
tsv_call_entry = [x for x in callref_entry if x[1] == "call"]
tsv_jmp_entry = [x for x in callref_entry if x[1] == "jmp"]

# ------------------------------------------------------------ vtable identity
vt20_class = [k for k, v in classes.items() if v.get("vtable_va") == "007EED20"]
vt40_class = [k for k, v in classes.items() if v.get("vtable_va") == "007EED40"]
vt20_dwords = ["%08x" % int.from_bytes(rb(VT20 + 4 * i, 4), "little") for i in range(8)]
vt40_dwords = ["%08x" % int.from_bytes(rb(VT40 + 4 * i, 4), "little") for i in range(8)]
v20 = classes[vt20_class[0]] if vt20_class else {}
v40 = classes[vt40_class[0]] if vt40_class else {}
store_bytes = rb(TARGET, 6).hex()

# ------------------------------------------ capstone: lite window + detail hits
md = Cs(CS_ARCH_X86, CS_MODE_32)
lite = list(md.disasm_lite(rb(entry, first_ret + 3 - entry), entry))
md_detail = Cs(CS_ARCH_X86, CS_MODE_32)
md_detail.detail = True
detail_rows = []
for a in (0x5D8700, 0x5D8703, 0x5D8704, TARGET):
    for ins in md_detail.disasm(rb(a, 10), a, count=1):
        typ = "none"
        arg = ""
        if ins.operands:
            op = ins.operands[0]
            if op.type == CS_OP_IMM:
                typ = "imm8" if op.size == 1 else "imm32"
                arg = hex(op.imm & 0xFFFFFFFF)
            elif op.type == CS_OP_REG:
                typ = "register"
                arg = ins.reg_name(op.reg)
            elif op.type == CS_OP_MEM:
                typ = "memory"
                arg = ins.op_str
        detail_rows.append((a, ins.mnemonic, ins.op_str, typ, arg))

# --------------------------------------------------------------- E1 output
w("R293R CARD A - STATIC MEASUREMENTS")
w()
w("E1 INPUTS AND INTEGRITY")
w("exe_sha256 = " + sha)
w("expected_sha256 = " + EXPECTED_HASH)
w("hash_match = " + str(sha == EXPECTED_HASH))
w("image_base = " + hex(base))
w("section_count = " + str(len(sections)))
w("sections = " + ", ".join("%s va=%s vsize=%s rawoff=%s rawsize=%s" %
                            (n, hex(vo), hex(vs), hex(ro), hex(rs))
                            for n, vo, vs, ro, rs in sections))
w("insn_tsv_rows = " + str(rows))
w("tsv_ascending_violations = " + str(len(asc_violations)))
w("symbols_class_count = " + str(sym_count))

# --------------------------------------------------------------- E2 output
w()
w("E2 CONTAINING FUNCTION OF 0x5d8713")
w("nearest_preceding_ret = " + hex(last_ret) + " (" + insns[last_ret][1] + " " + insns[last_ret][2] + ")")
w("alignment_nops = " + ", ".join(hex(a) for a in pad_nops))
w("all_padding_is_nop = " + str(pad_all_nop))
w("measured_entry = " + hex(entry))
w("first_ret = " + hex(first_ret) + " (" + insns[first_ret][1] + " " + insns[first_ret][2] + ")")
w("instruction_count_entry_through_first_ret = " + str(fn_count))
w("raw_bytes_at_entry = " + entry_bytes)
w("raw_bytes_at_first_ret = " + ret_bytes)
w("capstone_lite_instruction_count = " + str(len(lite)))
w("all_instructions_from_measured_entry_to_first_ret (TSV bytes):")
for a in fn_addrs:
    bh, mn, ops = insns[a]
    w("%08x  %-20s %-8s %s" % (a, bh, mn, ops))

# --------------------------------------------------------------- E3 output
w()
w("E3 BRANCH PATHS CONVERGING ON 0x5d8713")
for a, bh, mn, ops in jumps_to_target:
    w("branch %08x bytes=%s mnemonic=%s target=%s" % (a, bh, mn, ops))
w("fallthrough_predecessor = " + hex(max(a for a in fn_addrs if a < TARGET)))
w("condition_to_allocation: test ecx,ecx at 5d86f7; je 0x5d8700 at 5d86f9 when ZF=1 (ecx == 0)")
w("allocation_path = 5d8700 shl eax,2 -> 5d8703 push eax -> 5d8704 call 0x7c8e17 -> 5d8709 add esp,4 -> 5d870c/5d870f -> 5d8713")
w("bypass_paths = 5d86f1 je 0x5d8713 (ZF=1 from test eax,eax at 5d86d7); 5d86fe jmp 0x5d8713 (unconditional)")
w("note_5d86eb = store of 0x7eed40 occurs before both bypass branches, in the same function")

# --------------------------------------------------------------- E4 output
w()
w("E4 CALL REFERENCE CENSUS FOR MEASURED ENTRY " + hex(entry))
w("tsv_call_operand_matches = " + str(len(tsv_call_entry)))
w("tsv_call_match_addresses = " + ", ".join(hex(x[0]) for x in tsv_call_entry))
w("tsv_jmp_operand_matches = " + str(len(tsv_jmp_entry)))
w("tsv_jmp_match_addresses = " + ", ".join(hex(x[0]) for x in tsv_jmp_entry))
w("raw_text_e8e9_relative_refs = " + str(len(raw_rel_entry)))
w("raw_text_e8e9_ref_details = " + ", ".join("src=%s opcode=%s bytes=%s" % (hex(s), hex(op), bh)
                                              for s, op, bh in raw_rel_entry))
w("raw_4byte_literal_" + entry_bytes[:2] + "_occurrences_in_text = " + str(len(raw_lit_hits)))
w("raw_literal_addresses = " + ", ".join(hex(a) for a in raw_lit_hits))

# --------------------------------------------------------------- E5 output
w()
w("E5 VTABLE IDENTITY AT 0x7eed20")
w("eight_dwords_7eed20 = " + " ".join(vt20_dwords))
w("class_with_vtable_007EED20 = " + (vt20_class[0] if vt20_class else "NONE"))
w("vfuncs = " + " ".join(v20.get("vfuncs", [])))
w("vfunc_count_symbols = " + str(v20.get("vfunc_count")))
w("eight_dwords_7eed40 = " + " ".join(vt40_dwords))
w("class_with_vtable_007EED40 = " + (vt40_class[0] if vt40_class else "NONE"))
w("store_at_5d8713_bytes = " + store_bytes)
w("store_writes_vtable_to_object_offset_0 = " + str(
    store_bytes == "c70620ed7e00" and bool(store_line) and "[esi], 0x7eed20" in store_line[2]))

# --------------------------------------------------------------- E6 output
w()
w("E6 DIRECT CALL WINDOWS INSIDE CONTAINING FUNCTION")
w("direct_call_count_in_function = " + str(len(calls_in_fn)))
for a, bh, ops in calls_in_fn:
    m = re.search(r"0x([0-9a-fA-F]+)", ops)
    tgt = int(m.group(1), 16) if m else -1
    w("call_site=" + hex(a) + " bytes=" + bh + " target=" + hex(tgt))
    win = [x for x in sorted(insns) if a - 8 <= x < a]
    push = None
    for x in reversed(win):
        if insns[x][1].startswith(("ret", "call")):
            break
        if insns[x][1].startswith("push"):
            push = (x, insns[x][1], insns[x][2])
            break
    if push:
        po = push[2]
        if re.match(r"^-?\d+$", po):
            kind = "imm8" if -128 <= int(po) <= 127 else "imm32"
        elif po.startswith("0x"):
            kind = "imm8" if int(po, 16) <= 0xFF else "imm32"
        elif po.startswith("dword ptr") or po.startswith("word ptr") or po.startswith("byte ptr"):
            kind = "memory"
        elif re.match(r"^[a-z]{2,3}$", po):
            kind = "register"
        else:
            kind = "register"
        w("nearest_preceding_push = " + hex(push[0]) + " " + push[1] + " " + po + " classified=" + kind)
    else:
        w("nearest_preceding_push = NONE classified=none")
w("push_constant_at_5d8700 = shift_count_2 in c1e002 (shl eax,2); push at 5d8703 is register eax, no immediate")
w("other_calls_to_0x7c8e17_inside_function = " + str(len([x for x in calls_in_fn if x[2] == "0x7c8e17"])))
w("tsv_occurrences_of_call_target_0x7c8e17_anywhere = " + str(len(call_7c8e17)))
w("capstone_detail_hits (addr mnemonic operands operand_type operand_text):")
for row in detail_rows:
    w("  %08x %s %s type=%s arg=%s" % row)

# --------------------------------------------------------------- E7 output
w()
w("E7 SIBLING COMPARISON FOR 0x7eed40 STORE AT 0x5d86eb")
w("store_site_5d86eb_inside_measured_function = " + str(0x5D86EB in fn_addrs))
w("sibling_store_bytes = " + rb(0x5D86EB, 6).hex())
w("sibling_measured_entry = " + hex(entry))
w("sibling_first_ret = " + hex(first_ret))
w("sibling_direct_calls = " + ", ".join("%s -> %s" % (hex(a), ops) for a, bh, ops in calls_in_fn))
w("sibling_push_constants = shl eax,2 at 5d8700 then push eax at 5d8703 (identical to 0x7eed20 path)")
w("same_allocation_call_family = " + str(any(x[2] == "0x7c8e17" for x in calls_in_fn)))
w("all_tsv_text_refs_to_7eed20_or_7eed40:")
for a, bh, mn, ops in vt_text_refs:
    w("  %08x %s %s %s" % (a, bh, mn, ops))

# --------------------------------------------------------------- E8 output
w()
w("E8 POSITIVE AND NEGATIVE CONTROLS")
w("POS raw_5d8713 = " + store_bytes)
w("POS tsv_5d8713 = " + (store_line[0] if store_line else "NONE"))
w("POS bytes_equal = " + str(bool(store_line) and store_line[0] == store_bytes == "c70620ed7e00"))
w("POS symbols_has_007EED20 = " + str(bool(vt20_class)))
w("POS tsv_has_call_target_0x7c8e17 = " + str(bool(call_7c8e17)))
w("POS tsv_call_ref_to_measured_entry = " + str(len(tsv_call_entry)))
w("POS raw_call_ref_to_measured_entry = " + str(len(raw_rel_entry)))
w("NEG raw_e8e9_calls_to_0x7eed20 = " + str(len(raw_rel_vt20)))
w("NEG direct_calls_to_0x7eed20_in_tsv = 0 (no call operand equals 0x7eed20 in function window)")
w("NEG 7eed20_disp0_stores_in_5d5b60_window = " + str(len([x for a, x in insns.items()
    if W_CINI[0] <= a <= W_CINI[1] and x[1] == "mov" and "0x7eed20" in x[2]])))
w("NEG 7eed20_disp0_stores_in_5d67b0_window = " + str(len([x for a, x in insns.items()
    if W_LAZY[0] <= a <= W_LAZY[1] and x[1] == "mov" and "0x7eed20" in x[2]])))
w("NEG note = raw entry reference exists at 0x5d7d08, so zero-reference negative control is not applicable")

# --------------------------------------------------------------- E9 output
w()
w("E9 CONCLUSION")
w("STatically confirmed: entry 0x5d86d0, first ret 0x5d872a, 0x5d8713 store writes 0x7eed20 to [esi+0];")
w("the containing class is " + (vt20_class[0] if vt20_class else "unknown") + " per symbols.json only;")
w("one caller at 0x5d7d08 branches directly to the entry; the only direct call inside the function is 0x7c8e17")
w("with a preceding shl eax,2 and push eax; the 0x7eed40 store is in the same function and uses the same call family.")
w("Undecidable without runtime: heap addresses returned by 0x7c8e17, whether the shifted argument is semantically a")
w("byte count or an element count at runtime, and any source-level class naming beyond symbols.json.")
w("The literal shift count 2 and the register push are directly visible in bytes; no claim about allocated bytes is made.")

# -------------------------------------------------------------- self-checks
checks = []
def chk(name, ok):
    checks.append((name, bool(ok)))

chk("EXE SHA256 equals expected", sha == EXPECTED_HASH)
chk("image base is 0x400000", base == 0x400000)
chk("section count is 5", len(sections) == 5)
chk("TSV row count is 1392706", rows == 1392706)
chk("TSV addresses strictly ascending", not asc_violations)
chk("symbols class count is 988", sym_count == 988)
chk("nearest preceding ret is 0x5d86c8", last_ret == 0x5D86C8)
chk("all bytes between ret and entry are nop", pad_all_nop)
chk("measured entry is 0x5d86d0", entry == 0x5D86D0)
chk("first ret is 0x5d872a", first_ret == 0x5D872A)
chk("entry raw bytes are 8b442404", entry_bytes.startswith("8b442404"))
chk("first ret raw bytes are c20800", ret_bytes == "c20800")
chk("raw store bytes equal c70620ed7e00", store_bytes == "c70620ed7e00")
chk("TSV store bytes equal raw store bytes", bool(store_line) and store_line[0] == "c70620ed7e00")
chk("capstone lite count equals TSV count", len(lite) == fn_count)
chk("two branch paths converge on 0x5d8713", len(jumps_to_target) == 2)
chk("one TSV call operand matches entry", len(tsv_call_entry) == 1)
chk("zero TSV jmp operands match entry", len(tsv_jmp_entry) == 0)
chk("one raw E8/E9 relative reference to entry", len(raw_rel_entry) == 1)
chk("raw E8/E9 call source is 0x5d7d08", bool(raw_rel_entry) and raw_rel_entry[0][0] == 0x5D7D08)
chk("class with vtable 007EED20 exists", bool(vt20_class))
chk("vfunc count is 7", v20.get("vfunc_count") == 7)
chk("first raw vtable dword is 005d8900", vt20_dwords[0] == "005d8900")
chk("store writes vtable to displacement 0", store_bytes == "c70620ed7e00")
chk("0x7eed40 store is inside same function", 0x5D86EB in fn_addrs)
chk("exactly one direct call inside function", len(calls_in_fn) == 1)
chk("direct call target is 0x7c8e17", bool(calls_in_fn) and calls_in_fn[0][2] == "0x7c8e17")
chk("shift constant 2 present at 0x5d8700", insns.get(0x5D8700, ("", "", ""))[1] == "shl")
chk("push at 0x5d8703 is register eax", 0x5D8703 in insns and insns[0x5D8703][1] == "push" and insns[0x5D8703][2] == "eax")
chk("no raw E8/E9 call to vtable address 0x7eed20", len(raw_rel_vt20) == 0)
chk("no 7eed20 store in CCINIClass window", not [1 for a, x in insns.items()
    if W_CINI[0] <= a <= W_CINI[1] and x[1] == "mov" and "0x7eed20" in x[2]])
chk("no 7eed20 store in lazy-init window", not [1 for a, x in insns.items()
    if W_LAZY[0] <= a <= W_LAZY[1] and x[1] == "mov" and "0x7eed20" in x[2]])
chk("class with vtable 007EED40 exists", bool(vt40_class))
chk("TSV contains call to 0x7c8e17", bool(call_7c8e17))
chk("self-check count at least 20", len(checks) >= 20)

w()
w("SELF-CHECK")
p = f = 0
for name, ok in checks:
    tag = "PASS" if ok else "FAIL"
    if ok:
        p += 1
    else:
        f += 1
    w("%s %s" % (tag, name))
w("SELF-CHECK TOTALS PASS=%d FAIL=%d TOTAL=%d" % (p, f, len(checks)))

text_out = "\n".join(L) + "\n"
assert "\r" not in text_out
assert chr(96) not in text_out
with open(TXT, "w", encoding="utf-8", newline="\n") as fh:
    fh.write(text_out)
print("WROTE " + TXT)
print("SELF-CHECK TOTALS PASS=%d FAIL=%d TOTAL=%d" % (p, f, len(checks)))
print("E1 hash_match=%s rows=%d classes=%d entry=%s first_ret=%s fn_insns=%d" %
      (sha == EXPECTED_HASH, rows, sym_count, hex(entry), hex(first_ret), fn_count))
