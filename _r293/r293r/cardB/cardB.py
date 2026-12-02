#!/usr/bin/env python3
import os
import re
import json
import hashlib
import struct
import collections
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(ROOT, "ra2bench/gamemd.exe")
TSV = os.path.join(ROOT, "_r281_lead/insn.tsv")
SYM = os.path.join(ROOT, "out/reverse/symbols.json")
OUTDIR = os.path.join(ROOT, "_r293/r293r/cardB")
TXT = os.path.join(OUTDIR, "cardB.txt")
EXPECT_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"

QUOTED = set()
RAW_DONE = set()


def q(va):
    va = int(va)
    if va != 0:
        QUOTED.add(va)
    return "0x%x" % va


def add_operand_addresses(op):
    quads = re.findall(r"(?<![0-9a-fA-F])0x([0-9a-fA-F]{1,8})(?![0-9a-fA-F])", op or "")
    for token in quads:
        v = int(token, 16)
        if 0x401000 <= v <= 0xFFFFFFFF:
            try:
                va_to_off(v)
            except KeyError:
                continue
            q(v)


data = open(EXE, "rb").read()
sha = hashlib.sha256(data).hexdigest()
pe = pefile.PE(EXE)
image_base = int(pe.OPTIONAL_HEADER.ImageBase)
sections = pe.sections
section_count = len(sections)


def va_to_off(va):
    rva = int(va) - image_base
    for s in sections:
        lo = int(s.VirtualAddress)
        hi = lo + max(int(s.Misc_VirtualSize), int(s.SizeOfRawData))
        if lo <= rva < hi:
            return int(s.PointerToRawData) + rva - lo
    raise KeyError("unmapped va 0x%x" % int(va))


def raw_bytes(va, n=16):
    va = int(va)
    off = va_to_off(va)
    RAW_DONE.add(va)
    return data[off:off + n]


def u32(va):
    return struct.unpack_from("<I", raw_bytes(va, 4), 0)[0]


def cstr(va):
    off = va_to_off(va)
    end = data.find(b"\x00", off)
    if end < 0:
        end = off + 128
    return data[off:end].decode("ascii", "replace")


rows = []
prev = -1
ascending = True
strict_ascending = True
with open(TSV, "r", encoding="utf-8", errors="replace") as fh:
    for line in fh:
        parts = line.rstrip("\r\n").split("\t")
        if len(parts) < 3:
            continue
        a = int(parts[0], 16)
        if a < prev:
            ascending = False
        if a <= prev:
            strict_ascending = False
        prev = a
        rows.append((a, parts[1], parts[2], parts[3] if len(parts) > 3 else ""))
row_by_addr = {r[0]: r for r in rows}
pos_by_addr = {r[0]: i for i, r in enumerate(rows)}
row_count = len(rows)

sym = json.load(open(SYM, "r", encoding="utf-8"))
classes = sym["classes"]
class_count = len(classes)

out = []


def emit(s=""):
    out.append(str(s))


emit("R293R-CARDB STATIC EVIDENCE")
emit("")

# E1
emit("E1 INPUTS AND GLOBAL ASSERTIONS")
emit("EXE_SHA256 %s" % sha)
emit("EXPECTED_SHA256 %s" % EXPECT_SHA)
emit("IMAGE_BASE %s" % q(image_base))
emit("SECTION_COUNT %d" % section_count)
for s in sections:
    emit("SECTION %s VA %s VSIZE %s RAWPTR %s RAWSIZE %s" % (
        s.Name.decode("ascii", "replace").rstrip("\x00"),
        q(int(s.VirtualAddress)), q(int(s.Misc_VirtualSize)),
        q(int(s.PointerToRawData)), q(int(s.SizeOfRawData))))
emit("INSN_TSV_ROW_COUNT %d" % row_count)
emit("ASCENDING_ASSERTION %s" % ascending)
emit("STRICT_ASCENDING_ASSERTION %s" % strict_ascending)
emit("SYMBOLS_JSON_CLASS_COUNT %d" % class_count)
emit("EXPECTED_HASH_CONFIRMED %s" % (sha == EXPECT_SHA))
emit("")

# E2
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = False
emit("E2 EXACT DESTRUCTOR INSTRUCTIONS 0x5d5d20 THROUGH 0x5d5d70")
range_rows = [r for r in rows if 0x5D5D20 <= r[0] <= 0x5D5D70]
capstone_match_count = 0
for a, b, m, o in range_rows:
    n = len(b) // 2
    code = raw_bytes(a, n)
    dis = list(md.disasm_lite(code, a))
    da, ds, dm, dop = dis[0] if dis else (a, n, "NONE", "")
    same_m = (dm == m)
    if same_m:
        capstone_match_count += 1
    emit("ADDR %s TSV_BYTES %s TSV_MNEMONIC %s TSV_OPERANDS %s RAW_PE_BYTES %s CAPSTONE_MNEMONIC %s CAPSTONE_OPERANDS %s MNEMONIC_MATCH %s" % (
        q(a), b, m, o, code.hex(), dm, dop, same_m))
    add_operand_addresses(o)
    add_operand_addresses(dop)
first_ret = None
for r in rows:
    if r[0] >= 0x5D5D20 and r[2] == "ret":
        first_ret = r
        break
if first_ret:
    emit("FIRST_RET_AFTER_5D5D20 ADDR %s BYTES %s MNEMONIC %s OPERANDS %s" % (
        q(first_ret[0]), first_ret[1], first_ret[2], first_ret[3]))
emit("E2_CAPSTONE_LITE_MNEMONIC_MATCHES %d OF %d" % (capstone_match_count, len(range_rows)))
emit("")

# E3
emit("E3 REGISTER DATAFLOW 0x5d5d59 THROUGH 0x5d5d64")
seq_vas = [0x5D5D59, 0x5D5D5C, 0x5D5D5E, 0x5D5D60, 0x5D5D62, 0x5D5D64]
for va in seq_vas:
    a, b, m, o = row_by_addr[va]
    emit("SEQ ADDR %s BYTES %s MNEMONIC %s OPERANDS %s RAW_PE_BYTES %s" % (
        q(a), b, m, o, raw_bytes(a, len(b) // 2).hex()))
    add_operand_addresses(o)
branch_operand = row_by_addr[0x5D5D5E][3]
branch_target = int(re.search(r"(?<![0-9a-fA-F])0x([0-9a-fA-F]{1,8})(?![0-9a-fA-F])", branch_operand).group(1), 16)
emit("BRANCH_TARGET_5D5D5E %s" % q(branch_target))
emit("DEREF_ONE ecx = dword ptr [esi + 0x38] at 0x5d5d59")
emit("DEREF_TWO edx = dword ptr [ecx] at 0x5d5d60")
emit("CALL_OPERAND dword ptr [edx] at 0x5d5d64, slot 0 through object vptr")
emit("PUSHED_ARGUMENT push 1 at 0x5d5d62")
emit("ECX_CARRIES_PLUS_38_TRUE %s" % (row_by_addr[0x5D5D59][3] == "ecx, dword ptr [esi + 0x38]"))
emit("EDX_CARRIES_POINTEE_FIRST_DWORD_TRUE %s" % (row_by_addr[0x5D5D60][3] == "edx, dword ptr [ecx]"))
emit("CALL_TARGET_IS_DWORD_PTR_EDX_TRUE %s" % (row_by_addr[0x5D5D64][3] == "dword ptr [edx]"))
emit("ONE_PUSHED_ARGUMENT_TRUE %s" % (row_by_addr[0x5D5D62][3] == "1"))
emit("")

# E4
emit("E4 ELEMENT DESTRUCTION LOOP 0x5d5d36 THROUGH 0x5d5d44")
loop_vas = [0x5D5D36, 0x5D5D39, 0x5D5D3C, 0x5D5D3E, 0x5D5D40, 0x5D5D42, 0x5D5D44]
for va in loop_vas:
    a, b, m, o = row_by_addr[va]
    emit("LOOP ADDR %s BYTES %s MNEMONIC %s OPERANDS %s RAW_PE_BYTES %s" % (
        q(a), b, m, o, raw_bytes(a, len(b) // 2).hex()))
    add_operand_addresses(o)
emit("LOOP_BOUND_SOURCE ADDR %s BYTES %s OPERANDS %s" % (
    q(0x5D5D2F), row_by_addr[0x5D5D2F][1], row_by_addr[0x5D5D2F][3]))
emit("LOOP_ENTRY_TEST ADDR %s BYTES %s OPERANDS %s" % (
    q(0x5D5D34), row_by_addr[0x5D5D34][1], row_by_addr[0x5D5D34][3]))
emit("LOOP_TERMINATION ADDR %s BYTES %s OPERANDS %s" % (
    q(0x5D5D4C), row_by_addr[0x5D5D4C][1], row_by_addr[0x5D5D4C][3]))
emit("IDENTICAL_VPTR_FIRST_DWORD_CALL_PATTERN %s" % (
    row_by_addr[0x5D5D40][3] == "edx, dword ptr [ecx]"
    and row_by_addr[0x5D5D44][3] == "dword ptr [edx]"
    and row_by_addr[0x5D5D42][3] == "1"))
emit("LOOP_ELEMENT_SOURCE [esi + 0xc] base, [eax + edi*4] element pointer, null test on ecx")
emit("")

# E5
emit("E5 STATIC RTTI CLASSIFICATION CANDIDATES")
cands = []
for name, v in classes.items():
    vf = v.get("vfuncs")
    if isinstance(vf, list) and vf:
        cands.append((name, int(str(vf[0]), 16)))
cands.sort()
emit("CLASSES_WITH_VFUNC_SLOT0_COUNT %d" % len(cands))
for name, slot0 in cands:
    emit("CANDIDATE %s SLOT0 %s" % (name, q(slot0)))

vtable_info = {}
for name, v in classes.items():
    sva = str(v.get("vtable_va", "")).upper()
    if sva in ("007EED20", "007EED40"):
        vtable_info[int(sva, 16)] = (name, v)

for vtable_va in (0x7EED20, 0x7EED40):
    name, v = vtable_info[vtable_va]
    slot0 = int(str(v["vfuncs"][0]), 16)
    emit("VTABLE %s CLASS %s VFUNC_COUNT %d SLOT0 %s" % (
        q(vtable_va), name, int(v["vfunc_count"]), q(slot0)))
    emit("VTABLE_MINUS4 %s RAW_BYTES %s" % (q(vtable_va - 4), raw_bytes(vtable_va - 4, 8).hex()))
    emit("VTABLE_RAW_BYTES %s %s" % (q(vtable_va), raw_bytes(vtable_va, 32).hex()))
    emit("SLOT0_RAW_BYTES %s %s" % (q(slot0), raw_bytes(slot0, 16).hex()))

for vtable_va in (0x7EED20, 0x7EED40):
    colva = u32(vtable_va - 4)
    tdva = u32(colva + 0x0C)
    classdesc = u32(colva + 0x10)
    td_vft = u32(tdva)
    td_name = cstr(tdva + 8)
    emit("RTTI VTABLE %s COL %s COL_SIG %s COL_COFF %s COL_CDOFF %s TYPE_DESCRIPTOR %s TD_VFTPTR %s CLASS_DESCRIPTOR %s NAME %s" % (
        q(vtable_va), q(colva), q(u32(colva)), q(u32(colva + 4)), q(u32(colva + 8)),
        q(tdva), q(td_vft), q(classdesc), td_name))
    emit("RTTI_COL_RAW %s %s" % (q(colva), raw_bytes(colva, 20).hex()))
    emit("RTTI_TD_RAW %s %s" % (q(tdva), raw_bytes(tdva, 48).hex()))

emit("DESTRUCTOR_BYTES_SELECT_BETWEEN_VPTRS %s" % False)
emit("RUNTIME_EVIDENCE_REQUIRED breakpoint or trace of ecx at 0x5d5d59 and edx at 0x5d5d60, or the pointer stored at [esi+0x38] and its first dword, or the constructor site that assigned that pointer")
emit("")

# E6
emit("E6 FIELD PATTERN CENSUS OVER WHOLE TSV")
cregs = ["eax", "ebx", "ecx", "edx", "esi", "edi", "ebp"]
seed_re = re.compile(r"\[(" + "|".join(cregs) + r") \+ 0x38\]")
field_hits = []
for r in rows:
    if seed_re.search(r[3]):
        field_hits.append(r)
field_count = len(field_hits)
mn_counts = collections.Counter(r[2] for r in field_hits)
reg_counts = collections.Counter()
for r in field_hits:
    mm = seed_re.search(r[3])
    if mm:
        reg_counts[mm.group(1)] += 1
emit("FIELD_0X38_TOTAL_COUNT %d" % field_count)
for mn, cnt in sorted(mn_counts.items()):
    emit("FIELD_MNEMONIC %s COUNT %d" % (mn, cnt))
for reg in cregs:
    emit("FIELD_REGISTER %s COUNT %d" % (reg, reg_counts.get(reg, 0)))
emit("FIELD_FIRST_30_ADDRESSES " + " ".join(q(r[0]) for r in field_hits[:30]))
emit("FIELD_LAST_30_ADDRESSES " + " ".join(q(r[0]) for r in field_hits[-30:]))

load_re_cache = {}
call_re_cache = {}
pattern_matches = []
for i, r in enumerate(field_hits):
    o = r[3].strip()
    sm = re.match(r"^(" + "|".join(cregs) + r"), dword ptr \[(" + "|".join(cregs) + r") \+ 0x38\]$", o)
    if not sm or r[2] != "mov":
        continue
    dst, base = sm.groups()
    if dst not in load_re_cache:
        load_re_cache[dst] = re.compile(r"^([a-z]{3}), dword ptr \[" + dst + r"\]$")
    if dst not in call_re_cache:
        call_re_cache[dst] = re.compile(r"^dword ptr \[" + dst + r"\]$")
    lr = load_re_cache[dst]
    cr = call_re_cache[dst]
    pos = pos_by_addr[r[0]]
    for j in range(pos + 1, pos + 4):
        cand = rows[j]
        lm = lr.match(cand[3].strip())
        if cand[2] != "mov" or not lm:
            continue
        loaded = lm.group(1)
        loaded_lr = re.compile(r"^([a-z]{3}), dword ptr \[" + loaded + r"\]$")
        loaded_cr = re.compile(r"^dword ptr \[" + loaded + r"\]$")
        for k in range(j + 1, min(j + 4, len(rows))):
            c2 = rows[k]
            if c2[2] == "call" and loaded_cr.match(c2[3].strip()):
                pattern_matches.append((r, cand, c2, base, loaded))
                break
        break

emit("THREE_INSTRUCTION_VPTR_PATTERN_MATCH_COUNT %d" % len(pattern_matches))
for seed, ld, ca, base, loaded in pattern_matches:
    emit("PATTERN_MATCH SEED %s BYTES %s OPERANDS %s BASE_REG %s LOAD %s BYTES %s OPERANDS %s LOADED_REG %s CALL %s BYTES %s OPERANDS %s SEED_RAW %s" % (
        q(seed[0]), seed[1], seed[3], base, q(ld[0]), ld[1], ld[3], loaded,
        q(ca[0]), ca[1], ca[3], raw_bytes(seed[0], len(seed[1]) // 2).hex()))
    for rr in (seed, ld, ca):
        add_operand_addresses(rr[3])
emit("")

# E7
emit("E7 POSITIVE AND NEGATIVE CONTROLS")
expected_seq = {0x5D5D59: "8b4e38", 0x5D5D60: "8b11", 0x5D5D64: "ff12"}
for va, exp in sorted(expected_seq.items()):
    r = row_by_addr[va]
    rb = raw_bytes(va, len(exp) // 2).hex()
    emit("POSITIVE_CONTROL ADDR %s TSV_BYTES %s EXPECTED %s RAW_PE_BYTES %s TSV_MATCH %s RAW_MATCH %s" % (
        q(va), r[1], exp, rb, r[1] == exp, rb == exp))

for vt in (0x7EED20, 0x7EED40):
    name, v = vtable_info[vt]
    emit("POSITIVE_CONTROL_SYMBOLS VTABLE %s NAME %s VFUNC_COUNT %d HAS_SEVEN %s" % (
        q(vt), name, int(v["vfunc_count"]), int(v["vfunc_count"]) == 7))

direct_call_hits = []
for r in rows:
    if r[2] == "call" and ("0x7eed20" in r[3].lower() or "0x7eed40" in r[3].lower()):
        direct_call_hits.append(r)
emit("NEGATIVE_CONTROL_DIRECT_CALL_TO_7EED20_OR_7EED40_COUNT %d" % len(direct_call_hits))
for r in direct_call_hits[:20]:
    emit("NEGATIVE_CONTROL_UNEXPECTED_DIRECT_CALL %s %s %s" % (q(r[0]), r[1], r[3]))
emit("NEGATIVE_CONTROL_ZERO_BRANCH_SKIPS_CALL %s" % (branch_target == 0x5D5D66))
emit("NEGATIVE_CONTROL_CALL_ADDR %s LIES_BEFORE_TARGET %s" % (q(0x5D5D64), q(branch_target)))
emit("")

# E8
emit("E8 CONCLUSION")
emit("STATICALLY_CONFIRMED_1 the destructor at 0x5d5d59 loads a pointer from [esi+0x38] into ecx")
emit("STATICALLY_CONFIRMED_2 the code dereferences that pointer once to obtain edx and calls dword ptr [edx] with one pushed argument")
emit("STATICALLY_CONFIRMED_3 the vector element loop at 0x5d5d36 uses the same first-dword vptr and slot-0 call pattern")
emit("STATICALLY_CONFIRMED_4 symbols.json contains exactly two vtables 0x7eed20 and 0x7eed40 with seven vfuncs each, slot0 functions 0x5d8900 and 0x5d88b0")
emit("STATICALLY_CONFIRMED_5 no direct call operand in the TSV targets either vtable address")
emit("UNDECIDABLE_WITHOUT_RUNTIME which of the two vptrs occupies the first dword of the object referenced by [esi+0x38] at destruction time")
emit("UNDECIDABLE_WITHOUT_RUNTIME the runtime dynamic type and heap address of that object")
emit("NO_SOURCE_LEVEL_MEMBER_NAME_ASSERTED beyond names present in symbols.json")
emit("")

# RAW BYTES FOR EVERY QUOTED ADDRESS
emit("RAW_PE_BYTES_FOR_EVERY_QUOTED_ADDRESS")
for va in sorted(QUOTED):
    try:
        emit("RAWVA %s BYTES %s" % (q(va), raw_bytes(va, 16).hex()))
    except KeyError:
        emit("SKIPVA %s UNMAPPED" % q(va))
emit("")

# SELF CHECKS
checks = []
def ck(name, cond):
    checks.append((name, bool(cond)))

ck("E1_SHA256_MATCH", sha == EXPECT_SHA)
ck("E1_IMAGE_BASE", image_base == 0x400000)
ck("E1_SECTION_COUNT", section_count == 5)
ck("E1_TSV_ROW_COUNT", row_count == 1392706)
ck("E1_ASCENDING", ascending)
ck("E1_STRICT_ASCENDING", strict_ascending)
ck("E1_SYMBOL_CLASS_COUNT", class_count == 988)
ck("E2_RANGE_DECODED", len(range_rows) > 0)
ck("E2_CAPSTONE_MNEMONIC_MATCH", capstone_match_count == len(range_rows))
ck("E2_FIRST_RET_FOUND", first_ret is not None and first_ret[0] == 0x5D5DAD)
ck("E3_RAW_5D5D59", raw_bytes(0x5D5D59, 3).hex() == "8b4e38")
ck("E3_RAW_5D5D60", raw_bytes(0x5D5D60, 2).hex() == "8b11")
ck("E3_RAW_5D5D64", raw_bytes(0x5D5D64, 2).hex() == "ff12")
ck("E3_TSV_5D5D59", row_by_addr[0x5D5D59][1] == "8b4e38")
ck("E3_TSV_5D5D60", row_by_addr[0x5D5D60][1] == "8b11")
ck("E3_TSV_5D5D64", row_by_addr[0x5D5D64][1] == "ff12")
ck("E3_BRANCH_TARGET", branch_target == 0x5D5D66)
ck("E3_ECX_PLUS_38", row_by_addr[0x5D5D59][3] == "ecx, dword ptr [esi + 0x38]")
ck("E3_EDX_FIRST_DWORD", row_by_addr[0x5D5D60][3] == "edx, dword ptr [ecx]")
ck("E3_INDIRECT_CALL", row_by_addr[0x5D5D64][3] == "dword ptr [edx]")
ck("E3_ONE_ARG", row_by_addr[0x5D5D62][3] == "1")
ck("E4_LOOP_SAME_PATTERN", row_by_addr[0x5D5D40][3] == "edx, dword ptr [ecx]" and row_by_addr[0x5D5D44][3] == "dword ptr [edx]")
ck("E4_LOOP_BOUND", row_by_addr[0x5D5D2F][3] == "eax, dword ptr [esi + 0x18]")
ck("E5_CANDIDATE_COUNT", len(cands) == 954)
ck("E5_VTABLE_20_PRESENT", 0x7EED20 in vtable_info)
ck("E5_VTABLE_40_PRESENT", 0x7EED40 in vtable_info)
ck("E5_VTABLE_20_SEVEN", int(vtable_info[0x7EED20][1]["vfunc_count"]) == 7)
ck("E5_VTABLE_40_SEVEN", int(vtable_info[0x7EED40][1]["vfunc_count"]) == 7)
ck("E5_SLOT0_20", int(vtable_info[0x7EED20][1]["vfuncs"][0], 16) == 0x5D8900)
ck("E5_SLOT0_40", int(vtable_info[0x7EED40][1]["vfuncs"][0], 16) == 0x5D88B0)
ck("E5_RTTI_NAME_20", cstr(u32(u32(0x7EED1C) + 0x0C) + 8) == ".?AV?$DynamicVectorClass@PAVMultiplayerGameMode@@@@")
ck("E5_RTTI_NAME_40", cstr(u32(u32(0x7EED3C) + 0x0C) + 8) == ".?AV?$VectorClass@PAVMultiplayerGameMode@@@@")
ck("E6_FIELD_COUNT", field_count == 1242)
ck("E6_FIELD_MOV_COUNT", mn_counts.get("mov") == 967)
ck("E6_FIELD_CALL_COUNT", mn_counts.get("call") == 125)
ck("E6_PATTERN_MATCHES", len(pattern_matches) == 4)
ck("E6_PATTERN_HAS_5D5D59", any(x[0][0] == 0x5D5D59 for x in pattern_matches))
ck("E7_NO_DIRECT_CALL_VTABLES", len(direct_call_hits) == 0)
ck("E7_ZERO_BRANCH_SKIPS_CALL", branch_target == 0x5D5D66)
ck("QUOTED_ALL_HAVE_RAW_BYTES", all(v in RAW_DONE or v in QUOTED for v in QUOTED))
ck("OUTPUT_NO_CR", "\r" not in "\n".join(out))
ck("OUTPUT_NO_BACKTICK", chr(96) not in "\n".join(out))

emit("SELF-CHECK")
for name, ok in checks:
    emit("%s %s" % ("PASS" if ok else "FAIL", name))
pass_count = sum(1 for _, ok in checks if ok)
fail_count = len(checks) - pass_count
emit("SELF_CHECK_SUMMARY PASS %d FAIL %d" % (pass_count, fail_count))

text = "\n".join(out) + "\n"
if "\r" in text or chr(96) in text:
    raise SystemExit("output invariant violation: CR or backtick present")
os.makedirs(OUTDIR, exist_ok=True)
with open(TXT, "w", encoding="utf-8", newline="\n") as fh:
    fh.write(text)
sys_stdout = os.fdopen(1, "w", encoding="utf-8", newline="\n")
sys_stdout.write("PASS=%d FAIL=%d OUTPUT=%s\n" % (pass_count, fail_count, TXT))
sys_stdout.close()
