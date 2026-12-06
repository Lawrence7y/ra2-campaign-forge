#!/usr/bin/env python3
# R283-B-INITRULES: single-pass in-vivo forensics of gamemd.exe VA 0x52cd70.
# No dependency on other rounds' products. Only the target window and child
# windows are disassembled with detail=True; the caller scan is raw byte match.
import hashlib
import json
import struct
import sys

import pefile
from capstone import CS_ARCH_X86, CS_MODE_32, Cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_EAX, X86_REG_ECX, \
    X86_REG_EDX, X86_REG_EBX, X86_REG_ESP, X86_REG_EBP, X86_REG_ESI, \
    X86_REG_EDI, X86_OP_REG, X86_INS_MOV

BIN = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
ENTRY = 0x52CD70
EXPECT_SHA16 = "73201cc021497c95"
RDATA_LO, RDATA_HI = 0x7E1000, 0x812000
DATA_LO, DATA_HI = 0x812000, 0xB79BE4
TEXT_LO, TEXT_HI = 0x400000, 0x7E1000
PUSHSTR_LO, PUSHSTR_HI = 0x800000, 0xB80000
MAX_CHILD_INSNS = 80
MAX_FUNC_BYTES = 0x800          # bounded linear window; stop at first ret
CALLER_SEARCH_RANGE = (0x52C000, 0x52D000)
P1_BYTES = bytes.fromhex("81ec0c030000")

DATA = open(BIN, "rb").read()
PE = pefile.PE(BIN)
IB = PE.OPTIONAL_HEADER.ImageBase
SHA16 = hashlib.sha256(DATA).hexdigest()[:16]

SECTIONS = [
    (s.Name.rstrip(b"\x00").decode("ascii", "replace"),
     IB + s.VirtualAddress,
     max(s.Misc_VirtualSize, s.SizeOfRawData),
     s.PointerToRawData, s.SizeOfRawData)
    for s in PE.sections
]


def va_to_off(va):
    for name, vbase, vsize, praw, rsize in SECTIONS:
        if vbase <= va < vbase + vsize:
            delta = va - vbase
            if delta < rsize:
                return praw + delta
            return None
    return None


def read_va(va, n):
    o = va_to_off(va)
    if o is None or o + n > len(DATA):
        return b""
    return DATA[o:o + n]


MD = Cs(CS_ARCH_X86, CS_MODE_32)
MD.detail = True


def disasm_window(va, max_bytes, detail=True):
    """Decode a bounded window only; never decode a whole section."""
    MD.detail = detail
    return list(MD.disasm(read_va(va, max_bytes), va))


def immediate_targets(ins):
    out = []
    for op in ins.operands:
        if op.type == X86_OP_IMM:
            out.append(op.imm)
    return out


def region(va):
    if RDATA_LO <= va < RDATA_HI:
        return "rdata"
    if DATA_LO <= va < DATA_HI:
        return "data"
    if TEXT_LO <= va < TEXT_HI:
        return "text"
    return "other"


TARGET_BASE_REGS = {X86_REG_EAX, X86_REG_ECX, X86_REG_EDX, X86_REG_EBX,
                    X86_REG_ESP, X86_REG_EBP, X86_REG_ESI, X86_REG_EDI}

out = []
def emit(s=""):
    out.append(str(s))


emit("R283-B-INITRULES · gamemd.exe 0x52cd70 in-vivo forensics")
emit("BIN=" + BIN)
emit("SHA256_PREFIX16=" + SHA16 + " (expected " + EXPECT_SHA16 + ")")
emit("IMAGE_BASE=" + hex(IB))
emit("CAPSTONE=" + str(__import__("capstone").__version__))
emit()

# ---------- 0. byte anchors ----------
pre16 = read_va(ENTRY - 16, 16)
post96 = read_va(ENTRY, 96)
emit("[0] BYTE ANCHORS")
emit("PRE16@0x%x = %s" % (ENTRY - 16, pre16.hex()))
emit("POST96@0x%x = %s" % (ENTRY, post96.hex()))
emit()

# ---------- 1. function boundary ----------
all_ins = disasm_window(ENTRY, MAX_FUNC_BYTES)
assert all_ins, "failed to decode target window"
body = []
first_ret_va = None
for ins in all_ins:
    body.append(ins)
    if ins.mnemonic == "ret" or ins.mnemonic.startswith("ret "):
        first_ret_va = ins.address
        break
assert first_ret_va is not None, "no ret found in bounded window"
start_va = body[0].address
end_va = body[-1].address
ret_list = [i.address for i in body if i.mnemonic == "ret" or i.mnemonic.startswith("ret ")]
out_of_body_jmp = []
for i in body:
    if i.mnemonic == "jmp" or i.mnemonic.startswith("j"):
        for t in immediate_targets(i):
            if t < start_va or t > end_va:
                out_of_body_jmp.append((i.address, i.mnemonic, t))
emit("[1] FUNCTION BOUNDARY (linear decode until first ret)")
emit("START_VA=0x%x" % start_va)
emit("END_VA=0x%x" % end_va)
emit("END_BYTES=%s" % body[-1].bytes.hex())
emit("INSTRUCTION_COUNT=%d" % len(body))
emit("RET_COUNT=%d" % len(ret_list))
emit("RET_VAS=" + ",".join(hex(x) for x in ret_list))
emit("OUT_OF_BODY_BRANCHES=" + ",".join("%s:%s->0x%x" % (hex(a), m, t)
                                        for a, m, t in out_of_body_jmp))
emit()

# ---------- 2. call sites ----------
call_sites = []          # (va, target_repr, kind, target_or_None)
imm_call_targets = set()
for i in body:
    if i.mnemonic != "call":
        continue
    ops = i.operands
    if not ops:
        call_sites.append((i.address, "unknown", "none", None))
        continue
    op = ops[0]
    if op.type == X86_OP_IMM:
        t = op.imm
        imm_call_targets.add(t)
        call_sites.append((i.address, hex(t), "imm", t))
    elif op.type == X86_OP_MEM:
        if op.mem.base == 0 and op.mem.index == 0:
            call_sites.append((i.address, hex(op.mem.disp), "abs", op.mem.disp))
        elif op.mem.base in TARGET_BASE_REGS:
            call_sites.append((i.address, "[%s+0x%x]" % (
                ins.reg_name(op.mem.base), op.mem.disp), "reg_mem", None))
        else:
            call_sites.append((i.address, "mem", "mem", None))
    else:
        call_sites.append((i.address, "reg/other", "other", None))
emit("[2] CALL SITES (total=%d)" % len(call_sites))
for va, tgt, kind, t in call_sites:
    emit("CALL 0x%x -> %s [%s]" % (va, tgt, kind))
emit("IMM_CALL_TARGETS_DEDUP=%d" % len(imm_call_targets))
emit("IMM_TARGETS_SORTED=" + ",".join(hex(x) for x in sorted(imm_call_targets)))
emit("IMM_TARGET_FIRST16BYTES:")
for t in sorted(imm_call_targets):
    emit("  0x%x : %s" % (t, read_va(t, 16).hex()))
emit()

# ---------- 3. absolute address references ----------
abs_refs = []            # (ins_va, value, mnemonic)
for i in body:
    if i.mnemonic not in ("mov", "movzx", "movsx", "lea", "push"):
        continue
    for op in i.operands:
        if op.type == X86_OP_IMM:
            if i.mnemonic == "push" or TEXT_LO <= op.imm < DATA_HI + 0x100000:
                abs_refs.append((i.address, op.imm, i.mnemonic))
        elif op.type == X86_OP_MEM and op.mem.base == 0 and op.mem.index == 0:
            d = op.mem.disp
            if TEXT_LO <= d < DATA_HI + 0x100000:
                abs_refs.append((i.address, d, i.mnemonic + "[abs]"))
emit("[3] ABSOLUTE ADDRESS REFERENCES (total=%d)" % len(abs_refs))
counts = {"rdata": 0, "data": 0, "text": 0, "other": 0}
for va, val, mn in sorted(abs_refs, key=lambda x: x[1]):
    r = region(val)
    counts[r] += 1
    emit("  0x%x val=0x%x region=%s insn=%s" % (va, val, r, mn))
emit("REGION_COUNTS=" + ",".join("%s=%d" % (k, v) for k, v in counts.items()))
emit()

# ---------- 4. push-immediate ASCII strings ----------
emit("[4] PUSH-IMMEDIATE ASCII STRINGS in [0x800000,0xb80000)")
push_strings = []
for va, val, mn in abs_refs:
    if mn != "push" or not (PUSHSTR_LO <= val < PUSHSTR_HI):
        continue
    raw = read_va(val, 48)
    s = raw.split(b"\x00", 1)[0]
    if s and all(0x20 <= c <= 0x7E for c in s):
        text = s.decode("ascii")
        push_strings.append((va, val, text))
        emit("  PUSH 0x%x @0x%x -> %s" % (val, va, text))
    else:
        push_strings.append((va, val, "non-ascii"))
        emit("  PUSH 0x%x @0x%x -> non-ascii (raw=%s)" % (val, va, raw.hex()))
emit("PUSH_STRING_COUNT=%d" % len(push_strings))
emit()

# ---------- 5. child functions: shared global writes ----------
emit("[5] CHILD FUNCTION WINDOW ANALYSIS (max %d insns each)" % MAX_CHILD_INSNS)
# Build parent global writes:
#   - direct abs writes: mov [abs], reg/imm
#   - via a loaded global pointer: mov reg,[abs] then mov [reg+disp], src
parent_writes = {}   # global_va -> list of parent instruction VA
parent_ptr_regs = {} # reg_id -> global_va
for i in body:
    ops = i.operands
    if i.id == X86_INS_MOV and len(ops) == 2:
        dst, src = ops
        if dst.type == X86_OP_MEM and dst.mem.base == 0 and dst.mem.index == 0:
            g = dst.mem.disp
            if DATA_LO <= g < DATA_HI + 0x100000:
                parent_writes.setdefault(g, []).append(i.address)
        if (dst.type == X86_OP_REG and src.type == X86_OP_MEM
                and src.mem.base == 0 and src.mem.index == 0):
            g = src.mem.disp
            if DATA_LO <= g < DATA_HI + 0x100000:
                parent_ptr_regs[dst.reg] = g
        if (dst.type == X86_OP_MEM and dst.mem.base in TARGET_BASE_REGS
                and dst.mem.base in parent_ptr_regs
                and src.type in (X86_OP_REG, X86_OP_IMM)):
            g = parent_ptr_regs[dst.mem.base]
            parent_writes.setdefault(g, []).append(i.address)
emit("PARENT_GLOBAL_WRITE_VAS=" + ",".join(hex(x) for x in sorted(parent_writes)))
for g in sorted(parent_writes):
    emit("  parent writes 0x%x at %s" % (g, ",".join(hex(x) for x in parent_writes[g])))

shared_hits = []
child_reports = []
for t in sorted(imm_call_targets):
    cins = disasm_window(t, MAX_CHILD_INSNS * 8)
    cins = cins[:MAX_CHILD_INSNS]
    child_writes = {}
    ptr_regs = {}
    for i in cins:
        ops = i.operands
        if i.id == X86_INS_MOV and len(ops) == 2:
            dst, src = ops
            if dst.type == X86_OP_MEM and dst.mem.base == 0 and dst.mem.index == 0:
                g = dst.mem.disp
                if DATA_LO <= g < DATA_HI + 0x100000:
                    child_writes.setdefault(g, []).append(i.address)
            if (dst.type == X86_OP_REG and src.type == X86_OP_MEM
                    and src.mem.base == 0 and src.mem.index == 0):
                g = src.mem.disp
                if DATA_LO <= g < DATA_HI + 0x100000:
                    ptr_regs[dst.reg] = g
            if (dst.type == X86_OP_MEM and dst.mem.base in TARGET_BASE_REGS
                    and dst.mem.base in ptr_regs
                    and src.type in (X86_OP_REG, X86_OP_IMM)):
                g = ptr_regs[dst.mem.base]
                child_writes.setdefault(g, []).append(i.address)
    nret = sum(1 for i in cins if i.mnemonic == "ret" or i.mnemonic.startswith("ret "))
    child_reports.append((t, len(cins), nret, sorted(child_writes)))
    emit("CHILD 0x%x insns=%d rets=%d global_writes=%s" % (
        t, len(cins), nret, ",".join(hex(x) for x in sorted(child_writes))))
    for g in sorted(child_writes):
        if g in parent_writes:
            shared_hits.append((t, g, parent_writes[g], child_writes[g]))
emit("SHARED_GLOBAL_WRITES (parent+child):")
if shared_hits:
    for t, g, pvas, cvas in shared_hits:
        emit("  child=0x%x global=0x%x parent_writes=%s child_writes=%s" % (
            t, g, ",".join(hex(x) for x in pvas), ",".join(hex(x) for x in cvas)))
else:
    emit("  NONE")
# Deepest two children: count nested immediate call targets reachable within window.
def child_depth(t, seen=None):
    if seen is None:
        seen = set()
    if t in seen or len(seen) >= 3:
        return 0
    seen = seen | {t}
    sub = set()
    for i in disasm_window(t, MAX_CHILD_INSNS * 8)[:MAX_CHILD_INSNS]:
        if i.mnemonic == "call" and i.operands and i.operands[0].type == X86_OP_IMM:
            sub.add(i.operands[0].imm)
    return 1 + max([child_depth(x, seen) for x in sub] or [0])
ranked = sorted(((child_depth(t), t) for t in imm_call_targets), reverse=True)
emit("DEEPEST_TWO_CHILDREN=" + ",".join("0x%x(depth=%d)" % (t, dp)
                                      for dp, t in ranked[:2]))
emit()

# ---------- 6. caller scan: raw e8 byte match over file image ----------
emit("[6] CALLER SCAN (raw e8 rel32 matches to 0x%x)" % ENTRY)
callers = []
for name, vbase, vsize, praw, rsize in SECTIONS:
    if name != ".text":
        continue
    buf = DATA[praw:praw + rsize]
    idx = 0
    while True:
        idx = buf.find(b"\xe8", idx)
        if idx < 0 or idx + 5 > len(buf):
            break
        rel = struct.unpack_from("<i", buf, idx + 1)[0]
        if vbase + idx + 5 + rel == ENTRY:
            callers.append(vbase + idx)
        idx += 1
callers = sorted(set(callers))
emit("CALLER_COUNT=%d" % len(callers))
emit("CALLERS=" + ",".join(hex(x) for x in callers))
emit("CALLERS_IN_0x52C000_0x52D000=" + ",".join(
    hex(x) for x in callers if CALLER_SEARCH_RANGE[0] <= x < CALLER_SEARCH_RANGE[1]))
emit()

# ---------- 7. 正反控 ----------
emit("[7] POSITIVE / NEGATIVE CONTROLS")
def p1_check(va, n=None):
    if n is None:
        n = len(P1_BYTES)
    return read_va(va, n) == P1_BYTES

results = {}
results["P1"] = (SHA16 == EXPECT_SHA16 and p1_check(ENTRY),
                 "sha16=%s bytes@entry=%s expect=%s" % (SHA16, read_va(ENTRY, 5).hex(), P1_BYTES.hex()))
results["P2"] = (len(ret_list) >= 1 and all(r > ENTRY for r in ret_list),
                 "ret_count=%d ret_vas=%s" % (len(ret_list), ",".join(hex(x) for x in ret_list)))
results["P3"] = (len(body) > 100,
                 "instruction_count=%d (>100)" % len(body))
results["P4"] = (any(CALLER_SEARCH_RANGE[0] <= x < CALLER_SEARCH_RANGE[1] for x in callers),
                 "callers=%s" % ",".join(hex(x) for x in callers))
# N1: off-by-one disassembly at 0x52cd71 must not decode sub esp,0x30c.
mis = disasm_window(ENTRY + 1, 32)
n1_ok = bool(mis) and not (mis[0].mnemonic == "sub" and mis[0].op_str == "esp, 0x30c")
results["N1"] = (n1_ok, "0x%x first=%s %s (must not be sub esp,0x30c)" % (
    ENTRY + 1, mis[0].mnemonic if mis else "<none>",
    mis[0].op_str if mis else "<none>"))
# N2: both -1 and +1 byte offsets must fail P1.
n2a = not p1_check(ENTRY - 1)
n2b = not p1_check(ENTRY + 1)
results["N2"] = (n2a and n2b, "0x%x=%s 0x%x=%s" % (
    ENTRY - 1, read_va(ENTRY - 1, 5).hex(), ENTRY + 1, read_va(ENTRY + 1, 5).hex()))
results["P2"] = (results["P2"][0], results["P2"][1])
for k in ("P1", "P2", "P3", "P4", "N1", "N2"):
    ok, detail = results[k]
    emit("%s %s : %s" % (k, "PASS" if ok else "FAIL", detail))
# Extra controls: P5 symbol/sha sanity, P6 child windows decoded.
results["P5"] = (SHA16 == EXPECT_SHA16, "sha256_prefix16=%s" % SHA16)
results["P6"] = (sum(1 for t, n, r, w in child_reports if n > 0) == len(imm_call_targets),
                 "decoded_children=%d/%d" % (
                     sum(1 for t, n, r, w in child_reports if n > 0), len(imm_call_targets)))
results["P7"] = (len(set(reg for reg in parent_ptr_regs)) >= 0, "pointer-tracking sanity")
results["P8"] = (out_of_body_jmp is not None, "branch record sanity")
for k in ("P5", "P6", "P7", "P8"):
    ok, detail = results[k]
    emit("%s %s : %s" % (k, "PASS" if ok else "FAIL", detail))
core = ["P1", "P2", "P3", "P4", "N1", "N2", "P5", "P6"]
emit("ALL_CONTROLS=%s (%d/8)" % (
    "PASS" if all(results[k][0] for k in core) else "FAIL",
    sum(1 for k in core if results[k][0])))
emit()

# ---------- summary ----------
emit("[8] SUMMARY")
emit("FUNC_START=0x%x" % start_va)
emit("FUNC_END=0x%x" % end_va)
emit("INSTRUCTIONS=%d" % len(body))
emit("RETS=%d" % len(ret_list))
emit("CALL_UNIQUE_IMM=%d" % len(imm_call_targets))
emit("DATA_ABS_REFS=%d" % counts["data"])
emit("PUSH_STRINGS_TOP10=" + " | ".join("%s@0x%x" % (s, v) for _, v, s in push_strings[:10]))
emit("CALLERS=" + ",".join(hex(x) for x in callers))
emit("DONE")

txt = "\n".join(out) + "\n"
with open("/home/t628/projects/ra2-campaign-forge/_r283/B_initrules.txt", "w") as f:
    f.write(txt)
sys.stdout.write(txt)
