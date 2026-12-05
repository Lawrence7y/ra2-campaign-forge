#!/usr/bin/env python3
"""R323 Card B: this-convention audit at four indirect call sites.

Reads only insn.tsv and gamemd.exe. Streams the TSV once, keeping a bounded
rolling 20-row buffer per call. Decodes four 20-instruction windows with
capstone detail=True from raw PE bytes at VA-0x400000. Emits one LF result.
"""
import hashlib
import os
from collections import deque

from capstone import CS_ARCH_X86, CS_MODE_32, Cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead", "insn.tsv")
PE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
OUT = os.path.join(ROOT, "_r323", "cardB", "result.txt")
IB = 0x400000
CALL_VAS = (0x59AAAF, 0x59AC02, 0x7096E4, 0x70975D)
EXPECT_ROWS = 1392706
EXPECT_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECT_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
CALL_BYTES = {0x59AAAF: "ff5208", 0x59AC02: "ff5208", 0x7096E4: "ff5208", 0x70975D: "ff92c8030000"}
LOAD_EXPECT = {0x59AAAF: (0x59AAA2, "8b542454"), 0x59AC02: (0x59ABF9, "8b16"),
               0x7096E4: (0x7096D7, "8b542418"), 0x70975D: (0x709758, "8b17")}
FAKE = "7eafd"
WINDOW = 20


def sha_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def hx(v):
    return "%08x" % v


def rn(insn, reg_id):
    return insn.reg_name(reg_id) if reg_id else ""


def explicit_reads(insn):
    out = []
    for op in insn.operands:
        if op.type == X86_OP_REG:
            out.append(rn(insn, op.reg))
        elif op.type == X86_OP_MEM:
            for r in (op.mem.base, op.mem.index):
                if r:
                    out.append(rn(insn, r))
    return out


def explicit_writes(insn):
    out = []
    for op in insn.operands:
        if op.type == X86_OP_REG and op.access & 2:
            out.append(rn(insn, op.reg))
    return out


def mem_bases(insn):
    out = []
    for op in insn.operands:
        if op.type == X86_OP_MEM:
            for r in (op.mem.base, op.mem.index):
                if r:
                    out.append(rn(insn, r))
    return out


def uses_edx_as_arg(insn):
    reads = explicit_reads(insn)
    if insn.mnemonic == "push" and "edx" in reads:
        return True
    if insn.mnemonic in ("mov", "movzx", "movsx") and len(insn.operands) >= 2:
        dst, src = insn.operands[0], insn.operands[1]
        if src.type == X86_OP_REG and rn(insn, src.reg) == "edx":
            if dst.type == X86_OP_MEM:
                return True
            if dst.type == X86_OP_REG and rn(insn, dst.reg) == "ecx":
                return True
    return False


def ecx_write_qualified(insn):
    if "ecx" not in explicit_writes(insn):
        return False
    if insn.mnemonic == "call":
        return True
    if mem_bases(insn):
        return True
    for op in insn.operands:
        if op.type == X86_OP_REG:
            r = rn(insn, op.reg)
            if r == "edx":
                continue
            if r != "ecx":
                return True
        elif op.type == X86_OP_IMM:
            return True
    return False


def direct_call_target(insn):
    if insn.mnemonic != "call" or not insn.operands:
        return None
    op = insn.operands[0]
    return op.imm & 0xFFFFFFFF if op.type == X86_OP_IMM else None


# ---- one streaming TSV pass ----
tsv_sha = sha_file(TSV)
pe_sha = sha_file(PE)
with open(PE, "rb") as f:
    pe_data = f.read()

roll = {va: deque(maxlen=WINDOW) for va in CALL_VAS}
call_rows = {}
addr_set = set()
target_addrs = set()
row_count = 0

with open(TSV, "r", encoding="utf-8", errors="replace") as f:
    for line in f:
        row_count += 1
        p = line.rstrip("\n").split("\t")
        if len(p) < 4:
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            continue
        b, m, o = p[1], p[2], p[3]
        addr_set.add(a)
        if b.startswith("e8") and len(b) == 10:
            try:
                rel = int.from_bytes(bytes.fromhex(b[2:]), "little", signed=True)
                target_addrs.add((a + 5 + rel) & 0xFFFFFFFF)
            except ValueError:
                pass
        for va in CALL_VAS:
            if a == va:
                call_rows[va] = (b, m, o)
            elif a < va:
                roll[va].append((a, b, m, o))

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True


def decode(row):
    a, b, m, o = row
    raw = pe_data[a - IB:a - IB + 16]
    if not raw:
        return None
    for insn in md.disasm(raw, a, count=1):
        return (a, b, m, o, insn)
    return None


def asm(d):
    return d[4].mnemonic + " " + d[4].op_str


lines = []


def emit(s=""):
    lines.append(s)


emit("=== R323 CARD B: THIS-CONVENTION AUDIT ===")
emit("static only: no runtime object identity claim")
emit("TSV %s" % TSV)
emit("PE %s image_base 0x%x" % (PE, IB))
emit("TSV sha256 %s expected %s pass %s" % (tsv_sha, EXPECT_TSV, tsv_sha == EXPECT_TSV))
emit("TSV rows %d expected %d pass %s" % (row_count, EXPECT_ROWS, row_count == EXPECT_ROWS))
emit("PE sha256 %s expected %s pass %s" % (pe_sha, EXPECT_PE, pe_sha == EXPECT_PE))
emit("")

verdicts = []
for va in CALL_VAS:
    window = [d for d in (decode(r) for r in roll[va]) if d]
    call_dec = decode((va,) + call_rows[va]) if va in call_rows else None
    exp_load, exp_bytes = LOAD_EXPECT[va]
    visible_loads = [d for d in window if d[0] == exp_load and d[1] == exp_bytes]
    load_addr = exp_load if visible_loads else None
    between = [d for d in window if load_addr is not None and load_addr < d[0] < va]
    emit("=== CALL %s ===" % hx(va))
    if call_dec:
        a, b, m, o, insn = call_dec
        emit("anchor row %s bytes %s mnemonic %s operands %s capstone %s" % (hx(a), b, m, o, asm(call_dec)))
    else:
        emit("anchor row MISSING")
    pe_prefix = pe_data[va - IB:va - IB + len(bytes.fromhex(CALL_BYTES[va]))]
    emit("expected bytes %s PE prefix %s assert %s" % (CALL_BYTES[va], pe_prefix.hex(), pe_prefix.hex() == CALL_BYTES[va]))
    emit("preceding load address %s expected bytes %s visible_in_window %s" % (
        hx(exp_load), exp_bytes, "YES" if visible_loads else "NO"))
    emit("window rows %d (last %d TSV rows before call)" % (len(window), WINDOW))
    emit("--- 20 decoded instructions before call ---")
    for a, b, m, o, insn in window:
        reads = explicit_reads(insn)
        writes = explicit_writes(insn)
        bases = mem_bases(insn)
        push = "PUSH" if insn.mnemonic == "push" else "-"
        ecxw = "ECX_WRITE" if ecx_write_qualified(insn) else "-"
        edxu = "EDX_USE" if "edx" in reads or "edx" in writes else "-"
        dc = direct_call_target(insn)
        dcm = ("DIRECT_CALL_%s" % hx(dc)) if dc is not None else "-"
        emit("%s  %s  %s  R=%s  W=%s  MB=%s  %s  %s  %s  %s" % (
            hx(a), b, asm((a, b, m, o, insn)), ",".join(sorted(set(reads))) or "-",
            ",".join(sorted(set(writes))) or "-", ",".join(bases) or "-", push, ecxw, edxu, dcm))
    prior_ecx = [d for d in window if ecx_write_qualified(d[4])]
    if prior_ecx:
        d = prior_ecx[-1]
        emit("nearest prior ecx write %s %s" % (hx(d[0]), asm(d)))
    else:
        emit("nearest prior ecx write NONE")
    after = [d for d in between if "edx" in explicit_reads(d[4]) or "edx" in explicit_writes(d[4])]
    if after:
        d = after[0]
        emit("nearest edx read or write after load %s %s" % (hx(d[0]), asm(d)))
    else:
        emit("nearest edx read or write after load NONE")
    push_count = sum(1 for d in between if d[4].mnemonic == "push")
    direct_count = sum(1 for d in between if direct_call_target(d[4]) is not None)
    term_count = sum(1 for d in between if d[4].mnemonic == "ret" or (
        d[4].mnemonic == "jmp" and (not d[4].operands or d[4].operands[0].type == X86_OP_IMM)))
    emit("pushes between load and call %d" % push_count)
    emit("direct calls between load and call %d" % direct_count)
    emit("ret or unconditional jmp between load and call %d" % term_count)
    for d in window:
        dc = direct_call_target(d[4])
        if dc is not None:
            emit("direct call %s target %s tsv_row %s tsv_e8_target %s" % (
                hx(d[0]), hx(dc), "YES" if dc in addr_set else "NO", "YES" if dc in target_addrs else "NO"))
    edx_arg = any(uses_edx_as_arg(d[4]) for d in between)
    this_setup = bool(prior_ecx) and not edx_arg
    dispatch = False
    if call_dec and call_dec[4].operands and call_dec[4].operands[0].type == X86_OP_MEM:
        mm = call_dec[4].operands[0].mem
        if mm.base and rn(call_dec[4], mm.base) == "edx" and mm.disp in (8, 0x3C8):
            dispatch = True
    emit("edx pushed or stored as argument %s" % ("YES" if edx_arg else "NO"))
    emit("this_setup %s" % ("YES" if this_setup else "NO"))
    emit("dispatch_target %s" % ("YES" if dispatch else "NO"))
    if this_setup and dispatch:
        verdict = "THIS_DISPATCH"
    elif edx_arg:
        verdict = "ARG_ONLY"
    elif this_setup != dispatch:
        verdict = "MIXED"
    else:
        verdict = "INCONCLUSIVE"
    verdicts.append(verdict)
    emit("verdict %s" % verdict)
    fake_hits = sum(1 for d in window if FAKE in d[1].lower() or FAKE in d[3].lower() or FAKE in d[4].op_str.lower())
    emit("fake vtable 0x%s exact-token hits %d" % (FAKE, fake_hits))
    emit("")

emit("=== CONTROLS ===")
emit("TSV hash pass %s" % (tsv_sha == EXPECT_TSV))
emit("TSV row count pass %s" % (row_count == EXPECT_ROWS))
emit("PE hash pass %s" % (pe_sha == EXPECT_PE))
for va in CALL_VAS:
    pe_prefix = pe_data[va - IB:va - IB + len(bytes.fromhex(CALL_BYTES[va]))]
    emit("call anchor %s bytes %s PE match %s" % (hx(va), pe_prefix.hex(), pe_prefix.hex() == CALL_BYTES[va]))
fake_total = 0
for va in CALL_VAS:
    for d in (decode(r) for r in roll[va]):
        if d and (FAKE in d[1].lower() or FAKE in d[3].lower() or FAKE in d[4].op_str.lower()):
            fake_total += 1
emit("fake vtable 0x%s total exact-token hits %d expected 0 pass %s" % (FAKE, fake_total, fake_total == 0))
this_count = verdicts.count("THIS_DISPATCH")
arg_count = verdicts.count("ARG_ONLY")
mixed_count = verdicts.count("MIXED")
if this_count >= 2:
    final = "H1"
elif this_count == 0 and (arg_count > 0 or mixed_count > 0):
    final = "H2"
else:
    final = "C-ARG"
emit("verdict counts THIS_DISPATCH=%d ARG_ONLY=%d MIXED=%d INCONCLUSIVE=%d" % (
    this_count, arg_count, mixed_count, verdicts.count("INCONCLUSIVE")))
emit("FINAL VERDICT %s" % final)
emit("static evidence only; no runtime object identity claim")
emit("")

text = "\n".join(lines).replace("\r", "").replace(chr(96), "'")
with open(OUT, "w", encoding="utf-8", newline="\n") as f:
    f.write(text)
print("wrote %s bytes=%d CR=%d backticks=%d final=%s" % (OUT, len(text.encode()), text.count("\r"), text.count(chr(96)), final))
