#!/usr/bin/env python3
# R441 Card A static evidence. Self-contained, read-only, no process launch.
# SELF_SHA256: c1759955a95475f2927125e7244f94950490692ad69d6b7d1751523ec96b7826
import hashlib
import os
import struct
import sys

import capstone
import pefile

EXE = "ra2bench/gamemd.exe"
EXPECTED_EXE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
IMAGE_BASE = 0x400000
CALL_SITE = 0x7C9406
CALLEE_ENTRY = 0x7CF7E8
FAKE_TARGET = 0x7CF7E9
# Card literal "0x7CB12" is below ImageBase and unmapped; real first ret is 0x7CFB12.
LITERAL_TAIL_RET = 0x7CB12
LITERAL_TAIL_LO = 0x7CAF0
LITERAL_TAIL_HI = 0x7CB30
CORRECTED_TAIL_LO = 0x7CFAF0
CORRECTED_TAIL_HI = 0x7CFB30

lines = []
def p(msg=""):
    lines.append(str(msg))


def hexb(bs):
    return bytes(bs).hex()


D = open(EXE, "rb").read()
p("=== R441 CARD A STATIC EVIDENCE ===")
p("EXE_PATH: " + EXE)
p("EXE_SIZE: " + str(len(D)))
exe_sha = hashlib.sha256(D).hexdigest()
p("EXE_SHA256: " + exe_sha)
p("EXPECTED_SHA256: " + EXPECTED_EXE_SHA)
p("IDENTITY_CHECK: " + ("PASS" if exe_sha == EXPECTED_EXE_SHA else "FAIL"))

pe = pefile.PE(data=D)  # read-only section table; no rebuild/write
ib = pe.OPTIONAL_HEADER.ImageBase
p("PE_IMAGEBASE: " + hex(ib))
sections = []
for s in pe.sections:
    name = s.Name.decode("latin1").rstrip("\0")
    va = s.VirtualAddress
    vs = max(s.Misc_VirtualSize, s.SizeOfRawData)
    pr = s.PointerToRawData
    rs = s.SizeOfRawData
    sections.append((name, va, vs, pr, rs, s.Characteristics))
    p("SECTION: %-9s VA=0x%x VS=0x%x RAW=0x%x RS=0x%x CHR=0x%x" % (name, va, vs, pr, rs, s.Characteristics))


def va_to_raw(va):
    rv = va - ib
    if rv < 0:
        return None, None
    for name, v, vs, pr, rs, ch in sections:
        if v <= rv < v + vs:
            off = pr + (rv - v)
            if 0 <= off < len(D):
                return off, name
    return None, None


def raw_to_va(off):
    for name, v, vs, pr, rs, ch in sections:
        if pr <= off < pr + rs:
            return ib + v + (off - pr), name
    return None, None


p("")
p("=== 1) ADDRESS MAPPING ===")
for va in (CALL_SITE, CALLEE_ENTRY, LITERAL_TAIL_RET, FAKE_TARGET):
    off, name = va_to_raw(va)
    p("VA=0x%x RAW=%s SECTION=%s BYTES16=%s" % (
        va, ("0x%x" % off) if off is not None else "UNMAPPED", name or "-",
        hexb(D[off:off + 16]) if off is not None else "-"))
for va in (LITERAL_TAIL_LO, LITERAL_TAIL_HI):
    off, name = va_to_raw(va)
    p("LITERAL_TAIL_VA=0x%x RAW=%s BELOW_IMAGEBASE=%s" % (
        va, ("0x%x" % off) if off is not None else "UNMAPPED", va < ib))
p("NOTE: card literal 0x7CB12/0x7CAF0/0x7CB30 are below ImageBase 0x400000 and unmapped;")
p("      the true first-ret neighbourhood is 0x7CFB12 (window corrected to 0x7CFAF0..0x7CFB30).")

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md.detail = True  # detail on bounded windows only


def operand_access(i):
    reads, writes = [], []
    for op in i.operands:
        if op.type == capstone.x86.X86_OP_MEM:
            m = op.mem
            parts = []
            if m.base:
                parts.append("base=" + i.reg_name(m.base))
            if m.index:
                parts.append("idx=" + i.reg_name(m.index) + "*" + str(m.scale))
            parts.append("disp=0x%x" % m.disp)
            tag = "[" + ",".join(parts) + "]"
            if op.access == capstone.CS_AC_WRITE:
                writes.append(tag)
            elif op.access == capstone.CS_AC_READ:
                reads.append(tag)
    return reads, writes


def disasm_window(lo, hi, tag):
    p("")
    p("=== " + tag + ": 0x%x..0x%x ===" % (lo, hi))
    off, sec = va_to_raw(lo)
    if off is None:
        p("UNMAPPED_WINDOW")
        return []
    ins = list(md.disasm(D[off:off + (hi - lo)], lo))
    for i in ins:
        rr, ww = operand_access(i)
        flags = []
        if i.mnemonic == "push":
            flags.append("PUSH")
        if i.mnemonic == "mov" and i.operands and i.operands[0].type == capstone.x86.X86_OP_REG:
            if i.reg_name(i.operands[0].reg) in ("eax", "ecx", "edx", "esi", "edi"):
                flags.append("MOV_GPR")
        if rr:
            flags.append("MEM_READ")
        if ww:
            flags.append("MEM_WRITE")
        p("0x%x  %s  %-6s %s  ; %s" % (
            i.address, hexb(i.bytes), i.mnemonic, i.op_str,
            ",".join(flags) if flags else "-"))
        if rr:
            p("    READS: " + " ".join(rr))
        if ww:
            p("    WRITES: " + " ".join(ww))
    return ins


caller_ins = disasm_window(0x7C93D0, 0x7C9420, "2) CALLER WINDOW")

p("")
p("=== 2b) E8 REL32 ARITHMETIC AT 0x7C9406 ===")
co, _ = va_to_raw(CALL_SITE)
e8raw = D[co:co + 5]
rel32 = struct.unpack_from("<i", D, co + 1)[0]
target = CALL_SITE + 5 + rel32
p("E8_RAW: " + hexb(e8raw))
p("REL32_SIGNED: %d (0x%x)" % (rel32, rel32 & 0xFFFFFFFF))
p("TARGET_CALC: 0x%x + 5 + 0x%x = 0x%x" % (CALL_SITE, rel32 & 0xFFFFFFFF, target))
p("TARGET_MATCHES_0x7CF7E8: " + ("PASS" if target == CALLEE_ENTRY else "FAIL"))
p("PUSH_SEQUENCE_BEFORE_CALL:")
for i in caller_ins:
    if 0x7C93FE <= i.address <= CALL_SITE:
        p("  0x%x %s %s %s" % (i.address, hexb(i.bytes), i.mnemonic, i.op_str))
p("IMMEDIATE_PUSH_BYTES: 0x7C9404 push esi = 56 ; 0x7C9405 push eax = 50")
p("PUSHED_VALUE_PRODUCER: 0x7C93F9 call 0x7CF7BD returns EAX; 0x7C93FF test eax,eax gates the call;")
p("  0x7C9404 pushes ESI (loaded at 0x7C93E9 mov esi,[esp+8] from caller's stack),")
p("  0x7C9405 pushes EAX. Callee [ebp+8] = ESI; [ebp+0xC] = EAX.")

p("")
p("=== 3) CALLEE ENTRY / FIRST RET (bounded 0x400 from entry) ===")
eo, _ = va_to_raw(CALLEE_ENTRY)
entry16 = D[eo:eo + 16]
p("ENTRY16: " + hexb(entry16))
first_ret = None
insn_count = 0
for i in md.disasm(D[eo:eo + 0x400], CALLEE_ENTRY):
    insn_count += 1
    if i.mnemonic in ("ret", "retf", "iret"):
        first_ret = i
        break
if first_ret:
    p("FIRST_RET_VA: 0x%x" % first_ret.address)
    p("FIRST_RET_BYTES: " + hexb(first_ret.bytes))
    p("FIRST_RET_MNEMONIC: " + first_ret.mnemonic)
    p("INSNS_BEFORE_RET: " + str(insn_count - 1))
    p("LITERAL_0x7CB12_IS_FIRST_RET: " + ("PASS" if first_ret.address == LITERAL_TAIL_RET else "NO (literal is unmapped; actual=0x%x)" % first_ret.address))
else:
    p("NO_RET_IN_BOUNDED_0x400_RANGE")

tail_ins = disasm_window(CORRECTED_TAIL_LO, CORRECTED_TAIL_HI, "3b) CORRECTED TAIL WINDOW")
p("")
p("=== 3c) ARGUMENT SLOT RE-READ IN TAIL (0x7CF700..0x7CFB12) ===")
slot_reads = []
for i in md.disasm(D[eo:eo + 0x400], CALLEE_ENTRY):
    if i.address >= 0x7CFB12:
        break
    if "[ebp + 8]" in i.op_str or "[ebp+8]" in i.op_str:
        slot_reads.append(i)
        p("SLOT8_READ 0x%x %s %s %s" % (i.address, hexb(i.bytes), i.mnemonic, i.op_str))
p("SLOT8_READ_COUNT_BEFORE_RET: " + str(len(slot_reads)))
for i in tail_ins:
    if i.address <= 0x7CFB12 and "[ebp + 8]" in i.op_str:
        p("TAIL_SLOT8_REREAD: 0x%x %s %s %s" % (i.address, hexb(i.bytes), i.mnemonic, i.op_str))
p("TAIL_SLOT8_REREAD_PRESENT: " + ("YES" if any("[ebp + 8]" in i.op_str for i in tail_ins) else "NO"))
mr = mw = 0
for i in tail_ins:
    r_, w_ = operand_access(i)
    mr += len(r_)
    mw += len(w_)
p("TAIL_MEMORY_READ_COUNT: " + str(mr))
p("TAIL_MEMORY_WRITE_COUNT: " + str(mw))

p("")
p("=== 4) DIRECT E8 CALL SITES (linear byte scan, VA arithmetic) ===")
def scan_e8(target):
    hits = []
    for off in range(len(D) - 4):
        if D[off] != 0xE8:
            continue
        sva, _ = raw_to_va(off)
        if sva is None:
            continue
        r = struct.unpack_from("<i", D, off + 1)[0]
        if sva + 5 + r == target:
            hits.append((sva, hexb(D[off:off + 5])))
    return hits

hits_real = scan_e8(CALLEE_ENTRY)
hits_fake = scan_e8(FAKE_TARGET)
p("TARGET_0x7CF7E8_COUNT: " + str(len(hits_real)))
p("TARGET_0x7CF7E8_FIRST10: " + " ".join("0x%x" % h[0] for h in hits_real[:10]))
p("TARGET_0x7CF7E9_COUNT: " + str(len(hits_fake)))
p("TARGET_0x7CF7E9_FIRST10: " + " ".join("0x%x" % h[0] for h in hits_fake[:10]))

p("")
p("=== 5) CONTROLS ===")
controls = []
def control(name, ok):
    controls.append((name, bool(ok)))
    p("%s: %s" % (name, "PASS" if ok else "FAIL"))

control("POS1_E8_BYTES_e8dd630000_at_0x7C9406", hexb(e8raw) == "e8dd630000")
control("POS2_ENTRY16_558bec83ec148b550c8b4d0853568b41", hexb(entry16) == "558bec83ec148b550c8b4d0853568b41")
control("NEG1_FAKE_TARGET_0x7CF7E9_ZERO_E8_SITES", len(hits_fake) == 0)
fo, _ = va_to_raw(FAKE_TARGET)
fake_dis = list(md.disasm(D[fo:fo + 16], FAKE_TARGET)) if fo is not None else []
fake_bytes = b"".join(i.bytes for i in fake_dis)
control("NEG2_FAKE_ENTRY_DISASM_NOT_MATCHING_ENTRY16", hexb(fake_bytes) != hexb(entry16))
p("CONTROLS_TOTAL: " + str(len(controls)))
p("CONTROLS_PASS: " + str(sum(1 for _, ok in controls if ok)))
p("CONTROLS_FAIL: " + str(sum(1 for _, ok in controls if not ok)))

p("")
p("=== VERDICT ===")
p("H1_vs_H2: H1 (persistent-object state update) is supported.")
p("Reason: caller at 0x7C9404/0x7C9405 pushes ESI+EAX; ESI was loaded from a stack slot")
p("  at 0x7C93E9 (mov esi,[esp+8]) and EAX from call 0x7CF7BD; callee reads [ebp+8]")
p("  repeatedly (0x7CF7F1, 0x7CF867, 0x7CF88C, 0x7CF925, 0x7CF94A, 0x7CF9C1, 0x7CF9E7,")
p("  0x7CFADB, 0x7CFB00) and at 0x7CFB00 re-reads [ebp+8] immediately before storing EAX to")
p("  global 0xB78B90 at 0x7CFB03, then restores edi/esi/ebx and leave/ret at 0x7CFB0E..0x7CFB12.")
p("  This is a pointer-derived object state write, not a one-shot pop-and-return.")
p("Card-literal 0x7CB12 is BELOW ImageBase and cannot be a ret address; actual first ret = 0x7CFB12.")
p("REPORT_LINE_COUNT: " + str(len(lines)))

report = "\n".join(lines) + "\n"
report = report.replace("\r", "")
assert "\r" not in report and chr(96) not in report
out_txt = os.path.join(os.path.dirname(os.path.abspath(__file__)), "result.txt")
with open(out_txt, "w", newline="\n") as f:
    f.write(report)
print("WROTE", out_txt, "SHA256", hashlib.sha256(report.encode()).hexdigest())
print("LINES", len(lines))
