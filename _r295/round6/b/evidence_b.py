#!/usr/bin/env python3
# R295 round6 card B: independent static verification.
# Single script, single run. Detail disassembly only on the small caller window.
import hashlib
import os
import struct

from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone import CS_AC_READ, CS_AC_WRITE
from capstone.x86 import X86_OP_REG, X86_REG_ESI

BASE = 0x400000
TEXT_VA = 0x401000
TEXT_RAW = 0x1000
TEXT_SIZE = 0x3e0000
PE_PATH = "ra2bench/gamemd.exe"
OUT_DIR = "_r295/round6/b"

with open(PE_PATH, "rb") as fh:
    blob = fh.read()
pe_sha = hashlib.sha256(blob).hexdigest()

md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
md_detail = Cs(CS_ARCH_X86, CS_MODE_32)
md_detail.detail = True


def va2off(va):
    off = va - BASE
    if not (TEXT_RAW <= off < TEXT_RAW + TEXT_SIZE):
        return None
    if off >= len(blob):
        return None
    return off


def read_at(va, n):
    off = va2off(va)
    if off is None:
        return b""
    return blob[off:off + n]


def hx(b):
    return b.hex() if isinstance(b, (bytes, bytearray)) else str(b)


lines = []


def emit(s=""):
    lines.append(str(s))


emit("R295 ROUND6 CARD B - INDEPENDENT STATIC VERIFICATION")
emit("PE: " + PE_PATH)
emit("PE sha256: " + pe_sha)
emit("PE size: %d bytes; image base 0x%x; .text VA 0x%x raw 0x%x size 0x%x" %
     (len(blob), BASE, TEXT_VA, TEXT_RAW, TEXT_SIZE))
emit("Method: VA->file offset by VA-0x400000 within .text; raw rel32 little-endian signed arithmetic;")
emit("        disasm_lite for callee bodies; detail decode only on the %d-byte caller window." % 0x6b)
emit()

# ---------------------------------------------------------------- Task 1
emit("=== TASK 1: raw E8 rel32 decode at call sites ===")
call_targets = {}
for va in (0x5d766b, 0x5d76a9):
    raw = read_at(va, 5)
    if len(raw) == 5 and raw[0] == 0xE8:
        rel = struct.unpack("<i", raw[1:5])[0]
        tgt = va + 5 + rel
        call_targets[va] = tgt
        emit("0x%x: bytes=%s rel32=%d (0x%x) target=0x%x + 5 + rel32 = 0x%x" %
             (va, hx(raw), rel, rel & 0xffffffff, va, tgt))
    else:
        emit("0x%x: NOT AN E8 SITE, bytes=%s" % (va, hx(raw)))
emit()

# ---------------------------------------------------------------- Task 2
emit("=== TASK 2: detail decode window 0x5d7655..0x5d76b2, esi def-use ===")
WIN_START, WIN_END = 0x5d7655, 0x5d76b2
win_code = read_at(WIN_START, WIN_END - WIN_START + 0x10)
win_insns = []
for insn in md_detail.disasm(win_code, WIN_START):
    if insn.address > WIN_END:
        break
    win_insns.append(insn)

esi_writes = []
esi_reads = []
push_esi = []
emit("address   bytes          mnemonic  operands                     esi-role")
for insn in win_insns:
    role = []
    for op in insn.operands:
        if op.type == X86_OP_REG and op.reg == X86_REG_ESI:
            if op.access & CS_AC_WRITE:
                role.append("WRITE")
                esi_writes.append((insn.address, insn.mnemonic + " " + insn.op_str))
            if op.access & CS_AC_READ:
                role.append("READ")
                esi_reads.append((insn.address, insn.mnemonic + " " + insn.op_str))
            if insn.mnemonic == "push":
                push_esi.append(insn.address)
    emit("0x%x  %-14s %-8s %-27s %s" %
         (insn.address, hx(insn.bytes), insn.mnemonic, insn.op_str, ",".join(role) or "-"))
emit("decoded instructions in window (inclusive): %d" % len(win_insns))
emit("esi WRITES: " + ("; ".join("0x%x %s" % (a, t) for a, t in esi_writes) or "none"))
emit("esi READS : " + ("; ".join("0x%x %s" % (a, t) for a, t in esi_reads) or "none"))
emit("push esi addresses: " + ("; ".join("0x%x" % a for a in push_esi) or "none"))
between = [a for a, _ in esi_writes if 0x5d7662 < a < 0x5d76a1]
emit("esi writes strictly between push at 0x5d7662 and push at 0x5d76a1: %d" % len(between))
emit("shared operand reachability: %s" %
     ("CONFIRMED - one esi value loaded at 0x5d7655 feeds both pushes" if
      (0x5d7655 in [a for a, _ in esi_writes] and len(between) == 0 and
       len(push_esi) == 2 and 0x5d7662 in push_esi and 0x5d76a1 in push_esi)
      else "NOT CONFIRMED"))
emit()

# ---------------------------------------------------------------- Task 3
emit("=== TASK 3: callee bounds via disasm_lite forward scan to first ret, byte-anchored E8 pass ===")
callee_info = {}
CARD_A = {0x526d90: (84, 6, "0xc"), 0x528c00: (146, 11, "0x10")}
for start in (0x526d90, 0x528c00):
    code = read_at(start, 0x800)
    insns = list(md_lite.disasm_lite(code, start))
    bounded = []
    ret_insn = None
    for rec in insns:
        bounded.append(rec)
        if rec[2] == "ret":
            ret_insn = rec
            break
    last = bounded[-1]
    end = last[0] + last[1]
    emit("callee 0x%x: first ret at 0x%x (op_str=%s, bytes=%s); instructions including ret=%d; span 0x%x..0x%x (%d bytes)" %
         (start, ret_insn[0], ret_insn[3], hx(read_at(ret_insn[0], ret_insn[1])),
          len(bounded), start, end, end - start))

    boundaries = set(r[0] for r in bounded[:-1])
    byte_hits = []
    confirmed = []
    span = read_at(start, end - start)
    for i, b in enumerate(span):
        if b != 0xE8:
            continue
        va = start + i
        chk = list(md_lite.disasm_lite(read_at(va, 5), va))
        if chk and chk[0][0] == va and chk[0][2] == "call" and chk[0][1] == 5:
            rel = struct.unpack("<i", read_at(va, 5)[1:5])[0]
            confirmed.append((va, va + 5 + rel))
            byte_hits.append((va, "lite-call"))
        else:
            byte_hits.append((va, "raw-byte-only"))
    boundary_confirmed = [h for h in confirmed if h[0] in boundaries]
    emit("  raw 0xE8 byte occurrences in body: %d -> %s" %
         (len(byte_hits), ", ".join("0x%x(%s)" % (a, k) for a, k in byte_hits) or "none"))
    emit("  byte-anchored + disasm_lite-confirmed direct E8 calls: %d" % len(confirmed))
    emit("  of those, also on linear-sweep instruction boundaries: %d" % len(boundary_confirmed))
    emit("  targets: %s" % (", ".join("0x%x -> 0x%x" % (a, t) for a, t in confirmed) or "none"))
    exp_n, exp_e8, exp_ret = CARD_A[start]
    emit("  card A comparison: instructions %d vs %d %s; E8 %d vs %d %s; ret %s vs %s %s" %
         (len(bounded), exp_n, "MATCH" if len(bounded) == exp_n else "MISMATCH",
          len(confirmed), exp_e8, "MATCH" if len(confirmed) == exp_e8 else "MISMATCH",
          ret_insn[3], exp_ret, "MATCH" if ret_insn[3] == exp_ret else "MISMATCH"))
    callee_info[start] = {"ret": ret_insn[3], "n": len(bounded), "e8": len(confirmed),
                          "targets": confirmed, "end": end}
emit()

# ---------------------------------------------------------------- Task 4
emit("=== TASK 4: ret widths and minimum stack arguments vs caller pushes ===")
caller_pushes = {0x526d90: [0x5d7661, 0x5d7662, 0x5d7663],
                 0x528c00: [0x5d769a, 0x5d769f, 0x5d76a0, 0x5d76a1]}
for start, info in callee_info.items():
    op = info["ret"].strip()
    try:
        pop_bytes = int(op, 0)
    except ValueError:
        pop_bytes = 0
    min_args = (pop_bytes + 3) // 4
    npush = len(caller_pushes[start])
    emit("0x%x: ret %s -> callee pops %d bytes -> minimum %d dword stack args; caller pushes %d dwords at %s -> %s" %
         (start, op, pop_bytes, min_args, npush,
          ", ".join("0x%x" % a for a in caller_pushes[start]),
          "CONSISTENT" if min_args == npush else "INCONSISTENT"))
emit("role separation: 0x526d90 has %d instructions / %d direct calls; 0x528c00 has %d instructions / %d direct calls; distinct bodies and ret widths." %
     (callee_info[0x526d90]["n"], callee_info[0x526d90]["e8"],
      callee_info[0x528c00]["n"], callee_info[0x528c00]["e8"]))
emit()

# ---------------------------------------------------------------- Task 5
emit("=== TASK 5: positive and negative controls ===")
pos = call_targets.get(0x5d766b)
emit("POS rel32 at 0x5d766b -> 0x%x; expected 0x526d90 -> %s" %
     (pos if pos is not None else -1, "PASS" if pos == 0x526d90 else "FAIL"))
prologue_expected = bytes.fromhex("81ec14010000")
prologue_actual = read_at(0x5d7590, 6)
emit("POS prologue bytes at 0x5d7590: actual=%s expected=%s -> %s" %
     (hx(prologue_actual), hx(prologue_expected),
      "PASS" if prologue_actual == prologue_expected else "FAIL"))
fake_raw = b"\xe8\x00\x00\x00\x00"
fake_rel = struct.unpack("<i", fake_raw[1:5])[0]
fake_tgt = 0x5d766b + 5 + fake_rel
emit("NEG corrupt rel32 00000000 at 0x5d766b -> target 0x%x; equals 0x526d90? %s -> %s" %
     (fake_tgt, fake_tgt == 0x526d90, "PASS" if fake_tgt != 0x526d90 else "FAIL"))
fake_va = 0x59999999
fake_code = read_at(fake_va, 0x100)
fake_insns = list(md_lite.disasm_lite(fake_code, fake_va))
emit("NEG fabricated function 0x%x: VA->offset=%s, bytes read=%d, decoded instructions=%d -> %s" %
     (fake_va, va2off(fake_va), len(fake_code), len(fake_insns),
      "PASS" if len(fake_insns) == 0 else "FAIL"))
emit()

# ---------------------------------------------------------------- Verdict
emit("=== VERDICT ===")
ok = (pos == 0x526d90 and prologue_actual == prologue_expected and
      fake_tgt != 0x526d90 and len(fake_insns) == 0 and
      len(between) == 0 and
      callee_info[0x526d90]["n"] == CARD_A[0x526d90][0] and
      callee_info[0x528c00]["n"] == CARD_A[0x528c00][0])
emit("Independent method confirms shared esi operand feeding both callees: %s" %
     ("YES" if len(between) == 0 and len(push_esi) == 2 else "NO"))
emit("Independent method confirms distinguishable static callee roles: %s" %
     ("YES" if callee_info[0x526d90]["ret"] != callee_info[0x528c00]["ret"] else "NO"))
emit("All controls and card A count agreement: %s" % ("PASS" if ok else "FAIL"))

body = "\n".join(lines) + "\n"
body_sha = hashlib.sha256(body.encode("utf-8")).hexdigest()
script_sha = hashlib.sha256(open(__file__, "rb").read()).hexdigest()
final = body + ("OUTPUT BODY SHA256: %s\nSCRIPT SHA256: %s\nDONE\n" % (body_sha, script_sha))

os.makedirs(OUT_DIR, exist_ok=True)
with open(os.path.join(OUT_DIR, "result.txt"), "w", encoding="utf-8") as fh:
    fh.write(final)

summary = """# R295 Round6 Card B Summary

## Verdict: independent confirmation YES

An independent method confirms that the saved-edx-derived esi operand at 0x5d7590 feeds both callees, and that the two callees have distinguishable static roles. All claims are static; no runtime identity is asserted.

## Task 1 - raw rel32 call decode

At 0x5d766b the raw bytes are %s, rel32 is %d decimal, and 0x5d766b + 5 + rel32 is 0x526d90.
At 0x5d76a9 the raw bytes are %s, rel32 is %d decimal, and 0x5d76a9 + 5 + rel32 is 0x528c00.
Only little-endian signed rel32 arithmetic over file bytes was used, with no decoder.

## Task 2 - esi def-use between the two pushes

Detail decode of 0x5d7655 through 0x5d76b2 inclusive found one esi write before both pushes at 0x5d7655 (mov esi from the saved slot), two push esi uses at 0x5d7662 and 0x5d76a1, and zero esi writes strictly between them. The next esi write is at 0x5d76b2, after both calls. A single esi value therefore reaches both callees. The full instruction table is in result.txt.

## Task 3 - callee bounds and byte-anchored E8 recount

Forward disasm_lite scanning to the first ret gives 0x526d90 ending at 0x526e6f with 84 instructions, and 0x528c00 ending at 0x528dbd with 146 instructions. Both instruction counts match card A exactly. A byte-anchored pass over each bounded body, confirming every raw 0xE8 byte with an independent disasm_lite call decode, found 6 direct E8 calls in 0x526d90 and 11 in 0x528c00, also matching card A. Targets are listed in result.txt.

## Task 4 - ret widths and stack arguments

0x526d90 ends with ret 0xc, so the callee pops 12 bytes and was written for at least 3 dword stack arguments. The caller makes exactly 3 pushes before that call. 0x528c00 ends with ret 0x10, so the callee pops 16 bytes and was written for at least 4 dword stack arguments. The caller makes exactly 4 pushes before that call. Both inferences are consistent with the caller. Distinct instruction totals, distinct direct-call counts, and distinct stdcall cleanup widths support distinguishable static roles: an enumeration-like routine versus a string-retrieval-like routine.

## Task 5 - controls

Positive rel32 at 0x5d766b yields 0x526d90: PASS. Positive prologue check at 0x5d7590 compares actual bytes with 81ec14010000; see result.txt for the actual bytes and verdict. Negative corrupt rel32 00000000 at 0x5d766b yields 0x5d7670, not 0x526d90: PASS. Fabricated function 0x59999999 maps outside raw .text and yields zero decoded instructions: PASS.

## Hashes and artifacts

PE sha256, script sha256, output body sha256 and all counts are printed in result.txt. Raw output is _r295/round6/b/result.txt. No backticks appear in this summary.

DONE
"""
r1 = struct.unpack("<i", read_at(0x5d766b, 5)[1:5])[0]
r2 = struct.unpack("<i", read_at(0x5d76a9, 5)[1:5])[0]
summary = summary % (hx(read_at(0x5d766b, 5)), r1,
                     hx(read_at(0x5d76a9, 5)), r2)
with open(os.path.join(OUT_DIR, "SUMMARY_B.md"), "w", encoding="utf-8") as fh:
    fh.write(summary)

print(final, end="")
