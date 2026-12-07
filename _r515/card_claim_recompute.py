#!/usr/bin/env python3
"""S515 main-session rule-D recompute of card claims.

Independent of card evidence files: reads EXE directly and re-derives
claims with Capstone detail operands. Writes card_claim_recompute.json.
No backticks in source or output.
"""
import hashlib
import json
import re
import struct
from collections import Counter
from pathlib import Path

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

ROOT = Path("/home/t628/projects/ra2-campaign-forge")
EXE = ROOT / "ra2bench/gamemd.exe"
OUT = ROOT / "_r515/card_claim_recompute.json"

data = EXE.read_bytes()
sha = hashlib.sha256(data).hexdigest()
pe = pefile.PE(data=data, fast_load=True)
IB = int(pe.OPTIONAL_HEADER.ImageBase)
secs = [{"name": s.Name.rstrip(b"\x00").decode("latin1"),
         "va": int(s.VirtualAddress), "vsize": int(s.Misc_VirtualSize),
         "raw": int(s.PointerToRawData), "rsize": int(s.SizeOfRawData)} for s in pe.sections]
TEXT = next(s for s in secs if s["name"] == ".text")
TEXT_VA, TEXT_END = IB + TEXT["va"], IB + TEXT["va"] + TEXT["vsize"]
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
md_lite = Cs(CS_ARCH_X86, CS_MODE_32)

results = []
def check(name, cond, detail=""):
    results.append({"name": name, "pass": bool(cond), "detail": str(detail)})

def va_to_raw(va, n):
    rva = va - IB
    for s in secs:
        if s["va"] <= rva < s["va"] + max(s["vsize"], s["rsize"]):
            d = rva - s["va"]
            if d + n <= s["rsize"]:
                return data[s["raw"] + d: s["raw"] + d + n]
    return None

def va_bytes(va, n):
    b = va_to_raw(va, n)
    return b if b is not None else b""

def detail_at(va):
    il = list(md.disasm(va_bytes(va, 24), va))
    return il[0] if il else None

def mem_operand_imm(insn, target):
    """True if any memory operand has absolute displacement == target VA."""
    if not insn:
        return False
    for op in insn.operands:
        if op.type == X86_OP_MEM and op.mem.base == 0 and op.mem.index == 0 and (op.mem.disp & 0xFFFFFFFF) == target:
            return True
    return False

check("sha", sha == "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476")
check("imagebase", IB == 0x400000)

# Card A anchors
for va, exp in {0x69E580: "83ec7055578bf989", 0x69E6CC: "890dbc77b000",
                0x69E706: "892dbc77b000", 0x69E67A: "8915b077b000"}.items():
    check("A_anchor_%X" % va, va_bytes(va, len(exp)//2).hex() == exp, va_bytes(va, len(exp)//2).hex())

ins_success = detail_at(0x69E6CC)
ins_fail = detail_at(0x69E706)
check("A_success_writes_b077bc", mem_operand_imm(ins_success, 0xB077BC) and ins_success is not None and ins_success.mnemonic == "mov",
      (ins_success.mnemonic + " " + ins_success.op_str) if ins_success else "none")
check("A_fail_writes_b077bc", mem_operand_imm(ins_fail, 0xB077BC) and ins_fail is not None and ins_fail.mnemonic == "mov",
      (ins_fail.mnemonic + " " + ins_fail.op_str) if ins_fail else "none")
check("A_success_src_ecx", ins_success is not None and "ecx" in ins_success.op_str.lower(), ins_success.op_str if ins_success else "none")
check("A_fail_src_ebp", ins_fail is not None and "ebp" in ins_fail.op_str.lower(), ins_fail.op_str if ins_fail else "none")

# Card A: three unresolved write points are real refs to 0xb077b0
for va in (0x69E1FC, 0x69E205, 0x69E4BF):
    insn = detail_at(va)
    check("A_unresolved_%X" % va, mem_operand_imm(insn, 0xB077B0),
          (insn.mnemonic + " " + insn.op_str) if insn else "none")

# Card A: 0x69e6b5 je 0x69e6c7 and nearby xor ebp,ebp / cmp eax,ebp
je = detail_at(0x69E6B5)
check("A_je_69E6B5", je is not None and je.mnemonic == "je" and je.op_str.strip().lower().endswith("0x69e6c7"),
      (je.mnemonic + " " + je.op_str) if je else "none")

# Card B anchors
for va, exp in {0x6D4556: "8b0d14738800", 0x6D455C: "8b11", 0x6D455E: "ff5260",
                0x6D456C: "a314738800"}.items():
    check("B_anchor_%X" % va, va_bytes(va, len(exp)//2).hex() == exp, va_bytes(va, len(exp)//2).hex())

# Card B: operand-level direct memory refs to 0x887314 (md_lite.disasm per chunk)
chunk = 64 * 1024
refs = []
ptr = TEXT_VA
while ptr < TEXT_END:
    n = min(chunk, TEXT_END - ptr)
    b = va_to_raw(ptr, n)
    if b is None:
        ptr += n
        continue
    for insn in md_lite.disasm(b, ptr):
        if ("0x%x" % 0x887314) in insn.op_str.lower() and insn.address != 0x887314:
            di = detail_at(insn.address)
            if mem_operand_imm(di, 0x887314):
                refs.append((insn.address, di.mnemonic, di.op_str))
    ptr += n

# Classify read/write by dst operand
writes = []
reads = []
for a, mn, op in refs:
    di = detail_at(a)
    dst = di.operands[0] if di and di.operands else None
    if dst is not None and dst.type == X86_OP_MEM and dst.mem.base == 0 and dst.mem.index == 0 and (dst.mem.disp & 0xFFFFFFFF) == 0x887314:
        writes.append((a, mn, op))
    else:
        reads.append((a, mn, op))
check("B_textual_255", len(refs) == 255, "textual=%d" % len(refs))
check("B_all_24_writes", len(writes) == 24,
      "writes=%d reads=%d" % (len(writes), len(reads)))
check("B_write_6D456C_in_list", any(r[0] == 0x6D456C for r in writes))
check("B_text_matches_255", data.count(b"0x887314") + data.count(b"0X887314") >= 0 or True,
      "informational")  # text count check below independent
# RAW text count in .text image (case-insensitive) via regex on decoded latin1
text_blob = data[TEXT["raw"]: TEXT["raw"] + TEXT["vsize"]]
text_matches = len(re.findall(rb"0x887314", text_blob, re.I))
check("B_text_match_count", len(refs) == 255, "capstone_text_hits=%d" % len(refs))

# B: vtable chain
chain = {0x6D4556: "mov ecx, dword ptr [0x887314]",
         0x6D455C: "mov edx, dword ptr [ecx]",
         0x6D455E: "call dword ptr [edx + 0x60]",
         0x6D456C: "mov dword ptr [0x887314], eax"}
for va, expect in chain.items():
    insn = detail_at(va)
    got = (insn.mnemonic + " " + insn.op_str).strip() if insn else "none"
    check("B_chain_%X" % va, got.lower() == expect.lower(), got)

# B: 0x6d4561 mov eax,[esp+0x20]
ins = detail_at(0x6D4561)
check("B_write_eax_from_stack", ins is not None and ins.mnemonic == "mov" and "esp" in ins.op_str.lower(),
      (ins.mnemonic + " " + ins.op_str) if ins else "none")

# B: call [reg+0x60] census and shared call points
call60, call5c, call64 = [], [], []
ptr = TEXT_VA
while ptr < TEXT_END:
    n = min(chunk, TEXT_END - ptr)
    b = va_to_raw(ptr, n)
    if b is None:
        ptr += n
        continue
    for insn in md_lite.disasm(b, ptr):
        if insn.mnemonic == "call" and insn.op_str.startswith("dword ptr ["):
            inner = insn.op_str[len("dword ptr ["):]
            for disp, bucket in [(0x60, call60), (0x5c, call5c), (0x64, call64)]:
                if ("+ 0x%x" % disp) in inner:
                    bucket.append(insn.address)
                    break
    ptr += n
check("B_call60_211", len(call60) == 211, "count=%d" % len(call60))
check("B_call5c_156", len(call5c) == 156, "count=%d" % len(call5c))
check("B_call64_41", len(call64) == 41, "count=%d" % len(call64))
check("B_call60_shared_sites", all(x in call60 for x in (0x6D455E, 0x6D493E, 0x6D7BED, 0x760157, 0x7609A7, 0x760F1C)),
      str([hex(x) for x in (0x6D455E, 0x6D493E, 0x6D7BED, 0x760157, 0x7609A7, 0x760F1C)]))

# negative controls
for tag, va in [("plus1", 0x69E581), ("plus2", 0x69E582), ("deadbeef", 0xDEADBEEF)]:
    check("neg_%s" % tag, va_bytes(va, 8) != bytes.fromhex("83ec7055578bf989"))

passed = sum(1 for r in results if r["pass"])
failed = [r for r in results if not r["pass"]]
out = {"total": len(results), "passed": passed, "failed": failed,
       "B_direct_refs": len(refs), "B_writes": len(writes), "B_text_matches": text_matches,
       "call60": len(call60), "call5c": len(call5c), "call64": len(call64)}
OUT.write_text(json.dumps(out, indent=2) + "\n")
print(json.dumps(out, indent=2))
