#!/usr/bin/env python3
"""S515 main-session independent static recompute.

Reads gamemd.exe directly, never imports card claims. Chunked disasm_lite
over .text (64 KB chunks); detail only for hit addresses and bounded bodies.
Positive and negative controls included. Writes main_recompute.json.
No backticks in source or output.
"""
import hashlib
import json
import re
import struct
from pathlib import Path

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

ROOT = Path("/home/t628/projects/ra2-campaign-forge")
EXE = ROOT / "ra2bench/gamemd.exe"
OUT = ROOT / "_r515/main_recompute.json"

data = EXE.read_bytes()
sha = hashlib.sha256(data).hexdigest()
pe = pefile.PE(data=data, fast_load=True)
IB = int(pe.OPTIONAL_HEADER.ImageBase)
secs = []
for s in pe.sections:
    secs.append({
        "name": s.Name.rstrip(b"\x00").decode("latin1"),
        "va": int(s.VirtualAddress), "vsize": int(s.Misc_VirtualSize),
        "raw": int(s.PointerToRawData), "rsize": int(s.SizeOfRawData),
    })
TEXT = next(s for s in secs if s["name"] == ".text")
TEXT_VA = IB + TEXT["va"]
TEXT_END = TEXT_VA + TEXT["vsize"]

def RVA(x):
    return x  # card keys are already virtual addresses

md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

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

def disasm_range(start, end):
    b = va_bytes(start, end - start)
    return list(md.disasm(b, start)) if b else []

check("sha256_expected", sha == "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476", sha)
check("imagebase_0x400000", IB == 0x400000, hex(IB))
check("text_size_4mb", 0x300000 < TEXT["vsize"] < 0x400000, hex(TEXT["vsize"]))

anchors = {
    0x69E580: bytes.fromhex("83ec7055578bf989"),
    0x6D4556: bytes.fromhex("8b0d14738800"),
    0x6D455C: bytes.fromhex("8b11"),
    0x6D455E: bytes.fromhex("ff5260"),
    0x6D456C: bytes.fromhex("a314738800"),
}
for rva, exp in anchors.items():
    va=RVA(rva)
    check("anchor_%X" % rva, va_bytes(va, len(exp)) == exp, va_bytes(va, len(exp)).hex())

for tag, va in [("plus1", RVA(0x69E581)), ("plus2", RVA(0x69E582)), ("deadbeef", 0xDEADBEEF)]:
    got = va_bytes(va, 8)
    check("neg_%s" % tag, got != anchors[0x69E580], got.hex()[:16])

TARGETS = {RVA(x) for x in (0xB077B0, 0xB077B4, 0xB077B8, 0xB077BC, 0x887314)}
hits = {t: [] for t in TARGETS}
chunk = 64 * 1024
ptr = TEXT_VA
chunk_count = 0
while ptr < TEXT_END:
    n = min(chunk, TEXT_END - ptr)
    b = va_to_raw(ptr, n)
    if b is None:
        check("chunk_%X" % ptr, False, "no raw")
        ptr += n
        continue
    chunk_count += 1
    try:
        # resumable: disasm_lite stops at undecodable bytes; restart +1 until covered
        cur = 0
        while cur < n:
            step = list(md_lite.disasm_lite(b[cur:], ptr + cur))
            if not step:
                cur += 1
                continue
            for ins in step:
                txt = ins[3]
                for m in re.finditer(r"0x([0-9a-fA-F]+)", txt):
                    imm = int(m.group(1), 16)
                    if imm in TARGETS:
                        hits[imm].append((ins[0], ins[2], txt))
                        break
            last = step[-1]
            consumed = (last[0] - (ptr + cur)) + last[1]
            cur += max(consumed, 1)
    except Exception as e:
        check("chunk_%X" % ptr, False, repr(e))
    ptr += n
check("lite_scan_completed", chunk_count > 50, "chunks=%d" % chunk_count)
for t, lst in hits.items():
    check("hits_%X_nonzero" % t, len(lst) > 0, "count=%d" % len(lst))

detail_ok = 0
for t, lst in hits.items():
    for va, mnemonic, txt in lst:
        il = list(md.disasm(va_bytes(va, 16), va))
        if il and il[0].address == va:
            detail_ok += 1
check("detail_all_hits", detail_ok == sum(len(v) for v in hits.values()),
      "%d/%d" % (detail_ok, sum(len(v) for v in hits.values())))

check("b077b0_hits_at_69E67A", any(va == RVA(0x69E67A) for va, _, _ in hits[RVA(0xB077B0)]))
check("b077bc_success_69E6CC", any(va == RVA(0x69E6CC) for va, _, _ in hits[RVA(0xB077BC)]))
check("b077bc_fail_69E706", any(va == RVA(0x69E706) for va, _, _ in hits[RVA(0xB077BC)]))
check("887314_write_6D456C", any(va == RVA(0x6D456C) for va, _, _ in hits[RVA(0x887314)]))

# call [reg+0x60] census via detail; negative controls 0x5c/0x64
call60, call5c, call64 = [], [], []
ptr = TEXT_VA
while ptr < TEXT_END:
    n = min(chunk, TEXT_END - ptr)
    b = va_to_raw(ptr, n)
    if b is None:
        ptr += n
        continue
    for ins in md_lite.disasm_lite(b, ptr):
        if ins[2] in ("call", "jmp"):
            t = ins[3].lower()
            if re.search(r"\[[a-z0-9]+ \+ 0x60\]", t):
                call60.append(ins[0])
            elif re.search(r"\[[a-z0-9]+ \+ 0x5c\]", t):
                call5c.append(ins[0])
            elif re.search(r"\[[a-z0-9]+ \+ 0x64\]", t):
                call64.append(ins[0])
    ptr += n
check("call_60_nonzero", len(call60) > 0, "count=%d" % len(call60))
check("call_60_includes_6D455E", RVA(0x6D455E) in call60)
check("neg_disp_counts", len(call60) >= len(call5c) and len(call60) >= len(call64),
      "60=%d 5c=%d 64=%d" % (len(call60), len(call5c), len(call64)))

body = disasm_range(RVA(0x69E580), RVA(0x69E735))
check("func_body_nonempty", len(body) > 50, "insns=%d" % len(body))
b077b4_refs = [hex(i.address) for i in body if "0xb077b4" in i.op_str.lower()]
b077bc_refs = [hex(i.address) for i in body if "0xb077bc" in i.op_str.lower()]
check("b077b4_five_refs", len(b077b4_refs) == 5, str(b077b4_refs))
check("b077bc_success_and_fail", "0x69e6cc" in b077bc_refs and "0x69e706" in b077bc_refs, str(b077bc_refs))

d887314_raw = data[0x887314 - IB: 0x887314 - IB + 4]
d887314 = struct.unpack("<I", d887314_raw)[0] if d887314_raw else None
check("d887314_static", d887314 == 0xE008C, hex(d887314) if d887314 is not None else "no raw")

passed = sum(1 for r in results if r["pass"])
failed = [r for r in results if not r["pass"]]
out = {
    "total": len(results), "passed": passed, "failed": failed,
    "sha256": sha, "hit_counts": {hex(k): len(v) for k, v in hits.items()},
    "b077b0_refs": [hex(x[0]) for x in hits[RVA(0xB077B0)]],
    "b077bc_body_refs": b077bc_refs,
    "call60_count": len(call60), "call5c_count": len(call5c), "call64_count": len(call64),
    "d887314_static": hex(d887314) if d887314 is not None else "no raw",
}
OUT.write_text(json.dumps(out, indent=2) + "\n")
print(json.dumps(out, indent=2))
