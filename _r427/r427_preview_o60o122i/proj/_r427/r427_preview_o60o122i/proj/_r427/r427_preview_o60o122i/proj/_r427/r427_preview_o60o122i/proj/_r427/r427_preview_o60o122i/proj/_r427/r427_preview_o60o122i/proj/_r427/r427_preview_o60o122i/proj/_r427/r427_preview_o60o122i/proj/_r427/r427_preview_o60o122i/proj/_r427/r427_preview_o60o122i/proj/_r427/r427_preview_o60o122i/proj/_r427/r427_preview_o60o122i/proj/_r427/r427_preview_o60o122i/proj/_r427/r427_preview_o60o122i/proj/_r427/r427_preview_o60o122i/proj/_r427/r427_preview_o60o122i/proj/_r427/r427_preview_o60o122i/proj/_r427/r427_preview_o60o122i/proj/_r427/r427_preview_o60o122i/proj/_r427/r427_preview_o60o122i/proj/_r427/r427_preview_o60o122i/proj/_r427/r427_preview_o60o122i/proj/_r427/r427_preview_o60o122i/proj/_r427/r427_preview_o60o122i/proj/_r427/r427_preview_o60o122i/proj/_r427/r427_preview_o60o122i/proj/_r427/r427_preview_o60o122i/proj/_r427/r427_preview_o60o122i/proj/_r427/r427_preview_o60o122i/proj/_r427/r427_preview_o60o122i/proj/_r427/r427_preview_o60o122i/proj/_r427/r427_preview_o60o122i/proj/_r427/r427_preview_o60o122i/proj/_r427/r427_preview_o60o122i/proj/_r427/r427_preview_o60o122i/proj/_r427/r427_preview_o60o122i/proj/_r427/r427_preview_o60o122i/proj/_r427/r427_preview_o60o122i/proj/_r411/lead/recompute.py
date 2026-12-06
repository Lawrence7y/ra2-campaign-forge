#!/usr/bin/env python3
"""R411 lead independent recomputation for Card A/B claims.

Read-only. All numbers recomputed from the binary; no agent conclusion is trusted.
"""
import hashlib
import json
import os
import re
import struct
from collections import Counter

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(ROOT, "ra2bench/gamemd.exe")
OUT = os.path.join(ROOT, "_r411/lead/recompute.json")
checks = []


def check(name, got, expected, ok=None):
    passed = (got == expected) if ok is None else bool(ok)
    checks.append({"name": name, "got": got, "expected": expected, "ok": passed})
    return passed


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def file_sha(path):
    with open(path, "rb") as fh:
        return sha256_bytes(fh.read())


pe = pefile.PE(EXE, fast_load=True)
image_base = pe.OPTIONAL_HEADER.ImageBase
exe_bytes = open(EXE, "rb").read()
exe_sha = sha256_bytes(exe_bytes)
check("exe_size", len(exe_bytes), 4825360)
check("exe_sha256", exe_sha, "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476")
check("image_base", hex(image_base), "0x400000")

sections = []
for sec in pe.sections:
    name = sec.Name.rstrip(b"\x00").decode("latin1")
    sections.append({
        "name": name,
        "va": image_base + sec.VirtualAddress,
        "rva": sec.VirtualAddress,
        "vsz": sec.Misc_VirtualSize,
        "raw": sec.PointerToRawData,
        "rsz": sec.SizeOfRawData,
    })
text = next(s for s in sections if s["name"] == ".text")
data = next(s for s in sections if s["name"] == ".data")
text_bytes = exe_bytes[text["raw"]:text["raw"] + text["rsz"]]
text_sha = sha256_bytes(text_bytes)
check("text_va", hex(text["va"]), "0x401000")
check("text_raw_size", text["rsz"], 0x3e0000)
check("text_sha256", text_sha, "c0368a179f6e1a0f85bf94ebeb3a3e62efc8b1a2000abe164e5e1c61714eb738")
check("a83d10_in_data_bss", (0xA83D10 >= data["va"] and 0xA83D10 - data["va"] >= data["rsz"]), True)


def va_bytes(va, size):
    rva = va - image_base
    for s in sections:
        if s["rva"] <= rva < s["rva"] + s["rsz"]:
            off = rva - s["rva"]
            return exe_bytes[s["raw"] + off:s["raw"] + off + size]
    raise ValueError(hex(va))


# --- byte anchors and call distribution ---
anchor = bytes.fromhex("b9103da800")
neg_anchor = bytes.fromhex("113da800")
anchor_offsets = []
pos = 0
while True:
    i = text_bytes.find(anchor, pos)
    if i < 0:
        break
    anchor_offsets.append(i)
    pos = i + 1
check("mov_ecx_a83d10_count", len(anchor_offsets), 114)
check("neg_control_11_3d_a8_00", text_bytes.count(neg_anchor), 0)

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = False

call_targets_immediate = Counter()
call_targets_window = Counter()
non_immediate = 0
for off in anchor_offsets:
    va = text["va"] + off
    buf = va_bytes(va, 16)
    # decode the mov anchor, then decode the following bytes starting after its 5 bytes
    anchor_ins = list(md.disasm(buf[:5], va))
    if not anchor_ins:
        non_immediate += 1
    else:
        next_va = anchor_ins[0].address + anchor_ins[0].size
        next_ins = list(md.disasm(va_bytes(next_va, 8), next_va))
        if next_ins and next_ins[0].mnemonic == "call" and next_ins[0].op_str.startswith("0x"):
            call_targets_immediate[int(next_ins[0].op_str, 16)] += 1
        else:
            non_immediate += 1
    window = va_bytes(va + 5, 12)
    i = 0
    while i < len(window) - 4:
        if window[i] == 0xE8:
            rel = struct.unpack_from("<i", window, i + 1)[0]
            call_targets_window[(va + 5 + i + 5 + rel) & 0xFFFFFFFF] += 1
            i += 5
        else:
            i += 1

check("immediate_call_count", sum(call_targets_immediate.values()), 87)
check("window_call_count", sum(call_targets_window.values()), 117)
for target, count in [(0x720B20, 22), (0x720EA0, 20), (0x721210, 16),
                      (0x720BB0, 7), (0x720FD0, 6), (0x7207F0, 2)]:
    check(f"imm_call_0x{target:x}", call_targets_immediate[target], count)
check("window_call_0x7207f0", call_targets_window[0x7207F0], 3)

# direct E8 calls to 0x7207f0 across .text: byte scan and re-synchronized disasm
e8_direct_7207f0 = []
for i in range(len(text_bytes) - 4):
    if text_bytes[i] != 0xE8:
        continue
    rel = struct.unpack_from("<i", text_bytes, i + 1)[0]
    target = (text["va"] + i + 5 + rel) & 0xFFFFFFFF
    if target == 0x7207F0:
        e8_direct_7207f0.append(hex(text["va"] + i))
check("direct_calls_0x7207f0", e8_direct_7207f0,
      ["0x4795cd", "0x52c934", "0x530d00"])

# --- absolute read/write encodings for +0x18/+0x24/+0x3c ---
def absolute_accesses(target_va):
    disp = struct.pack("<I", target_va)
    found = {"write": [], "read": []}
    pos = 0
    while True:
        i = text_bytes.find(disp, pos)
        if i < 0:
            break
        pos = i + 1
        # candidate starts immediately before disp32
        for st, plen in ((i - 1, 6), (i - 2, 6), (i - 6, 10), (i - 2, 7)):
            if st < 0:
                continue
            b = text_bytes[st:st + plen]
            va = text["va"] + st
            if plen == 6 and b[0] == 0xA3 and b[1:5] == disp:
                found["write"].append((hex(va), b.hex(), f"mov [0x{target_va:x}], eax"))
                break
            if plen == 6 and b[0] in (0x89, 0x88) and b[1] in (0x1D, 0x2D, 0x05) and b[2:6] == disp:
                found["write"].append((hex(va), b.hex(), f"mov [0x{target_va:x}], reg"))
                break
            if plen == 10 and b[0] == 0xC7 and b[1] == 0x05 and b[2:6] == disp:
                found["write"].append((hex(va), b.hex(), f"mov [0x{target_va:x}], imm32"))
                break
            if plen == 7 and b[0] == 0xC6 and b[1] == 0x05 and b[2:6] == disp:
                found["write"].append((hex(va), b.hex(), f"mov [0x{target_va:x}], imm8"))
                break
        # reads: known opcode families with mod=00 rm=101 and disp32
        for op in (0xA1, 0x8B, 0x3B, 0x39, 0x33, 0x3E):
            st = i - 1 if op == 0xA1 else i - 2
            if st < 0:
                continue
            b = text_bytes[st:st + 8]
            if op == 0xA1 and b[0] == op and b[1:5] == disp:
                found["read"].append((hex(text["va"] + st), b[:5].hex(), f"mov eax,[0x{target_va:x}]"))
                break
            if op in (0x8B, 0x3B, 0x39, 0x33) and b[0] == op and b[1] in (0x0D, 0x15, 0x1D, 0x25, 0x2D, 0x35, 0x3D) and b[2:6] == disp:
                found["read"].append((hex(text["va"] + st), b[:6].hex(), f"read [0x{target_va:x}]"))
                break
    for k in found:
        seen = set()
        uniq = []
        for row in found[k]:
            if row[0] not in seen:
                seen.add(row[0])
                uniq.append(row)
        found[k] = uniq
    return found

p18 = absolute_accesses(0xA83D28)
p24 = absolute_accesses(0xA83D34)
p3c = absolute_accesses(0xA83D4C)
check("p18_write_count", len(p18["write"]), 1)
check("p18_instruction", p18["write"][0][:2] if p18["write"] else None,
      ("0x4e7e77", "891d283da800"))
check("p24_write_count", len(p24["write"]), 0)
check("p3c_write_count", len(p3c["write"]), 4)
check("p3c_write_addresses", sorted(r[0] for r in p3c["write"]),
      ["0x52d9de", "0x685231", "0x688109", "0x68ace9"])
check("a83d4d_write_count", len(absolute_accesses(0xA83D4D)["write"]), 0)

# --- +0x14 writes in 0x408610 window ---
w14 = []
w14_window = va_bytes(0x408610, 0x408800 - 0x408610)
for off in range(len(w14_window) - 2):
    if w14_window[off:off + 3] == bytes.fromhex("894314"):
        w14.append(hex(0x408610 + off))
check("w14_addresses", w14, ["0x408798", "0x4087b6", "0x4087c3"])
check("w14_positive_control", va_bytes(0x408560, 1).hex(), "56")
check("w14_negative_control", va_bytes(0x408561, 1).hex(), "8b")

# --- direct E8 call to 0x408560 ---
e8_408560 = []
for i in range(len(text_bytes) - 4):
    if text_bytes[i] != 0xE8:
        continue
    rel = struct.unpack_from("<i", text_bytes, i + 1)[0]
    if (text["va"] + i + 5 + rel) & 0xFFFFFFFF == 0x408560:
        e8_408560.append(hex(text["va"] + i))
check("call_0x408560_sites", e8_408560, ["0x7208ce"])

# --- FACT_INDEX pointer and V658 state ---
base = os.path.join(ROOT, "lead/next_re_20261117_r14")
ptr_path = os.path.join(base, "FACT_INDEX_CURRENT.md")
ptr = open(ptr_path, encoding="utf-8").read()
ver = re.search(r"\|\s*版本目录\s*\|\s*([^|]+?)\s*\|", ptr).group(1)
rel = re.search(r"\|\s*相对路径\s*\|\s*([^|]+?)\s*\|", ptr).group(1)
sha = re.search(r"\|\s*sha256\s*\|\s*([0-9a-f]{64})\s*\|", ptr).group(1)
size = int(re.search(r"\|\s*字节数\s*\|\s*(\d+)\s*\|", ptr).group(1))
lines = int(re.search(r"\|\s*行数\s*\|\s*(\d+)", ptr).group(1))
tsv = os.path.join(ROOT, rel)
check("fact_pointer_version", ver, "R17_R131_FACTINDEX_V657")
check("fact_pointer_path", rel, "lead/next_re_20261117_r14/R17_R131_FACTINDEX_V657/FACT_INDEX.tsv")
check("fact_pointer_sha", file_sha(tsv), sha)
check("fact_pointer_size", os.path.getsize(tsv), size)
check("fact_pointer_lines", len(open(tsv, encoding="utf-8").read().split("\n")) - 1, lines)
check("fact_pointer_cr", open(tsv, "rb").read().count(b"\r"), 0)
v658 = os.path.join(base, "R17_R131_FACTINDEX_V658/FACT_INDEX.tsv")
check("v658_present_unpointed", (os.path.exists(v658), "V658" in ptr), (True, False))

# --- evidence artifact hashes ---
artifact_hashes = {}
for name in ["carda/evidence.json", "carda/facts.md", "carda/commands.log", "carda/verify_for_factindex.py",
             "cardb/evidence.json", "cardb/facts.md", "cardb/commands.log", "cardb/trace_3c_and_calls.py"]:
    p = os.path.join(ROOT, "_r411", name)
    artifact_hashes[name] = file_sha(p)
    check(f"artifact_exists_{name.replace('/', '_')}", os.path.exists(p), True)

summary = {
    "exe_sha256": exe_sha,
    "text_sha256": text_sha,
    "anchor_count": len(anchor_offsets),
    "call_immediate_count": sum(call_targets_immediate.values()),
    "call_window_count": sum(call_targets_window.values()),
    "call_immediate_top": dict(call_targets_immediate.most_common()),
    "direct_calls_0x7207f0": e8_direct_7207f0,
    "p18_writes": p18["write"],
    "p24_writes": p24["write"],
    "p3c_writes": p3c["write"],
    "p3c_reads_count": len(p3c["read"]),
    "w14_addresses": w14,
    "direct_calls_0x408560": e8_408560,
    "fact_pointer": {"version": ver, "path": rel, "sha256": sha, "size": size, "lines": lines},
    "v658_sha256": file_sha(v658),
    "artifact_hashes": artifact_hashes,
}

os.makedirs(os.path.dirname(OUT), exist_ok=True)
with open(OUT, "w", encoding="utf-8") as fh:
    json.dump({"summary": summary, "checks": checks,
               "pass_count": sum(c["ok"] for c in checks), "total": len(checks)},
              fh, ensure_ascii=False, indent=2)

print(json.dumps({
    "pass_count": sum(c["ok"] for c in checks),
    "total": len(checks),
    "failed": [c for c in checks if not c["ok"]],
    "key_summary": {k: summary[k] for k in ["anchor_count", "call_immediate_count", "call_window_count",
                                            "p18_writes", "p24_writes", "p3c_writes", "w14_addresses",
                                            "direct_calls_0x408560", "fact_pointer"]},
}, ensure_ascii=False, indent=2))
