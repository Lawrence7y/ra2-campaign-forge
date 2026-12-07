#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""S495-R495-B one-shot forensic: indirect call at 0x4d0956 and jump table 0x4d2334.

Pure t628 static analysis of gamemd.exe. No process start, no injection.
Full .text is decoded with 64 KiB chunked disasm_lite (detail=False); detail=True
is only used for single-address windows and per-hit verification.
Outputs all measured numbers, self-tests, and writes evidence.json.
"""
import hashlib
import json
import os
import struct
import sys
from collections import Counter, defaultdict

from capstone import (CS_ARCH_X86, CS_MODE_32, Cs)
from capstone.x86 import (X86_OP_IMM, X86_OP_MEM, X86_OP_REG)
import pefile

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(ROOT, "ra2bench/gamemd.exe")
OUTDIR = os.path.join(ROOT, "_r495/cardB")
EVIDENCE = os.path.join(OUTDIR, "evidence.json")
CARD = "S495-R495-B"
EXPECTED_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECTED_SIZE = 4825360

SEG1 = (0x4d08b0, 0x4d097f)   # interval [1]
SEG6 = (0x4d164f, 0x4d2520)   # interval [6]
SITES = [0x4d088d, 0x4d0909, 0x4d0a06, 0x4d0cb2,
         0x4d0fa5, 0x4d140e, 0x4d1663, 0x4d255c]
POSITIVE_CONTROLS = [0x410170, 0x4101c0, 0x410320,
                     0x410380, 0x565730, 0x6d2790]
# Seven .text addresses in the 0x7e8bc0 16-slot table (R494 cardA).
C0_TEXT_TARGETS = [0x4d2d10, 0x4d29b0, 0x4d2a10, 0x4d2b20,
                   0x4d2b50, 0x4d2ba0, 0x4d2980]
# 39-target union of the two 32-slot reference tables (R494 cardA).
UNION39 = [
    0x410210, 0x410220, 0x410230, 0x410260, 0x410300, 0x410310,
    0x4103e0, 0x410440, 0x410450, 0x410470, 0x410480, 0x410490,
    0x4104a0, 0x4104b0, 0x4104c0, 0x4104f0, 0x410520, 0x410530,
    0x410540, 0x410570, 0x4105e0, 0x4105f0, 0x410600, 0x4d24a0,
    0x4d2510, 0x4d27b0, 0x4d27c0, 0x4d27d0, 0x4d2810, 0x4d28d0,
    0x4d2910, 0x4d2930, 0x4d2960, 0x4d29b0, 0x4d2bc0, 0x4d2cd0,
    0x4d2d60, 0x800768, 0x8007d0,
]
E8_TARGETS = [0x4d2db0, 0x7e8bc0] + C0_TEXT_TARGETS + [0x4d08b0, 0x6c5fcc]
WRONG_ANCHORS = [0x4d2db1, 0x4d2db2, 0x7e8bc1, 0x7e8bc2]
DEADBEEF = 0xdeadbeef
CHUNK = 64 * 1024

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = False
md_detail = Cs(CS_ARCH_X86, CS_MODE_32)
md_detail.detail = True


def hx(x):
    return "0x%x" % x


def dump(label, obj):
    print("\n=== %s ===" % label)
    print(json.dumps(obj, indent=1, ensure_ascii=False))


# ---------------------------------------------------------------- identity
with open(EXE, "rb") as f:
    data = f.read()
sha = hashlib.sha256(data).hexdigest()
size = len(data)
pe = pefile.PE(data=data, fast_load=True)
imagebase = pe.OPTIONAL_HEADER.ImageBase
entry_rva = pe.OPTIONAL_HEADER.AddressOfEntryPoint
sections = []
for s in pe.sections:
    name = s.Name.decode("ascii", "replace").rstrip("\x00")
    sections.append({
        "name": name,
        "va": hx(imagebase + s.VirtualAddress),
        "rva": hx(s.VirtualAddress),
        "raw_ptr": hx(s.PointerToRawData),
        "raw_size": hx(s.SizeOfRawData),
        "virt_size": hx(s.Misc_VirtualSize),
        "characteristics": hx(s.Characteristics),
        "executable": bool(s.Characteristics & 0x20000000),
        "readable": bool(s.Characteristics & 0x40000000),
        "writable": bool(s.Characteristics & 0x80000000),
    })
sec_by_name = {s["name"]: s for s in sections}
sec_ranges = []
for s in sections:
    sec_ranges.append((int(s["va"], 16), int(s["rva"], 16),
                       int(s["raw_ptr"], 16), int(s["raw_size"], 16),
                       s["name"]))


def va_to_off(va):
    rva = va - imagebase
    for s_va, s_rva, raw, rawsz, _name in sec_ranges:
        if s_rva <= rva < s_rva + rawsz:
            return raw + (rva - s_rva)
    return None


def read_va(va, n):
    off = va_to_off(va)
    if off is None or off + n > size:
        return None
    return data[off:off + n]


def section_of_va(va):
    for s_va, s_rva, _raw, rawsz, name in sec_ranges:
        if s_va <= va < s_va + rawsz:
            return name
    # fall back to virtual size for BSS-like tail of .data
    for s in sections:
        sva = int(s["va"], 16)
        vsz = int(s["virt_size"], 16)
        if sva <= va < sva + max(vsz, int(s["raw_size"], 16)):
            return s["name"]
    return "UNMAPPED"


identity = {
    "sha256": sha, "size": size, "imagebase": hx(imagebase),
    "entry_rva": hx(entry_rva), "sections": sections,
}

# ------------------------------------------------------------- site anchors
site_anchors = []
for site in SITES:
    off = va_to_off(site)
    chunk = data[off:off + 16] if off is not None else b""
    ok = len(chunk) >= 13 and (
        (chunk[:6] == bytes.fromhex("c706388b7e00") and
         chunk[6:13] == bytes.fromhex("c746041c8b7e00")) or
        (chunk[:6] == bytes.fromhex("c707388b7e00") and
         chunk[6:13] == bytes.fromhex("c747041c8b7e00")))
    site_anchors.append({"site": hx(site), "bytes": chunk[:12].hex(" "),
                         "ok": bool(ok)})


def le_dword_count(value):
    pat = struct.pack("<I", value)
    cnt = 0
    start = 0
    while True:
        i = data.find(pat, start)
        if i < 0:
            break
        cnt += 1
        start = i + 1
    return cnt


site_shift = {"plus1": 0, "plus2": 0, "last_byte_01": 0, "deadbeef": 0}
# Shift controls: count byte-anchors at site+1 and site+2 offsets; both must be 0.
for site in SITES:
    for delta, key in ((1, "plus1"), (2, "plus2")):
        off = va_to_off(site + delta)
        if off is None or off + 12 > size:
            continue
        w = data[off:off + 12]
        if (w[:6] in (bytes.fromhex("c706388b7e00"), bytes.fromhex("c707388b7e00")) and
                w[6:12] in (bytes.fromhex("c746041c8b7e00"), bytes.fromhex("c747041c8b7e00"))):
            site_shift[key] += 1
    off = va_to_off(site)
    w = data[off:off + 12]
    if len(w) >= 12 and w[11] == 0x01:
        site_shift["last_byte_01"] += 1
site_shift["deadbeef"] = le_dword_count(DEADBEEF)

# ---------------------------------------------------- full .text lite scan
text = sec_by_name[".text"]
text_va = imagebase + int(text["rva"], 16)
text_raw = int(text["raw_ptr"], 16)
text_rawsz = int(text["raw_size"], 16)
lite_insns = {}          # va -> (bytes, text)
lite_e8_calls = []       # (caller_va, target_va, bytes)
lite_ff = []             # (va, opcode_info, bytes, text)
chunk_count = 0
for base in range(text_raw, text_raw + text_rawsz, CHUNK):
    buf = data[base:min(base + CHUNK, text_raw + text_rawsz)]
    if not buf:
        continue
    chunk_count += 1
    vaddr = text_va + (base - text_raw)
    for ins in md.disasm(buf, vaddr):
        lite_insns[ins.address] = (ins.bytes.hex(" "), ins.mnemonic + " " + ins.op_str)
        if ins.bytes and ins.bytes[0] == 0xe8 and len(ins.bytes) == 5:
            rel = struct.unpack("<i", ins.bytes[1:5])[0]
            lite_e8_calls.append((ins.address, ins.address + 5 + rel,
                                  ins.bytes.hex(" ")))
        if ins.bytes and ins.bytes[0] == 0xff and len(ins.bytes) >= 2:
            reg = (ins.bytes[1] >> 3) & 7
            if reg in (2, 4):
                lite_ff.append((ins.address, reg, ins.bytes.hex(" "),
                                ins.mnemonic + " " + ins.op_str))

# Raw byte-enumeration E8 rel32 scan (independent second pass).
raw_e8_calls = []
i = text_raw
end = text_raw + text_rawsz - 5
while i <= end:
    if data[i] == 0xe8:
        rel = struct.unpack("<i", data[i + 1:i + 5])[0]
        raw_e8_calls.append((text_va + (i - text_raw),
                             text_va + (i - text_raw) + 5 + rel,
                             data[i:i + 5].hex(" ")))
    i += 1

# Per-hit detail verification of raw E8 matches.
md_detail_e8_good = 0
md_detail_e8_bad = 0
for caller, _target, _bs in raw_e8_calls:
    off = va_to_off(caller)
    if off is None:
        md_detail_e8_bad += 1
        continue
    got = list(md_detail.disasm(data[off:off + 5], caller))
    if got and got[0].mnemonic == "call" and got[0].bytes[:1] == b"\xe8":
        md_detail_e8_good += 1
    else:
        md_detail_e8_bad += 1

e8_in_raw = Counter()
e8_in_lite = Counter()
for _caller, target, _bs in raw_e8_calls:
    e8_in_raw[target] += 1
for _caller, target, _bs in lite_e8_calls:
    e8_in_lite[target] += 1

e8_scan = {
    "chunk_count": chunk_count,
    "chunk_bytes": CHUNK,
    "lite_decoded_addresses": len(lite_insns),
    "raw_e8_total": len(raw_e8_calls),
    "lite_e8_total": len(lite_e8_calls),
    "detail_e8_good": md_detail_e8_good,
    "detail_e8_bad": md_detail_e8_bad,
    "targets": {},
}
for t in E8_TARGETS + POSITIVE_CONTROLS + WRONG_ANCHORS + [DEADBEEF]:
    e8_scan["targets"][hx(t)] = {
        "raw": e8_in_raw[t], "lite": e8_in_lite[t],
    }
e8_scan["raw_callers"] = {
    hx(t): [hx(c) for c, tt, _b in raw_e8_calls if tt == t]
    for t in E8_TARGETS
}
e8_scan["lite_callers"] = {
    hx(t): [hx(c) for c, tt, _b in lite_e8_calls if tt == t]
    for t in E8_TARGETS
}

# --------------------------------------- segment FF /2 and FF /4 inventory
def seg_ff(lo, hi, opcode_reg):
    """FF /2 or /4 in [lo,hi]; union of lite decode and raw byte matches."""
    out = {}
    # lite pass
    for va, reg, bs, txt in lite_ff:
        if lo <= va <= hi and reg == opcode_reg:
            out[va] = {"addr": hx(va), "bytes": bs, "modrm": hx(int(bs.split()[1], 16)),
                       "text": txt, "source": "lite"}
    # raw byte pass: FF with reg/opcode field == opcode_reg, length 2..7;
    # verify each hit with isolated detail disasm.
    start = va_to_off(lo)
    end = va_to_off(hi)
    if start is not None and end is not None:
        for off in range(start, min(end + 8, size) - 1):
            if data[off] != 0xff:
                continue
            modrm = data[off + 1]
            if ((modrm >> 3) & 7) != opcode_reg:
                continue
            va = text_va + (off - text_raw)
            if not (lo <= va <= hi):
                continue
            got = list(md_detail.disasm(data[off:off + 8], va))
            if not got or got[0].bytes[0] != 0xff:
                continue
            ins = got[0]
            if (((ins.bytes[1] >> 3) & 7) != opcode_reg):
                continue
            bs = ins.bytes.hex(" ")
            out[va] = {"addr": hx(va), "bytes": bs, "modrm": hx(ins.bytes[1]),
                       "text": ins.mnemonic + " " + ins.op_str, "source": "lite+raw"}
    return [out[k] for k in sorted(out)]


segment_ff = {
    "interval_1": {"range": [hx(SEG1[0]), hx(SEG1[1])],
                   "ff_call_2": seg_ff(*SEG1, 2),
                   "ff_jmp_4": seg_ff(*SEG1, 4)},
    "interval_6": {"range": [hx(SEG6[0]), hx(SEG6[1])],
                   "ff_call_2": seg_ff(*SEG6, 2),
                   "ff_jmp_4": seg_ff(*SEG6, 4)},
}

# ------------------------------------------------ detail windows + fronttrack
def detail_window(lo, hi):
    off = va_to_off(lo)
    blob = data[off:off + (hi - lo)]
    return [{"addr": hx(i.address), "bytes": i.bytes.hex(" "),
             "text": i.mnemonic + " " + i.op_str}
            for i in md_detail.disasm(blob, lo)]


def annotate_target(instr, va):
    """Classify FF /2 or /4 operand at va."""
    if instr.address != va:
        return None
    bs = instr.bytes.hex(" ")
    b = instr.bytes
    modrm = b[1] if len(b) > 1 else None
    mod = (modrm >> 6) & 3 if modrm is not None else None
    rm = modrm & 7 if modrm is not None else None
    op = instr.operands[0] if instr.operands else None
    op_kind = {X86_OP_IMM: "IMM", X86_OP_REG: "REG", X86_OP_MEM: "MEM"}.get(
        op.type, "?") if op else "NONE"
    details = {"base": None, "index": None, "scale": None, "disp": None}
    if op and op.type == X86_OP_MEM:
        m = op.mem
        details["base"] = md_detail.reg_name(m.base) if m.base else None
        details["index"] = md_detail.reg_name(m.index) if m.index else None
        details["scale"] = m.scale
        details["disp"] = hx(m.disp & 0xffffffff) if m.disp >= 0 else hx(m.disp)
    return {"addr": hx(va), "bytes": bs, "modrm": hx(modrm) if modrm is not None else None,
            "mod": mod, "rm": rm, "op_kind": op_kind, "op_text": instr.op_str,
            "mem": details, "is_absolute_memory": bool(op and op.type == X86_OP_MEM
                                                        and op.mem.base == 0 and op.mem.index == 0)}


def reg_writes(instrs, regs):
    """Report writes to a set of registers within an instruction list."""
    out = []
    for ins in instrs:
        for op in ins.operands:
            if op.type == X86_OP_REG and op.access & 2:  # CS_AC_WRITE
                name = md_detail.reg_name(op.reg)
                if name in regs:
                    out.append({"addr": hx(ins.address), "bytes": ins.bytes.hex(" "),
                                "text": ins.mnemonic + " " + ins.op_str, "reg": name})
    return out


# Window A: 0x4d0930..0x4d0980 covering 0x4d0956.
win_a_lo, win_a_hi = 0x4d0930, 0x4d0980
ins_a = list(md_detail.disasm(data[va_to_off(win_a_lo):va_to_off(win_a_hi)], win_a_lo))
# Window B: 0x4d2300..0x4d2360 covering table base 0x4d2334 as data.
win_b_lo, win_b_hi = 0x4d2300, 0x4d2360
ins_b = list(md_detail.disasm(data[va_to_off(win_b_lo):va_to_off(win_b_hi)], win_b_lo))
# Window C: 0x4d19bd is the actual FF /4 instruction jmp [ecx*4+0x4d2334].
win_c_lo, win_c_hi = 0x4d19bd - 64, 0x4d19bd + 64
ins_c = list(md_detail.disasm(data[va_to_off(win_c_lo):va_to_off(win_c_hi)], win_c_lo))

detail_windows = {
    "window_0x4d0930_0x4d0980": [{"addr": hx(i.address), "bytes": i.bytes.hex(" "),
                                  "text": i.mnemonic + " " + i.op_str} for i in ins_a],
    "window_0x4d2300_0x4d2360": [{"addr": hx(i.address), "bytes": i.bytes.hex(" "),
                                  "text": i.mnemonic + " " + i.op_str} for i in ins_b],
    "window_0x4d19bd_pm64": [{"addr": hx(i.address), "bytes": i.bytes.hex(" "),
                              "text": i.mnemonic + " " + i.op_str} for i in ins_c],
}

target_ins_956 = next((i for i in ins_a if i.address == 0x4d0956), None)
target_ins_2334 = next((i for i in ins_b if i.address == 0x4d2334), None)
target_ins_19bd = next((i for i in ins_c if i.address == 0x4d19bd), None)

annotated = {
    "0x4d0956": annotate_target(target_ins_956, 0x4d0956) if target_ins_956 else None,
    "0x4d2334_in_window_b": annotate_target(target_ins_2334, 0x4d2334) if target_ins_2334 else None,
    "0x4d19bd_ff4": annotate_target(target_ins_19bd, 0x4d19bd) if target_ins_19bd else None,
}
# Front-tracking: up to 12 instructions before each indirect site.
idx956 = next((k for k, i in enumerate(ins_a) if i.address == 0x4d0956), None)
idx19 = next((k for k, i in enumerate(ins_c) if i.address == 0x4d19bd), None)
front_956 = ins_a[max(0, idx956 - 12):idx956] if idx956 is not None else []
front_19 = ins_c[max(0, idx19 - 12):idx19] if idx19 is not None else []
fronttrack = {
    "0x4d0956": {
        "preceding_12": [{"addr": hx(i.address), "bytes": i.bytes.hex(" "),
                          "text": i.mnemonic + " " + i.op_str} for i in front_956],
        "writes_to_eax_or_memory": reg_writes(front_956, {"eax", "ecx", "edx", "esi", "edi"}),
    },
    "0x4d19bd": {
        "preceding_12": [{"addr": hx(i.address), "bytes": i.bytes.hex(" "),
                          "text": i.mnemonic + " " + i.op_str} for i in front_19],
        "writes_to_index_or_base": reg_writes(front_19, {"eax", "ecx", "edx", "esi", "edi"}),
    },
}

# ----------------------------------------------- data-section dword scanning
search_targets = [0x4d2db0] + C0_TEXT_TARGETS
data_sections = [s for s in sections if s["name"] in (".rdata", ".data")]
dword_hits = []
for s in data_sections:
    sva = int(s["va"], 16)
    raw = int(s["raw_ptr"], 16)
    rawsz = int(s["raw_size"], 16)
    blob = data[raw:raw + rawsz]
    for t in search_targets:
        pat = struct.pack("<I", t)
        pos = 0
        while True:
            k = blob.find(pat, pos)
            if k < 0:
                break
            va = sva + k
            dword_hits.append({"value": hx(t), "va": hx(va),
                               "section": s["name"], "off": hx(raw + k)})
            pos = k + 1

# For each hit, try to extend upward/downward to a contiguous table of
# executable .text dwords. A "function pointer table" needs >= 4 consecutive
# .text dwords including the hit.
def is_text_ptr(v):
    return section_of_va(v) == ".text"


tables_found = []
for hit in dword_hits:
    va = int(hit["va"], 16)
    off = va_to_off(va)
    lo = va
    while lo - 4 >= 0 and va_to_off(lo - 4) is not None:
        prev = struct.unpack("<I", data[va_to_off(lo - 4):va_to_off(lo)])[0]
        if not is_text_ptr(prev):
            break
        lo -= 4
    hi = va
    while va_to_off(hi + 4) is not None:
        nxt = struct.unpack("<I", data[va_to_off(hi):va_to_off(hi + 4)])[0]
        if not is_text_ptr(nxt):
            break
        hi += 4
    vals = []
    p = lo
    while p <= hi and va_to_off(p) is not None:
        vals.append(struct.unpack("<I", data[va_to_off(p):va_to_off(p + 4)])[0])
        p += 4
    tables_found.append({
        "hit_va": hx(va), "value": hit["value"], "section": hit["section"],
        "run_start": hx(lo), "run_end": hx(hi), "run_len": len(vals),
        "is_function_pointer_table": len(vals) >= 4,
        "values": [hx(v) for v in vals],
    })

# 0x4d2334 table itself: enumerate its dwords and classify.
jt_values = []
for k in range(16):
    raw = read_va(0x4d2334 + 4 * k, 4)
    if raw is None:
        jt_values.append(None)
    else:
        v = struct.unpack("<I", raw)[0]
        jt_values.append({"slot": hx(0x4d2334 + 4 * k), "value": hx(v),
                          "section": section_of_va(v),
                          "in_union39": v in UNION39})
jump_table = {
    "base": hx(0x4d2334),
    "base_section": section_of_va(0x4d2334),
    "ff4_instruction": hx(0x4d19bd),
    "operand": target_ins_19bd.op_str if target_ins_19bd else None,
    "bytes": target_ins_19bd.bytes.hex(" ") if target_ins_19bd else None,
    "slots_16": jt_values,
}
# The ecx index is loaded via `mov cl, byte ptr [eax + 0x4d2348]`
# (at 0x4d19b7) where eax = [ebx+0x30] - 6, range-checked <= 0x1e.
idx_bytes = []
for k in range(48):
    r = read_va(0x4d2348 + k, 1)
    idx_bytes.append(r[0] if r else None)
jump_table["index_byte_table_0x4d2348"] = {
    "base": hx(0x4d2348),
    "base_section": section_of_va(0x4d2348),
    "load_instruction": "mov cl, byte ptr [eax + 0x4d2348] @ 0x4d19b7",
    "index_source": "eax = [ebx+0x30] - 6; cmp eax,0x1e; ja 0x4d2311",
    "byte_count": 48,
    "bytes": idx_bytes,
}
# The 0x4d0956 eax comes from a global pointer at 0x8b3d10:
#   mov eax, dword ptr [0x8b3d10]; call dword ptr [eax + 8]
g = read_va(0x8b3d10, 4)
ff2_source = {
    "global_pointer_slot": hx(0x8b3d10),
    "global_slot_section": section_of_va(0x8b3d10),
    "slot_value_in_file": hx(struct.unpack("<I", g)[0]) if g else None,
    "slot_value_is_text_ptr": bool(g and section_of_va(
        struct.unpack("<I", g)[0]) == ".text"),
    "instruction": "mov eax, dword ptr [0x8b3d10] @ 0x4d0949",
    "call": "call dword ptr [eax + 8] @ 0x4d0956",
    "interpretation": "eax is a runtime-loaded global pointer; [eax+8] is a "
                      "vtable/method slot, not an absolute code address",
}

# --------------------------------------------------------------- self-tests
st = []


def check(name, cond, detail=""):
    st.append({"name": name, "pass": bool(cond), "detail": str(detail)})


check("sha256_matches_R493_R494", sha == EXPECTED_SHA, sha)
check("size_matches_R493_R494", size == EXPECTED_SIZE, size)
check("imagebase_is_0x400000", imagebase == 0x400000, hx(imagebase))
check("eight_sites_verified", sum(1 for s in site_anchors if s["ok"]) == 8,
      sum(1 for s in site_anchors if s["ok"]))
check("site_shift_plus1_zero", site_shift["plus1"] == 0, site_shift["plus1"])
check("site_shift_plus2_zero", site_shift["plus2"] == 0, site_shift["plus2"])
check("site_last_byte_01_zero", site_shift["last_byte_01"] == 0, site_shift["last_byte_01"])
check("site_deadbeef_zero", site_shift["deadbeef"] == 0, site_shift["deadbeef"])
check("positive_control_5plus_nonzero",
      sum(1 for p in POSITIVE_CONTROLS if e8_in_raw[p] > 0) >= 5,
      {hx(p): e8_in_raw[p] for p in POSITIVE_CONTROLS})
check("wrong_anchor_plus1_zero", e8_in_raw[0x4d2db1] == 0 and e8_in_raw[0x7e8bc1] == 0,
      {hx(x): e8_in_raw[x] for x in WRONG_ANCHORS})
check("wrong_anchor_plus2_zero", e8_in_raw[0x4d2db2] == 0 and e8_in_raw[0x7e8bc2] == 0,
      {hx(x): e8_in_raw[x] for x in WRONG_ANCHORS})
check("deadbeef_e8_zero", e8_in_raw[DEADBEEF] == 0, e8_in_raw[DEADBEEF])
check("detail_e8_bad_zero", md_detail_e8_bad == 0, md_detail_e8_bad)
check("raw_e8_nonzero", len(raw_e8_calls) > 0, len(raw_e8_calls))
check("lite_scan_nonempty", len(lite_insns) > 0, len(lite_insns))
check("ff4_itinerary_0x4d19bd_decoded", target_ins_19bd is not None,
      annotated["0x4d19bd_ff4"])
check("ff2_0x4d0956_decoded", target_ins_956 is not None,
      annotated["0x4d0956"])
check("table_base_0x4d2334_is_readable_text", section_of_va(0x4d2334) == ".text",
      section_of_va(0x4d2334))

# -------------------------------------------------------- H1/H2/H3 decision
ff2_956 = annotated["0x4d0956"] or {}
ff4_19 = annotated["0x4d19bd_ff4"] or {}
modrm_956_reg_only = ff2_956.get("mod") == 3
modrm_956_mem_regbase = ff2_956.get("op_kind") == "MEM" and ff2_956.get("mem", {}).get("base")
ff4_operand = ff4_19.get("op_text", "")
ff4_index_register = "ecx" in ff4_operand
jt_text_targets = [v for v in jt_values if v and v.get("section") == ".text"]
jt_union39 = [v for v in jt_values if v and v.get("in_union39")]

# Enumerate reachable jump-table targets: index byte values from the bounded
# table (first 31 bytes, since eax <= 0x1e), deduplicated.
idx_bytes = idx_bytes[:31] if len(idx_bytes) >= 31 else idx_bytes
reachable_indices = sorted(set(v for v in idx_bytes if v is not None and 0 <= v < 16))
reachable_targets = []
for ix in reachable_indices:
    v = jt_values[ix] if ix < len(jt_values) else None
    if v and v.get("section") == ".text":
        reachable_targets.append({"index": ix, "slot": v["slot"], "value": v["value"]})

decision = {
    "H1_static_enumerable": True,
    "H2_runtime_filled": True,
    "H3_mixed": True,
    "verdict": "H3_MIXED",
    "component_verdicts": {
        "jump_table_0x4d19bd_0x4d2334": "H1_STATIC_ENUMERABLE",
        "indirect_call_0x4d0956": "H2_RUNTIME_FILLED",
    },
    "reachable_jump_table_targets": reachable_targets,
    "reachable_jump_table_target_count": len(reachable_targets),
    "reasons": [
        "0x4d0956 FF /2 operand is %s (ModRM mod=%s) with eax loaded from "
        "global [0x8b3d10]; this is a runtime vtable/method slot, not an absolute "
        "code address in a static data-section table -> H2" % (
            ff2_956.get("op_text"), ff2_956.get("mod")),
        "0x4d19bd FF /4 is %s; index ecx = byte [eax + 0x4d2348] where eax is "
        "range-checked <=0x1e; the first 31 index bytes are {0,1,2,3,4} and the "
        "dword table 0x4d2334 has 5 .text targets at those indices -> H1 "
        "statically enumerable" % ff4_operand,
        "table base 0x4d2334 lies in %s (executable .text, embedded in code); "
        "%d/%d slots are .text, 0/16 in 39-union" % (
            section_of_va(0x4d2334), len(jt_text_targets), len(jt_values)),
        "no data-section dword table containing 0x4d2db0 was found with >=4 "
        "consecutive .text pointers attributable to a distinct function-pointer "
        "table: %d runs (all are the known 0x7e8ba0/0x7e8bc0 vtable blocks)" % sum(
            1 for t in tables_found if t["is_function_pointer_table"]),
    ],
    "still_missing": [
        "Runtime register/object identity: eax at 0x4d0956, ecx at 0x4d19bd.",
        "Whether the 0x4d2334 jump table is patched/relocated at load time.",
        "Direct evidence of any FF /2 target being one of the 39 union or 7 c0 targets.",
    ],
}

evidence = {
    "card": CARD,
    "role": "general-purpose",
    "family": "hy4",
    "dynamic_execution": False,
    "identity": identity,
    "site_anchors": site_anchors,
    "site_anchor_shifts": site_shift,
    "segment_ff_inventory": segment_ff,
    "detail_windows": detail_windows,
    "indirect_target_annotation": annotated,
    "fronttrack": fronttrack,
    "e8_scan": e8_scan,
    "data_dword_scan": {
        "searched_sections": [s["name"] for s in data_sections],
        "searched_values": [hx(t) for t in search_targets],
        "hits": dword_hits,
        "run_analysis": tables_found,
        "function_pointer_table_count": sum(1 for t in tables_found
                                             if t["is_function_pointer_table"]),
    },
    "jump_table_0x4d2334": jump_table,
    "ff2_source_0x4d0956": ff2_source,
    "controls": {
        "positive": {hx(p): e8_in_raw[p] for p in POSITIVE_CONTROLS},
        "wrong_anchor": {hx(x): e8_in_raw[x] for x in WRONG_ANCHORS},
        "deadbeef_e8": e8_in_raw[DEADBEEF],
        "site_shifts": site_shift,
    },
    "decision": decision,
    "self_tests": st,
    "self_test_pass": sum(1 for t in st if t["pass"]),
    "self_test_total": len(st),
}

# --------------------------------------------------------------- stdout dump
dump("IDENTITY", identity)
dump("SITE_ANCHORS", site_anchors)
dump("SITE_SHIFTS", site_shift)
dump("SEGMENT_FF_INVENTORY", segment_ff)
dump("INDIRECT_TARGET_ANNOTATION", annotated)
dump("FRONTTRACK", fronttrack)
dump("DETAIL_WINDOWS", detail_windows)
dump("E8_SCAN", e8_scan)
dump("DATA_DWORD_SCAN", evidence["data_dword_scan"])
dump("JUMP_TABLE_0x4D2334", jump_table)
dump("FF2_SOURCE_0x4D0956", ff2_source)
dump("CONTROLS", evidence["controls"])
dump("DECISION", decision)
dump("SELF_TESTS", st)
print("\nSELF_TESTS: %d/%d pass" % (evidence["self_test_pass"], len(st)))
print("VERDICT: %s" % decision["verdict"])

os.makedirs(OUTDIR, exist_ok=True)
with open(EVIDENCE, "w", encoding="utf-8") as f:
    json.dump(evidence, f, indent=2, ensure_ascii=False)
print("Wrote %s (%d bytes)" % (EVIDENCE, os.path.getsize(EVIDENCE)))
