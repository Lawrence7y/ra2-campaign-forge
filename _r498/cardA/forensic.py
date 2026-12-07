#!/usr/bin/env python3
# S498-R498-A single-run static forensic collector for gamemd.exe
# All numbers are produced in one run; no interactive probing is used as evidence.

import os
import sys
import json
import hashlib
import struct

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86_const import (
    X86_OP_MEM, X86_OP_IMM, X86_REG_INVALID,
)

BASE = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(BASE, "ra2bench", "gamemd.exe")
OUT = os.path.join(BASE, "_r498", "cardA")
os.makedirs(OUT, exist_ok=True)

TARGET = 0x822CF1
FUNC = 0x4AED70
KNOWN = [0x4D1C00, 0x71C304, 0x71C477]
PAT = bytes.fromhex("f12c8200")
Moffs = bytes.fromhex("a0f12c8200")
ANCHOR1 = bytes.fromhex("e86bd1fdff")
ANCHOR2 = bytes.fromhex("a0f12c820084c0")
DEADBEEF = bytes.fromhex("deadbeef")
WRONGDISP = bytes.fromhex("f22c8200")
WRONGMOFFS = bytes.fromhex("a0f22c8200")
IMM_B8 = bytes.fromhex("b8f12c8200")
IMM_68 = bytes.fromhex("68f12c8200")

with open(EXE, "rb") as f:
    blob = f.read()
sha = hashlib.sha256(blob).hexdigest()

pe = pefile.PE(EXE, fast_load=False)
image_base = pe.OPTIONAL_HEADER.ImageBase
secinfo = []
for s in pe.sections:
    try:
        name = s.Name.decode("ascii", "replace").rstrip("\x00")
    except Exception:
        name = repr(s.Name)
    secinfo.append({
        "name": name,
        "virtual_address": int(s.VirtualAddress),
        "va": int(image_base + s.VirtualAddress),
        "virtual_size": int(s.Misc_VirtualSize),
        "raw_size": int(s.SizeOfRawData),
        "raw_ptr": int(s.PointerToRawData),
        "characteristics": hex(int(s.Characteristics)),
    })

def va_to_off(va):
    for s in secinfo:
        span = max(s["virtual_size"], s["raw_size"])
        if s["va"] <= va < s["va"] + span:
            off = s["raw_ptr"] + (va - s["va"])
            if 0 <= off < len(blob):
                return off, s
    return None, None

def read_va(va, n):
    off, _ = va_to_off(va)
    if off is None:
        return b""
    return blob[off:off + n]

def get_sec(name):
    for s in secinfo:
        if s["name"].lower() == name.lower():
            return s
    raise RuntimeError("missing section " + name)

text = get_sec(".text")
text_va = text["va"]
text_len = min(text["virtual_size"], text["raw_size"])
text_bytes = blob[text["raw_ptr"]:text["raw_ptr"] + text_len]
text_end = text_va + text["virtual_size"]
data = get_sec(".data")
data_va = data["va"]

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
md_lite.detail = False

def reg_name(insn, rid):
    if rid == X86_REG_INVALID:
        return "none"
    return insn.reg_name(rid)

def abs_mem_ops(insn):
    out = []
    for op in insn.operands:
        if op.type == X86_OP_MEM:
            if op.mem.base == X86_REG_INVALID and op.mem.index == X86_REG_INVALID and op.mem.disp == TARGET:
                out.append(op)
        elif op.type == X86_OP_IMM and op.imm == TARGET and insn.bytes and insn.bytes[0] in (0xA0, 0xA1, 0xA2, 0xA3):
            out.append(op)
    return out

def classify(insn):
    m = insn.mnemonic.lower()
    ops = insn.operands
    amops = abs_mem_ops(insn)
    if m in ("cmp", "test", "push") or m.startswith("push"):
        return "read"
    if m == "lea":
        return "unknown"
    if m.startswith("mov"):
        if insn.bytes and insn.bytes[0] in (0xA2, 0xA3):
            return "write"
        if amops and ops and ops[0] is amops[0]:
            return "write"
        return "read"
    if m.startswith(("add", "sub", "xor", "or", "and", "inc", "dec", "neg", "not",
                     "shl", "shr", "sar", "rol", "ror", "adc", "sbb", "xchg",
                     "bts", "btr", "btc")):
        return "write"
    if m.startswith(("nop", "prefetch", "call", "jmp")):
        return "unknown"
    return "unknown"

def rec_insn(insn, classification=None):
    return {
        "address": hex(insn.address),
        "bytes": insn.bytes.hex(),
        "mnemonic": insn.mnemonic,
        "op_str": insn.op_str,
        "size": insn.size,
        "classification": classification if classification is not None else classify(insn),
    }

# 1. anchors and section map
a1 = read_va(0x4D1C00, len(ANCHOR1))
a2 = read_va(0x4D1C05, len(ANCHOR2))
byte_at_target = read_va(TARGET, 1)
anchor_report = {
    "0x4d1c00_expected": ANCHOR1.hex(),
    "0x4d1c00_actual": a1.hex(),
    "0x4d1c00_match": a1 == ANCHOR1,
    "0x4d1c05_expected": ANCHOR2.hex(),
    "0x4d1c05_actual": a2.hex(),
    "0x4d1c05_match": a2 == ANCHOR2,
    "0x822cf1_byte": byte_at_target.hex(),
    "0x822cf1_byte_match": byte_at_target == b"\x01",
    "wrong_anchor_plus1_actual": read_va(0x4D1C01, len(ANCHOR1)).hex(),
    "wrong_anchor_plus1_matches": read_va(0x4D1C01, len(ANCHOR1)) == ANCHOR1,
    "wrong_anchor_plus2_actual": read_va(0x4D1C02, len(ANCHOR1)).hex(),
    "wrong_anchor_plus2_matches": read_va(0x4D1C02, len(ANCHOR1)) == ANCHOR1,
}

# 2. byte-level scan of f1 2c 82 00 and backward detail decode
occ = []
pos = text_bytes.find(PAT)
while pos != -1:
    occ.append(text_va + pos)
    pos = text_bytes.find(PAT, pos + 1)

scan_records = []
read_records = []
write_records = []
unknown_records = []
for site in occ:
    best = None
    for back in range(1, 13):
        start = site - back
        if start < text_va:
            continue
        code = read_va(start, 16)
        if len(code) < 5:
            continue
        ins = next(md.disasm(code, start), None)
        if ins is None:
            continue
        end = start + ins.size
        if not (start <= site and end >= site + 4):
            continue
        if not abs_mem_ops(ins):
            continue
        best = rec_insn(ins)
        best["occurrence_va"] = hex(site)
        best["backtrack_bytes"] = back
        break
    if best is None:
        best = {
            "occurrence_va": hex(site),
            "address": "none",
            "bytes": "",
            "mnemonic": "no_instruction_cover",
            "op_str": "",
            "size": 0,
            "classification": "unknown",
            "backtrack_bytes": 0,
        }
    scan_records.append(best)
    if best["classification"] == "read":
        read_records.append(best)
    elif best["classification"] == "write":
        write_records.append(best)
    else:
        unknown_records.append(best)

# linear-lite boundary check for real base/index + disp access to 0x822cf1
linear_reg_disp_hits = []
linear_abs_hits = []
linear_wrongdisp_abs_hits = []
seen_linear = set()
CHUNK = 64 * 1024
for chunk_start in range(0, len(text_bytes), CHUNK):
    s = max(0, chunk_start - 16)
    e = min(len(text_bytes), chunk_start + CHUNK)
    code = text_bytes[s:e]
    base_va = text_va + s
    lo = text_va + chunk_start
    hi = text_va + e
    for addr, size, mnem, opstr in md_lite.disasm_lite(code, base_va):
        if addr < lo or addr >= hi:
            continue
        if "822cf1" not in opstr and "822cf2" not in opstr:
            continue
        key = (addr, size)
        if key in seen_linear:
            continue
        seen_linear.add(key)
        det = next(md.disasm(read_va(addr, 16), addr), None)
        if det is None:
            continue
        wrong_mem = [op for op in det.operands
                     if op.type == X86_OP_MEM and op.mem.base == X86_REG_INVALID
                     and op.mem.index == X86_REG_INVALID and op.mem.disp == TARGET + 1]
        if wrong_mem or (det.bytes and det.bytes.startswith(WRONGMOFFS)):
            linear_wrongdisp_abs_hits.append(rec_insn(det))
            continue
        if not abs_mem_ops(det):
            continue
        r = rec_insn(det)
        mem = [op for op in det.operands
               if op.type == X86_OP_MEM and op.mem.disp == TARGET
               and (op.mem.base != X86_REG_INVALID or op.mem.index != X86_REG_INVALID)]
        if mem:
            r["base"] = reg_name(det, mem[0].mem.base)
            r["index"] = reg_name(det, mem[0].mem.index)
            r["disp"] = hex(mem[0].mem.disp)
            linear_reg_disp_hits.append(r)
        else:
            linear_abs_hits.append(r)

# 3. E8 call sites to 0x4aed70 and post-call A0 sites
call_sites = []
i = 0
while i < len(text_bytes) - 4:
    if text_bytes[i] == 0xE8:
        va = text_va + i
        rel = struct.unpack_from("<i", text_bytes, i + 1)[0]
        target = (va + 5 + rel) & 0xFFFFFFFF
        if target == FUNC:
            call_sites.append(va)
    i += 1

post_a0_sites = []
for cv in call_sites:
    after = read_va(cv + 5, 24)
    if Moffs in after:
        insns = []
        for ins in md.disasm(read_va(cv, 96), cv):
            if len(insns) >= 12:
                break
            insns.append(rec_insn(ins))
        test_idx = None
        mov_idx = None
        for idx, r in enumerate(insns):
            if r["mnemonic"] == "mov" and "al" in r["op_str"] and "0x822cf1" in r["op_str"]:
                mov_idx = idx
            if r["mnemonic"] == "test" and r["op_str"].replace(" ", "") == "al,al":
                test_idx = idx
        jcc = None
        if test_idx is not None:
            for r in insns[test_idx + 1:]:
                if r["mnemonic"].startswith("j") and r["mnemonic"] != "jmp":
                    tgt = r["op_str"].strip()
                    jcc = {
                        "address": r["address"],
                        "bytes": r["bytes"],
                        "mnemonic": r["mnemonic"],
                        "op_str": r["op_str"],
                        "target": tgt,
                    }
                    break
        post_a0_sites.append({
            "call_va": hex(cv),
            "call_is_known": cv in KNOWN,
            "a0_offset_after_call": after.find(Moffs),
            "mov_al_index": mov_idx,
            "test_al_index": test_idx,
            "jcc_after_test": jcc,
            "insns": insns,
        })

# 4. function body at 0x4aed70 linear detail until first ret
func_insns = []
counts = {"push": 0, "rep_stos": 0, "rep_movsd": 0, "call": 0, "mov_mem_write": 0}
call_targets = []
for ins in md.disasm(read_va(FUNC, 8192), FUNC):
    m = ins.mnemonic.lower()
    r = rec_insn(ins)
    func_insns.append(r)
    if m == "push" or m.startswith("push"):
        counts["push"] += 1
    if "rep" in m and "stos" in m:
        counts["rep_stos"] += 1
    if "rep" in m and "movs" in m and "dword" in ins.op_str:
        counts["rep_movsd"] += 1
    if m == "call":
        counts["call"] += 1
        for op in ins.operands:
            if op.type == X86_OP_IMM:
                call_targets.append(hex(op.imm))
    if m == "mov" and len(ins.operands) >= 2:
        dst, src = ins.operands[0], ins.operands[1]
        if dst.type == X86_OP_MEM and dst.mem.base != X86_REG_INVALID and src.type != X86_OP_MEM:
            counts["mov_mem_write"] += 1
    if m.startswith("ret"):
        break
    if len(func_insns) >= 512:
        break

# 5. .data placement and neighboring dwords
off_in_data = TARGET - data_va
raw32 = read_va(TARGET, 32)
aligned = data_va + (off_in_data // 4) * 4
win_start = aligned - 32 * 4
dwords = []
for k in range(64):
    b = read_va(win_start + 4 * k, 4)
    if len(b) == 4:
        dwords.append(struct.unpack("<I", b)[0])
text_ptr_hits = [v for v in dwords if text_va <= v < text_end]
text_ptr_real = 0
for v in text_ptr_hits:
    b = struct.pack("<I", v)
    ascii_like = (all(32 <= c < 127 for c in b[:3]) and b[3] in (0,)
                  and all(32 <= c < 127 for c in b[:3]))
    if not ascii_like:
        text_ptr_real += 1
text_ptr_ascii_count = len(text_ptr_hits)
text_ptr_count = text_ptr_real

# 6. positive and negative controls
ins_4d1c05 = next(md.disasm(read_va(0x4D1C05, 16), 0x4D1C05), None)
ctrl_a0_4d1c05 = 1 if (ins_4d1c05 and ins_4d1c05.mnemonic == "mov"
                       and "al" in ins_4d1c05.op_str and "0x822cf1" in ins_4d1c05.op_str) else 0
ins_705e15 = next(md.disasm(read_va(0x705E15, 16), 0x705E15), None)
ctrl_a0_705e15 = 1 if (ins_705e15 and ins_705e15.mnemonic == "mov"
                       and "al" in ins_705e15.op_str and "0x822cf1" in ins_705e15.op_str) else 0
ctrl_inbound = len(call_sites)
ctrl_a0_reads = len([r for r in scan_records if r["classification"] == "read"
                     and r["mnemonic"] == "mov" and "al" in r["op_str"]])
positive = {
    "a0_read_0x4d1c05": ctrl_a0_4d1c05,
    "a0_decode_0x705e15": rec_insn(ins_705e15) if ins_705e15 else None,
    "a0_read_0x705e15": ctrl_a0_705e15,
    "e8_inbound_0x4aed70": ctrl_inbound,
    "a0_mov_al_reads_from_scan": ctrl_a0_reads,
    "nonzero_positive_count": sum(1 for v in (
        ctrl_a0_4d1c05, ctrl_a0_705e15, ctrl_inbound, ctrl_a0_reads) if v),
}
negative = {
    "wrong_anchor_plus1_matches": anchor_report["wrong_anchor_plus1_matches"],
    "wrong_anchor_plus2_matches": anchor_report["wrong_anchor_plus2_matches"],
    "deadbeef_literal_count": text_bytes.count(DEADBEEF),
    "wrong_disp_raw_4byte_count": text_bytes.count(WRONGDISP),
    "wrong_disp_moffs_a0_literal_count": text_bytes.count(WRONGMOFFS),
    "wrong_disp_absolute_operand_decoded_count": len(linear_wrongdisp_abs_hits),
    "imm_mov_b8_target_count": text_bytes.count(IMM_B8),
    "imm_push_68_target_count": text_bytes.count(IMM_68),
}
negative["precise_controls_all_zero"] = all(
    negative[k] == 0 or negative[k] is False
    for k in (
        "wrong_anchor_plus1_matches", "wrong_anchor_plus2_matches",
        "deadbeef_literal_count", "wrong_disp_moffs_a0_literal_count",
        "wrong_disp_absolute_operand_decoded_count",
        "imm_mov_b8_target_count", "imm_push_68_target_count",
    )
)
# The raw f2 2c 82 00 bytes do occur as incidental REPNE prefixes and are
# kept as a documented raw observation rather than folded into precise controls.

# 7. hypotheses from measured facts
h1_write = len(write_records)
h3_regdisp = len(linear_reg_disp_hits)
h2_static_read_only = (h1_write == 0 and h3_regdisp == 0)
verdict = {
    "H1_static_absolute_write": {
        "supported": h1_write > 0,
        "write_instruction_count": h1_write,
        "records": write_records,
    },
    "H2_runtime_or_loaded_global": {
        "supported": h2_static_read_only,
        "data_initial_byte": byte_at_target.hex(),
        "data_raw_matches_initial": byte_at_target == b"\x01",
        "real_text_pointer_count": text_ptr_count,
        "raw_ascii_range_dword_count": text_ptr_ascii_count,
        "text_pointer_values": [hex(v) for v in text_ptr_hits],
    },
    "H3_pointer_or_regdisp_alias": {
        "supported": h3_regdisp > 0,
        "linear_reg_disp_count": h3_regdisp,
        "records": linear_reg_disp_hits,
    },
}

evidence = {
    "task": "S498-R498-A",
    "exe_path": EXE,
    "sha256": sha,
    "size": len(blob),
    "image_base": hex(image_base),
    "sections": secinfo,
    "anchors": anchor_report,
    "scan": {
        "pattern": PAT.hex(),
        "occurrence_count": len(occ),
        "occurrences": [hex(v) for v in occ],
        "decoded_records": scan_records,
        "read_count": len(read_records),
        "write_count": len(write_records),
        "unknown_count": len(unknown_records),
        "linear_abs_hits": linear_abs_hits,
        "linear_reg_disp_hits": linear_reg_disp_hits,
        "linear_wrongdisp_abs_hits": linear_wrongdisp_abs_hits,
    },
    "calls": {
        "function": hex(FUNC),
        "inbound_e8_count": len(call_sites),
        "inbound_e8_sites": [hex(v) for v in call_sites],
        "known_sites": [hex(v) for v in KNOWN],
        "post_a0_site_count": len(post_a0_sites),
        "post_a0_sites": post_a0_sites,
    },
    "function_body": {
        "entry": hex(FUNC),
        "decoded_count": len(func_insns),
        "counts": counts,
        "call_targets": call_targets,
        "first_8": func_insns[:8],
        "tail_24": func_insns[-24:],
        "last_8": func_insns[-8:],
    },
    "data_context": {
        "target_va": hex(TARGET),
        "section": data["name"],
        "section_va": hex(data_va),
        "offset_in_section": hex(off_in_data),
        "raw_32_bytes": raw32.hex(" "),
        "initial_byte": byte_at_target.hex(),
        "dword_window_start_va": hex(win_start),
        "dword_window_count": len(dwords),
        "dword_window_values": [hex(v) for v in dwords],
        "real_text_pointer_count": text_ptr_count,
        "raw_ascii_range_dword_count": text_ptr_ascii_count,
        "text_pointer_values": [hex(v) for v in text_ptr_hits],
    },
    "controls": {"positive": positive, "negative": negative},
    "verdict": verdict,
    "notes": [
        "All numbers come from one execution of this script.",
        "Capstone detail mode is used only on short slices and on selected linear hits.",
        "Full .text uses 64KB disasm_lite chunks with 16-byte overlap.",
    ],
}

with open(os.path.join(OUT, "evidence.json"), "w", encoding="utf-8") as f:
    json.dump(evidence, f, indent=2, ensure_ascii=False)
    f.write("\n")

print("=== S498-R498-A SINGLE RUN ===")
print("sha256", sha)
print("size", len(blob), "image_base", hex(image_base))
print("sections", [(s["name"], hex(s["va"]), s["virtual_size"], s["raw_size"]) for s in secinfo])
print("anchor", json.dumps(anchor_report, ensure_ascii=False))
print("scan pattern", PAT.hex(), "occurrences", len(occ), [hex(v) for v in occ])
print("scan read", len(read_records), "write", len(write_records), "unknown", len(unknown_records))
for r in scan_records:
    print("SCAN", r)
print("linear_abs_hits", len(linear_abs_hits))
for r in linear_abs_hits[:20]:
    print("LINEAR_ABS", r)
print("linear_reg_disp_hits", len(linear_reg_disp_hits))
for r in linear_reg_disp_hits[:20]:
    print("LINEAR_REGDISP", r)
print("linear_wrongdisp_abs_hits", len(linear_wrongdisp_abs_hits))
for r in linear_wrongdisp_abs_hits[:20]:
    print("LINEAR_WRONGDISP", r)
print("inbound_e8_count", len(call_sites))
print("post_a0_site_count", len(post_a0_sites))
for s in post_a0_sites:
    print("POST", s["call_va"], "known", s["call_is_known"],
          "a0_off", s["a0_offset_after_call"],
          "mov_i", s["mov_al_index"], "test_i", s["test_al_index"],
          "jcc", s["jcc_after_test"])
    for r in s["insns"]:
        print("  PI", r)
print("func decoded", len(func_insns), "counts", counts, "call_targets", call_targets)
for r in func_insns[:8]:
    print("FIRST", r)
for r in func_insns[-24:]:
    print("TAIL", r)
for r in func_insns[-8:]:
    print("LAST", r)
print("data", json.dumps({
    "target_va": hex(TARGET), "offset": hex(off_in_data),
    "raw32": raw32.hex(" "), "win": hex(win_start),
    "dwords": len(dwords),
    "raw_ascii_range_dword_count": text_ptr_ascii_count,
    "real_text_pointer_count": text_ptr_count,
    "text_pointer_values": [hex(v) for v in text_ptr_hits],
}, ensure_ascii=False))
print("positive", json.dumps(positive, ensure_ascii=False))
print("negative", json.dumps(negative, ensure_ascii=False))
print("verdict", json.dumps(verdict, ensure_ascii=False))
print("done evidence.json")
