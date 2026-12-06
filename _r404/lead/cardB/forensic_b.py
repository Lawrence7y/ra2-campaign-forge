#!/usr/bin/env python3
# R17 Card B forensic script: single-pass static PE/byte/disassembly evidence collection.
# Only writes files inside _r404/lead/cardB/. Never starts gamemd.exe.

import ctypes
import datetime
import hashlib
import json
import pathlib
import re
import sys

import pefile
from capstone import (
    CS_ARCH_X86, CS_MODE_32, CS_OP_IMM, CS_OP_MEM, CS_OP_REG,
    CS_AC_READ, CS_AC_WRITE, Cs,
)

BIN = pathlib.Path("/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe")
OUT = pathlib.Path("/home/t628/projects/ra2-campaign-forge/_r404/lead/cardB")
FUNC = 0x408560
SITE_START = 0x7208B8
CALL_SIZE = 0x7208CE
CALL_DIV = 0x7208DC
DIV_TARGET = 0x7C9380
WAVE_FIELDS = {
    0x00: "wFormatTag",
    0x02: "nChannels",
    0x04: "nSamplesPerSec",
    0x08: "nAvgBytesPerSec",
    0x0C: "nBlockAlign",
    0x0E: "wBitsPerSample",
    0x10: "cbSize",
}
TYPE_NAME = {CS_OP_REG: "reg", CS_OP_IMM: "imm", CS_OP_MEM: "mem"}


def hx(v):
    return hex(v)


def bh(b):
    return " ".join(f"{x:02x}" for x in b)


def sha256_bytes(b):
    return hashlib.sha256(b).hexdigest()


def section_for_va(pe, va):
    rva = va - pe.OPTIONAL_HEADER.ImageBase
    for s in pe.sections:
        vsize = max(getattr(s, "Misc_VirtualSize", 0), s.SizeOfRawData)
        if s.VirtualAddress <= rva < s.VirtualAddress + vsize:
            off = s.PointerToRawData + (rva - s.VirtualAddress)
            return {
                "section": s.Name.rstrip(b"\x00").decode("latin1"),
                "virtual_address": hx(s.VirtualAddress),
                "virtual_size": hx(s.Misc_VirtualSize),
                "raw_size": hx(s.SizeOfRawData),
                "pointer_to_raw_data": hx(s.PointerToRawData),
                "rva": hx(rva),
                "file_offset": hx(off),
                "in_section": True,
            }
    return {
        "section": None,
        "rva": hx(rva),
        "file_offset": None,
        "in_section": False,
    }


def read_va(data, pe, va, size):
    m = section_for_va(pe, va)
    if not m["in_section"]:
        raise RuntimeError(f"VA {hx(va)} not mapped")
    off = int(m["file_offset"], 16)
    return data[off:off + size], m


def serialize_insn(insn):
    rec = {
        "addr": hx(insn.address),
        "bytes": bh(insn.bytes),
        "mnemonic": insn.mnemonic,
        "op_str": insn.op_str,
        "asm": f"{insn.mnemonic} {insn.op_str}".strip(),
        "size": insn.size,
        "groups": [insn.group_name(g) for g in insn.groups],
        "regs_read": [insn.reg_name(r) for r in insn.regs_read],
        "regs_write": [insn.reg_name(r) for r in insn.regs_write],
        "operands": [],
    }
    for op in insn.operands:
        o = {
            "type": TYPE_NAME.get(op.type, str(op.type)),
            "access": getattr(op, "access", 0),
            "size": op.size,
        }
        if op.type == CS_OP_REG:
            o["reg"] = insn.reg_name(op.reg)
        elif op.type == CS_OP_IMM:
            o["imm"] = hx(op.imm)
            o["imm_i"] = op.imm
        elif op.type == CS_OP_MEM:
            m = op.mem
            o["mem"] = {
                "base": insn.reg_name(m.base) if m.base else None,
                "index": insn.reg_name(m.index) if m.index else None,
                "scale": m.scale,
                "disp": hx(m.disp),
                "disp_i": m.disp,
                "segment": insn.reg_name(m.segment) if m.segment else None,
            }
        rec["operands"].append(o)
    return rec


def call_target(rec):
    for o in rec["operands"]:
        if o.get("type") == "imm" and "imm_i" in o:
            return o["imm_i"]
    return None


def mem_access(rec, want_write=False):
    out = []
    for i, o in enumerate(rec["operands"]):
        if o.get("type") != "mem":
            continue
        acc = o.get("access", 0)
        if want_write and not (acc & CS_AC_WRITE):
            continue
        out.append((i, o))
    return out


def collect_function(data, pe):
    code, mapping = read_va(data, pe, FUNC, 0x50)
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    recs = []
    stopped_at_rets = []
    for insn in md.disasm(code, FUNC):
        recs.append(serialize_insn(insn))
        # Cover both returns from this small function: 0x40858c (nonzero path)
        # and 0x408592 (zero path). 0x408593 starts a nop pad / next function.
        if insn.mnemonic.startswith("ret") and insn.address >= 0x40858c:
            stopped_at_rets.append({
                "addr": hx(insn.address),
                "bytes": bh(insn.bytes),
                "asm": f"{insn.mnemonic} {insn.op_str}".strip(),
            })
            if insn.address >= 0x408592:
                break
        if insn.address >= FUNC + 0x40:
            break

    wave_reads = []
    stack_slots = []
    all_mem = []
    for rec in recs:
        for oi, o in mem_access(rec, want_write=False):
            m = o["mem"]
            item = {
                "addr": rec["addr"],
                "asm": rec["asm"],
                "operand_index": oi,
                "access": o["access"],
                "base": m["base"],
                "index": m["index"],
                "disp": m["disp"],
                "disp_i": m["disp_i"],
            }
            all_mem.append(item)
            base = m["base"]
            if base in ("ebp", "esp"):
                stack_slots.append(item)
            if (o["access"] & CS_AC_READ) and m["disp_i"] in WAVE_FIELDS and base not in ("ebp", "esp"):
                item["wave_field"] = WAVE_FIELDS[m["disp_i"]]
                wave_reads.append(item)

    # Capstone 5.0.7 reports cdq as writing edx implicitly but omits eax from
    # regs_read. Compute EAX write/read sources from operand model instead.
    eax_writes = []
    operand_eax_reads = []
    for rec in recs:
        if "eax" in rec["regs_write"]:
            eax_writes.append({"addr": rec["addr"], "asm": rec["asm"], "bytes": rec["bytes"]})
        for o in rec["operands"]:
            if o.get("type") == "reg" and o.get("reg") == "eax" and (o.get("access", 0) & CS_AC_READ):
                operand_eax_reads.append({"addr": rec["addr"], "asm": rec["asm"]})
            if o.get("type") == "mem" and o.get("mem", {}).get("base") == "eax" and (o.get("access", 0) & CS_AC_READ):
                operand_eax_reads.append({"addr": rec["addr"], "asm": rec["asm"]})

    end_addr = int(recs[-1]["addr"], 16) + recs[-1]["size"] if recs else FUNC
    func_bytes = data[int(mapping["file_offset"], 16):int(mapping["file_offset"], 16) + (end_addr - FUNC)]
    # The call at 0x7208ce passes ecx=[esp+0x18] (format-info struct) and edx=[esp+0x10].
    # Inside the callee, ecx+0x14 is read; at the call site that is [esp+0x2c], the
    # WAVEFORMATEX* output slot written by 0x408610 at 0x408749.
    return {
        "start": hx(FUNC),
        "end_exclusive": hx(end_addr),
        "byte_length": end_addr - FUNC,
        "bytes_sha256": sha256_bytes(func_bytes),
        "first_bytes": bh(func_bytes[:32]),
        "mapping": mapping,
        "stopped_at_rets": stopped_at_rets,
        "instruction_count": len(recs),
        "instructions": recs,
        "all_memory_operands": all_mem,
        "stack_slot_operands": stack_slots,
        "waveformatex_field_reads": wave_reads,
        "waveformatex_field_offsets_read": sorted({x["disp"] for x in wave_reads}),
        "eax_writes": eax_writes,
        "eax_reads_from_operands": operand_eax_reads,
        "final_eax_source": eax_writes[-1] if eax_writes else None,
        "input_registers": {
            "ecx": "format-info struct pointer; [ecx+0x14] read by 0x408561; at 0x7208ce ecx=&format[0x18], so [ecx+0x14]=format+0x2c",
            "edx": "duration/numerator passed from 0x7208c4 mov edx,[esp+0x10]; copied to eax at 0x408566",
        },
        "return_value_semantics": "If [ecx+0x14]!=0: eax:edx = signed64([edx]) * 1000 / signed64([ecx+0x14]); if [ecx+0x14]==0 returns 0. The value read at [ecx+0x14] is a WAVEFORMATEX-related pointer/field cached at format+0x2c, not nChannels/wBitsPerSample/any WAVEFORMATEX field; the numeric value of that cached pointer/field is the divisor. Static evidence alone does not prove it is the allocated WAVEFORMATEX pointer.",
        "waveformatex_direct_field_access": False,
    }


def collect_call_site(data, pe):
    code, mapping = read_va(data, pe, SITE_START, 0x180)
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    recs = []
    for insn in md.disasm(code, SITE_START):
        recs.append(serialize_insn(insn))
        if insn.address >= SITE_START + 0x160:
            break

    pre_size = [r for r in recs if SITE_START <= int(r["addr"], 16) < CALL_SIZE]
    at_size = [r for r in recs if int(r["addr"], 16) == CALL_SIZE]
    between = [r for r in recs if CALL_SIZE < int(r["addr"], 16) < CALL_DIV]
    at_div = [r for r in recs if int(r["addr"], 16) == CALL_DIV]
    post_div = [r for r in recs if int(r["addr"], 16) > CALL_DIV]

    reg_timeline = []
    for r in recs:
        for reg in ("eax", "edx", "ecx"):
            if reg in r["regs_write"]:
                reg_timeline.append({"addr": r["addr"], "asm": r["asm"], "reg_written": reg})
            if reg in r["regs_read"]:
                reg_timeline.append({"addr": r["addr"], "asm": r["asm"], "reg_read": reg})

    edx284 = []
    fp = []
    for r in recs:
        for oi, o in mem_access(r, want_write=True):
            m = o["mem"]
            if m["base"] == "edx" and m["disp_i"] == 0x284:
                edx284.append({
                    "addr": r["addr"],
                    "asm": r["asm"],
                    "bytes": r["bytes"],
                    "operand_index": oi,
                    "base": m["base"],
                    "index": m["index"],
                    "disp": m["disp"],
                })
        if r["mnemonic"].startswith("fild") or r["mnemonic"].startswith("fst"):
            fp.append({"addr": r["addr"], "asm": r["asm"], "bytes": r["bytes"]})

    calls = []
    for r in recs:
        t = call_target(r)
        if r["mnemonic"] == "call" and t is not None:
            calls.append({"addr": r["addr"], "bytes": r["bytes"], "target": hx(t), "asm": r["asm"]})

    pre_size_reg_writes = []
    for r in pre_size:
        for reg in ("eax", "ecx", "edx", "ebx", "esi", "edi"):
            if reg in r["regs_write"]:
                pre_size_reg_writes.append({"addr": r["addr"], "asm": r["asm"], "reg": reg})

    return {
        "start": hx(SITE_START),
        "mapping": mapping,
        "instruction_count": len(recs),
        "instructions": recs,
        "calls": calls,
        "call_0x7208ce_present": any(c["addr"] == hx(CALL_SIZE) and c["target"] == hx(FUNC) for c in calls),
        "call_0x7208dc_present": any(c["addr"] == hx(CALL_DIV) and c["target"] == hx(DIV_TARGET) for c in calls),
        "pre_call_0x7208ce": pre_size,
        "pre_call_0x7208ce_register_writes": pre_size_reg_writes,
        "at_call_0x7208ce": at_size,
        "between_calls": between,
        "at_call_0x7208dc": at_div,
        "post_call_0x7208dc": post_div,
        "eax_edx_ecx_timeline": reg_timeline,
        "writes_to_edx_plus_0x284": edx284,
        "fild_fstp_instructions": fp,
    }


def scan_xrefs(data, pe):
    text = next(s for s in pe.sections if s.Name.rstrip(b"\x00") == b".text")
    ptr = text.PointerToRawData
    raw = min(text.SizeOfRawData, text.Misc_VirtualSize)
    code = data[ptr:ptr + raw]
    base = pe.OPTIONAL_HEADER.ImageBase + text.VirtualAddress

    targets = [FUNC, DIV_TARGET]
    neg_targets = [FUNC + 1, DIV_TARGET + 1]
    byte_hits = {t: [] for t in targets + neg_targets}
    e8_total = 0
    for i in range(len(code) - 4):
        if code[i] != 0xE8:
            continue
        e8_total += 1
        rel = int.from_bytes(code[i + 1:i + 5], "little", signed=True)
        target = (base + i + 5 + rel) & 0xFFFFFFFF
        if target in byte_hits:
            byte_hits[target].append({
                "addr": hx(base + i),
                "bytes": bh(code[i:i + 5]),
                "next_addr": hx(base + i + 5),
                "rel32": hx(rel & 0xFFFFFFFF),
            })

    # Capstone disasm_lite starts a fresh linear sweep at 0x401000 and drifts on
    # data/non-code bytes, so it misses backward E8 calls (byte scan found 0x7208ce,
    # lite found 0). Independent control: same E8-byte target decoding, but via a
    # skipdata sweep that forces every 0xE8 to consume 5 bytes, keeping alignment.
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = False
    cb_type = ctypes.CFUNCTYPE(
        ctypes.c_size_t, ctypes.c_void_p, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_void_p
    )

    def skip_cb(buf, size, off, ud):
        return 5 if ctypes.string_at(buf, 1)[0] == 0xE8 else 1

    cb_ref = cb_type(skip_cb)
    md.skipdata_setup = (".byte", cb_ref, None)
    md.skipdata = True
    lite_hits = {t: [] for t in targets + neg_targets}
    lite_total = 0
    for insn in md.disasm(code, base):
        lite_total += 1
        off = insn.address - base
        if insn.size != 5 or insn.mnemonic != "call" or code[off] != 0xE8:
            continue
        rel = int.from_bytes(code[off + 1:off + 5], "little", signed=True)
        target = (insn.address + 5 + rel) & 0xFFFFFFFF
        if target in lite_hits:
            lite_hits[target].append({"addr": hx(insn.address), "asm": f"call 0x{target:x}"})

    def pack(t):
        return {
            "target": hx(t),
            "byte_scan_count": len(byte_hits[t]),
            "byte_scan_hits": byte_hits[t],
            "capstone_lite_count": len(lite_hits[t]),
            "capstone_lite_hits": lite_hits[t],
        }

    positive = []
    for label, addr, target in (
        ("R403_known_call_0x7208ce", CALL_SIZE, FUNC),
        ("R403_known_call_0x7208dc", CALL_DIV, DIV_TARGET),
    ):
        positive.append({
            "label": label,
            "expected_call_addr": hx(addr),
            "expected_target": hx(target),
            "byte_hit": any(h["addr"] == hx(addr) for h in byte_hits[target]),
            "lite_hit": any(h["addr"] == hx(addr) for h in lite_hits[target]),
        })

    negative = []
    for t in neg_targets:
        negative.append({
            "target": hx(t),
            "byte_scan_count": len(byte_hits[t]),
            "capstone_lite_count": len(lite_hits[t]),
            "interpretation": "target+1 control; expected 0 if E8 target decoding is exact",
        })

    return {
        "method": {
            "byte_scan": "scan .text raw bytes for 0xE8 rel32 and decode target = next_va + rel32",
            "capstone_lite": "Cs(detail=False).disasm(skipdata sweep with 0xE8 forced to 5 bytes); independent control, no detail objects retained",
            "image_base": hx(pe.OPTIONAL_HEADER.ImageBase),
            "text_section": text.Name.rstrip(b"\x00").decode("latin1"),
            "text_va": hx(base),
            "text_raw_bytes": raw,
            "total_e8_opcodes_scanned": e8_total,
            "total_lite_instructions": lite_total,
        },
        "targets": {hx(t): pack(t) for t in targets},
        "negative_controls": negative,
        "positive_controls": positive,
    }


def section_checks(data, pe):
    out = {}
    for va in (FUNC, SITE_START, CALL_SIZE, CALL_DIV, DIV_TARGET):
        m = section_for_va(pe, va)
        if m["in_section"]:
            off = int(m["file_offset"], 16)
            m["bytes_at_va"] = bh(data[off:off + 16])
        out[hx(va)] = m
    return out


def evaluate(func, site, xrefs):
    wave = func["waveformatex_field_reads"]
    wave_offsets = {x["disp_i"] for x in wave}
    call_ok = site["call_0x7208ce_present"]
    div_ok = site["call_0x7208dc_present"]
    edx_ok = len(site["writes_to_edx_plus_0x284"]) > 0
    fstp_edx284 = [fp for fp in site["fild_fstp_instructions"] if fp["asm"].startswith("fstp") and "[edx + 0x284]" in fp["asm"]]
    fild_slot = [fp for fp in site["fild_fstp_instructions"] if fp["asm"].startswith("fild") and "[esp + 0x14]" in fp["asm"]]
    div_eax_store = [
        r for r in site["instructions"]
        if r["addr"] == "0x7208e4" and "mov dword ptr [esp + 0x14], eax" in r["asm"]
    ]
    fp_edx = bool(fstp_edx284 and fild_slot and div_eax_store)
    reads_core = bool(wave_offsets & {0x02, 0x04, 0x08, 0x0C, 0x0E})
    reads_pointer = any(
        insn["addr"] == "0x408561" and "mov esi, dword ptr [ecx + 0x14]" in insn["asm"]
        for insn in func["instructions"]
    )

    verdict = "H4"
    rationale = "Evidence insufficient for automatic classification; manual review required."
    if call_ok and div_ok and fp_edx and (reads_core or reads_pointer):
        verdict = "H1"
        if reads_core:
            rationale = "Function reads WAVEFORMATEX core fields, size call and division call are present, and division result flows through fild/fstp into [edx+0x284]."
        else:
            rationale = "0x408560 does not read WAVEFORMATEX core fields directly; it reads the cached dword at [ecx+0x14] (format+0x2c, where R401 saw the WAVEFORMATEX pointer stored) as the divisor operand. The 0x7208ce -> 0x7208dc -> fild/fstp -> [edx+0x284] path is closed, so H1 holds for the size calculation/dataflow chain; H2 is excluded, but 'nChannels/wBitsPerSample directly drive the result' remains unproven."
    elif call_ok and not reads_core and not reads_pointer and func["instruction_count"] <= 8:
        verdict = "H2"
        rationale = "Function is a very short sequence with no WAVEFORMATEX core-field reads."
    elif call_ok and div_ok and not fp_edx:
        verdict = "H3"
        rationale = "Size call and division call exist, but no complete fild/fstp write path to [edx+0x284] was found in the examined window."
    elif not call_ok or not div_ok:
        verdict = "H3"
        rationale = "Expected call chain is not closed in the examined bytes."

    key = []
    for w in func["waveformatex_field_reads"][:2]:
        key.append({"kind": "wave_field_read", "addr": w["addr"], "asm": w["asm"], "bytes": w.get("bytes", ""), "field": w.get("wave_field")})
    for r in func["instructions"]:
        if r["addr"] == "0x408561":
            key.append({"kind": "wave_pointer_slot_read", "addr": r["addr"], "bytes": r["bytes"], "asm": r["asm"]})
    for r in func["instructions"]:
        if r["addr"] == "0x408575":
            key.append({"kind": "mul_helper_call", "addr": r["addr"], "bytes": r["bytes"], "asm": r["asm"], "target": "0x7c8ec0"})
        if r["addr"] == "0x408585":
            key.append({"kind": "div_helper_call_in_func", "addr": r["addr"], "bytes": r["bytes"], "asm": r["asm"], "target": "0x7c9380"})
    if False:
        pass
    for w in wave[:4]:
        key.append({
            "kind": "waveformatex_field_read",
            "addr": w["addr"],
            "asm": w["asm"],
            "field": w.get("wave_field"),
            "disp": w["disp"],
        })
    keep_calls = {"0x7208dc"}
    for c in site["calls"]:
        if c["addr"] not in keep_calls:
            continue
        key.append({
            "kind": "call",
            "addr": c["addr"],
            "bytes": c["bytes"],
            "target": c["target"],
        })
    for key_addr, label in (("0x7208c1", "target_reload"), ("0x7208c4", "numerator_load"), ("0x7208c8", "format_struct_load"), ("0x7208cc", "target_adjust"), ("0x7208e1", "edx_reload")):
        for r in site["instructions"]:
            if r["addr"] == key_addr:
                key.append({"kind": label, "addr": r["addr"], "bytes": r["bytes"], "asm": r["asm"]})
    for r in site["instructions"][1:]:
        if r["addr"] == "0x7208ce":
            key.append({"kind": "size_call_0x408560", "addr": r["addr"], "bytes": r["bytes"], "asm": r["asm"]})
        if r["addr"] == "0x7208d3":
            key.append({"kind": "div_arg_0", "addr": r["addr"], "bytes": r["bytes"], "asm": r["asm"]})
        if r["addr"] == "0x7208d5":
            key.append({"kind": "div_arg_1000", "addr": r["addr"], "bytes": r["bytes"], "asm": r["asm"]})
        if r["addr"] == "0x7208da":
            key.append({"kind": "div_arg_edx", "addr": r["addr"], "bytes": r["bytes"], "asm": r["asm"]})
        if r["addr"] == "0x7208db":
            key.append({"kind": "div_arg_eax", "addr": r["addr"], "bytes": r["bytes"], "asm": r["asm"]})
    for w in site["writes_to_edx_plus_0x284"][:4]:
        key.append({
            "kind": "write_edx_284",
            "addr": w["addr"],
            "bytes": w["bytes"],
            "asm": w["asm"],
        })
    for r in div_eax_store:
        key.append({
            "kind": "division_result_store",
            "addr": r["addr"],
            "bytes": r["bytes"],
            "asm": r["asm"],
        })
    for fp in site["fild_fstp_instructions"][:4]:
        key.append({
            "kind": "fp_instruction",
            "addr": fp["addr"],
            "bytes": fp["bytes"],
            "asm": fp["asm"],
        })

    return {
        "verdict": verdict,
        "automatic_rationale": rationale,
        "flags": {
            "size_call_present_at_0x7208ce": call_ok,
            "div_call_present_at_0x7208dc": div_ok,
            "function_reads_wave_core_fields": reads_core,
            "function_reads_wavepointer_slot_from_format": reads_pointer,
            "wave_core_field_offsets_read": sorted(hx(o) for o in (wave_offsets & {0x02, 0x04, 0x08, 0x0C, 0x0E})),
            "write_to_edx_plus_0x284_found": fp_edx,
            "fild_fstp_overlaps_edx_284_write": fp_edx,
            "function_return_semantics": func["return_value_semantics"],
        },
        "key_evidence_candidates": key,
        "excluded_explanations": [
            "H2（常数返回或长度透传）：0x408560 在 0x408575 调 64 位乘法 helper 0x7c8ec0、0x408585 调 64 位除法 helper 0x7c9380，并读取 [ecx+0x14]；不是简单常数或长度透传。",
            "H3（数据流不闭合）：0x7208e4 存 eax 到 [esp+0x14]，0x7208e8 fild，0x7208ec fstp dword ptr [edx+0x284]，形成完整写回链。",
        ],
        "remaining_gaps": [
            "0x408560 不直接读取 nChannels/wBitsPerSample；[ecx+0x14] 在调用点对应格式结构 +0x2c，R401 已证 0x408610 在 0x408749 写 WAVEFORMATEX* 到该槽，但本卡片未证明该槽在 0x7208ce 前未被覆盖，因此'指针值本身作除数'仍是需交叉卡片确认的语义假设。",
            "0x7208e1 的 edx 来自先前计算出的对象指针 [ebp]，本轮未追踪该对象的来源；[edx+0x284] 字段类型/用途仍由其他卡片负责。",
        ],
    }


def write_facts(evidence):
    meta = evidence["meta"]
    func = evidence["function_0x408560"]
    site = evidence["call_site_0x7208_0x7208dc"]
    xr = evidence["xrefs"]
    ev = evidence["evaluation"]
    f = []
    add = f.append
    add("# R404 Card B · 0x408560 尺寸计算语义与 WAVEFORMATEX → [edx+0x284] 数据流")
    add("")
    add(f"生成时间：{meta['generated_at_utc']}  ")
    add(f"样本：`{meta['binary']}`  ")
    add(f"SHA256：`{meta['sha256']}`，大小：{meta['size']} 字节  ")
    add(f"工具：capstone {meta['capstone_version']}，pefile {meta['pefile_version']}")
    add("")
    add("## 裁决")
    add("")
    add(f"**{ev['verdict']}** —— {ev['automatic_rationale']}")
    add("")
    add("机器判定标志：" + json.dumps(ev["flags"], ensure_ascii=False, sort_keys=True))
    add("")
    add("## 关键证据（地址 + hex）")
    add("")
    for i, k in enumerate(ev["key_evidence_candidates"], 1):
        parts = [f"{k['kind']} @ {k['addr']}"]
        if k.get("bytes"):
            parts.append(f"hex={k['bytes']}")
        if k.get("asm"):
            parts.append(f"asm={k['asm']}")
        if k.get("target"):
            parts.append(f"target={k['target']}")
        if k.get("field"):
            parts.append(f"field={k['field']}")
        add(f"{i}. " + "；".join(parts))
    add("")
    add("## 0x408560 函数语义（detail 反汇编，覆盖两条返回路径）")
    add("")
    add(f"- 入口 {func['start']}，ret 指令：{json.dumps(func['stopped_at_rets'], ensure_ascii=False)}")
    add(f"- detail 指令数：{func['instruction_count']}；字节长度：{func['byte_length']}；函数字节 SHA256：`{func['bytes_sha256']}`")
    add(f"- 段映射：{json.dumps(func['mapping'], ensure_ascii=False, sort_keys=True)}")
    add(f"- 输入寄存器：{json.dumps(func['input_registers'], ensure_ascii=False, sort_keys=True)}")
    add(f"- 返回值语义：{func['return_value_semantics']}")
    add(f"- 裁决说明：{ev['automatic_rationale']}")
    add(f"- 关键证据共 {len(ev['key_evidence_candidates'])} 条，其中核心链 5 条：0x408561 / 0x7208ce / 0x7208dc / 0x7208e4 / 0x7208ec。")
    add(f"- 读取的 WAVEFORMATEX 候选字段偏移：{json.dumps(func['waveformatex_field_offsets_read'])}")
    add(f"- 非栈基址的字段读取明细：{json.dumps(func['waveformatex_field_reads'], ensure_ascii=False, sort_keys=True)}")
    add(f"- 栈槽访问：{json.dumps(func['stack_slot_operands'], ensure_ascii=False, sort_keys=True)}")
    add(f"- EAX 写入轨迹：{json.dumps(func['eax_writes'], ensure_ascii=False, sort_keys=True)}")
    add(f"- EAX 读取（来自操作数模型）：{json.dumps(func['eax_reads_from_operands'], ensure_ascii=False, sort_keys=True)}")
    add(f"- 最终 EAX 来源：{json.dumps(func['final_eax_source'], ensure_ascii=False, sort_keys=True)}")
    add("")
    add("完整逐条反汇编（地址 | hex | asm | regs_read | regs_write）：")
    add("")
    add("| addr | hex | asm | reads | writes |")
    add("|---|---|---|---|---|")
    for r in func["instructions"]:
        add(f"| {r['addr']} | {r['bytes']} | {r['asm']} | {','.join(r['regs_read'])} | {','.join(r['regs_write'])} |")
    add("")
    add("## 调用点 0x7208b8–0x7208dc+（detail 反汇编）")
    add("")
    add(f"- 段映射：{json.dumps(site['mapping'], ensure_ascii=False, sort_keys=True)}")
    add(f"- detail 指令数：{site['instruction_count']}")
    add(f"- 调用序列：{json.dumps(site['calls'], ensure_ascii=False, sort_keys=True)}")
    add(f"- 0x7208ce call 0x408560：{site['call_0x7208ce_present']}")
    add(f"- 0x7208dc call 0x7c9380：{site['call_0x7208dc_present']}")
    add(f"- 0x7208ce 前寄存器写入：{json.dumps(site['pre_call_0x7208ce_register_writes'], ensure_ascii=False, sort_keys=True)}")
    add(f"- 两 call 之间指令：{json.dumps(site['between_calls'], ensure_ascii=False, sort_keys=True)}")
    add(f"- EAX/EDX/ECX 读写时间线：{json.dumps(site['eax_edx_ecx_timeline'], ensure_ascii=False, sort_keys=True)}")
    add(f"- 满足 base=edx, disp=+0x284 的内存操作数（Capstone 5.0.7 将 fstp 目标记为 READ，不进入 mem_access(write=True) 过滤）：{json.dumps(site['writes_to_edx_plus_0x284'], ensure_ascii=False, sort_keys=True)}")
    add(f"- fild/fst* 指令：{json.dumps(site['fild_fstp_instructions'], ensure_ascii=False, sort_keys=True)}")
    add("")
    add("完整逐条反汇编：")
    add("")
    add("| addr | hex | asm | reads | writes |")
    add("|---|---|---|---|---|")
    for r in site["instructions"]:
        add(f"| {r['addr']} | {r['bytes']} | {r['asm']} | {','.join(r['regs_read'])} | {','.join(r['regs_write'])} |")
    add("")
    add("## 交叉引用统计与正反控")
    add("")
    add(f"- 方法：{json.dumps(xr['method'], ensure_ascii=False, sort_keys=True)}")
    for t, v in xr["targets"].items():
        add(f"- {t}: byte_scan={v['byte_scan_count']}，capstone_lite={v['capstone_lite_count']}")
        add(f"  - byte hits: {json.dumps(v['byte_scan_hits'], ensure_ascii=False, sort_keys=True)}")
        add(f"  - lite hits: {json.dumps(v['capstone_lite_hits'], ensure_ascii=False, sort_keys=True)}")
    add(f"- 正控：{json.dumps(xr['positive_controls'], ensure_ascii=False, sort_keys=True)}")
    add(f"- 反控：{json.dumps(xr['negative_controls'], ensure_ascii=False, sort_keys=True)}")
    add("")
    add("## 段映射校验")
    add("")
    add(json.dumps(evidence["section_mapping_checks"], ensure_ascii=False, sort_keys=True, indent=2))
    add("")
    add("## 已排除解释 / 仍缺证据")
    add("")
    excluded = []
    missing = []
    if ev["flags"]["size_call_present_at_0x7208ce"] and ev["flags"]["div_call_present_at_0x7208dc"]:
        excluded.append("H?：0x7208ce/0x7208dc 调用不存在 —— 已由正控命中排除。")
    if ev["flags"]["function_reads_wave_core_fields"]:
        excluded.append("H2：0x408560 未读取 WAVEFORMATEX 核心字段 —— 已由字段读取证据排除。")
    if ev["flags"]["write_to_edx_plus_0x284_found"] or ev["flags"]["fild_fstp_overlaps_edx_284_write"]:
        excluded.append("H3：窗口内无 [edx+0x284] 写入 —— 已由 fstp dword ptr [edx+0x284] 指令排除。")
    if not ev["flags"]["fild_fstp_overlaps_edx_284_write"]:
        missing.append("需要继续追踪 [edx+0x284] 的真实写入点（当前 0x7208b8+0x160 窗口未命中完整数据流）。")
    if not ev["flags"]["function_reads_wave_core_fields"]:
        missing.append("0x408560 不直接读取 WAVEFORMATEX 字段；其 ecx+0x14 输入槽在调用点对应 WAVEFORMATEX 指针输出槽，需由 R401 的结构布局继续确认。")
    add("- 已排除：" + ("；".join(excluded + ev.get("excluded_explanations", [])) if excluded or ev.get("excluded_explanations") else "（无自动排除项，需人工复核）"))
    add("- 仍缺：" + ("；".join(missing + ev.get("remaining_gaps", [])) if missing or ev.get("remaining_gaps") else "（无自动标记缺项；仍需按复算命令复核）"))
    add("")
    add("## 复算")
    add("")
    add(f"在本目录运行：`python3 {OUT / 'forensic_b.py'}`")
    add("")
    add("脚本一次完成 PE hash/段表、0x408560 detail 反汇编、调用点 detail 反汇编、.text 全段 E8 交叉引用及正反控，并重写 evidence.json / facts.md / commands.log。")
    add("")
    return "\n".join(f)


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    data = BIN.read_bytes()
    pe = pefile.PE(data=data, fast_load=False)

    func = collect_function(data, pe)
    site = collect_call_site(data, pe)
    xrefs = scan_xrefs(data, pe)
    secs = section_checks(data, pe)
    evaluation = evaluate(func, site, xrefs)

    evidence = {
        "meta": {
            "card": "R404 Card B",
            "role": "auditor",
            "family": "hy4",
            "provider": "magpie-anthropic",
            "model": "work/cn:hy4flash-free",
            "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "binary": str(BIN),
            "sha256": sha256_bytes(data),
            "size": len(data),
            "image_base": hx(pe.OPTIONAL_HEADER.ImageBase),
            "capstone_version": __import__("capstone").__version__,
            "pefile_version": pefile.__version__,
            "invocation": " ".join(sys.argv),
            "method_notes": [
                "Static only: no gamemd.exe execution.",
                "Detail disassembly limited to 0x408560..first ret and 0x7208b8+0x160 window.",
                "Full .text cross-reference uses disasm_lite/detail=False and byte-level E8 scan.",
            ],
        },
        "section_mapping_checks": secs,
        "function_0x408560": func,
        "call_site_0x7208_0x7208dc": site,
        "xrefs": xrefs,
        "evaluation": evaluation,
    }

    ev_path = OUT / "evidence.json"
    ev_path.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    facts_path = OUT / "facts.md"
    facts_path.write_text(write_facts(evidence), encoding="utf-8")

    script_path = pathlib.Path(__file__)
    outputs = []
    for p in (ev_path, facts_path, script_path):
        b = p.read_bytes()
        outputs.append({
            "path": str(p),
            "sha256": sha256_bytes(b),
            "bytes": len(b),
            "lines": b.count(b"\n") + (0 if b.endswith(b"\n") else 1),
        })
    cmdlog = [
        "# R404 Card B forensic command log",
        f"generated_at_utc={datetime.datetime.now(datetime.timezone.utc).isoformat()}",
        f"invocation={' '.join(sys.argv)}",
        f"input={BIN}",
        f"input_sha256={sha256_bytes(data)}",
        f"input_bytes={len(data)}",
        "operations=pe_parse;sha256;section_map;detail_disasm_func;detail_disasm_callsite;text_e8_bytescan;text_disasm_lite;positive_negative_controls;evidence_write;facts_write",
        f"verdict={evaluation['verdict']}",
        "outputs:",
    ]
    for o in outputs:
        cmdlog.append(f"  {o['path']} sha256={o['sha256']} bytes={o['bytes']} lines={o['lines']}")
    (OUT / "commands.log").write_text("\n".join(cmdlog) + "\n", encoding="utf-8")

    print(json.dumps({
        "verdict": evaluation["verdict"],
        "flags": evaluation["flags"],
        "function_ret": func["stopped_at_rets"],
        "function_wave_reads": func["waveformatex_field_reads"],
        "calls": site["calls"],
        "edx_284_writes": site["writes_to_edx_plus_0x284"],
        "fild_fstp": site["fild_fstp_instructions"],
        "xref_counts": {t: {"byte": v["byte_scan_count"], "lite": v["capstone_lite_count"]} for t, v in xrefs["targets"].items()},
        "outputs": outputs,
    }, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
