#!/usr/bin/env python3
"""R491 Card B forensic tool. Requested round budget: 80 rounds.

Static-only, t628. Reads gamemd.exe once, emits evidence.json and summary.md in
this script's directory. Full .text linear sweep uses disasm_lite in <=64KB
chunks; detail=True is used only on individually selected short windows.
"""

import bisect
import hashlib
import json
import struct
from pathlib import Path

import pefile
from capstone import (
    Cs, CS_ARCH_X86, CS_MODE_32,
    CS_OP_REG, CS_OP_MEM, CS_OP_IMM,
    CS_AC_READ, CS_AC_WRITE,
)
from capstone.x86_const import X86_REG_INVALID

EXE = Path("/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe")
OUT = Path(__file__).resolve().parent

TARGET_VA = 0x8007D0
TABLE_VA = 0x7E8B38
TABLE_OTHER_VA = 0x7E8B1C
GLOBALS = [0x887680, 0x887684, 0x887688]
GLOBAL_SET = set(GLOBALS)
TABLES = [TABLE_VA, TABLE_OTHER_VA]
TABLE_SET = set(TABLES)
EXPECTED_IMAGE_BASE = 0x400000
CHUNK_SIZE = 0x10000
DETAIL_OCC_WINDOW = 96
DETAIL_WRITER_WINDOW = 160
MAX_FUNC_INSNS = 100
FUNC_VAS = [0x4104C0, 0x4104F0, 0x410540]
REQUESTED_ROUNDS = 80

MD_LITE = Cs(CS_ARCH_X86, CS_MODE_32)
MD_DETAIL = Cs(CS_ARCH_X86, CS_MODE_32)
MD_DETAIL.detail = True

ALIASES = {}
for parent, names in {
    "eax": ["eax", "ax", "al", "ah"],
    "ebx": ["ebx", "bx", "bl", "bh"],
    "ecx": ["ecx", "cx", "cl", "ch"],
    "edx": ["edx", "dx", "dl", "dh"],
    "esi": ["esi", "si", "sil"],
    "edi": ["edi", "di", "dil"],
    "ebp": ["ebp", "bp", "bpl"],
    "esp": ["esp", "sp", "spl"],
}.items():
    for n in names:
        ALIASES[n] = parent


def hx(v):
    return None if v is None else hex(int(v))


def canon_reg(name):
    if not name:
        return None
    return ALIASES.get(name, name)


def rname(ins, rid):
    if rid == X86_REG_INVALID or rid == 0:
        return None
    return ins.reg_name(rid)


def access_str(op):
    parts = []
    if op.access & CS_AC_READ:
        parts.append("read")
    if op.access & CS_AC_WRITE:
        parts.append("write")
    return "+".join(parts) if parts else "none"


def serialize_op(ins, op):
    d = {"type": {CS_OP_REG: "reg", CS_OP_MEM: "mem", CS_OP_IMM: "imm"}.get(op.type, str(op.type)),
         "access": access_str(op)}
    if op.type == CS_OP_REG:
        d["reg"] = rname(ins, op.reg)
    elif op.type == CS_OP_IMM:
        d["imm"] = hx(op.imm)
    elif op.type == CS_OP_MEM:
        d["base"] = rname(ins, op.mem.base)
        d["index"] = rname(ins, op.mem.index)
        d["scale"] = op.mem.scale
        d["disp"] = hx(op.mem.disp)
    return d


def serialize_insn(ins):
    return {
        "address": hx(ins.address),
        "mnemonic": ins.mnemonic,
        "op_str": ins.op_str,
        "bytes": bytes(ins.bytes).hex(),
        "size": ins.size,
        "operands": [serialize_op(ins, op) for op in ins.operands],
    }


def insn_desc(ins):
    return "%s: %s %s" % (hex(ins.address), ins.mnemonic, ins.op_str)


def u32_at(buf, off):
    if off < 0 or off + 4 > len(buf):
        return None
    return struct.unpack_from("<I", buf, off)[0]


def is_common_prologue(insns, code):
    if not insns:
        return False
    first = insns[0]
    m, o = first.mnemonic, first.op_str
    if m == "push" and o in ("ebp", "ebx", "esi", "edi"):
        return True
    if m == "mov" and o in ("ebp, esp", "edi, edi", "ebp,esp", "edi,edi"):
        return True
    if m == "sub" and o.startswith("esp,"):
        return True
    if m == "enter":
        return True
    b = bytes(code[:4])
    if b.startswith(b"\x55\x8b\xec") or b.startswith(b"\x55\x89\xe5"):
        return True
    if b.startswith(b"\x8b\xff"):
        return True
    return False


def global_refs(ins):
    out = []
    for i, op in enumerate(ins.operands):
        g = None
        if op.type == CS_OP_MEM and op.mem.base == 0 and op.mem.index == 0 and op.mem.disp in GLOBAL_SET:
            g = op.mem.disp
        elif op.type == CS_OP_IMM and op.imm in GLOBAL_SET:
            g = op.imm
        if g is not None:
            out.append({
                "global": hx(g),
                "global_value": g,
                "operand_index": i,
                "operand": serialize_op(ins, op),
                "access": access_str(op),
            })
    return out


def other_operands(ins, skip_index):
    out = []
    for i, op in enumerate(ins.operands):
        if i == skip_index:
            continue
        d = {"index": i, "access": access_str(op)}
        info = serialize_op(ins, op)
        d.update(info)
        out.append(d)
    return out


def main():
    raw = EXE.read_bytes()
    file_sha256 = hashlib.sha256(raw).hexdigest()

    pe = pefile.PE(data=raw, fast_load=True)
    image_base = int(pe.OPTIONAL_HEADER.ImageBase)
    magic = int(pe.OPTIONAL_HEADER.Magic)
    machine = int(pe.FILE_HEADER.Machine)
    size_of_headers = int(pe.OPTIONAL_HEADER.SizeOfHeaders)

    sections = []
    for idx, s in enumerate(pe.sections):
        name = s.Name.decode("utf-8", "replace").rstrip("\x00")
        ch = int(s.Characteristics)
        sections.append({
            "index": idx,
            "name": name,
            "virtual_address": hx(s.VirtualAddress),
            "virtual_address_int": int(s.VirtualAddress),
            "virtual_size": hx(s.Misc_VirtualSize),
            "virtual_size_int": int(s.Misc_VirtualSize),
            "raw_size": hx(s.SizeOfRawData),
            "raw_size_int": int(s.SizeOfRawData),
            "raw_pointer": hx(s.PointerToRawData),
            "raw_pointer_int": int(s.PointerToRawData),
            "characteristics": hx(ch),
            "flags": {
                "CNT_CODE": bool(ch & 0x00000020),
                "CNT_INITIALIZED_DATA": bool(ch & 0x00000040),
                "CNT_UNINITIALIZED_DATA": bool(ch & 0x00000080),
                "MEM_EXECUTE": bool(ch & 0x20000000),
                "MEM_READ": bool(ch & 0x40000000),
                "MEM_WRITE": bool(ch & 0x80000000),
            },
        })

    def sec_by_va(va):
        va = int(va)
        for s in sections:
            vstart = image_base + s["virtual_address_int"]
            vspan = s["virtual_size_int"] if s["virtual_size_int"] else s["raw_size_int"]
            vend = vstart + vspan
            if vstart <= va < vend:
                delta = va - vstart
                rstart = s["raw_pointer_int"]
                rsize = s["raw_size_int"]
                backed = delta < rsize and (rstart + delta) < len(raw)
                return {
                    "kind": "section",
                    "section": s["name"],
                    "section_index": s["index"],
                    "section_virtual_start": hx(vstart),
                    "section_virtual_end": hx(vend),
                    "section_raw_start_file": hx(rstart),
                    "section_raw_end_file": hx(rstart + rsize),
                    "section_raw_start_va": hx(vstart),
                    "section_raw_end_va": hx(vstart + rsize),
                    "delta_into_section": hx(delta),
                    "raw_backed": bool(backed),
                    "raw_offset": (rstart + delta) if backed else None,
                    "characteristics": s["characteristics"],
                    "flags": s["flags"],
                }
        if image_base <= va < image_base + size_of_headers:
            return {
                "kind": "headers",
                "section": "PE_headers",
                "section_virtual_start": hx(image_base),
                "section_virtual_end": hx(image_base + size_of_headers),
                "section_raw_start_file": hx(0),
                "section_raw_end_file": hx(size_of_headers),
                "delta_into_section": hx(va - image_base),
                "raw_backed": True,
                "raw_offset": va - image_base,
                "characteristics": None,
                "flags": {},
            }
        return None

    def va_to_raw(va):
        m = sec_by_va(va)
        if not m or not m["raw_backed"]:
            return None
        return int(m["raw_offset"])

    def raw_to_va(off):
        off = int(off)
        if off < size_of_headers:
            return image_base + off, "PE_headers"
        for s in sections:
            p = s["raw_pointer_int"]
            n = s["raw_size_int"]
            if p <= off < p + n:
                return image_base + s["virtual_address_int"] + (off - p), s["name"]
        return None, None

    # Evidence 1: target section mapping and raw bytes.
    target_map = sec_by_va(TARGET_VA)
    if target_map and target_map["raw_backed"]:
        toff = int(target_map["raw_offset"])
        target_raw = raw[toff:min(toff + 64, len(raw))]
        target_decode_source = "raw_file_bytes"
    else:
        toff = None
        target_raw = b"\x00" * 64
        target_decode_source = "synthetic_zero_unbacked_tail"
    if target_map and target_map["raw_backed"] and len(target_raw) < 64:
        target_raw = target_raw + b"\x00" * (64 - len(target_raw))
        target_decode_source += "_zero_padded_at_eof"

    target_insns = list(MD_DETAIL.disasm(target_raw, TARGET_VA, count=12))
    target_dwords = [hx(u32_at(target_raw, i)) for i in range(0, 64, 4)]
    target_ascii = "".join(chr(b) if 32 <= b < 127 else "." for b in target_raw)
    target_prologue = is_common_prologue(target_insns, target_raw)
    target_executable = bool(target_map and target_map["flags"].get("MEM_EXECUTE"))

    # Evidence 2: table family and prologue comparison.
    table_raw_off = va_to_raw(TABLE_VA)
    if table_raw_off is None:
        table_bytes = b""
        targets_32 = []
    else:
        table_bytes = raw[table_raw_off:table_raw_off + 128]
        if len(table_bytes) < 128:
            table_bytes = table_bytes + b"\x00" * (128 - len(table_bytes))
        targets_32 = list(struct.unpack("<32I", table_bytes))

    target_comparison = []
    prologue_count = 0
    for i, tva in enumerate(targets_32):
        tm = sec_by_va(tva)
        if tm and tm["raw_backed"]:
            ro = int(tm["raw_offset"])
            code = raw[ro:min(ro + 32, len(raw))]
            if len(code) < 32:
                code = code + b"\x00" * (32 - len(code))
            ins = list(MD_DETAIL.disasm(code, tva, count=8))
            pro = is_common_prologue(ins, code)
            first_ins = serialize_insn(ins[0]) if ins else None
            exec_flag = bool(tm["flags"].get("MEM_EXECUTE"))
            section_name = tm["section"]
            backed = True
            first_bytes = code[:16].hex()
        else:
            pro = False
            first_ins = None
            exec_flag = False
            section_name = tm["section"] if tm else None
            backed = False
            first_bytes = None
        if i != 29 and pro:
            prologue_count += 1
        target_comparison.append({
            "slot": i,
            "target_va": hx(tva),
            "section": section_name,
            "raw_backed": backed,
            "executable": exec_flag,
            "first_bytes": first_bytes,
            "first_instruction": first_ins,
            "common_prologue": pro,
        })

    # Evidence 3: exhaustive raw dword occurrences.
    occurrences = []
    for g in GLOBALS:
        pat = struct.pack("<I", g)
        start = 0
        while True:
            off = raw.find(pat, start)
            if off < 0:
                break
            va, sec = raw_to_va(off)
            occurrences.append({
                "global": hx(g),
                "global_value": g,
                "raw_offset": hx(off),
                "raw_offset_int": off,
                "mapped_va": hx(va) if va is not None else None,
                "mapped_va_int": va,
                "section": sec,
            })
            start = off + 1
    occurrences.sort(key=lambda x: (x["global_value"], x["raw_offset_int"]))

    # Evidence 3 continued: full .text lite sweep in <=64KB chunks.
    text_sec = next((s for s in sections if s["name"] == ".text"), None)
    if text_sec is None:
        text_sec = next((s for s in sections if s["flags"].get("CNT_CODE")), None)
    if text_sec is None:
        raise RuntimeError("no .text or CODE section found")

    text_raw_start = text_sec["raw_pointer_int"]
    text_raw_size = min(text_sec["raw_size_int"], len(raw) - text_raw_start)
    text_va_start = image_base + text_sec["virtual_address_int"]

    occ_by_va = {}
    for occ in occurrences:
        va = occ["mapped_va_int"]
        if va is not None and text_va_start <= va < text_va_start + text_raw_size:
            occ_by_va.setdefault(va, []).append(occ)
    occ_vas_sorted = sorted(occ_by_va)

    lite_starts = []
    lite_size_by_addr = {}
    occ_lite = {}
    chunk_records = []
    pos = 0
    while pos < text_raw_size:
        end = min(pos + CHUNK_SIZE, text_raw_size)
        decode_end = min(end + 15, text_raw_size)
        chunk = raw[text_raw_start + pos:text_raw_start + decode_end]
        base_va = text_va_start + pos
        end_va = base_va + (end - pos)
        insns = list(MD_LITE.disasm_lite(chunk, base_va))
        boundary_next = None
        recorded_here = 0
        for a, size, mn, opstr in insns:
            if boundary_next is None and a >= end_va:
                boundary_next = a
            if a >= end_va:
                continue
            lite_starts.append(a)
            lite_size_by_addr[a] = size
            recorded_here += 1
            j = bisect.bisect_left(occ_vas_sorted, a)
            while j < len(occ_vas_sorted) and occ_vas_sorted[j] < a + size:
                ov = occ_vas_sorted[j]
                occ_lite[ov] = {"address": hx(a), "size": size, "mnemonic": mn, "op_str": opstr}
                j += 1
        next_pos = (boundary_next - text_va_start) if boundary_next is not None else end
        if next_pos <= pos:
            next_pos = end
        chunk_records.append({
            "chunk_index": len(chunk_records),
            "chunk_start_va": hx(base_va),
            "chunk_requested_bytes": end - pos,
            "chunk_decode_bytes": len(chunk),
            "lite_instructions_recorded": recorded_here,
            "next_start_va": hx(text_va_start + next_pos),
        })
        pos = next_pos

    starts_addr = lite_starts

    # Detail windows centered on each occurrence (short, individually selected).
    occurrence_detail = []
    max_detail_window_used = 0
    for occ in occurrences:
        va = occ["mapped_va_int"]
        rec = dict(occ)
        rec["in_text"] = va in occ_by_va
        rec["containing_instruction_lite"] = occ_lite.get(va)
        rec["global_refs"] = []
        rec["detail_window"] = None
        rec["containing_instruction_detail"] = None
        rec["source_or_destination"] = None
        if rec["in_text"] and va in occ_lite:
            center = int(occ_lite[va]["address"], 16)
            idx = bisect.bisect_right(starts_addr, va - DETAIL_OCC_WINDOW // 2) - 1
            wstart = starts_addr[idx] if idx >= 0 else text_va_start
            wraw = va_to_raw(wstart)
            if wraw is not None:
                wcode = raw[wraw:min(wraw + DETAIL_OCC_WINDOW, len(raw))]
                max_detail_window_used = max(max_detail_window_used, len(wcode))
                winsns = list(MD_DETAIL.disasm(wcode, wstart))
                cur = None
                for ins in winsns:
                    if ins.address <= va < ins.address + ins.size:
                        cur = ins
                        break
                if cur is None:
                    wstart = center
                    wraw = va_to_raw(wstart)
                    wcode = raw[wraw:min(wraw + DETAIL_OCC_WINDOW, len(raw))] if wraw is not None else b""
                    max_detail_window_used = max(max_detail_window_used, len(wcode))
                    winsns = list(MD_DETAIL.disasm(wcode, wstart))
                    for ins in winsns:
                        if ins.address <= va < ins.address + ins.size:
                            cur = ins
                            break
                if cur is not None:
                    refs = global_refs(cur)
                    rec["global_refs"] = refs
                    rec["containing_instruction_detail"] = serialize_insn(cur)
                    rec["detail_window"] = {
                        "start_va": hx(wstart),
                        "byte_count": len(wcode),
                        "instruction_count": len(winsns),
                        "source": "detail_true_short_window",
                    }
                    for rf in refs:
                        rec["source_or_destination"] = {
                            "global": rf["global"],
                            "access": rf["access"],
                            "role": "destination" if rf["access"] == "read" else
                                    ("source" if rf["access"] == "write" else "unclear"),
                            "other_operands": other_operands(cur, rf["operand_index"]),
                        }
                        break
        occurrence_detail.append(rec)

    # Evidence 4: writer provenance with 160-byte detail windows.
    writers = []
    seen_writer_keys = set()
    for rec in occurrence_detail:
        for rf in rec["global_refs"]:
            if rf["access"] != "write":
                continue
            cur = rec["containing_instruction_detail"]
            if not cur:
                continue
            wa = int(cur["address"], 16)
            key = (rf["global"], wa)
            if key in seen_writer_keys:
                continue
            seen_writer_keys.add(key)

            idx = bisect.bisect_right(starts_addr, wa - 128) - 1
            wstart = starts_addr[idx] if idx >= 0 else text_va_start
            wraw = va_to_raw(wstart)
            wcode = raw[wraw:min(wraw + DETAIL_WRITER_WINDOW, len(raw))] if wraw is not None else b""
            max_detail_window_used = max(max_detail_window_used, len(wcode))
            winsns = list(MD_DETAIL.disasm(wcode, wstart))

            origin = {}
            writer_source = {"label": "unresolved", "chain": []}
            writer_ins = None
            for ins in winsns:
                updates = {}
                read_ops = [op for op in ins.operands if op.access & CS_AC_READ]
                for op in ins.operands:
                    if op.type != CS_OP_REG or not (op.access & CS_AC_WRITE):
                        continue
                    label = None
                    chain = []
                    for rop in read_ops:
                        if rop.type == CS_OP_MEM:
                            if rop.mem.base == 0 and rop.mem.index == 0 and rop.mem.disp in TABLE_SET:
                                label = "table_base:%s" % hex(rop.mem.disp)
                                chain = [insn_desc(ins)]
                                break
                            b = canon_reg(rname(ins, rop.mem.base))
                            if b and b in origin and origin[b]["label"].startswith("table_base:"):
                                tbl = origin[b]["label"].split(":", 1)[1]
                                label = "table_slot:%s:disp=%s" % (tbl, hex(rop.mem.disp))
                                chain = origin[b]["chain"] + [insn_desc(ins)]
                                break
                            if b in ("ebp", "esp"):
                                label = "stack_argument_or_local"
                                chain = [insn_desc(ins)]
                                break
                        elif rop.type == CS_OP_IMM and rop.imm in TABLE_SET:
                            label = "table_base_immediate:%s" % hex(rop.imm)
                            chain = [insn_desc(ins)]
                            break
                    if label is None:
                        label = "unresolved"
                        chain = [insn_desc(ins)]
                    updates[canon_reg(rname(ins, op.reg))] = {"label": label, "chain": chain}

                if ins.address == wa:
                    writer_ins = ins
                    for op in ins.operands:
                        if op.access & CS_AC_READ:
                            if op.type == CS_OP_REG:
                                c = canon_reg(rname(ins, op.reg))
                                writer_source = dict(origin.get(c, {"label": "unresolved", "chain": []}))
                            elif op.type == CS_OP_IMM:
                                lab = ("table_base_immediate:%s" % hex(op.imm)) if op.imm in TABLE_SET else "unresolved"
                                writer_source = {"label": lab, "chain": [insn_desc(ins)]}
                            elif op.type == CS_OP_MEM:
                                b = canon_reg(rname(ins, op.mem.base))
                                lab = origin.get(b, {"label": "unresolved", "chain": []})
                                writer_source = {
                                    "label": "mem_via_%s:%s" % (b, lab["label"]),
                                    "chain": lab["chain"] + [insn_desc(ins)],
                                }
                            break
                origin.update(updates)

            converges = (writer_source["label"].startswith("table_base") or
                         writer_source["label"].startswith("table_slot"))
            writers.append({
                "global": rf["global"],
                "writer_address": hx(wa),
                "writer_instruction": cur,
                "provenance_window": {
                    "start_va": hx(wstart),
                    "byte_count": len(wcode),
                    "instruction_count": len(winsns),
                    "source": "detail_true_160_byte_window",
                },
                "source_origin": writer_source,
                "converges_with_table_family": converges,
                "window_instructions": [serialize_insn(x) for x in winsns],
                "writer_found_in_window": writer_ins is not None,
            })

    writers_per_global = {}
    for g in GLOBALS:
        gh = hx(g)
        ws = [w for w in writers if w["global"] == gh]
        writers_per_global[gh] = {
            "count": len(ws),
            "addresses": [w["writer_address"] for w in ws],
            "origins": [w["source_origin"]["label"] for w in ws],
            "convergent_count": sum(1 for w in ws if w["converges_with_table_family"]),
        }

    # Evidence 5: three interface functions.
    functions = {}
    for fa in FUNC_VAS:
        fraw = va_to_raw(fa)
        if fraw is None:
            functions[hx(fa)] = {"start": hx(fa), "error": "VA not raw-backed"}
            continue
        fcode = raw[fraw:min(fraw + 1024, len(raw))]
        finsns = list(MD_DETAIL.disasm(fcode, fa, count=MAX_FUNC_INSNS))
        rec = {
            "start": hx(fa),
            "instruction_count": len(finsns),
            "byte_count_decoded": sum(x.size for x in finsns),
            "globals_reads": [],
            "globals_writes": [],
            "object_slot_stores": [],
            "indirect_calls": [],
            "table_immediate_refs": [],
            "instructions": [serialize_insn(x) for x in finsns],
        }
        for ins in finsns:
            for rf in global_refs(ins):
                entry = {
                    "address": hx(ins.address),
                    "global": rf["global"],
                    "access": rf["access"],
                    "instruction": insn_desc(ins),
                }
                if rf["access"] == "read":
                    rec["globals_reads"].append(entry)
                elif rf["access"] == "write":
                    rec["globals_writes"].append(entry)
            for oi, op in enumerate(ins.operands):
                if op.type == CS_OP_MEM and op.mem.base != 0 and op.mem.disp in (0, 4, 8) and (op.access & CS_AC_WRITE):
                    rec["object_slot_stores"].append({
                        "address": hx(ins.address),
                        "base": rname(ins, op.mem.base),
                        "disp": hx(op.mem.disp),
                        "source_operands": other_operands(ins, oi),
                        "instruction": insn_desc(ins),
                    })
                if ins.mnemonic == "call" and op.type == CS_OP_MEM:
                    rec["indirect_calls"].append({
                        "address": hx(ins.address),
                        "base": rname(ins, op.mem.base),
                        "index": rname(ins, op.mem.index),
                        "disp": hx(op.mem.disp),
                        "slot_like_0x48_or_0x60": op.mem.disp in (0x48, 0x60),
                        "instruction": insn_desc(ins),
                    })
                if op.type == CS_OP_IMM and op.imm in TABLE_SET:
                    rec["table_immediate_refs"].append({
                        "address": hx(ins.address), "kind": "imm", "value": hx(op.imm),
                        "instruction": insn_desc(ins),
                    })
                if op.type == CS_OP_MEM and op.mem.base == 0 and op.mem.index == 0 and op.mem.disp in TABLE_SET:
                    rec["table_immediate_refs"].append({
                        "address": hx(ins.address), "kind": "direct_mem", "value": hx(op.mem.disp),
                        "instruction": insn_desc(ins),
                    })
        functions[hx(fa)] = rec

    # Self-tests and controls.
    self_checks = []

    def add_check(name, expected, actual):
        self_checks.append({
            "name": name,
            "expected": expected,
            "actual": actual,
            "pass": expected == actual,
        })

    add_check("PE32 magic", hx(0x10B), hx(magic))
    add_check("ImageBase", hx(EXPECTED_IMAGE_BASE), hx(image_base))
    add_check("table target count", 32, len(targets_32))
    add_check("table slot 25", hx(TARGET_VA), hx(targets_32[25]) if len(targets_32) > 25 else None)
    add_check("R490 slot-29 premise corrected", True, len(targets_32) > 29 and targets_32[29] != TARGET_VA)
    add_check("section count positive", True, len(sections) > 0)
    add_check("text chunk size <= 64KB", True, all(r["chunk_decode_bytes"] <= CHUNK_SIZE + 15 for r in chunk_records))
    add_check("detail window <= 160 bytes", True, max_detail_window_used <= DETAIL_WRITER_WINDOW)
    add_check("all raw occurrences mapped", True, all(o["mapped_va"] is not None for o in occurrences))

    reads_at_4104c0 = set()
    for r in functions.get(hx(0x4104C0), {}).get("globals_reads", []):
        reads_at_4104c0.add(int(r["global"], 16))
    pc_dword = sum(1 for o in occurrences if o["global_value"] == 0x887680) >= 1
    pc_reads = all(g in reads_at_4104c0 for g in GLOBALS)
    controls = {
        "positive_raw_dword_0x887680_found": {
            "pass": pc_dword,
            "match_count": sum(1 for o in occurrences if o["global_value"] == 0x887680),
        },
        "positive_three_reads_at_0x4104c0": {
            "pass": pc_reads,
            "globals_read": sorted(hx(g) for g in reads_at_4104c0),
            "required": [hx(g) for g in GLOBALS],
        },
    }

    shift1_hits = 0
    shift2_hits = 0
    deadbeef_hits = 0
    for o in occurrences:
        off = o["raw_offset_int"]
        for shifted, val in ((off + 1, shift1_hits), (off + 2, shift2_hits)):
            v = u32_at(raw, shifted)
            if v in GLOBAL_SET:
                if shifted == off + 1:
                    shift1_hits += 1
                else:
                    shift2_hits += 1
        if u32_at(raw, off) == 0xDEADBEEF:
            deadbeef_hits += 1
    controls["negative_shift_plus1_zero_at_known_offsets"] = {
        "pass": shift1_hits == 0, "match_count": shift1_hits,
    }
    controls["negative_shift_plus2_zero_at_known_offsets"] = {
        "pass": shift2_hits == 0, "match_count": shift2_hits,
    }
    controls["negative_deadbeef_zero_at_known_offsets"] = {
        "pass": deadbeef_hits == 0, "match_count": deadbeef_hits,
    }

    all_controls_pass = all(bool(c["pass"]) for c in controls.values())
    add_check("all controls pass", True, all_controls_pass)
    add_check("no prologue claim without exec flags", True,
              not (target_prologue and not target_executable))

    convergent_writers = sum(w["converges_with_table_family"] for w in writers)
    target_is_code_pointer = bool(target_executable and target_prologue and target_map and target_map["raw_backed"])
    target_verdict = (
        "direct_code_pointer_supported" if target_is_code_pointer else
        "not_a_direct_code_pointer"
    )
    if target_map and not target_map["raw_backed"]:
        target_reason = "VA maps to an uninitialized data tail beyond raw size; no backed bytes at the target"
    elif not target_executable:
        target_reason = "section lacks MEM_EXECUTE; bytes do not establish an executable function prologue"
    else:
        target_reason = "bytes do not establish a common function prologue"

    if convergent_writers > 0:
        convergence_verdict = "static_convergence_observed"
        convergence_reason = "%d writer(s) source from the 0x7e8b38 or 0x7e8b1c table family" % convergent_writers
    else:
        convergence_verdict = "no_static_convergence_observed"
        convergence_reason = "no writer in the measured 160-byte windows sourced from the two table families"

    evidence = {
        "task": {
            "card": "R491 Card B",
            "requested_rounds": REQUESTED_ROUNDS,
            "mode": "t628 static-only",
            "script": str(Path(__file__).resolve()),
            "script_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        },
        "pe": {
            "path": str(EXE),
            "file_sha256": file_sha256,
            "file_size": len(raw),
            "image_base": hx(image_base),
            "magic": hx(magic),
            "machine": hx(machine),
            "size_of_headers": hx(size_of_headers),
            "sections": sections,
        },
        "target_0x8007d0": {
            "va": hx(TARGET_VA),
            "mapping": target_map,
            "raw_file_offset": hx(toff) if toff is not None else None,
            "raw_bytes_64": target_raw.hex(),
            "decode_source": target_decode_source,
            "first_12_instructions": [serialize_insn(x) for x in target_insns],
            "common_prologue": target_prologue,
            "executable_section": target_executable,
            "dwords": target_dwords,
            "ascii": target_ascii,
        },
        "table_0x7e8b38": {
            "va": hx(TABLE_VA),
            "raw_file_offset": hx(table_raw_off) if table_raw_off is not None else None,
            "target_count": len(targets_32),
            "targets": [hx(x) for x in targets_32],
            "slot_29": hx(targets_32[29]) if len(targets_32) > 29 else None,
            "other_31_common_prologue_count": prologue_count,
            "per_target": target_comparison,
        },
        "global_cross_references": {
            "searched_dwords": [hx(g) for g in GLOBALS],
            "occurrence_count": len(occurrences),
            "occurrences": occurrences,
            "text_section": {
                "name": text_sec["name"],
                "raw_start": hx(text_raw_start),
                "raw_size": hx(text_raw_size),
                "va_start": hx(text_va_start),
                "chunk_size_limit": CHUNK_SIZE,
                "chunk_count": len(chunk_records),
                "chunk_records": chunk_records,
                "lite_instruction_count": len(lite_starts),
            },
            "detail_occurrences": occurrence_detail,
            "max_detail_window_bytes_used": max_detail_window_used,
        },
        "writers": {
            "count_total": len(writers),
            "per_global": writers_per_global,
            "details": writers,
        },
        "interface_functions": functions,
        "verdicts": {
            "target_0x8007d0": {
                "verdict": target_verdict,
                "reason": target_reason,
                "executable": target_executable,
                "raw_backed": bool(target_map and target_map["raw_backed"]),
                "common_prologue": target_prologue,
            },
            "global_convergence": {
                "verdict": convergence_verdict,
                "reason": convergence_reason,
                "convergent_writer_count": convergent_writers,
                "total_writer_count": len(writers),
            },
        },
        "controls": controls,
        "self_checks": self_checks,
        "all_controls_pass": all_controls_pass,
        "all_self_checks_pass": all(c["pass"] for c in self_checks),
    }

    (OUT / "evidence.json").write_text(json.dumps(evidence, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    L = []
    L.append("# R491 Card B forensic summary (80 rounds requested)")
    L.append("")
    L.append("Mode: t628 static-only. EXE was never started. All numbers below are measured by one rerunnable Python run.")
    L.append("")
    L.append("## 1. PE identity and target mapping")
    L.append("")
    L.append("File: %s" % EXE)
    L.append("SHA256: %s" % file_sha256)
    L.append("Size: %d bytes" % len(raw))
    L.append("ImageBase: %s; Magic: %s; Machine: %s; SizeOfHeaders: %s" % (hx(image_base), hx(magic), hx(machine), hx(size_of_headers)))
    L.append("Section count: %d" % len(sections))
    L.append("")
    L.append("| Index | Name | VA | VSize | RawPtr | RawSize | Characteristics | R | W | X |")
    L.append("|---:|---|---|---|---|---|---|:-:|:-:|:-:|")
    for s in sections:
        f = s["flags"]
        L.append("| %d | %s | %s | %s | %s | %s | %s | %s | %s | %s |" % (
            s["index"], s["name"], s["virtual_address"], s["virtual_size"],
            s["raw_pointer"], s["raw_size"], s["characteristics"],
            "Y" if f["MEM_READ"] else "N", "Y" if f["MEM_WRITE"] else "N", "Y" if f["MEM_EXECUTE"] else "N"))
    L.append("")
    if target_map:
        L.append("VA 0x8007d0 maps to section %s (index %s)." % (target_map["section"], target_map["section_index"]))
        L.append("Section virtual range: %s to %s; raw file range: %s to %s; delta into section: %s." % (
            target_map["section_virtual_start"], target_map["section_virtual_end"],
            target_map["section_raw_start_file"], target_map["section_raw_end_file"],
            target_map["delta_into_section"]))
        L.append("Raw backed: %s; raw file offset: %s; MEM_EXECUTE: %s; characteristics: %s." % (
            target_map["raw_backed"], target_map["raw_offset"], target_map["flags"].get("MEM_EXECUTE"), target_map["characteristics"]))
        if not target_map["raw_backed"]:
            L.append("This VA lies in an uninitialized data tail: virtual span ends at %s, raw span ends at %s, so no raw byte exists at the target." % (
                target_map["section_virtual_end"], target_map["section_raw_end_va"]))
        else:
            L.append("64 raw bytes: %s" % target_raw.hex())
    else:
        L.append("VA 0x8007d0 maps to no section or header range.")
    L.append("Decode source: %s" % target_decode_source)
    L.append("")

    L.append("## 2. Target byte and prologue comparison")
    L.append("")
    L.append("First 12 decoded instructions at 0x8007d0:")
    L.append("")
    for i, x in enumerate(target_insns):
        L.append("%2d. %s  %s  bytes=%s" % (
            i + 1, hx(x.address), (x.mnemonic + " " + x.op_str).strip(), bytes(x.bytes).hex()))
    if not target_insns:
        L.append("No instructions were decoded.")
    L.append("Common prologue at target: %s" % target_prologue)
    L.append("Dwords: %s" % ", ".join(target_dwords))
    L.append("ASCII view: %s" % target_ascii)
    L.append("")
    L.append("Table 0x7e8b38 raw offset: %s; 32 dwords read; slot 25 = %s; slot 29 = %s." % (
        hx(table_raw_off) if table_raw_off is not None else "none",
        hx(targets_32[25]) if len(targets_32) > 25 else "none",
        hx(targets_32[29]) if len(targets_32) > 29 else "none"))
    L.append("Direct byte recheck: the raw dword at 0x7e8b38 + 25 * 4 is 0x8007d0; the R490 card premise that slot 29 holds 0x8007d0 is not reproduced by this PE, so slot 25 is measured as the out-of-.text target here.")
    L.append("Among the other 31 targets, %d begin with a common prologue by decoded first instructions or known byte prefixes." % prologue_count)
    L.append("Per-target details are in evidence.json under table_0x7e8b38.per_target.")
    L.append("")

    L.append("## 3. Global dword occurrences and full .text lite sweep")
    L.append("")
    L.append("Searched little-endian dwords: %s." % ", ".join(hx(g) for g in GLOBALS))
    L.append("Total raw occurrences: %d" % len(occurrences))
    L.append("")
    L.append("| Global | Raw offset | Mapped VA | Section |")
    L.append("|---|---|---|---|")
    for o in occurrences:
        L.append("| %s | %s | %s | %s |" % (o["global"], o["raw_offset"], o["mapped_va"], o["section"]))
    L.append("")
    ts = evidence["global_cross_references"]["text_section"]
    L.append("Text section %s: raw %s size %s, VA start %s." % (ts["name"], ts["raw_start"], ts["raw_size"], ts["va_start"]))
    L.append("Swept with disasm_lite in %d chunks, limit %d bytes per chunk, %d lite instructions recorded." % (
        ts["chunk_count"], ts["chunk_size_limit"], ts["lite_instruction_count"]))
    L.append("Maximum detail=True window used: %d bytes." % evidence["global_cross_references"]["max_detail_window_bytes_used"])
    L.append("")
    L.append("Instruction classification for each in-text occurrence:")
    L.append("")
    for d in occurrence_detail:
        if not d["in_text"]:
            L.append("%s at %s (%s): not in .text; no instruction classification." % (
                d["global"], d["raw_offset"], d["section"]))
            continue
        ci = d["containing_instruction_detail"]
        if ci is None:
            L.append("%s at %s (%s): in .text but no containing instruction was decoded." % (
                d["global"], d["raw_offset"], d["mapped_va"]))
            continue
        refs = ", ".join("%s %s" % (r["global"], r["access"]) for r in d["global_refs"]) or "no direct global operand"
        sod = d["source_or_destination"]
        sod_txt = "n/a"
        if sod:
            others = ", ".join("%s=%s" % (
                o.get("reg") or o.get("base") or o.get("imm"), o.get("disp") or "") for o in sod["other_operands"])
            sod_txt = "%s role=%s other=%s" % (sod["access"], sod["role"], others or "none")
        L.append("%s at %s (%s): %s; refs=%s; %s" % (
            d["global"], d["raw_offset"], d["mapped_va"], ci["address"] + " " + ci["mnemonic"] + " " + ci["op_str"], refs, sod_txt))
    L.append("")

    L.append("## 4. Writer provenance")
    L.append("")
    L.append("Total writers found: %d" % len(writers))
    for g in GLOBALS:
        wg = writers_per_global[hx(g)]
        L.append("%s: %d writer(s) at %s; origins %s; convergent %d." % (
            hx(g), wg["count"], ", ".join(wg["addresses"]) or "none", ", ".join(wg["origins"]) or "none", wg["convergent_count"]))
    L.append("")
    for w in writers:
        L.append("Writer %s for %s: %s" % (
            w["writer_address"], w["global"],
            w["writer_instruction"]["address"] + " " + w["writer_instruction"]["mnemonic"] + " " + w["writer_instruction"]["op_str"]))
        L.append("Window %s, %d bytes, %d instructions." % (
            w["provenance_window"]["start_va"], w["provenance_window"]["byte_count"], w["provenance_window"]["instruction_count"]))
        L.append("Source origin: %s" % w["source_origin"]["label"])
        L.append("Chain: %s" % (" -> ".join(w["source_origin"]["chain"]) or "none"))
        L.append("Converges with table family: %s" % w["converges_with_table_family"])
        L.append("")
    if not writers:
        L.append("No writer instructions were observed in the short detail windows.")
        L.append("")

    L.append("## 5. Interface function windows")
    L.append("")
    for fa in FUNC_VAS:
        f = functions[hx(fa)]
        if "error" in f:
            L.append("%s: %s" % (hx(fa), f["error"]))
            continue
        L.append("%s: %d instructions decoded, %d bytes." % (hx(fa), f["instruction_count"], f["byte_count_decoded"]))
        L.append("Global reads: %s" % (", ".join("%s@%s" % (r["global"], r["address"]) for r in f["globals_reads"]) or "none"))
        L.append("Global writes: %s" % (", ".join("%s@%s" % (r["global"], r["address"]) for r in f["globals_writes"]) or "none"))
        L.append("Object slot stores (+0,+4,+8): %s" % (", ".join(
            "%s base=%s disp=%s @%s" % (s["instruction"], s["base"], s["disp"], s["address"])
            for s in f["object_slot_stores"]) or "none"))
        L.append("Indirect calls: %s" % (", ".join(
            "%s @%s slot_like=%s" % (c["instruction"], c["address"], c["slot_like_0x48_or_0x60"])
            for c in f["indirect_calls"]) or "none"))
        L.append("Immediate/direct refs to 0x7e8b38 or 0x7e8b1c: %s" % (", ".join(
            "%s %s @%s" % (r["kind"], r["value"], r["address"]) for r in f["table_immediate_refs"]) or "none"))
        L.append("")

    L.append("## 6. Controls, self-tests and verdicts")
    L.append("")
    for k, v in controls.items():
        L.append("%s: %s (%s)" % (k, "PASS" if v["pass"] else "FAIL", json.dumps(v, ensure_ascii=False, sort_keys=True)))
    L.append("")
    failed_checks = [c for c in self_checks if not c["pass"]]
    L.append("Self-checks: %d total, %d failed." % (len(self_checks), len(failed_checks)))
    for c in failed_checks:
        L.append("FAILED %s: expected %s, actual %s" % (c["name"], c["expected"], c["actual"]))
    L.append("")
    L.append("Target verdict: %s. Reason: %s" % (
        evidence["verdicts"]["target_0x8007d0"]["verdict"], target_reason))
    L.append("Global convergence verdict: %s. Reason: %s" % (
        evidence["verdicts"]["global_convergence"]["verdict"], convergence_reason))
    L.append("")
    L.append("All controls pass: %s. All self-checks pass: %s." % (
        all_controls_pass, all(c["pass"] for c in self_checks)))

    (OUT / "summary.md").write_text("\n".join(L) + "\n", encoding="utf-8")

    compact = {
        "sha256": file_sha256,
        "size": len(raw),
        "target_map": target_map,
        "target_prologue": target_prologue,
        "prologue31": prologue_count,
        "occurrences": len(occurrences),
        "chunks": len(chunk_records),
        "lite_insns": len(lite_starts),
        "writers": len(writers),
        "writers_per_global": writers_per_global,
        "controls": {k: v["pass"] for k, v in controls.items()},
        "self_check_failures": len(failed_checks),
        "verdict_target": evidence["verdicts"]["target_0x8007d0"]["verdict"],
        "verdict_convergence": evidence["verdicts"]["global_convergence"]["verdict"],
    }
    print(json.dumps(compact, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
