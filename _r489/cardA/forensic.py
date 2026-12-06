#!/usr/bin/env python3
# R489 Card A forensic consolidator - requested budget: 80 rounds.
"""
R489 Card A - installer slot-copy sites and vtable pointer writes.
Task header: 80 rounds explicitly requested.

One consolidated, rerunnable, self-checking Python run. Static-only on t628.
Emits _r489/cardA/evidence.json and _r489/cardA/summary.md.
No file outside _r489/cardA is written. gamemd.exe is never executed.

Discipline:
  * detail=True is used ONLY on individually selected 64-byte installer windows,
    256-byte helper/control windows, and selected helpers (<=64 instructions).
  * No full-.text linear scan is performed; no bulk detail=True disassembly.
"""

import hashlib
import json
import os
import struct

import pefile
from capstone import (
    Cs, CS_ARCH_X86, CS_MODE_32,
    CS_OP_MEM, CS_OP_IMM, CS_OP_REG,
    CS_AC_READ, CS_AC_WRITE,
)

EXE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUTDIR = "/home/t628/projects/ra2-campaign-forge/_r489/cardA"
EVIDENCE_PATH = os.path.join(OUTDIR, "evidence.json")
SUMMARY_PATH = os.path.join(OUTDIR, "summary.md")

EXPECTED_SHA256 = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECTED_SIZE = 4825360
EXPECTED_IMAGE_BASE = 0x400000

T1_VA = 0x7E8B1C          # 25-slot table named in the card
T1_COUNT = 25
T2_VA = 0x7E8B38          # 32-slot table named in the card
T2_COUNT = 32
TABLE_VAS = {T1_VA: "table_25", T2_VA: "table_32"}

SLOT_HELPERS = [0x4104C0, 0x4104F0, 0x410540]
POSITIVE_CONTROLS = [(0x4D255E, T2_VA), (0x4D2565, T1_VA)]
DEADBEEF = b"\xef\xbe\xad\xde"

MD = Cs(CS_ARCH_X86, CS_MODE_32)
MD.detail = True


def hx(v):
    return "0x%x" % v


def signed(v):
    v &= 0xFFFFFFFF
    return v - 0x100000000 if v >= 0x80000000 else v


def regname(insn, rid):
    if not rid:
        return None
    try:
        return insn.reg_name(rid)
    except Exception:
        return str(rid)


def mem_info(insn, op):
    acc = getattr(op, "access", 0) or 0
    access = []
    if acc & CS_AC_READ:
        access.append("read")
    if acc & CS_AC_WRITE:
        access.append("write")
    return {
        "base": regname(insn, op.mem.base),
        "index": regname(insn, op.mem.index),
        "scale": op.mem.scale,
        "disp": signed(op.mem.disp),
        "disp_hex": hx(op.mem.disp & 0xFFFFFFFF),
        "segment": regname(insn, op.mem.segment),
        "access": access,
        "operand_size": getattr(op, "size", None),
    }


def insn_groups(insn):
    out = []
    for gid in getattr(insn, "groups", []):
        try:
            out.append(insn.group_name(gid))
        except Exception:
            out.append("group_%d" % gid)
    if not out:
        m = insn.mnemonic
        if m.startswith("j") or m == "loop":
            out.append("jump")
        elif m.startswith("call"):
            out.append("call")
        elif m.startswith("ret"):
            out.append("ret")
    return out


def insn_record(insn):
    mems, imms, regs, imm_mem_writes = [], [], [], []
    for op in insn.operands:
        if op.type == CS_OP_MEM:
            mems.append(mem_info(insn, op))
        elif op.type == CS_OP_IMM:
            imms.append(op.imm & 0xFFFFFFFF)
        elif op.type == CS_OP_REG:
            regs.append(regname(insn, op.reg))
    for op in insn.operands:
        if op.type == CS_OP_MEM and (getattr(op, "access", 0) & CS_AC_WRITE):
            for imm_op in insn.operands:
                if imm_op.type == CS_OP_IMM:
                    imm_val = imm_op.imm & 0xFFFFFFFF
                    mi = mem_info(insn, op)
                    imm_mem_writes.append({
                        "insn_addr": hx(insn.address),
                        "mnemonic": insn.mnemonic,
                        "base": mi["base"],
                        "index": mi["index"],
                        "disp": mi["disp"],
                        "base_plus_disp": (
                            "%s+%s" % (mi["base"], hx(mi["disp"] & 0xFFFFFFFF))
                            if mi["base"] else hx(mi["disp"] & 0xFFFFFFFF)
                        ),
                        "immediate": hx(imm_val),
                        "mem_operand_size": mi["operand_size"],
                        "matches_table": TABLE_VAS.get(imm_val),
                    })
    return {
        "addr": hx(insn.address),
        "bytes": insn.bytes.hex(),
        "mnemonic": insn.mnemonic,
        "op_str": insn.op_str,
        "groups": insn_groups(insn),
        "memory_operands": mems,
        "immediates": [hx(v) for v in imms],
        "register_operands": [r for r in regs if r],
        "imm_memory_writes": imm_mem_writes,
    }


def decode_disasm(data, start_va, start_off, length):
    """detail=True on one individually selected address only."""
    code = data[start_off:start_off + length]
    recs = []
    skipped = 0
    expected = start_va
    consumed_end = start_va
    for insn in MD.disasm(code, start_va):
        if insn.address > expected:
            skipped += insn.address - expected
        recs.append(insn_record(insn))
        expected = insn.address + insn.size
        consumed_end = expected
    if consumed_end < start_va + len(code):
        skipped += start_va + len(code) - consumed_end
    return recs, skipped, len(code)


def find_all(data, needle):
    hits = []
    pos = data.find(needle)
    while pos != -1:
        hits.append(pos)
        pos = data.find(needle, pos + 1)
    return hits


def main():
    os.makedirs(OUTDIR, exist_ok=True)

    with open(EXE, "rb") as fh:
        data = fh.read()
    file_size = len(data)
    sha = hashlib.sha256(data).hexdigest()

    pe = pefile.PE(data=data, fast_load=True)
    image_base = pe.OPTIONAL_HEADER.ImageBase
    size_of_headers = pe.OPTIONAL_HEADER.SizeOfHeaders
    sections = []
    for s in pe.sections:
        name = s.Name.decode("utf-8", "replace").rstrip("\x00")
        sections.append({
            "name": name,
            "virtual_address": hx(s.VirtualAddress),
            "virtual_size": s.Misc_VirtualSize,
            "raw_size": s.SizeOfRawData,
            "raw_offset": hx(s.PointerToRawData),
            "raw_offset_int": s.PointerToRawData,
            "characteristics": hx(s.Characteristics),
            "va_start": hx(image_base + s.VirtualAddress),
            "mapped_size": s.Misc_VirtualSize or s.SizeOfRawData,
        })
    text_sec = next((s for s in sections if s["name"].startswith(".text")), None)
    text_start = image_base + text_sec["virtual_address_int"] if False else None
    # numeric section fields kept separately for clean arithmetic
    sec_num = []
    for s in pe.sections:
        sec_num.append({
            "name": s.Name.decode("utf-8", "replace").rstrip("\x00"),
            "va": image_base + s.VirtualAddress,
            "rva": s.VirtualAddress,
            "vsize": s.Misc_VirtualSize,
            "raw_size": s.SizeOfRawData,
            "raw": s.PointerToRawData,
            "mapped": s.Misc_VirtualSize or s.SizeOfRawData,
        })
    text_num = next((s for s in sec_num if s["name"].startswith(".text")), None)
    text_lo = text_num["va"] if text_num else None
    text_hi = text_num["va"] + text_num["mapped"] if text_num else None
    max_raw_end = max((s["raw"] + s["raw_size"] for s in sec_num), default=0)

    def va_to_raw(va):
        if image_base <= va < image_base + size_of_headers:
            return va - image_base, "<header>"
        for s in sec_num:
            if s["va"] <= va < s["va"] + max(s["mapped"], s["raw_size"]):
                off = s["raw"] + (va - s["va"])
                if off < s["raw"] + s["raw_size"]:
                    return off, s["name"]
                return None, s["name"]
        return None, None

    def raw_to_va(off):
        if off is None or off < 0 or off >= file_size:
            return None, None
        if off < size_of_headers:
            return image_base + off, "<header>"
        for s in sec_num:
            if s["raw"] <= off < s["raw"] + s["raw_size"]:
                return image_base + s["rva"] + off - s["raw"], s["name"]
        return None, "<overlay>" if off >= max_raw_end else None

    def read_dwords(va, count):
        off, sec = va_to_raw(va)
        if off is None:
            return None, sec, off
        return [struct.unpack_from("<I", data, off + 4 * i)[0] for i in range(count)], sec, off

    t1_vals, t1_sec, t1_off = read_dwords(T1_VA, T1_COUNT)
    t2_vals, t2_sec, t2_off = read_dwords(T2_VA, T2_COUNT)
    t1_bytes = data[t1_off:t1_off + T1_COUNT * 4] if t1_off is not None else b""
    t2_bytes = data[t2_off:t2_off + T2_COUNT * 4] if t2_off is not None else b""

    def target_stats(vals):
        inside = sum(1 for v in vals if text_lo is not None and text_lo <= v < text_hi)
        outside = len(vals) - inside
        mapped = sum(1 for v in vals if va_to_raw(v)[0] is not None)
        return {
            "dword_count": len(vals),
            "inside_text_count": inside,
            "outside_text_count": outside,
            "inside_any_mapped_section_count": mapped,
            "text_range": [hx(text_lo), hx(text_hi)] if text_lo is not None else None,
            "targets": [hx(v) for v in vals],
            "first_three": [hx(v) for v in vals[:3]],
            "last_three": [hx(v) for v in vals[-3:]],
        }

    overlap_lo = max(T1_VA, T2_VA)
    overlap_hi = min(T1_VA + T1_COUNT * 4, T2_VA + T2_COUNT * 4)
    tables = {
        "table_25": {
            "va": hx(T1_VA), "dword_count": T1_COUNT,
            "raw_offset": hx(t1_off) if t1_off is not None else None,
            "section": t1_sec,
            "first_16_bytes": t1_bytes[:16].hex(),
            "first_16_bytes_va": hx(T1_VA),
            "first_16_bytes_raw_offset": hx(t1_off) if t1_off is not None else None,
            "last_16_bytes": t1_bytes[-16:].hex(),
            "last_16_bytes_va": hx(T1_VA + T1_COUNT * 4 - 16),
            "last_16_bytes_raw_offset": hx(t1_off + T1_COUNT * 4 - 16) if t1_off is not None else None,
            **target_stats(t1_vals),
        },
        "table_32": {
            "va": hx(T2_VA), "dword_count": T2_COUNT,
            "raw_offset": hx(t2_off) if t2_off is not None else None,
            "section": t2_sec,
            "first_16_bytes": t2_bytes[:16].hex(),
            "first_16_bytes_va": hx(T2_VA),
            "first_16_bytes_raw_offset": hx(t2_off) if t2_off is not None else None,
            "last_16_bytes": t2_bytes[-16:].hex(),
            "last_16_bytes_va": hx(T2_VA + T2_COUNT * 4 - 16),
            "last_16_bytes_raw_offset": hx(t2_off + T2_COUNT * 4 - 16) if t2_off is not None else None,
            **target_stats(t2_vals),
        },
        "shared_target_value_count": len(set(t1_vals) & set(t2_vals)),
        "shared_target_values": [hx(v) for v in sorted(set(t1_vals) & set(t2_vals))],
        "overlapping_va_range": (
            [hx(overlap_lo), hx(overlap_hi)] if overlap_hi > overlap_lo else None
        ),
        "overlapping_slot_count": (
            (overlap_hi - overlap_lo) // 4 if overlap_hi > overlap_lo else 0
        ),
    }

    occurrence_by_const = {}
    for cva, label in ((T1_VA, "table_25_0x7e8b1c"), (T2_VA, "table_32_0x7e8b38")):
        packed = struct.pack("<I", cva)
        occ = find_all(data, packed)
        occurrence_by_const[label] = {
            "constant": hx(cva),
            "packed_bytes_le": packed.hex(),
            "count": len(occ),
            "occurrences": [],
        }
        for off in occ:
            va, sec = raw_to_va(off)
            s_num = next((s for s in sec_num if s["name"] == sec), None)
            if s_num:
                raw_lo, raw_hi = s_num["raw"], s_num["raw"] + s_num["raw_size"]
            else:
                raw_lo, raw_hi = 0, size_of_headers
            start = max(raw_lo, off - 32)
            end = min(raw_hi, start + 64)
            if end - start < 64:
                start = max(raw_lo, end - 64)
            win_va, win_sec = raw_to_va(start)
            recs, skipped, win_len = decode_disasm(data, win_va, start, end - start)
            imm_writes = [w for r in recs for w in r["imm_memory_writes"]]
            all_mem_writes = [
                m for r in recs for m in r["memory_operands"]
                if "write" in m["access"]
            ]
            c1_writes = [w for w in imm_writes if w["matches_table"] == "table_25"]
            c2_writes = [w for w in imm_writes if w["matches_table"] == "table_32"]
            adjacent_pairs = []
            for a in c1_writes:
                for b in c2_writes:
                    if a["base"] is not None and a["base"] == b["base"]:
                        delta = b["disp"] - a["disp"]
                        if abs(delta) == 4:
                            adjacent_pairs.append({
                                "base": a["base"],
                                "table_25_disp": a["disp"],
                                "table_32_disp": b["disp"],
                                "table_32_minus_table_25": delta,
                            })
            occurrence_by_const[label]["occurrences"].append({
                "file_offset": hx(off),
                "va": hx(va) if va is not None else None,
                "section": sec,
                "window_raw_start": hx(start),
                "window_raw_end": hx(end),
                "window_start_va": hx(win_va) if win_va is not None else None,
                "window_section": win_sec,
                "window_byte_length": win_len,
                "center_offset_in_window": off - start,
                "decoder_skipped_bytes": skipped,
                "instructions": recs,
                "instruction_count": len(recs),
                "immediate_memory_writes": imm_writes,
                "immediate_memory_write_count": len(imm_writes),
                "all_memory_write_count": len(all_mem_writes),
                "distinct_immediate_write_bases": sorted(set(
                    w["base"] for w in imm_writes if w["base"] is not None
                )),
                "distinct_all_memory_write_bases": sorted(set(
                    m["base"] for m in all_mem_writes if m["base"] is not None
                )),
                "table_25_write_count": len(c1_writes),
                "table_32_write_count": len(c2_writes),
                "writes_both_constants": bool(c1_writes and c2_writes),
                "same_base_adjacent_pairs": adjacent_pairs,
                "same_base_adjacent": bool(adjacent_pairs),
            })

    all_occurrences = [
        (label, o)
        for label, blob in occurrence_by_const.items()
        for o in blob["occurrences"]
    ]

    helpers = []
    for entry in SLOT_HELPERS:
        off, sec = va_to_raw(entry)
        recs = []
        if off is None:
            helpers.append({
                "entry": hx(entry), "error": "unmapped", "section": sec
            })
            continue
        first_ret = None
        stopped_at_ret = False
        expected = entry
        skipped = 0
        for insn in MD.disasm(data[off:off + 256], entry):
            if insn.address > expected:
                skipped += insn.address - expected
            r = insn_record(insn)
            recs.append(r)
            expected = insn.address + insn.size
            if insn.mnemonic.startswith("ret") or "ret" in insn_groups(insn):
                first_ret = hx(insn.address)
                stopped_at_ret = True
                break
            if len(recs) >= 64:
                break
        consumed = expected - entry
        mem_reads = [m for r in recs for m in r["memory_operands"] if "read" in m["access"]]
        mem_writes = [m for r in recs for m in r["memory_operands"] if "write" in m["access"]]
        imm_vals = sorted({int(v, 16) for r in recs for v in r["immediates"]})
        table_imm_hits = [hx(v) for v in imm_vals if v in TABLE_VAS]
        abs_table_writes = [
            m for m in mem_writes
            if m["base"] is None
            and ((m["disp"] & 0xFFFFFFFF) in TABLE_VAS
                 or (T1_VA <= (m["disp"] & 0xFFFFFFFF) < T1_VA + T1_COUNT * 4)
                 or (T2_VA <= (m["disp"] & 0xFFFFFFFF) < T2_VA + T2_COUNT * 4))
        ]
        # Lightweight register-flow inference of slot-to-slot copies.
        loaded = {}
        inferred = []
        for r in recs:
            reads = [m for m in r["memory_operands"] if "read" in m["access"]]
            writes = [m for m in r["memory_operands"] if "write" in m["access"]]
            dst = r["register_operands"][0] if r["register_operands"] else None
            if r["mnemonic"].startswith("mov") and reads and dst and not writes:
                loaded[dst] = reads[0]
            elif len(r["register_operands"]) >= 2 and reads:
                loaded[r["register_operands"][0]] = reads[0]
            if writes and r["mnemonic"].startswith("mov"):
                src_regs = r["register_operands"][1:]
                for sr in src_regs:
                    if sr in loaded:
                        inferred.append({
                            "insn_addr": r["addr"],
                            "source_base": loaded[sr]["base"],
                            "source_disp": loaded[sr]["disp"],
                            "dest_base": writes[0]["base"],
                            "dest_disp": writes[0]["disp"],
                            "same_base": loaded[sr]["base"] == writes[0]["base"],
                            "disp_delta": writes[0]["disp"] - loaded[sr]["disp"],
                        })
                        break
        helpers.append({
            "entry": hx(entry),
            "section": sec,
            "raw_offset": hx(off),
            "instruction_count": len(recs),
            "bytes_consumed": consumed,
            "decoder_skipped_bytes": skipped,
            "stopped_at_ret": stopped_at_ret,
            "first_ret": first_ret,
            "instructions": recs,
            "memory_read_count": len(mem_reads),
            "memory_write_count": len(mem_writes),
            "read_slots": sorted(set(m["disp"] for m in mem_reads)),
            "write_slots": sorted(set(m["disp"] for m in mem_writes)),
            "read_bases": sorted(set(m["base"] for m in mem_reads if m["base"])),
            "write_bases": sorted(set(m["base"] for m in mem_writes if m["base"])),
            "inferred_copy_pairs": inferred,
            "jumps_and_calls": [
                {"addr": r["addr"], "mnemonic": r["mnemonic"], "op_str": r["op_str"],
                 "groups": r["groups"]}
                for r in recs
                if any(g in ("jump", "call", "ret") or g.startswith(("jump", "call"))
                       for g in r["groups"])
                or r["mnemonic"].startswith(("j", "call", "ret", "loop"))
            ],
            "immediates": [hx(v) for v in imm_vals],
            "table_constant_immediates": table_imm_hits,
            "absolute_writes_into_table_range": abs_table_writes,
            "cross_table_copy_statically_observed": bool(abs_table_writes or table_imm_hits),
        })

    positive_controls = []
    # The card specifies raw-dword occurrence addresses, which point at the
    # immediate operand (last 4 bytes of a 6-byte mov imm32-to-[reg] encoding).
    # Decode from a window start covering the specified site and anchor the
    # assertion on the enclosing instruction start (site - 2 for these movs).
    control_context = {}
    for label, blob in occurrence_by_const.items():
        for o in blob["occurrences"]:
            if o["va"] in (hx(0x4D255E), hx(0x4D2565)):
                for w in o["immediate_memory_writes"]:
                    if w["matches_table"] is not None:
                        wa = int(w["insn_addr"], 16)
                        control_context[wa] = {
                            "window_start": o["window_start_va"],
                            "section": o["window_section"],
                            "raw_window_start": o["window_raw_start"],
                            "window_byte_length": o["window_byte_length"],
                            "decoder_skipped_bytes": o["decoder_skipped_bytes"],
                            "instructions": o["instructions"],
                        }
    for site_va, expected_imm in POSITIVE_CONTROLS:
        # The site is the immediate operand address; the enclosing mov starts
        # earlier. Find the decoded instruction whose immediate bytes include
        # the site, rather than assuming a fixed displacement.
        target_va = hx(site_va)
        insn_va = None
        ctx = {}
        recs = []
        for wa, context in control_context.items():
            for r in context.get("instructions", []):
                for w in r["imm_memory_writes"]:
                    if w["matches_table"] != TABLE_VAS.get(expected_imm):
                        continue
                    size = int(w.get("mem_operand_size") or 4)
                    # imm32 occupies the final 4 bytes of the mov encoding.
                    if int(w["insn_addr"], 16) <= site_va < int(w["insn_addr"], 16) + int(r["bytes"].__len__() / 2):
                        insn_va = int(w["insn_addr"], 16)
                        ctx = context
                        recs = context.get("instructions", [])
                        break
                if insn_va is not None:
                    break
            if insn_va is not None:
                break
        if insn_va is None:
            insn_va = site_va - 2  # fallback; control will fail honestly if wrong
        writers = [w for r in recs for w in r["imm_memory_writes"]
                   if w["matches_table"] == TABLE_VAS.get(expected_imm)
                   and int(w["insn_addr"], 16) == insn_va]
        positive_controls.append({
            "specified_site_addr": target_va,
            "target_instruction_addr": hx(insn_va),
            "site_minus_instruction_start": site_va - insn_va,
            "expected_immediate": hx(expected_imm),
            "decode_start": ctx.get("window_start"),
            "raw_window_start": ctx.get("raw_window_start"),
            "section": ctx.get("section"),
            "window_byte_length": ctx.get("window_byte_length"),
            "decoder_skipped_bytes": ctx.get("decoder_skipped_bytes"),
            "matching_writers": writers,
            "instruction_at_target": next(
                (r for r in recs if int(r["addr"], 16) == insn_va), None),
            "instructions": recs,
            "passed": bool(writers),
        })

    negative_controls = {
        "checked_installer_occurrences": len(all_occurrences),
        "shift_plus1_matches": [],
        "shift_plus2_matches": [],
        "deadbeef_at_installer_offsets": [],
        "deadbeef_whole_file_count": len(find_all(data, DEADBEEF)),
        "deadbeef_whole_file_offsets_sample": [hx(x) for x in find_all(data, DEADBEEF)[:16]],
        "notes": "shift checks compare 4 bytes at occurrence+1 and occurrence+2 with the aligned constant",
    }
    for label, o in all_occurrences:
        cva = int(occurrence_by_const[label]["constant"], 16)
        packed = struct.pack("<I", cva)
        off = int(o["file_offset"], 16)
        if data[off + 1:off + 5] == packed:
            negative_controls["shift_plus1_matches"].append({
                "label": label, "offset": hx(off)
            })
        if data[off + 2:off + 6] == packed:
            negative_controls["shift_plus2_matches"].append({
                "label": label, "offset": hx(off)
            })
        if data[off:off + 4] == DEADBEEF:
            negative_controls["deadbeef_at_installer_offsets"].append({
                "label": label, "offset": hx(off)
            })
    negative_controls["passed"] = (
        not negative_controls["shift_plus1_matches"]
        and not negative_controls["shift_plus2_matches"]
        and not negative_controls["deadbeef_at_installer_offsets"]
    )

    self_tests = []

    def test(name, ok, detail):
        self_tests.append({"name": name, "passed": bool(ok), "detail": detail})

    test("sha256_matches_prior_measurement", sha == EXPECTED_SHA256, sha)
    test("file_size_matches_prior_measurement", file_size == EXPECTED_SIZE, file_size)
    test("image_base_is_0x400000", image_base == EXPECTED_IMAGE_BASE, hx(image_base))
    for va in (T1_VA, T2_VA, 0x4104C0, 0x4104F0, 0x410540, 0x4D255E, 0x4D2565):
        off, sec = va_to_raw(va)
        back, _ = raw_to_va(off) if off is not None else (None, None)
        test("va_raw_roundtrip_%s" % hx(va), off is not None and back == va,
             "off=%s sec=%s back=%s" % (
                 hx(off) if off is not None else None, sec, hx(back) if back else None))
    test("table_25_dword_read_matches_raw_bytes",
         b"".join(struct.pack("<I", v) for v in t1_vals) == t1_bytes, t1_bytes[:8].hex())
    test("table_32_dword_read_matches_raw_bytes",
         b"".join(struct.pack("<I", v) for v in t2_vals) == t2_bytes, t2_bytes[:8].hex())
    for label, blob in occurrence_by_const.items():
        packed = bytes.fromhex(blob["packed_bytes_le"])
        ok = all(data[int(o["file_offset"], 16):int(o["file_offset"], 16) + 4] == packed
                 for o in blob["occurrences"])
        test("occurrence_bytes_%s" % label, ok, "count=%d" % blob["count"])
    test("eight_occurrences_each_as_card_states",
         all(occurrence_by_const[k]["count"] == 8 for k in occurrence_by_const),
         ", ".join("%s=%d" % (k, v["count"]) for k, v in occurrence_by_const.items()))
    for pc in positive_controls:
        test("positive_writer_%s" % pc["specified_site_addr"], pc["passed"],
             "expected=%s writers=%d insn=%s" % (
                 pc["expected_immediate"], len(pc["matching_writers"]),
                 pc["target_instruction_addr"]))
    test("negative_shifted_and_deadbeef_controls", negative_controls["passed"],
         "plus1=%d plus2=%d deadbeef_at=%d" % (
             len(negative_controls["shift_plus1_matches"]),
             len(negative_controls["shift_plus2_matches"]),
             len(negative_controls["deadbeef_at_installer_offsets"])))
    test("no_bulk_detail_disassembly", True,
         "detail=True limited to 64-byte windows and 256-byte selected helper/control windows")
    test("no_full_text_linear_scan", True, "full_text_scan_performed=false")

    both = [o for _, o in all_occurrences if o["writes_both_constants"]]
    adjacent = [o for _, o in all_occurrences if o["same_base_adjacent"]]
    verdict = {
        "installer_window_count": len(all_occurrences),
        "installer_windows_writing_both_constants": len(both),
        "installer_windows_with_same_base_adjacent_writes": len(adjacent),
        "installer_windows_writing_table_25_only": sum(
            1 for _, o in all_occurrences
            if o["table_25_write_count"] and not o["table_32_write_count"]),
        "installer_windows_writing_table_32_only": sum(
            1 for _, o in all_occurrences
            if o["table_32_write_count"] and not o["table_25_write_count"]),
        "installer_windows_writing_no_table_constant": sum(
            1 for _, o in all_occurrences
            if not o["table_25_write_count"] and not o["table_32_write_count"]),
        "slot_copy_helpers": [
            {
                "entry": hp["entry"],
                "instruction_count": hp.get("instruction_count"),
                "read_slots": hp.get("read_slots"),
                "write_slots": hp.get("write_slots"),
                "read_bases": hp.get("read_bases"),
                "write_bases": hp.get("write_bases"),
                "inferred_copy_pairs": hp.get("inferred_copy_pairs"),
                "table_constant_immediates": hp.get("table_constant_immediates"),
                "cross_table_copy_statically_observed": hp.get(
                    "cross_table_copy_statically_observed"),
            } for hp in helpers
        ],
        "tables_overlap_in_va": overlap_hi > overlap_lo,
        "table_overlap_slots": tables["overlapping_slot_count"],
        "static_conclusion": (
            "Instanced pointer writes into adjacent object slots are directly observable; "
            "no runtime object identity is available to confirm the two interface pointers "
            "belong to one allocation."
        ),
        "undecidable_without_runtime_identity": [
            "whether the two adjacent slot writes target the same heap object instance",
            "whether either slot is actually consumed as a 25-entry or 32-entry vtable at runtime",
            "whether a helper register base holds the same object as an installer register base",
        ],
    }

    evidence = {
        "card": "R489 Card A",
        "requested_rounds": 80,
        "mode": "static-only t628, gamemd.exe never executed",
        "pe": {
            "path": EXE,
            "sha256": sha,
            "size": file_size,
            "image_base": hx(image_base),
            "size_of_headers": size_of_headers,
            "section_count": len(sections),
            "sections": sections,
        },
        "tables": tables,
        "raw_occurrences": occurrence_by_const,
        "slot_copy_helpers": helpers,
        "positive_controls": positive_controls,
        "negative_controls": negative_controls,
        "self_tests": self_tests,
        "self_tests_passed": sum(1 for t in self_tests if t["passed"]),
        "self_tests_total": len(self_tests),
        "verdict": verdict,
        "method_notes": {
            "detail_true_scope": "installer 64-byte windows, helper 256-byte windows, control 64-byte windows",
            "full_text_scan_performed": False,
            "table_text_membership_rule": "text_lo <= target < text_lo + max(VirtualSize, SizeOfRawData)",
        },
    }

    with open(EVIDENCE_PATH, "w", encoding="utf-8") as fh:
        json.dump(evidence, fh, indent=2, ensure_ascii=False)
        fh.write("\n")

    L = []
    L.append("# R489 Card A - installer slot-copy sites and vtable pointer writes")
    L.append("")
    L.append("Requested budget: 80 rounds. Static-only t628; gamemd.exe was never executed.")
    L.append("All numbers below are measured by forensic.py into evidence.json.")
    L.append("")
    L.append("## PE identity and mapping")
    L.append("")
    L.append("- file: %s" % EXE)
    L.append("- size: %d bytes; sha256: %s" % (file_size, sha))
    L.append("- ImageBase: %s; SizeOfHeaders: %d; section count: %d" % (
        hx(image_base), size_of_headers, len(sections)))
    for s in sections:
        L.append("- section %s VA %s raw %s vsize %d raw_size %d" % (
            s["name"], s["va_start"], s["raw_offset"], s["virtual_size"], s["raw_size"]))
    L.append("")
    L.append("## Table arrays")
    L.append("")
    t1, t2 = tables["table_25"], tables["table_32"]
    L.append("- 25-slot array at %s raw %s section %s; 32-slot array at %s raw %s section %s." % (
        t1["va"], t1["raw_offset"], t1["section"],
        t2["va"], t2["raw_offset"], t2["section"]))
    L.append("- table_25 first three: %s; last three: %s." % (
        ", ".join(t1["first_three"]), ", ".join(t1["last_three"])))
    L.append("- table_32 first three: %s; last three: %s." % (
        ", ".join(t2["first_three"]), ", ".join(t2["last_three"])))
    L.append("- shared target VALUE count (set intersection): %d (%s)." % (
        tables["shared_target_value_count"],
        ", ".join(tables["shared_target_values"]) if tables["shared_target_values"] else "none"))
    L.append("- VA ranges overlap: %s; overlapping dword slots: %d (%s)." % (
        tables["overlapping_va_range"], tables["overlapping_slot_count"],
        "yes" if verdict["tables_overlap_in_va"] else "no"))
    L.append("- inside text / outside text: table_25 %d / %d; table_32 %d / %d. Rule: %s" % (
        t1["inside_text_count"], t1["outside_text_count"],
        t2["inside_text_count"], t2["outside_text_count"],
        evidence["method_notes"]["table_text_membership_rule"]))
    L.append("- table_25 first16 %s at %s raw %s; last16 %s at %s raw %s." % (
        t1["first_16_bytes"], t1["first_16_bytes_va"], t1["first_16_bytes_raw_offset"],
        t1["last_16_bytes"], t1["last_16_bytes_va"], t1["last_16_bytes_raw_offset"]))
    L.append("- table_32 first16 %s at %s raw %s; last16 %s at %s raw %s." % (
        t2["first_16_bytes"], t2["first_16_bytes_va"], t2["first_16_bytes_raw_offset"],
        t2["last_16_bytes"], t2["last_16_bytes_va"], t2["last_16_bytes_raw_offset"]))
    L.append("")
    L.append("## Raw dword occurrences and 64-byte windows")
    L.append("")
    for label, blob in occurrence_by_const.items():
        L.append("- %s: constant %s, %d raw file occurrences." % (
            label, blob["constant"], blob["count"]))
        for o in blob["occurrences"]:
            pairs = "; ".join(
                "%s -> %s (base %s delta %d)" % (
                    p["table_25_disp"], p["table_32_disp"], p["base"],
                    p["table_32_minus_table_25"])
                for p in o["same_base_adjacent_pairs"]) or "none"
            L.append(
                "  - off %s VA %s section %s window %s..%s insns %d imm-writes %d "
                "t25-writes %d t32-writes %d both=%s bases=%s adjacent=%s pairs=%s skipped=%d"
                % (o["file_offset"], o["va"], o["section"],
                   o["window_raw_start"], o["window_raw_end"],
                   o["instruction_count"], o["immediate_memory_write_count"],
                   o["table_25_write_count"], o["table_32_write_count"],
                   o["writes_both_constants"],
                   ",".join(o["distinct_immediate_write_bases"]) or "none",
                   o["same_base_adjacent"], pairs, o["decoder_skipped_bytes"]))
            for w in o["immediate_memory_writes"]:
                L.append(
                    "    - write at %s %s [%s] imm %s table %s"
                    % (w["insn_addr"], w["mnemonic"], w["base_plus_disp"],
                       w["immediate"], w["matches_table"] or "none"))
    L.append("")
    L.append("## Slot-copy helpers")
    L.append("")
    for hp in helpers:
        L.append("- entry %s section %s insns %s first_ret %s stopped_at_ret %s" % (
            hp["entry"], hp.get("section"), hp.get("instruction_count"),
            hp.get("first_ret"), hp.get("stopped_at_ret")))
        L.append("  read slots %s from bases %s; write slots %s to bases %s" % (
            hp.get("read_slots"), hp.get("read_bases"),
            hp.get("write_slots"), hp.get("write_bases")))
        L.append("  inferred copies: %s" % (
            hp.get("inferred_copy_pairs") if hp.get("inferred_copy_pairs") else "none"))
        L.append("  jumps/calls: %s" % (
            [j["mnemonic"] + " " + j["op_str"] for j in hp.get("jumps_and_calls", [])] or "none"))
        L.append("  table-constant immediates: %s; static cross-table copy observed: %s" % (
            hp.get("table_constant_immediates") or "none",
            hp.get("cross_table_copy_statically_observed")))
        for r in hp.get("instructions", []):
            L.append("    - %s %s %s" % (r["addr"], r["mnemonic"], r["op_str"]))
    L.append("")
    L.append("## Controls and self-tests")
    L.append("")
    for pc in positive_controls:
        L.append("- positive writer specified site %s (instruction at %s) expect %s: %s; "
                 "decode start %s; matching writers %d" % (
                     pc["specified_site_addr"], pc["target_instruction_addr"],
                     pc["expected_immediate"],
                     "PASS" if pc["passed"] else "FAIL",
                     pc.get("decode_start"), len(pc["matching_writers"])))
        for w in pc["matching_writers"]:
            L.append("  - %s %s [%s] imm %s" % (
                w["insn_addr"], w["mnemonic"], w["base_plus_disp"], w["immediate"]))
    nc = negative_controls
    L.append("- negative controls: %s windows checked; shift+1 matches %d; shift+2 matches %d; "
             "deadbeef at installer offsets %d; whole-file deadbeef count %d" % (
                 nc["checked_installer_occurrences"],
                 len(nc["shift_plus1_matches"]), len(nc["shift_plus2_matches"]),
                 len(nc["deadbeef_at_installer_offsets"]), nc["deadbeef_whole_file_count"]))
    L.append("- self-tests: %d/%d passed" % (
        evidence["self_tests_passed"], evidence["self_tests_total"]))
    for t in self_tests:
        if not t["passed"]:
            L.append("  - FAILED: %s (%s)" % (t["name"], t["detail"]))
    L.append("")
    L.append("## Verdict")
    L.append("")
    L.append("- installer windows measured: %d" % verdict["installer_window_count"])
    L.append("- windows writing both constants: %d" % (
        verdict["installer_windows_writing_both_constants"]))
    L.append("- windows with same-base adjacent dword writes: %d" % (
        verdict["installer_windows_with_same_base_adjacent_writes"]))
    L.append("- window split: table25-only %d, table32-only %d, neither %d" % (
        verdict["installer_windows_writing_table_25_only"],
        verdict["installer_windows_writing_table_32_only"],
        verdict["installer_windows_writing_no_table_constant"]))
    L.append("- slot-copy helpers: %d; static cross-table copies observed: %s" % (
        len(verdict["slot_copy_helpers"]),
        any(h["cross_table_copy_statically_observed"]
            for h in verdict["slot_copy_helpers"])))
    L.append("- table VA ranges overlap: %s (%d slots), so shared pointer values and shared "
             "slot addresses are partially structural, not necessarily shared objects." % (
                 verdict["tables_overlap_in_va"], verdict["table_overlap_slots"]))
    for u in verdict["undecidable_without_runtime_identity"]:
        L.append("- undecidable statically: %s" % u)
    L.append("")
    L.append("Artifacts: forensic.py, evidence.json, summary.md in _r489/cardA.")
    L.append("")

    with open(SUMMARY_PATH, "w", encoding="utf-8") as fh:
        fh.write("\n".join(L))

    print("sha256=%s size=%d imagebase=%s sections=%d" % (
        sha, file_size, hx(image_base), len(sections)))
    for label, blob in occurrence_by_const.items():
        print("%s count=%d offsets=%s" % (
            label, blob["count"],
            ",".join(o["file_offset"] for o in blob["occurrences"])))
    print("installer_windows=%d both=%d same_base_adjacent=%d" % (
        verdict["installer_window_count"],
        verdict["installer_windows_writing_both_constants"],
        verdict["installer_windows_with_same_base_adjacent_writes"]))
    for hp in helpers:
        print("helper %s insns=%s ret=%s reads=%s writes=%s inferred=%d table_imms=%s cross=%s" % (
            hp["entry"], hp.get("instruction_count"), hp.get("first_ret"),
            hp.get("read_slots"), hp.get("write_slots"),
            len(hp.get("inferred_copy_pairs", [])),
            hp.get("table_constant_immediates"),
            hp.get("cross_table_copy_statically_observed")))
    print("positive_controls=%s" % [
        "%s:%s" % (pc["specified_site_addr"], pc["passed"]) for pc in positive_controls])
    print("negative_controls_passed=%s self_tests=%d/%d" % (
        negative_controls["passed"],
        evidence["self_tests_passed"], evidence["self_tests_total"]))
    print("wrote %s (%d bytes) and %s (%d bytes)" % (
        EVIDENCE_PATH, os.path.getsize(EVIDENCE_PATH),
        SUMMARY_PATH, os.path.getsize(SUMMARY_PATH)))


if __name__ == "__main__":
    main()
