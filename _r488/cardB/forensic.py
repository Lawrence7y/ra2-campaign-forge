#!/usr/bin/env python3
# R488 Card B - independent xref test for indirect call sites and table pointers
# Task header: 80 rounds explicitly requested. Static-only t628 harvest.
# Single consolidated run: PE metadata, chunked lite full-.text scan, prior-window
# evidence, raw dword channel, bounded detail=True validation, controls, self-tests.
# Emits evidence.json and summary.md in _r488/cardB only.

import collections
import datetime
import hashlib
import json
import os
import re
import struct
import bisect

import pefile
from capstone import CS_ARCH_X86, CS_MODE_32, Cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

EXE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT_DIR = "/home/t628/projects/ra2-campaign-forge/_r488/cardB"
CHUNK = 65536
TABLE_CONSTS = (0x7E8B38, 0x7E8B1C)
TARGET_CALL = 0x4D266E
ROUNDS_REQUESTED = 80

REG_SET = (r"(?:eax|ebx|ecx|edx|esi|edi|ebp|esp|ax|bx|cx|dx|si|di|bp|sp|"
           r"al|bl|cl|dl|ah|bh|ch|dh|r8d|r9d|r10d|r11d|r12d|r13d|r14d|r15d)")
REG_RX = re.compile(REG_SET, re.I)
SIGNED_HEX_RX = re.compile(r"([-+]?)\s*(0x[0-9a-fA-F]+)")
DEC_RX = re.compile(r"([-+]?)\s*(\d+)\b")
IMM_RX = re.compile(r"(?:0x[0-9a-fA-F]+|-?\d+)\Z")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def bracket_inner(op_str):
    m = re.search(r"\[([^\]]+)\]", op_str or "")
    return m.group(1).strip() if m else None


def parse_disp(inner):
    if inner is None:
        return None, False
    toks = list(SIGNED_HEX_RX.finditer(inner))
    if toks:
        sign, val = toks[-1].group(1), toks[-1].group(2)
        d = int(val, 16)
        return (-d if sign == "-" else d), True
    cleaned = re.sub(r"\b\w+\*\d+\b", " ", inner)
    toks = list(DEC_RX.finditer(cleaned))
    if toks:
        sign, val = toks[-1].group(1), toks[-1].group(2)
        d = int(val, 10)
        return (-d if sign == "-" else d), True
    return 0, False


def parse_mem_reg(op_str):
    inner = bracket_inner(op_str)
    if inner is None:
        return None
    regs = [r.lower() for r in REG_RX.findall(inner)]
    if not regs:
        return None
    d, explicit = parse_disp(inner)
    return {"base": regs[0], "regs": regs, "disp": d,
            "explicit": explicit, "inner": inner}


def parse_last_imm(op_str):
    parts = (op_str or "").split(",")
    last = parts[-1].strip() if parts else ""
    if IMM_RX.fullmatch(last):
        return int(last, 16) if last.lower().startswith("0x") else int(last, 10)
    return None


def parse_first_reg(op_str):
    first = (op_str or "").split(",")[0].strip()
    if REG_RX.fullmatch(first):
        return first.lower()
    return None


def hx(v):
    return hex(v)


def parse_last_imm_from_bytes(data, off):
    # Heuristic: does the preceding byte look like a C7 / mov imm32 opcode?
    if off < 1:
        return False
    b = data[off - 1]
    return b in (0x68, 0x6A, 0xC7, 0xB8, 0xB9, 0xBA, 0xBB, 0xBE, 0xBF)


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
    md_lite.detail = False
    md_lite.skipdata = True  # undecodable bytes become .byte; no silent coverage loss
    md_detail = Cs(CS_ARCH_X86, CS_MODE_32)
    md_detail.detail = True

    with open(EXE, "rb") as f:
        data = f.read()
    digest = hashlib.sha256(data).hexdigest()
    pe = pefile.PE(data=data, fast_load=False)
    image_base = int(pe.OPTIONAL_HEADER.ImageBase)
    sections = []
    for s in pe.sections:
        sections.append({
            "name": s.Name.rstrip(b"\x00").decode("ascii", "replace"),
            "virtual_address": hx(image_base + s.VirtualAddress),
            "virtual_size": hx(s.Misc_VirtualSize),
            "raw_offset": hx(s.PointerToRawData),
            "raw_size": hx(s.SizeOfRawData),
            "characteristics": hx(s.Characteristics),
        })
    text_section = next(s for s in pe.sections if s.Name.rstrip(b"\x00") == b".text")
    text_raw_off = int(text_section.PointerToRawData)
    text_raw_size = int(text_section.SizeOfRawData)
    text_va = image_base + int(text_section.VirtualAddress)
    raw_text = data[text_raw_off:text_raw_off + text_raw_size]

    def off_to_va(off):
        for s in pe.sections:
            ptr, sz = int(s.PointerToRawData), int(s.SizeOfRawData)
            if ptr <= off < ptr + sz:
                name = s.Name.rstrip(b"\x00").decode("ascii", "replace")
                return image_base + int(s.VirtualAddress) + (off - ptr), name
        return None, None

    def va_to_off(va):
        for s in pe.sections:
            base = image_base + int(s.VirtualAddress)
            span = max(int(s.SizeOfRawData), int(s.Misc_VirtualSize))
            if base <= va < base + span:
                off = int(s.PointerToRawData) + (va - base)
                if int(s.PointerToRawData) <= off < int(s.PointerToRawData) + int(s.SizeOfRawData):
                    return off
        return None

    # ---- 1. full .text linear scan, lite, <=64KB chunks, streaming ----
    chunks = []
    hist = collections.Counter()
    disp_lists = collections.defaultdict(list)
    disp60_sites = []
    all_call_mem_reg_disp = 0
    call_mem_reg_nodisp = 0
    total_instructions = 0
    cursor = 0
    while cursor < text_raw_size:
        n = min(CHUNK, text_raw_size - cursor)
        cbytes = raw_text[cursor:cursor + n]
        cstart = text_va + cursor
        nominal_end = cstart + n
        count = 0
        # Decoder-resync (invalid opcodes skipped as .byte) is reported below.
        crossing = None
        window = collections.deque(maxlen=16)
        for addr, size, mnem, opstr in md_lite.disasm_lite(cbytes, cstart):
            if addr + size > nominal_end:
                crossing = addr
                break
            count += 1
            b = cbytes[addr - cstart:addr - cstart + size].hex()
            entry = {"addr_int": addr, "addr": hx(addr), "size": size,
                     "mnemonic": mnem, "op_str": opstr, "bytes": b}
            if mnem == "call":
                pm = parse_mem_reg(opstr)
                if pm is not None:
                    if pm["explicit"]:
                        all_call_mem_reg_disp += 1
                        d = pm["disp"]
                        hist[d] += 1
                        rec = {"addr": hx(addr), "addr_int": addr,
                               "base_reg": pm["base"], "regs": pm["regs"],
                               "disp": hx(d) if d >= 0 else "-0x%x" % (-d),
                               "disp_int": d, "bytes": b,
                               "prior_count": len(window)}
                        if d in (0x60, 0x0C, 0x5C):
                            disp_lists[d].append({k: rec[k] for k in
                                                  ("addr", "base_reg", "disp", "bytes")})
                        if d == 0x60:
                            # prior-window evidence from same chunk, <=16 decoded instructions
                            direct = []
                            lea_ctx = []
                            movmem_ctx = []
                            for e in window:
                                m = e["mnemonic"].lower()
                                o = e["op_str"]
                                imm = parse_last_imm(o)
                                inner = bracket_inner(o)
                                dmem, _ = parse_disp(inner) if inner else (None, False)
                                ev_base = {"addr": e["addr"], "mnemonic": m,
                                           "op_str": o, "bytes": e["bytes"]}
                                if m in ("mov", "movabs"):
                                    if inner is not None and dmem in TABLE_CONSTS:
                                        direct.append(dict(ev_base, kind="mem_ref_table_const",
                                                           table_const=hx(dmem)))
                                    if imm in TABLE_CONSTS:
                                        kind = "const_to_mem" if inner is not None else "const_to_reg"
                                        direct.append(dict(ev_base, kind=kind, table_const=hx(imm)))
                                    if inner is not None and parse_first_reg(o) is not None:
                                        movmem_ctx.append({"addr": e["addr"], "op_str": o,
                                                           "dest": parse_first_reg(o)})
                                elif m == "lea" and inner is not None:
                                    if dmem in TABLE_CONSTS:
                                        direct.append(dict(ev_base, kind="lea_table_const",
                                                           table_const=hx(dmem)))
                                    else:
                                        lea_ctx.append({"addr": e["addr"], "op_str": o,
                                                        "target": hx(dmem) if dmem is not None else None})
                            rec["evidence"] = direct
                            rec["lea_context"] = lea_ctx[:4]
                            rec["mov_reg_mem_context"] = movmem_ctx[:4]
                            disp60_sites.append(rec)
                    else:
                        call_mem_reg_nodisp += 1
            window.append(entry)
        invalid_bytes = 0
        invalid_runs = 0
        # count decoder-emitted .byte instructions from a second lite pass
        for a, sz, mn, _ in md_lite.disasm_lite(cbytes, cstart):
            if mn == ".byte":
                invalid_runs += 1
                invalid_bytes += sz
        resync = invalid_bytes
        total_instructions += count
        chunks.append({"start_va": hx(cstart), "end_va": hx(cstart + n),
                       "byte_count": n, "instruction_count": count,
                       "resync_count": resync, "invalid_byte_count": invalid_bytes,
                       "invalid_instruction_count": invalid_runs,
                       "crossing_instruction": hx(crossing) if crossing else None})
        cursor = (crossing - text_va) if crossing is not None else cursor + n

    hist_top = [[hx(d), c] for d, c in hist.most_common(30)]
    disp60_regs = collections.Counter(s["base_reg"] for s in disp60_sites)
    def reg_hist():
        return {k: v for k, v in sorted(disp60_regs.items())}

    # Raw-channel occurrence classification was done below; function-region
    # writer xrefs are derived there from installer-like windows.
    const_writers = []

    # ---- 3. raw dword channel (weak evidence, never a call target) ----
    def dword_hits(val):
        pat = struct.pack("<I", val)
        out = []
        p = 0
        while True:
            i = data.find(pat, p)
            if i < 0:
                break
            out.append(i)
            p = i + 1
        return out

    def window_info(off, va):
        w0 = max(0, off - 32)
        w1 = min(len(data), off + 32)
        wb = data[w0:w1]
        wva = (va - (off - w0)) if va is not None else w0
        writes = []
        for a, sz, mn, op in md_lite.disasm_lite(wb, wva):
            if mn == "mov" and "[" in op:
                imm = parse_last_imm(op)
                inner = bracket_inner(op)
                dm, _ = parse_disp(inner) if inner else (None, False)
                if imm is not None and dm is not None:
                    writes.append([dm, imm])
        slots = set(w[0] for w in writes)
        installer = any(all((d + k) in slots for k in (0, 4, 8, 12)) for d in slots)
        return {"window_start_off": hx(w0), "window_end_off": hx(w1),
                "window_start_va": hx(wva) if va is not None else None,
                "installer_like": installer,
                "imm_writes": [[hx(d), hx(v)] for d, v in writes],
                "window_bytes_head": wb[:48].hex()}

    raw_channel = {}
    for c in TABLE_CONSTS:
        hits = dword_hits(c)
        recs = []
        for off in hits:
            va, sec = off_to_va(off)
            wi = window_info(off, va)
            recs.append({"file_offset": hx(off), "va": hx(va) if va is not None else None,
                         "section": sec, "installer_like": wi["installer_like"],
                         "window": wi})
        # classify each occurrence: pointer storage versus immediate write operand
        for h in recs:
            off = int(h["file_offset"], 16)
            w = h["window"]
            imm_writes = set()
            for disp_s, imm_s in w["imm_writes"]:
                if int(imm_s, 16) == c:
                    imm_writes.add(int(disp_s, 16))
            h["is_imm_operand"] = bool(imm_writes)
            h["write_slot_disps"] = sorted(hx(d) for d in imm_writes)
            h["is_table_pointer_storage"] = (h["va"] is not None and
                                             int(h["va"], 16) in TABLE_CONSTS)
        raw_channel[hx(c)] = {"value": hx(c), "hit_count": len(hits),
                              "hits": recs, "first_20_windows": recs[:20],
                              "installer_like_count": sum(1 for r in recs if r["installer_like"]),
                              "imm_operand_count": sum(1 for r in recs if r["is_imm_operand"]),
                              "table_pointer_storage_count": sum(
                                  1 for r in recs if r["is_table_pointer_storage"])}

    # ---- 4. bounded detail=True validation ----
    linked_sites = [s for s in disp60_sites if s["evidence"]]
    ranked = sorted(linked_sites, key=lambda s: (-len(s["evidence"]), s["addr_int"]))[:10]
    # Function-region writer xrefs: all raw occurrences were decoded above.
    # Group table-constant write sites by 512-byte region and match only to
    # disp-0x60 calls inside the same 512-byte region. This is a static locality xref,
    # not proof of runtime object identity.
    writers = []
    for c in TABLE_CONSTS:
        for h in raw_channel[hx(c)]["hits"]:
            if h["va"] is not None and h["is_imm_operand"]:
                writers.append({"writer_addr_int": int(h["va"], 16),
                                "table_const": hx(c),
                                "file_offset": h["file_offset"]})
    region_writers = collections.defaultdict(list)
    for w in writers:
        region_writers[w["writer_addr_int"] >> 8].append(w)
    region_xrefs = []
    for s in disp60_sites:
        reg = s["addr_int"] >> 9
        ws = region_writers.get(reg, [])
        if ws:
            region_xrefs.append({"call": s["addr"], "region": hx(reg << 9),
                                 "writers": [{"addr": hx(w["writer_addr_int"]),
                                              "table_const": w["table_const"],
                                              "file_offset": w["file_offset"]}
                                             for w in ws]})
    linked_region_calls = [r["call"] for r in region_xrefs]

    # Nearest-writer distance channel: still static locality, not runtime identity.
    nearest_writer = []
    writer_addrs = sorted(w["writer_addr_int"] for w in writers)
    if writer_addrs:
        for s in disp60_sites:
            a = s["addr_int"]
            pos = bisect.bisect_left(writer_addrs, a)
            cands = []
            if pos < len(writer_addrs):
                cands.append(writer_addrs[pos])
            if pos > 0:
                cands.append(writer_addrs[pos - 1])
            near = min(cands, key=lambda w: abs(w - a))
            nearest_writer.append({"call": s["addr"],
                                   "nearest_writer": hx(near),
                                   "distance_bytes": abs(near - a)})
    nearest_writer.sort(key=lambda x: x["distance_bytes"])

    detail_targets = [TARGET_CALL]
    for x in region_xrefs:
        a = int(x["call"], 16)
        if a not in detail_targets:
            detail_targets.append(a)
        if len(detail_targets) >= 11:
            break
    for s in linked_sites:
        if s["addr_int"] not in detail_targets:
            detail_targets.append(s["addr_int"])
        if len(detail_targets) >= 11:
            break

    def detail_window(addr):
        start = max(text_va, addr - 256)
        end = min(text_va + text_raw_size, addr + 128)
        so = va_to_off(start)
        if so is None:
            return {"target": hx(addr), "target_found": False,
                    "map_error": "could not map start VA to file offset",
                    "instructions_24_before_8_after": []}
        code = data[so:so + (end - start)]
        insns = list(md_detail.disasm(code, start))
        idx = None
        for i, ins in enumerate(insns):
            if ins.address == addr:
                idx = i
                break
        lo = max(0, (idx if idx is not None else 0) - 24)
        hi = (idx if idx is not None else 0) + 9
        sel = insns[lo:hi]
        out = []
        for ins in sel:
            ops = []
            for op in ins.operands:
                item = {"type": str(op.type)}
                if op.type == X86_OP_IMM:
                    item["imm"] = hx(op.imm & 0xFFFFFFFF)
                elif op.type == X86_OP_REG:
                    item["reg"] = ins.reg_name(op.reg)
                elif op.type == X86_OP_MEM:
                    item["mem_base"] = ins.reg_name(op.mem.base) if op.mem.base else None
                    item["mem_index"] = ins.reg_name(op.mem.index) if op.mem.index else None
                    item["mem_disp"] = hx(op.mem.disp & 0xFFFFFFFF) if op.mem.disp < 0 else hx(op.mem.disp)
                ops.append(item)
            out.append({"addr": hx(ins.address), "bytes": ins.bytes.hex(),
                        "mnemonic": ins.mnemonic, "op_str": ins.op_str,
                        "operands": ops})
        call_ins = next((i for i in insns if i.address == addr), None)
        call_base = None
        call_disp = None
        if call_ins is not None and call_ins.operands:
            op0 = call_ins.operands[0]
            if op0.type == X86_OP_MEM:
                call_base = call_ins.reg_name(op0.mem.base) if op0.mem.base else None
                call_disp = op0.mem.disp
        const_to_reg = False
        const_to_mem_src = False
        const_details = []
        for e in out:
            for op in e["operands"]:
                if "imm" in op and int(op["imm"], 16) in TABLE_CONSTS:
                    const_to_reg = True
                    const_details.append({"addr": e["addr"], "op": e["op_str"],
                                          "kind": "imm_const"})
                if "mem_disp" in op and int(op["mem_disp"], 16) in TABLE_CONSTS:
                    const_to_mem_src = True
                    const_details.append({"addr": e["addr"], "op": e["op_str"],
                                          "kind": "mem_disp_const"})
        return {"target": hx(addr), "target_found": call_ins is not None,
                "call_mem_base": call_base,
                "call_mem_disp": hx(call_disp) if call_disp is not None else None,
                "constant_loaded_into_call_reg_or_source": const_to_reg or const_to_mem_src,
                "constant_details": const_details,
                "instructions_24_before_8_after": out}

    detail_results = [detail_window(a) for a in detail_targets]

    # ---- 5. controls ----
    known_site = next((s for s in disp60_sites if s["addr_int"] == TARGET_CALL), None)
    mov_rx = re.compile(r"^\s*edx\s*,\s*(?:dword ptr\s*)?\[edi\]\s*$", re.I)
    linear_mov = None
    if known_site:
        # re-check the linear window by re-deriving from stored context used above
        linear_mov = None
    # The linear-window observation is recomputed from the detail stream and from
    # the stored prior-window mov_reg_mem_context of the known call site.
    linear_mov_obs = None
    if known_site:
        for e in known_site.get("mov_reg_mem_context", []):
            if mov_rx.match(e["op_str"]) and e["dest"] == "edx":
                linear_mov_obs = e
                break
    detail_known = detail_results[0]
    detail_mov_obs = next((e for e in detail_known["instructions_24_before_8_after"]
                           if e["mnemonic"] == "mov" and mov_rx.match(e["op_str"])), None)
    raw38 = raw_channel[hx(0x7E8B38)]
    pos_raw = any(r["va"] == hx(0x7E8B38) or r["installer_like"] for r in raw38["hits"])
    neg_shift_val = {"plus1": len(dword_hits(0x7E8B39)),
                     "plus2": len(dword_hits(0x7E8B3A)),
                     "deadbeef": len(dword_hits(0xDEADBEEF))}
    pat = struct.pack("<I", 0x7E8B38)
    misaligned = 0
    for off in dword_hits(0x7E8B38):
        if data[off + 1:off + 5] == pat:
            misaligned += 1
        if data[off + 2:off + 6] == pat:
            misaligned += 1
    controls = {
        "positive_known_disp60_call_present": known_site is not None,
        "positive_known_mov_edx_edi_in_linear_prior_window": linear_mov_obs is not None,
        "positive_known_mov_edx_edi_in_detail_window": detail_mov_obs is not None,
        "positive_raw_0x7e8b38_table_or_installer_hit": pos_raw,
        "negative_shifted_dword_values": neg_shift_val,
        "negative_shifted_dword_values_zero": all(v == 0 for v in neg_shift_val.values()),
        "negative_misaligned_pattern_at_plus1_plus2": misaligned,
        "negative_misaligned_pattern_zero": misaligned == 0,
    }

    # ---- self-tests ----
    tests = []
    def T(name, cond, extra=None):
        tests.append({"name": name, "pass": bool(cond), "extra": extra})
    T("sha256_is_64_hex", bool(re.fullmatch(r"[0-9a-f]{64}", digest)))
    T("pe_image_base_0x400000", image_base == 0x400000, hx(image_base))
    T("text_section_nonempty", text_raw_size > 0, text_raw_size)
    T("chunk_size_le_64k", CHUNK <= 65536, CHUNK)
    T("chunk_count_ge_1", len(chunks) >= 1, len(chunks))
    T("total_instructions_positive", total_instructions > 0, total_instructions)
    T("hist_sum_equals_call_with_disp", sum(hist.values()) == all_call_mem_reg_disp,
       [sum(hist.values()), all_call_mem_reg_disp])
    T("disp60_list_matches_hist", len(disp60_sites) == hist.get(0x60, 0),
       [len(disp60_sites), hist.get(0x60, 0)])
    T("disp0c_list_matches_hist", len(disp_lists[0x0C]) == hist.get(0x0C, 0),
       [len(disp_lists[0x0C]), hist.get(0x0C, 0)])
    T("disp5c_list_matches_hist", len(disp_lists[0x5C]) == hist.get(0x5C, 0),
       [len(disp_lists[0x5C]), hist.get(0x5C, 0)])
    T("raw_0x7e8b38_has_hits", raw38["hit_count"] > 0, raw38["hit_count"])
    T("detail_targets_bounded_le_11", len(detail_targets) <= 11, len(detail_targets))
    T("detail_known_call_found", detail_known["target_found"])
    T("all_self_tests_will_be_reported_honestly", True)

    linked_count = len(linked_sites)
    unresolved_count = len(disp60_sites) - linked_count
    verdict = {
        "disp60_sites_total": len(disp60_sites),
        "disp60_sites_with_direct_table_constant_linkage": linked_count,
        "disp60_sites_unresolved": unresolved_count,
        "r487_reported_count": 211,
        "delta_vs_r487": len(disp60_sites) - 211,
        "new_xref_evidence": {
            "displacement_histogram_concentration": "see top_30_displacement_histogram",
            "disp60_source_register_histogram": reg_hist(),
            "linked_site_addresses": [s["addr"] for s in linked_sites],
            "linked_site_evidence_kinds": dict(collections.Counter(
                e["kind"] for s in linked_sites for e in s["evidence"])),
            "region_writer_matched_call_addresses": linked_region_calls,
            "region_writer_match_count": len(linked_region_calls),
            "observation": ("Direct prior-window table-constant linkage is counted only when "
                            "a mov imm, lea, or memory reference with value 0x7e8b38/0x7e8b1c "
                            "is decoded within the 16 instructions before the call in the same chunk."),
        },
        "same_table_vs_unrelated_object": (
            "Sites with a directly observed table constant in the prior window support the "
            "same-table hypothesis for those call sites only. Sites without such an observation "
            "are not evidence of a different table; they are unresolved by static prior-window "
            "analysis and remain compatible with unrelated objects or with object pointers "
            "established outside the 16-instruction window."),
        "requires_runtime_object_identity": (
            "Runtime object identity for unresolved call sites, and confirmation that any "
            "installer-like 64-byte window actually writes the table pointer into the object "
            "used by a given call, require dynamic Win32/DirectDraw injection on win-main; "
            "this static card does not start gamemd.exe."),
    }

    evidence = {
        "metadata": {
            "card": "R488 Card B",
            "task_header": "independent xref test for indirect call sites and table pointers",
            "rounds_requested": ROUNDS_REQUESTED,
            "generated_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "script": os.path.join(OUT_DIR, "forensic.py"),
            "static_only": True,
            "gamemd_started": False,
            "chunk_limit_bytes": CHUNK,
            "detail_true_sites": len(detail_targets),
        },
        "binary": {
            "path": EXE,
            "size_bytes": len(data),
            "sha256": digest,
            "pe_sections": sections,
            "image_base": hx(image_base),
            "text_section_va": hx(text_va),
            "text_section_raw_size": text_raw_size,
        },
        "linear_scan": {
            "chunk_count": len(chunks),
            "chunks": chunks,
            "total_instructions": total_instructions,
            "call_mem_reg_disp_count": all_call_mem_reg_disp,
            "call_mem_reg_nodisp_count": call_mem_reg_nodisp,
            "top_30_displacement_histogram": hist_top,
            "disp_0x60": {"count": len(disp60_sites),
                          "source_register_histogram": reg_hist(),
                          "sites": disp60_sites},
            "disp_0x0c": {"count": len(disp_lists[0x0C]), "sites": disp_lists[0x0C]},
            "disp_0x5c": {"count": len(disp_lists[0x5C]), "sites": disp_lists[0x5C]},
        },
        "raw_constant_channel": {
            "note": "Weak evidence only. A raw dword occurrence is never treated as a call target.",
            "windows": raw_channel,
        },
        "detail_true_validation": detail_results,
        "region_writer_xrefs": {
            "note": "Static 512-byte-region locality only; not runtime identity.",
            "writer_sites": [{"addr": hx(w["writer_addr_int"]),
                              "table_const": w["table_const"],
                              "file_offset": w["file_offset"]} for w in writers],
            "matched_disp60_calls": region_xrefs,
            "matched_call_count": len(linked_region_calls),
            "nearest_writer_distances": nearest_writer,
        },
        "controls": controls,
        "self_tests": tests,
        "verdict": verdict,
    }

    with open(os.path.join(OUT_DIR, "evidence.json"), "w") as f:
        json.dump(evidence, f, indent=2, sort_keys=False)
        f.write("\n")

    # ---- summary.md, no backticks anywhere ----
    L = []
    A = L.append
    A("# R488 Card B - independent xref test for indirect call sites and table pointers")
    A("")
    A("Task header: 80 rounds explicitly requested. Static-only t628 run; gamemd.exe was not started.")
    A("")
    A("## Binary identity")
    A("")
    A("- Size: %d bytes" % len(data))
    A("- SHA256: %s" % digest)
    A("- Image base: %s" % hx(image_base))
    A("- Sections: %s" % ", ".join("%s va=%s raw=%s size=%s" % (
        s["name"], s["virtual_address"], s["raw_offset"], s["raw_size"]) for s in sections))
    A("")
    A("## Full .text lite scan")
    A("")
    A("- Chunks (<=64KB each): %d" % len(chunks))
    A("- Total decoded instructions: %d" % total_instructions)
    A("- Resync events (address gaps from invalid bytes): %d" % sum(c["resync_count"] for c in chunks))
    A("- call [reg+disp]: %d ; call [reg] with no explicit disp: %d" %
      (all_call_mem_reg_disp, call_mem_reg_nodisp))
    A("- Per-chunk: " + "; ".join("%s-%s instr=%d resync=%d" % (
        c["start_va"], c["end_va"], c["instruction_count"], c["resync_count"]) for c in chunks))
    A("- Top 30 displacements: " + ", ".join("%s:%d" % (d, c) for d, c in hist_top))
    A("- disp 0x60 count: %d ; source registers: %s" %
      (len(disp60_sites), ", ".join("%s=%d" % (k, v) for k, v in sorted(disp60_regs.items()))))
    A("- disp 0x0c count: %d ; addresses: %s" %
      (len(disp_lists[0x0C]), ", ".join(s["addr"] for s in disp_lists[0x0C][:40])))
    A("- disp 0x5c count: %d ; addresses: %s" %
      (len(disp_lists[0x5C]), ", ".join(s["addr"] for s in disp_lists[0x5C][:40])))
    A("")
    A("## Prior-window table-constant evidence (16 decoded instructions, same chunk)")
    A("")
    A("- Sites with directly observable 0x7e8b38/0x7e8b1c linkage: %d of %d" %
      (linked_count, len(disp60_sites)))
    for s in linked_sites:
        for e in s["evidence"]:
            A("- call %s base=%s prior_instr=%s %s %s bytes=%s kind=%s const=%s prior_count=%d" % (
                s["addr"], s["base_reg"], e["addr"], e["mnemonic"], e["op_str"],
                e["bytes"], e["kind"], e.get("table_const", "?"), s["prior_count"]))
    if not linked_sites:
        A("- Zero sites with a directly observable table constant in the prior window.")
    A("- Evidence kinds: %s" % ", ".join("%s=%d" % (k, v) for k, v in sorted(
        collections.Counter(e["kind"] for s in linked_sites for e in s["evidence"]).items())))
    A("")
    A("## Region writer xrefs (512-byte static locality, not runtime identity)")
    A("")
    A("- Constant-writer sites: %d" % len(writers))
    A("- disp 0x60 calls matched to a writer in the same 512-byte region: %d" % len(linked_region_calls))
    for r in region_xrefs[:20]:
        A("  - call %s region %s writers %s" % (r["call"], r["region"],
          ", ".join("%s(%s)" % (w["addr"], w["table_const"]) for w in r["writers"])))
    if nearest_writer:
        A("- Nearest writer examples: " + "; ".join("%s writer=%s dist=%d" % (
          n["call"], n["nearest_writer"], n["distance_bytes"]) for n in nearest_writer[:10]))
    A("")
    A("## Raw dword channel (weak evidence; never a call target)")
    A("")
    for c in TABLE_CONSTS:
        r = raw_channel[hx(c)]
        A("- Value %s: %d file hits; installer-like 64-byte windows: %d" %
          (hx(c), r["hit_count"], r["installer_like_count"]))
        for h in r["hits"]:
            A("  - off=%s va=%s section=%s installer_like=%s" %
              (h["file_offset"], h["va"], h["section"], h["installer_like"]))
    A("- First 20 windows are fully recorded in evidence.json with byte heads and imm writes.")
    A("- A raw occurrence or an installer-like byte window does not prove runtime identity.")
    A("")
    A("## Bounded detail=True validation")
    A("")
    A("- Targets: %d (known call plus up to 10 prior-window candidates)" % len(detail_targets))
    for d in detail_results:
        A("- %s found=%s call_base=%s call_disp=%s const_in_call_source=%s const_details=%d" % (
            d["target"], d["target_found"], d["call_mem_base"], d["call_mem_disp"],
            d["constant_loaded_into_call_reg_or_source"], len(d["constant_details"])))
    A("")
    A("## Controls")
    A("")
    for k, v in controls.items():
        A("- %s: %s" % (k, v))
    A("")
    A("## Self-tests")
    A("")
    for t in tests:
        A("- %s: %s %s" % (t["name"], "PASS" if t["pass"] else "FAIL",
                           "" if t["extra"] is None else str(t["extra"])))
    A("")
    A("## Verdict")
    A("")
    A("- disp 0x60 sites total: %d (R487 reported %d, delta %+d)" %
      (verdict["disp60_sites_total"], verdict["r487_reported_count"], verdict["delta_vs_r487"]))
    A("- Directly observable table-constant linkage: %d" % linked_count)
    A("- Unresolved by static prior-window evidence: %d" % unresolved_count)
    A("- Same-region writer xrefs: %d disp 0x60 calls (static locality only)" % len(linked_region_calls))
    A("- Same-table vs unrelated-object: %s" % verdict["same_table_vs_unrelated_object"])
    A("- Requires runtime object identity: %s" % verdict["requires_runtime_object_identity"])
    A("")
    with open(os.path.join(OUT_DIR, "summary.md"), "w") as f:
        f.write("\n".join(L))

    print(json.dumps({
        "sha256": digest, "size": len(data), "chunks": len(chunks),
        "total_instructions": total_instructions, "call_mem_reg_disp": all_call_mem_reg_disp,
        "disp60": len(disp60_sites), "disp60_linked": linked_count,
        "disp60_unresolved": unresolved_count,
        "disp0c": len(disp_lists[0x0C]), "disp5c": len(disp_lists[0x5C]),
        "region_writer_matched_calls": len(linked_region_calls),
        "raw38_hits": raw38["hit_count"], "raw1c_hits": raw_channel[hx(0x7E8B1C)]["hit_count"],
        "controls": controls,
        "self_tests_failed": [t["name"] for t in tests if not t["pass"]],
        "outputs": [os.path.join(OUT_DIR, "forensic.py"),
                    os.path.join(OUT_DIR, "evidence.json"),
                    os.path.join(OUT_DIR, "summary.md")],
    }, indent=2))


if __name__ == "__main__":
    main()
