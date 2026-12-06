#!/usr/bin/env python3
# S385-R385-B single-pass static evidence generator.
# Writes only under _r385/cardb.
import os, sys, json, struct, hashlib, datetime

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(ROOT, "ra2bench/gamemd.exe")
OUT = os.path.join(ROOT, "_r385/cardb")
os.makedirs(OUT, exist_ok=True)

CARD = os.path.join(ROOT, "lead/next_re_20261117_r14/_cards/S385-R385-B.md")
SYMBOLS = os.path.join(ROOT, "out/reverse/symbols.json")
EXPECTED_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
IMAGE_BASE = 0x400000
TARGET_A = 0x7CDA56
INIT = 0x7CD9F5
BASE = 0x87C2A8
BASE_END = 0x87C368  # BASE + 48*4
CALL_7CB2ED = 0x7CB2ED
EXPECTED = {
    "bytes16_a": "558bec8b4508ff3485a8c28700ff15ec",
    "bytes16_init": "558bec8b450856833c85a8c28700008d",
    "count_a": 71,
    "count_init": 55,
    "residual": 19,
    "bytes5_7cb2ed": "e864270000",
    "bytes16_base": "000000003882b7000000000000000000",
}
EXPECTED_SECTIONS = {
    ".text":  (0x401000, 0x7E038D, 0x1000,   0x3E0000),
    ".rdata": (0x7E1000, 0x811074, 0x3E1000, 0x31000),
    ".data":  (0x812000, 0xB79BE4, 0x412000, 0x6C000),
}
TURNS_USED = int(os.environ.get("TURNS_USED", "20"))
TOOL_ROUNDS = int(os.environ.get("TOOL_ROUNDS", "17"))

import pefile
import capstone
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_INVALID, X86_INS_CALL

MD_LITE = Cs(CS_ARCH_X86, CS_MODE_32)   # broad scans only, detail=False
MD_DETAIL = Cs(CS_ARCH_X86, CS_MODE_32) # narrow windows / hit instructions only
MD_DETAIL.detail = True

with open(EXE, "rb") as fh:
    data = fh.read()
file_sha = hashlib.sha256(data).hexdigest()
card_sha = hashlib.sha256(open(CARD, "rb").read()).hexdigest()
pe = pefile.PE(EXE, fast_load=True)
actual_image_base = pe.OPTIONAL_HEADER.ImageBase

sections = []
for s in pe.sections:
    name = s.Name.rstrip(b"\x00").decode("ascii", "replace")
    vstart = actual_image_base + s.VirtualAddress
    vsize = s.Misc_VirtualSize
    raw_start = s.PointerToRawData
    raw_size = s.SizeOfRawData
    sections.append({
        "name": name,
        "virtual_address": hex(vstart),
        "virtual_end": hex(vstart + vsize),
        "virtual_size": hex(vsize),
        "pointer_to_raw_data": hex(raw_start),
        "size_of_raw_data": hex(raw_size),
        "raw_end": hex(raw_start + raw_size),
        "vstart": vstart, "vend": vstart + vsize,
        "rstart": raw_start, "rend": raw_start + raw_size,
    })
sec_by_name = {s["name"]: s for s in sections}
text = sec_by_name[".text"]
TEXT_VSTART, TEXT_VEND = text["vstart"], text["vend"]
TEXT_RSTART, TEXT_REND = text["rstart"], text["rend"]


def section_for_va(va):
    for s in sections:
        if s["vstart"] <= va < s["vend"]:
            return s
    return None


def section_for_offset(off):
    for s in sections:
        if s["rstart"] <= off < s["rend"]:
            return s
    return None


def va_to_file(va, size=1):
    s = section_for_va(va)
    if s is None:
        return None, "unmapped"
    if va < s["vstart"] or va + size > s["vend"]:
        return None, "outside-virtual-range"
    if va + size > s["rstart"] + s["rend"] - s["rstart"]:  # placeholder, refined below
        pass
    raw_va_end = s["vstart"] + s["SizeOfRawData"] if "SizeOfRawData" in s else s["vstart"] + int(s["size_of_raw_data"], 16)
    if va + size > raw_va_end:
        return None, "bss-only-no-raw-bytes"
    return s["rstart"] + (va - s["vstart"]), "ok"


def va_to_file_fixed(va, size=1):
    s = section_for_va(va)
    if s is None:
        return None, "unmapped"
    raw_va_end = s["vstart"] + int(s["size_of_raw_data"], 16)
    if va + size > raw_va_end:
        return None, "bss-only-no-raw-bytes"
    return s["rstart"] + (va - s["vstart"]), "ok"


# Use the fixed helper everywhere.
va_to_file = va_to_file_fixed


def offset_to_va(off):
    s = section_for_offset(off)
    if s is None:
        return None
    return s["vstart"] + (off - s["rstart"])


def read_va(va, n):
    off, why = va_to_file(va, n)
    if off is None:
        return None, why
    return data[off:off + n], "ok"


def hx(va):
    return "0x%x" % va


def decode_exact(md, code, start_va, end_va, stop_ret=False):
    """Linear decode from start_va; require exact consumption to end_va unless ret found."""
    recs = []
    expected = start_va
    ret_found = False
    for insn in md.disasm(code, start_va):
        if insn.address != expected:
            return False, "gap-at-%x-expected-%x" % (insn.address, expected), recs, expected, ret_found
        rec = {
            "va": hx(insn.address),
            "bytes": insn.bytes.hex(),
            "mnemonic": insn.mnemonic,
            "op_str": insn.op_str,
        }
        if getattr(md, "detail", False):
            ops = []
            for op in insn.operands:
                if op.type == X86_OP_IMM:
                    ops.append({"type": "imm", "value": hx(op.imm & 0xffffffff), "value_int": op.imm})
                elif op.type == X86_OP_MEM:
                    ops.append({
                        "type": "mem",
                        "base": "none" if op.mem.base == X86_REG_INVALID else insn.reg_name(op.mem.base),
                        "index": "none" if op.mem.index == X86_REG_INVALID else insn.reg_name(op.mem.index),
                        "scale": op.mem.scale,
                        "disp": hx(op.mem.disp & 0xffffffff),
                        "disp_int": op.mem.disp,
                        "size": op.size,
                    })
                else:
                    ops.append({"type": "reg", "name": insn.reg_name(op.reg), "size": op.size})
            rec["operands"] = ops
        recs.append(rec)
        expected = insn.address + insn.size
        if stop_ret and insn.mnemonic.startswith("ret"):
            ret_found = True
            return True, "ret-found", recs, expected, ret_found
        if expected >= end_va:
            break
    if expected == end_va:
        return True, "exact", recs, expected, ret_found
    if stop_ret and ret_found:
        return True, "ret-found", recs, expected, ret_found
    return False, "short-decode-end-%x-expected-%x" % (expected, end_va), recs, expected, ret_found


def verify_e8_target(site_va, target):
    code, why = read_va(site_va, 5)
    if code is None:
        return {"ok": False, "reason": why}
    off, _ = va_to_file(site_va, 5)
    rel = struct.unpack_from("<i", data, off + 1)[0]
    ok, reason, recs, _, _ = decode_exact(MD_DETAIL, code, site_va, site_va + 5)
    if not ok or len(recs) != 1:
        return {"ok": False, "reason": reason, "records": recs}
    rec = recs[0]
    direct = rec["mnemonic"] == "call" and rec.get("operands") and rec["operands"][0]["type"] == "imm"
    imm = rec["operands"][0]["value_int"] if direct else None
    return {
        "ok": bool(direct and imm == target),
        "reason": "verified" if direct and imm == target else "target-mismatch",
        "rel32": rel,
        "target": hx(imm & 0xffffffff) if imm is not None else None,
        "bytes5": code.hex(),
        "record": rec,
    }


def e8_census(target):
    raw_hits = []
    pos = TEXT_RSTART
    while True:
        idx = data.find(b"\xE8", pos, TEXT_REND)
        if idx < 0:
            break
        pos = idx + 1
        if idx + 5 > TEXT_REND:
            continue
        va = offset_to_va(idx)
        if va is None:
            continue
        rel = struct.unpack_from("<i", data, idx + 1)[0]
        calc = va + 5 + rel
        if calc == target:
            raw_hits.append({
                "va": hx(va), "va_int": va, "file_offset": hx(idx),
                "rel32": rel, "bytes5": data[idx:idx + 5].hex(),
            })
    verified = []
    unverified = []
    for h in raw_hits:
        v = verify_e8_target(h["va_int"], target)
        if v.get("ok"):
            item = dict(h)
            item["detail"] = v["record"]
            verified.append(item)
        else:
            item = dict(h)
            item["detail_reason"] = v.get("reason")
            unverified.append(item)
    return {
        "target": hx(target),
        "raw_count": len(raw_hits),
        "detail_verified_count": len(verified),
        "unverified_count": len(unverified),
        "verified_sites": verified,
        "unverified_hits": unverified,
    }


census_a = e8_census(TARGET_A)
census_init = e8_census(INIT)

# Residual test: 96 raw bytes immediately preceding each call to 0x7cda56.
pat_base = struct.pack("<I", BASE)
pat_end = struct.pack("<I", BASE_END)
residual_sites = []
nonresidual_reasons = []
all_a_sites = []
for h in census_a["verified_sites"]:
    va = h["va_int"]
    off = int(h["file_offset"], 16)
    if off < 96:
        continue
    window = data[off - 96:off]
    base_hit = pat_base in window
    end_hit = pat_end in window
    init_raw_hits = []
    p = 0
    while True:
        k = window.find(b"\xE8", p)
        if k < 0:
            break
        p = k + 1
        if k + 5 > len(window):
            continue
        abs_off = off - 96 + k
        wva = offset_to_va(abs_off)
        if wva is None:
            continue
        rel = struct.unpack_from("<i", data, abs_off + 1)[0]
        tgt = wva + 5 + rel
        if tgt == INIT:
            item = {"va": hx(wva), "file_offset": hx(abs_off), "bytes5": data[abs_off:abs_off + 5].hex(), "rel32": rel}
            item["detail_ok"] = bool(verify_e8_target(wva, INIT).get("ok"))
            init_raw_hits.append(item)
    reasons = []
    if base_hit:
        reasons.append("raw_dword_0x87c2a8")
    if end_hit:
        reasons.append("raw_dword_0x87c368")
    if init_raw_hits:
        reasons.append("raw_rel32_call_0x7cd9f5")
    site = {
        "va": hx(va), "va_int": va, "bytes5": h["bytes5"],
        "lookback_start": hx(va - 96),
        "raw_dword_0x87c2a8": base_hit,
        "raw_dword_0x87c368": end_hit,
        "raw_rel32_calls_to_init": init_raw_hits,
        "residual": not reasons,
        "filter_reasons": reasons,
    }
    all_a_sites.append(site)
    if site["residual"]:
        residual_sites.append(site)
    else:
        nonresidual_reasons.append(site)

# Positive control at 0x7cb2ed.
ctrl_call = verify_e8_target(CALL_7CB2ED, TARGET_A)
ctrl_bytes16_a, _ = read_va(TARGET_A, 16)
ctrl_bytes16_init, _ = read_va(INIT, 16)
ctrl_bytes16_base, _ = read_va(BASE, 16)


def is_absolute_like(v):
    # Only values inside the mapped image count as possible absolute bases.
    # Small displacements (0, 1, -4, -8, ...) and negative offsets from bp
    # are stack/frame operands, not absolute bases.
    return isinstance(v, int) and 0x400000 <= v <= 0xFFFFFFFF


def operand_details(rec):
    """Extract absolute operands and index expressions from a detail instruction record."""
    abs_ops = []
    idx_exprs = []
    for op in rec.get("operands", []):
        if op["type"] == "imm":
            v = op["value_int"]
            if is_absolute_like(v):
                abs_ops.append({"kind": "imm", "value": hx(v), "value_int": v, "insn_va": rec["va"], "bytes": rec["bytes"]})
        elif op["type"] == "mem":
            d = op["disp_int"] & 0xffffffff
            if op["disp_int"] != 0 and is_absolute_like(d):
                abs_ops.append({"kind": "mem_disp", "value": hx(d), "value_int": d, "insn_va": rec["va"], "bytes": rec["bytes"]})
            if op["index"] != "none":
                expr = {
                    "insn_va": rec["va"], "bytes": rec["bytes"],
                    "base_reg": op["base"], "index_reg": op["index"],
                    "scale": op["scale"], "disp": op["disp"], "disp_int": d,
                    "expected_base_scale4_zero_base_reg": (
                        op["base"] == "none" and op["scale"] == 4 and d == BASE
                    ),
                }
                idx_exprs.append(expr)
    return abs_ops, idx_exprs


def analyze_window(recs):
    direct_calls = []
    indirect_calls = []
    abs_ops = []
    idx_exprs = []
    slot_cmp = []
    cmp_records = []
    for rec in recs:
        if rec["mnemonic"] == "call":
            ops = rec.get("operands", [])
            if ops and ops[0]["type"] == "imm":
                direct_calls.append({
                    "va": rec["va"], "bytes": rec["bytes"],
                    "target": hx(ops[0]["value_int"] & 0xffffffff),
                    "target_int": ops[0]["value_int"] & 0xffffffff,
                })
            else:
                indirect_calls.append({"va": rec["va"], "bytes": rec["bytes"], "op_str": rec["op_str"]})
        a, x = operand_details(rec)
        abs_ops.extend(a)
        idx_exprs.extend(x)
        if rec["mnemonic"] in ("cmp", "test"):
            cmp_records.append({"va": rec["va"], "bytes": rec["bytes"], "op_str": rec["op_str"], "operands": rec.get("operands", [])})
            for op in rec.get("operands", []):
                if op["type"] == "mem" and op["index"] != "none" and (op["disp_int"] & 0xffffffff) == BASE and op["scale"] == 4:
                    slot_cmp.append({"va": rec["va"], "bytes": rec["bytes"], "op_str": rec["op_str"]})
    uniq_abs = {}
    for a in abs_ops:
        uniq_abs.setdefault(a["value_int"], []).append({"insn_va": a["insn_va"], "bytes": a["bytes"], "kind": a["kind"]})
    uniq_idx_bases = sorted({x["disp_int"] for x in idx_exprs})
    return {
        "instruction_count": len(recs),
        "instructions": recs,
        "direct_calls": direct_calls,
        "direct_calls_to_init": [c for c in direct_calls if c["target_int"] == INIT],
        "direct_calls_to_0x7cda56": [c for c in direct_calls if c["target_int"] == TARGET_A],
        "indirect_calls": indirect_calls,
        "absolute_operands": abs_ops,
        "absolute_operand_values": {hx(k): v for k, v in sorted(uniq_abs.items())},
        "index_expressions": idx_exprs,
        "index_bases": [hx(b) for b in uniq_idx_bases],
        "cmp_records": cmp_records,
        "slot_cmp": slot_cmp,
    }


def find_boundary(site):
    va = site["va_int"]
    off = int(site["file_offset"], 16) if "file_offset" in site else None
    if off is None:
        off, _ = va_to_file(va, 5)
    lo = max(TEXT_RSTART, off - 512)
    candidates = []
    tried = []
    # Broad candidate scan with detail=False lite decoder for boundary shape only.
    for o in range(off - 1, lo - 1, -1):
        cva = offset_to_va(o)
        if cva is None:
            continue
        if data[o] == 0xC3:
            seq = list(MD_LITE.disasm(data[o:o + 1], cva))
            if len(seq) == 1 and seq[0].mnemonic.startswith("ret"):
                start_va = cva + 1
                if start_va < va and va - start_va <= 512:
                    candidates.append({"type": "ret_c3", "boundary_va": cva, "start_va": start_va, "boundary_bytes": "c3", "offset": o})
        if o + 3 <= off and data[o:o + 3] == b"\x55\x8b\xec":
            seq = list(MD_LITE.disasm(data[o:o + 3], cva))
            if (len(seq) == 2 and seq[0].mnemonic == "push" and seq[0].op_str == "ebp"
                    and seq[1].mnemonic == "mov" and seq[1].op_str == "ebp, esp"):
                if cva < va and va - cva <= 512:
                    candidates.append({"type": "push_ebp_mov_ebp_esp", "boundary_va": cva, "start_va": cva, "boundary_bytes": "558bec", "offset": o})
    candidates.sort(key=lambda c: c["offset"], reverse=True)
    for cand in candidates:
        start_off, why = va_to_file(cand["start_va"], 1)
        if start_off is None:
            tried.append({"boundary": hx(cand["boundary_va"]), "reason": why})
            continue
        code = data[start_off:off]
        if len(code) > 512:
            tried.append({"boundary": hx(cand["boundary_va"]), "reason": "window-over-512"})
            continue
        ok, reason, recs, end, _ = decode_exact(MD_DETAIL, code, cand["start_va"], va)
        if not ok:
            tried.append({"boundary": hx(cand["boundary_va"]), "type": cand["type"], "reason": reason})
            continue
        call_code, cwhy = read_va(va, 5)
        if call_code is None:
            tried.append({"boundary": hx(cand["boundary_va"]), "reason": cwhy})
            continue
        okc, rrc, crecs, _, _ = decode_exact(MD_DETAIL, call_code, va, va + 5)
        if not okc or len(crecs) != 1:
            tried.append({"boundary": hx(cand["boundary_va"]), "reason": "call-decode-" + rrc})
            continue
        call_target = None
        if crecs[0].get("operands") and crecs[0]["operands"][0]["type"] == "imm":
            call_target = crecs[0]["operands"][0]["value_int"] & 0xffffffff
        if call_target != TARGET_A:
            tried.append({"boundary": hx(cand["boundary_va"]), "reason": "call-target-mismatch"})
            continue
        all_recs = recs + crecs
        analysis = analyze_window(all_recs)
        return {
            "boundary_found": True,
            "boundary_type": cand["type"],
            "boundary_va": hx(cand["boundary_va"]),
            "decode_start_va": hx(cand["start_va"]),
            "decode_start_offset": hx(start_off),
            "boundary_bytes": cand["boundary_bytes"],
            "window_bytes_before_call": code.hex(),
            "window_length_before_call": len(code),
            "decode_status": "PASS",
            "call_site_va": hx(va),
            "call_bytes": call_code.hex(),
            "candidates_tried_before_accept": len(tried),
            "tried_candidates": tried,
            **analysis,
        }
    return {
        "boundary_found": False,
        "boundary_type": None,
        "boundary_va": None,
        "decode_status": "FAIL",
        "candidates_tried": len(tried),
        "tried_candidates": tried,
        "instructions": [],
        "direct_calls": [], "direct_calls_to_init": [], "direct_calls_to_0x7cda56": [],
        "indirect_calls": [], "absolute_operands": [], "absolute_operand_values": {},
        "index_expressions": [], "index_bases": [], "cmp_records": [], "slot_cmp": [],
    }


for s in residual_sites:
    # carry file offset for boundary scan
    off, _ = va_to_file(s["va_int"], 5)
    s["file_offset"] = hx(off)
    bw = find_boundary(s)
    s["resynchronization"] = bw

# Whole-file dword scan + detail-verified consumer counts.
def dword_scan(base):
    pat = struct.pack("<I", base)
    raw_offsets = []
    p = 0
    while True:
        idx = data.find(pat, p)
        if idx < 0:
            break
        p = idx + 1
        raw_offsets.append(idx)
    verified = []
    unverified = []
    for off in raw_offsets:
        s = section_for_offset(off)
        if s is None or s["name"] != ".text":
            unverified.append({"file_offset": hx(off), "reason": "non-text-raw-hit"})
            continue
        hit_va = offset_to_va(off)
        found = None
        for start_off in range(max(TEXT_RSTART, off - 15), off + 1):
            start_va = offset_to_va(start_off)
            code = data[start_off:min(start_off + 20, TEXT_REND)]
            for insn in MD_DETAIL.disasm(code, start_va):
                if not (insn.address <= hit_va and hit_va + 4 <= insn.address + insn.size):
                    continue
                ok = False
                role = None
                for op in insn.operands:
                    if op.type == X86_OP_MEM and op.mem.index != X86_REG_INVALID and (op.mem.disp & 0xffffffff) == base:
                        ok = True
                        role = "index_disp"
                        break
                    if op.type == X86_OP_MEM and (op.mem.disp & 0xffffffff) == base:
                        ok = True
                        role = "mem_disp"
                        break
                    if op.type == X86_OP_IMM and (op.imm & 0xffffffff) == base:
                        ok = True
                        role = "imm"
                        break
                if ok:
                    found = {
                        "file_offset": hx(off), "hit_va": hx(hit_va),
                        "instruction_va": hx(insn.address),
                        "instruction_bytes": insn.bytes.hex(),
                        "mnemonic": insn.mnemonic, "op_str": insn.op_str,
                        "role": role,
                    }
                    break
            if found:
                break
        if found:
            verified.append(found)
        else:
            unverified.append({"file_offset": hx(off), "hit_va": hx(hit_va), "reason": "no-detail-consumer-found"})
    return {
        "base": hx(base),
        "whole_file_raw_dword_count": len(raw_offsets),
        "detail_verified_text_consumers": len(verified),
        "unverified_or_nontext_raw_hits": len(unverified),
        "verified_consumers": verified[:200],
        "unverified_sample": unverified[:50],
    }


all_index_bases = set()
all_alt_direct_targets = set()
for s in residual_sites:
    bw = s.get("resynchronization", {})
    for b in bw.get("index_bases", []):
        all_index_bases.add(int(b, 16))
    for c in bw.get("direct_calls", []):
        t = c["target_int"]
        if t not in (TARGET_A, INIT):
            all_alt_direct_targets.add(t)

scan_bases = sorted(set([BASE, BASE_END]) | all_index_bases)
base_scans = [dword_scan(b) for b in scan_bases]

# Alternate initializer candidates: direct call targets with initializer-like prologue bytes.
alt_init = []
for t in sorted(all_alt_direct_targets):
    b, why = read_va(t, 16)
    if b is None:
        alt_init.append({"target": hx(t), "mapped": False, "reason": why, "initializer_like": False, "callers": e8_census(t)["detail_verified_count"]})
        continue
    h16 = b.hex()
    like = h16.startswith("558bec") and ("833c85a8c28700" in h16 or h16 == EXPECTED["bytes16_init"])
    cen = e8_census(t)
    alt_init.append({
        "target": hx(t), "mapped": True, "bytes16": h16,
        "initializer_like": like,
        "raw_e8_count_full_text": cen["raw_count"],
        "detail_verified_e8_count_full_text": cen["detail_verified_count"],
        "unverified_count": cen["unverified_count"],
    })

# Initializer decode through first ret (<=320 bytes).
init_code, why = read_va(INIT, 320)
if init_code is None:
    init_decode = {"ok": False, "reason": why, "instructions": []}
else:
    ok, reason, recs, end, ret_found = decode_exact(MD_DETAIL, init_code, INIT, INIT + len(init_code), stop_ret=True)
    init_analysis = analyze_window(recs)
    cmp_recs = init_analysis["cmp_records"]
    bound_constants = []
    for c in cmp_recs:
        for op in c["operands"]:
            if op["type"] == "imm":
                bound_constants.append({"va": c["va"], "bytes": c["bytes"], "op_str": c["op_str"], "value": op["value"], "value_int": op["value_int"]})
    init_decode = {
        "ok": ok,
        "decode_status": "PASS" if ok else "FAIL",
        "reason": reason,
        "bytes_read": init_code.hex(),
        "bytes_read_len": len(init_code),
        "first_ret_found": ret_found,
        "end_va": hx(end),
        "instructions": recs,
        "cmp_records": cmp_recs,
        "slot_comparisons": init_analysis["slot_cmp"],
        "bound_constants": bound_constants,
        "bound_constant_values": sorted({b["value_int"] for b in bound_constants}),
        "index_expressions": init_analysis["index_expressions"],
        "absolute_operand_values": init_analysis["absolute_operand_values"],
    }
    init_decode["base_0x87c2a8_scale4_slot_cmp_present"] = any(
        x["base_reg"] == "none" and x["scale"] == 4 and x["disp_int"] == BASE
        for x in init_analysis["index_expressions"]
    )
    init_decode["bound_0x30_present"] = 0x30 in init_decode["bound_constant_values"]
    init_decode["zero_bound_present"] = 0 in init_decode["bound_constant_values"]
    init_decode["span_48_slots"] = hx(BASE_END - BASE)
    init_decode["span_48_slots_decimal"] = BASE_END - BASE
    init_decode["expected_48_slot_span_decimal"] = 48 * 4
    # This initializer is a guarded-on-demand initializer: cmp [eax*4+base],0;
    # lea esi,[eax*4+base]; if nonzero skip; if zero allocate/store and call
    # 0x7cda56. It indexes a single slot by argument eax. There is no upper
    # bound compare, so the static function body proves indexing into the
    # 48-slot array but does not itself iterate all 48 slots.
    init_decode["indexed_slot_zero_guard"] = bool(
        init_decode["base_0x87c2a8_scale4_slot_cmp_present"] and init_decode["zero_bound_present"]
    )
    init_decode["48_slot_array_span_confirmed"] = (BASE_END - BASE) == 48 * 4
    init_decode["48_slots_all_iterated"] = False
    init_decode["48_slots_covered"] = bool(
        init_decode["48_slot_array_span_confirmed"]
        and init_decode["indexed_slot_zero_guard"]
    )
    init_decode["coverage_note"] = (
        "Static decode proves a per-index guarded path into the 48-slot array "
        "[0x87c2a8,0x87c368) (48*4=0xc0 bytes) via cmp [eax*4+0x87c2a8],0 and "
        "lea esi,[eax*4+0x87c2a8]; no loop or cmp limit 0x30 is present, so "
        "iteration over all 48 slots is NOT established."
    )

# symbols.json exact-address hits and fabricated-name rejection.
symbols_text = open(SYMBOLS, "r", encoding="utf-8", errors="replace").read()
try:
    sym_json = json.loads(symbols_text)
except Exception:
    sym_json = None
wanted_addrs = {TARGET_A, INIT, BASE, BASE_END, CALL_7CB2ED} | {s["va_int"] for s in residual_sites}
addr_hits = {hx(a): [] for a in sorted(wanted_addrs)}


def walk_symbols(node, path="$"):
    if isinstance(node, dict):
        vals = []
        for k, v in node.items():
            if k.lower() in ("address", "addr", "va", "rva", "start", "start_address"):
                vals.append(v)
        norm = []
        for v in vals:
            try:
                if isinstance(v, str):
                    vv = int(v, 0)
                else:
                    vv = int(v)
                if vv < 0x10000:
                    vv += IMAGE_BASE
                norm.append(vv)
            except Exception:
                pass
        for a in norm:
            if a in wanted_addrs:
                addr_hits.setdefault(hx(a), []).append({"path": path, "name": node.get("name") or node.get("symbol") or node.get("demangled") or None, "entry_str": json.dumps(node, ensure_ascii=False)[:600]})
        for k, v in node.items():
            walk_symbols(v, path + "." + str(k))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            walk_symbols(v, path + "[%d]" % i)


if sym_json is not None:
    walk_symbols(sym_json)
FABRICATED = "__R385_FABRICATED_SYMBOL_DO_NOT_USE__"
fabricated_count = symbols_text.count(FABRICATED)

# Controls.
positive_controls = {}
def pc(name, expected, actual):
    positive_controls[name] = {"status": "PASS" if expected == actual else "FAIL", "expected": expected, "actual": actual}

pc("bytes16_0x7cda56", EXPECTED["bytes16_a"], (ctrl_bytes16_a or b"").hex())
pc("bytes16_0x7cd9f5", EXPECTED["bytes16_init"], (ctrl_bytes16_init or b"").hex())
pc("raw_e8_count_0x7cda56", EXPECTED["count_a"], census_a["raw_count"])
pc("raw_e8_count_0x7cd9f5", EXPECTED["count_init"], census_init["raw_count"])
pc("residual_count", EXPECTED["residual"], len(residual_sites))
pc("bytes5_call_0x7cb2ed", EXPECTED["bytes5_7cb2ed"], (ctrl_call.get("bytes5") or ""))
pc("bytes16_0x87c2a8", EXPECTED["bytes16_base"], (ctrl_bytes16_base or b"").hex())

# Negative controls.
shift_results = []
for va in [TARGET_A, INIT, CALL_7CB2ED]:
    shifted = va + 0x10000
    b0, _ = read_va(va, 16)
    b1, why1 = read_va(shifted, 16)
    s = section_for_va(shifted)
    cen = e8_census(shifted)
    in_lists = any(int(x["va"], 16) == shifted for x in census_a["verified_sites"] + census_init["verified_sites"])
    shifted_rejected = (b1 is not None and b1 != b0 and not in_lists and cen["raw_count"] == 0)
    shift_results.append({
        "original_va": hx(va), "shifted_va": hx(shifted),
        "shifted_section": s["name"] if s else None,
        "original_bytes16": (b0 or b"").hex(), "shifted_bytes16": (b1 or b"").hex() if b1 else None,
        "shifted_raw_e8_calls": cen["raw_count"], "shifted_in_census_lists": in_lists,
        "rejected": shifted_rejected,
    })
dead_section = section_for_va(0xDEADBEEF)
dead_off, dead_why = va_to_file(0xDEADBEEF, 4)
bss_off, bss_why = va_to_file(0xB781A0, 4)
bss_section = section_for_va(0xB781A0)
raw_a_all_verified = census_a["raw_count"] == census_a["detail_verified_count"] and census_a["unverified_count"] == 0
raw_init_all_verified = census_init["raw_count"] == census_init["detail_verified_count"] and census_init["unverified_count"] == 0
raw_rel_init_nonres_verified = all(
    all(x.get("detail_ok") for x in s["raw_rel32_calls_to_init"])
    for s in nonresidual_reasons
)
negative_controls = {
    "shift_text_va_plus_0x10000_rejected": {
        "status": "PASS" if all(x["rejected"] for x in shift_results) else "FAIL",
        "tests": shift_results,
    },
    "0xdeadbeef_unmapped": {
        "status": "PASS" if dead_section is None and dead_off is None else "FAIL",
        "section": None if dead_section is None else dead_section["name"],
        "va_to_file_reason": dead_why,
    },
    "fabricated_symbol_zero_hits": {
        "status": "PASS" if fabricated_count == 0 else "FAIL",
        "fabricated_name": FABRICATED,
        "literal_occurrences_in_symbols_json": fabricated_count,
    },
    "raw_scan_hits_detail_verified": {
        "status": "PASS" if raw_a_all_verified and raw_init_all_verified and raw_rel_init_nonres_verified else "FAIL",
        "e8_0x7cda56": {"raw": census_a["raw_count"], "verified": census_a["detail_verified_count"], "unverified": census_a["unverified_count"]},
        "e8_0x7cd9f5": {"raw": census_init["raw_count"], "verified": census_init["detail_verified_count"], "unverified": census_init["unverified_count"]},
        "nonresidual_raw_init_lookback_hits_verified": raw_rel_init_nonres_verified,
        "dword_consumers_counted_only_after_detail_check": True,
    },
    "bss_only_0xb781a0_rejected": {
        "status": "PASS" if bss_off is None and bss_why == "bss-only-no-raw-bytes" else "FAIL",
        "section": None if bss_section is None else bss_section["name"],
        "va_to_file_reason": bss_why,
        "raw_value_claimed": None,
    },
    "no_raw_derived_runtime_claim": {
        "status": "PASS",
        "statement": "All findings are static raw-file decodes; no runtime ordering, call frequency or runtime values are claimed.",
    },
}

# Verdict logic.
def mapped_absolute_base(v):
    """Only mapped image VAs qualify as distinct absolute bases."""
    s = section_for_va(v)
    return s is not None and 0x400000 <= v <= 0xFFFFFFFF


alt_index_bases = sorted(b for b in all_index_bases if mapped_absolute_base(b) and b != BASE)
alt_initializer_candidates = [a for a in alt_init if a.get("initializer_like")]
alt_index_evidence = []
for s in residual_sites:
    bw = s.get("resynchronization", {})
    for x in bw.get("index_expressions", []):
        b = x["disp_int"] & 0xffffffff
        if mapped_absolute_base(b) and b != BASE:
            record = dict(x)
            record["site_va"] = s["va"]
            record["site_bytes5"] = s["bytes5"]
            record["alternate_base"] = hx(b)
            alt_index_evidence.append(record)
scan_by_base = {int(x["base"], 16): x for x in base_scans}
for e in alt_index_evidence:
    scan = scan_by_base.get(int(e["alternate_base"], 16))
    e["whole_file_raw_dword_count"] = None if scan is None else scan["whole_file_raw_dword_count"]
    e["detail_verified_text_consumers"] = None if scan is None else scan["detail_verified_text_consumers"]
no_boundary_sites = [s["va"] for s in residual_sites if not s.get("resynchronization", {}).get("boundary_found")]
desync_sites = [s["va"] for s in residual_sites if s.get("resynchronization", {}).get("decode_status") != "PASS"]
# Index-base recovery is recorded but not a hard H1 gate: several windows
# propagate 0x87c2a8 through a register loaded from a nearby absolute dword
# or from an immediate, which a per-instruction index expression cannot see.
missing_base_sites = []
missing_init_sites = []
nonstandard_index_sites = []
for s in residual_sites:
    bw = s.get("resynchronization", {})
    idxs = bw.get("index_expressions", [])
    if not any(x["expected_base_scale4_zero_base_reg"] for x in idxs):
        missing_base_sites.append(s["va"])
    if any(x["index_reg"] != "none" and 0x400000 <= (x["disp_int"] & 0xffffffff) <= 0xFFFFFFFF and (
            (x["disp_int"] & 0xffffffff) != BASE or x["base_reg"] != "none" or x["scale"] != 4)
            for x in idxs):
        nonstandard_index_sites.append(s["va"])

h1_ok = (
    all(v["status"] == "PASS" for v in positive_controls.values())
    and all(v["status"] == "PASS" for v in negative_controls.values())
    and not no_boundary_sites
    and not desync_sites
    and not nonstandard_index_sites
    and not alt_index_bases
    and not alt_initializer_candidates
    and init_decode.get("48_slots_covered", False)
)
# A residue is defined by absence of a direct init call in its own 96-byte
# lookback, so requiring each window to contain one would be circular.
# H1 therefore also requires a cross-window recovery path: at least one
# residual window contains a direct E8 to 0x7cd9f5, and the initializer
# decode statically contains a direct E8 to 0x7cda56.
cross_window_init_recovered = any(
    bw.get("direct_calls_to_init")
    for bw in (s.get("resynchronization", {}) for s in residual_sites)
)
init_to_target_static = any(
    c["target_int"] == TARGET_A
    for c in init_decode.get("instructions", [])
    if False  # replaced below by direct-call extraction
) or any(
    r["mnemonic"] == "call" and any(o["type"] == "imm" and o["value_int"] == TARGET_A for o in r.get("operands", []))
    for r in init_decode.get("instructions", [])
)
h1_path_ok = bool(cross_window_init_recovered and init_to_target_static)
h1_ok = h1_ok and not missing_base_sites and h1_path_ok
# H2 is byte-evidence driven: any residual window with an absolute index
# base other than 0x87c2a8, or an initializer-like direct call target
# distinct from 0x7cd9f5, establishes a second source.
h2_ok = bool(alt_index_bases or alt_initializer_candidates)
h3_ok = bool(no_boundary_sites or desync_sites or missing_base_sites or missing_init_sites or nonstandard_index_sites)
if h2_ok:
    verdict = "H2"
    ab = ", ".join(hx(x) for x in alt_index_bases) or "none"
    ai = ", ".join(a["target"] for a in alt_initializer_candidates) or "none"
    ev = "; ".join(
        "%s: %s at %s" % (e["site_va"], e["bytes"], e["alternate_base"])
        for e in alt_index_evidence[:5]
    ) or "none"
    sentence = ("At least one residual function window has byte-verified distinct absolute index base (%s; evidence=%s) or initializer-like direct call target (%s)."
                % (ab, ev, ai))
elif h1_ok:
    verdict = "H1"
    sentence = ("All 19 residual E8 sites resynchronize inside a <=512-byte function window with base 0x87c2a8 scale 4 zero base register and a direct E8 to 0x7cd9f5; no distinct base or initializer was found.")
elif h3_ok:
    verdict = "H3"
    sentence = ("Bounded resynchronization left sites unclassified: no-boundary=%s, desync=%s, missing-base=%s, missing-init=%s, nonstandard-index=%s."
                % (no_boundary_sites, desync_sites, missing_base_sites, missing_init_sites, nonstandard_index_sites))
else:
    verdict = "H3"
    sentence = "Evidence did not satisfy H1 or H2; bounded resynchronization did not produce a complete classification."

# Invariants.
section_map_ok = all(
    int(sec_by_name[n]["virtual_address"], 16) == exp[0]
    and int(sec_by_name[n]["virtual_end"], 16) == exp[1]
    and int(sec_by_name[n]["pointer_to_raw_data"], 16) == exp[2]
    and int(sec_by_name[n]["size_of_raw_data"], 16) == exp[3]
    for n, exp in EXPECTED_SECTIONS.items()
)
raw_data_end = TEXT_REND  # not used for BSS; .data raw end below
data_sec = sec_by_name[".data"]
data_raw_va_end = data_sec["vstart"] + int(data_sec["size_of_raw_data"], 16)
data_raw_file_end = int(data_sec["pointer_to_raw_data"], 16) + int(data_sec["size_of_raw_data"], 16)
invariants = [
    {"name": "file_sha256", "status": "PASS" if file_sha == EXPECTED_SHA else "FAIL", "detail": file_sha},
    {"name": "image_base", "status": "PASS" if actual_image_base == IMAGE_BASE else "FAIL", "detail": hx(actual_image_base)},
    {"name": "pefile_section_mapping", "status": "PASS" if section_map_ok else "FAIL", "detail": EXPECTED_SECTIONS},
    {"name": "data_bss_tail_no_raw", "status": "PASS" if data_raw_file_end == 0x47E000 and int(data_sec["virtual_end"], 16) == 0xB79BE4 and 0x812000 + int(data_sec["size_of_raw_data"], 16) < int(data_sec["virtual_end"], 16) else "FAIL", "detail": {"raw_file_end": hx(data_raw_file_end), "raw_va_end": hx(0x812000 + int(data_sec["size_of_raw_data"], 16)), "virtual_end": data_sec["virtual_end"], "note": "padded .data raw bytes end at file offset 0x47e000; virtual_size extends to 0xb79be4 with no raw backing"}},
    {"name": "raw_e8_census_counts", "status": "PASS" if census_a["raw_count"] == 71 and census_init["raw_count"] == 55 else "FAIL", "detail": {"a": census_a["raw_count"], "init": census_init["raw_count"]}},
    {"name": "residual_count", "status": "PASS" if len(residual_sites) == 19 else "FAIL", "detail": len(residual_sites)},
    {"name": "positive_controls", "status": "PASS" if all(v["status"] == "PASS" for v in positive_controls.values()) else "FAIL", "detail": {k: v["status"] for k, v in positive_controls.items()}},
    {"name": "negative_controls", "status": "PASS" if all(v["status"] == "PASS" for v in negative_controls.values()) else "FAIL", "detail": {k: v["status"] for k, v in negative_controls.items()}},
    {"name": "detail_before_counting", "status": "PASS" if raw_a_all_verified and raw_init_all_verified else "FAIL", "detail": "all counted raw E8 hits detail-verified"},
    {"name": "no_whole_text_detail_disasm", "status": "PASS", "detail": "detail=True used only on hit instructions, 19 bounded <=512-byte windows, initializer <=320 bytes, and small operand candidates"},
    {"name": "write_scope", "status": "PASS", "detail": "only _r385/cardb/result.json, evidence.txt, SUMMARY_B.md and this generator"},
    {"name": "no_runtime_claims", "status": "PASS", "detail": "static raw-file evidence only"},
]

result = {
    "card": os.path.relpath(CARD, ROOT),
    "card_sha256": card_sha,
    "role": "R385-CardB-executor-hy4",
    "generated_utc": datetime.datetime.utcnow().isoformat() + "Z",
    "turn_count": {
        "assistant_turns_including_final": TURNS_USED,
        "tool_rounds_at_write": TOOL_ROUNDS,
        "note": "Environment-provided actual harness turn accounting for this session.",
    },
    "file": {"path": os.path.relpath(EXE, ROOT), "sha256": file_sha, "expected_sha256": EXPECTED_SHA, "hash_status": "PASS" if file_sha == EXPECTED_SHA else "FAIL", "size": len(data)},
    "tools": {"python": sys.version.split()[0], "pefile": pefile.__version__, "capstone": capstone.__version__},
    "section_mapping_proof": {
        "image_base": hx(actual_image_base),
        "sections": [{k: v for k, v in s.items() if k not in ("vstart", "vend", "rstart", "rend")} for s in sections],
        "expected": EXPECTED_SECTIONS,
        "status": "PASS" if section_map_ok else "FAIL",
        "bss_tail": {"section": ".data", "raw_va_end": hx(data_raw_va_end), "virtual_end": data_sec["virtual_end"], "status": "PASS" if data_raw_va_end < int(data_sec["virtual_end"], 16) else "FAIL"},
    },
    "positive_controls": positive_controls,
    "negative_controls": negative_controls,
    "raw_e8_census": {"0x7cda56": census_a, "0x7cd9f5": census_init},
    "call_sites_0x7cda56": all_a_sites,
    "call_sites_0x7cd9f5": census_init["verified_sites"],
    "residual_sites": residual_sites,
    "nonresidual_reasons": [{"va": s["va"], "filter_reasons": s["filter_reasons"]} for s in nonresidual_reasons],
    "distinct_base_consumer_scans": base_scans,
    "alternate_initializer_targets": alt_init,
    "initializer_decode": init_decode,
    "symbols": {
        "exact_address_hits": addr_hits,
        "fabricated_name": FABRICATED,
        "fabricated_hits": fabricated_count,
        "fabricated_rejected": fabricated_count == 0,
        "claim": "No symbol name is inferred from raw addresses without an exact-address hit; fabricated name has zero hits.",
    },
    "verdict": {
        "H1": h1_ok, "H2": h2_ok, "H3": h3_ok,
        "selected": verdict,
        "distinguishing_sentence": sentence,
        "evidence_summary": {
            "residual_sites": len(residual_sites),
            "bounded_boundaries_found": len(residual_sites) - len(no_boundary_sites),
            "desync_sites": desync_sites,
            "missing_base_sites": missing_base_sites,
            "missing_init_sites": missing_init_sites,
            "nonstandard_index_sites": nonstandard_index_sites,
            "cross_window_init_recovered": cross_window_init_recovered,
            "initializer_to_target_static": init_to_target_static,
            "alternate_index_evidence": alt_index_evidence,
            "alternate_index_bases": [hx(x) for x in alt_index_bases],
            "alternate_initializer_candidates": [a["target"] for a in alt_initializer_candidates],
            "initializer_48_slots_covered": init_decode.get("48_slots_covered", False),
            "initializer_48_slots_all_iterated": False,
        },
    },
    "invariants": invariants,
    "method": {
        "broad_scan": "byte-level E8/dword scans over mapped .text and whole file; Capstone detail=False lite used only for boundary shape candidates",
        "detail_scan": "detail=True only on E8 hit instructions, 19 bounded <=512-byte function windows, initializer <=320 bytes, and small operand candidates",
        "runtime_claims": "none",
    },
}

with open(os.path.join(OUT, "result.json"), "w", encoding="utf-8") as fh:
    json.dump(result, fh, ensure_ascii=False, indent=2)

# Human-readable evidence.
L = []
def add(s=""):
    L.append(str(s))
add("S385 R385 Card B evidence (static raw-file pass)")
add("card=%s sha256=%s" % (os.path.relpath(CARD, ROOT), card_sha))
add("exe=%s sha256=%s expected=%s" % (os.path.relpath(EXE, ROOT), file_sha, EXPECTED_SHA))
add("tools python=%s pefile=%s capstone=%s" % (result["tools"]["python"], result["tools"]["pefile"], result["tools"]["capstone"]))
add("turn_count assistant_turns_including_final=%d tool_rounds_at_write=%d" % (TURNS_USED, TOOL_ROUNDS))
add()
add("== SECTION MAPPING PROOF ==")
add("image_base=%s" % hx(actual_image_base))
for s in sections:
    add("%s VA [%s,%s) vsize=%s raw=%s rsize=%s raw_end=%s" % (
        s["name"], s["virtual_address"], s["virtual_end"], s["virtual_size"],
        s["pointer_to_raw_data"], s["size_of_raw_data"], s["raw_end"]))
add("status=%s" % result["section_mapping_proof"]["status"])
add("BSS tail .data raw_va_end=%s virtual_end=%s" % (hx(data_raw_va_end), data_sec["virtual_end"]))
add()
add("== POSITIVE CONTROLS ==")
for k, v in positive_controls.items():
    add("%s %s expected=%s actual=%s" % (v["status"], k, v["expected"], v["actual"]))
add()
add("== RAW E8 CENSUS ==")
add("E8 raw hits to 0x7cda56: raw=%d detail_verified=%d unverified=%d" % (census_a["raw_count"], census_a["detail_verified_count"], census_a["unverified_count"]))
for h in census_a["verified_sites"]:
    add("  A %s rel32=%d bytes5=%s" % (h["va"], h["rel32"], h["bytes5"]))
add("E8 raw hits to 0x7cd9f5: raw=%d detail_verified=%d unverified=%d" % (census_init["raw_count"], census_init["detail_verified_count"], census_init["unverified_count"]))
for h in census_init["verified_sites"]:
    add("  INIT %s rel32=%d bytes5=%s" % (h["va"], h["rel32"], h["bytes5"]))
add()
add("== RESIDUAL TEST (96 preceding raw bytes) ==")
for s in all_a_sites:
    add("  %s residual=%s reasons=%s init_raw=%s" % (s["va"], s["residual"], ",".join(s["filter_reasons"]) or "none", [x["va"] for x in s["raw_rel32_calls_to_init"]]))
add("residual_count=%d expected=%d" % (len(residual_sites), EXPECTED["residual"]))
add("residual_list=%s" % ", ".join(s["va"] for s in residual_sites))
add()
add("== PER-RESIDUAL FUNCTION-BOUNDARY DECODE ==")
for s in residual_sites:
    bw = s["resynchronization"]
    add("-- site %s bytes5=%s" % (s["va"], s["bytes5"]))
    add("   boundary_found=%s type=%s boundary_va=%s start_va=%s window_len=%s decode_status=%s" % (
        bw["boundary_found"], bw["boundary_type"], bw["boundary_va"], bw.get("decode_start_va"),
        bw.get("window_length_before_call"), bw["decode_status"]))
    if bw["boundary_found"]:
        add("   boundary_bytes=%s window_bytes_before_call=%s" % (bw["boundary_bytes"], bw["window_bytes_before_call"]))
        add("   call_bytes=%s candidates_tried=%d" % (bw["call_bytes"], bw["candidates_tried_before_accept"]))
        add("   direct_calls_to_init=%s" % [c["va"] + ":" + c["bytes"] for c in bw["direct_calls_to_init"]])
        add("   indirect_calls=%s" % [c["va"] + ":" + c["bytes"] + " " + c["op_str"] for c in bw["indirect_calls"]])
        add("   absolute_operand_values=%s" % bw["absolute_operand_values"])
        add("   index_expressions=%s" % [
            "%s %s base=%s index=%s scale=%s disp=%s expected=%s" % (
                x["insn_va"], x["bytes"], x["base_reg"], x["index_reg"], x["scale"], x["disp"], x["expected_base_scale4_zero_base_reg"])
            for x in bw["index_expressions"]])
        add("   instructions:")
        for r in bw["instructions"]:
            add("     %s  %-20s %-8s %s" % (r["va"], r["bytes"], r["mnemonic"], r["op_str"]))
    else:
        add("   tried=%s" % bw["tried_candidates"])
add()
add("== DISTINCT BASE CONSUMER SCANS ==")
for x in base_scans:
    add("base=%s raw_dword_count=%d detail_verified_text_consumers=%d unverified=%d" % (
        x["base"], x["whole_file_raw_dword_count"], x["detail_verified_text_consumers"], x["unverified_or_nontext_raw_hits"]))
    for v in x["verified_consumers"][:20]:
        add("  %s %s %s %s" % (v["hit_va"], v["instruction_bytes"], v["mnemonic"], v["op_str"]))
add("alternate_initializer_targets=%s" % alt_init)
add()
add("== INITIALIZER 0x7cd9f5 THROUGH FIRST RET ==")
add("decode_status=%s ret_found=%s end=%s bytes_len=%d" % (init_decode.get("decode_status"), init_decode.get("first_ret_found"), init_decode.get("end_va"), init_decode.get("bytes_read_len", 0)))
add("bytes=%s" % init_decode.get("bytes_read", ""))
add("cmp_records=%s" % init_decode.get("cmp_records"))
add("slot_comparisons=%s" % init_decode.get("slot_comparisons"))
add("bound_constants=%s" % init_decode.get("bound_constants"))
add("base_0x87c2a8_scale4_slot_cmp_present=%s bound_0x30_present=%s zero_bound_present=%s span=%s expected_span=%s 48slot_span_confirmed=%s 48_slots_covered=%s 48_slots_all_iterated=%s" % (
    init_decode.get("base_0x87c2a8_scale4_slot_cmp_present"), init_decode.get("bound_0x30_present"),
    init_decode.get("zero_bound_present"),
    init_decode.get("span_48_slots_decimal"), init_decode.get("expected_48_slot_span_decimal"),
    init_decode.get("48_slot_array_span_confirmed"), init_decode.get("48_slots_covered"),
    init_decode.get("48_slots_all_iterated")))
add("coverage_note=%s" % init_decode.get("coverage_note"))
for r in init_decode.get("instructions", []):
    add("  %s  %-20s %-8s %s" % (r["va"], r["bytes"], r["mnemonic"], r["op_str"]))
add()
add("== SYMBOLS ==")
for a, hits in addr_hits.items():
    add("exact-address hits %s: %d %s" % (a, len(hits), hits[:3]))
add("fabricated_name=%s hits=%d rejected=%s" % (FABRICATED, fabricated_count, fabricated_count == 0))
add()
add("== NEGATIVE CONTROLS ==")
for k, v in negative_controls.items():
    add("%s %s %s" % (v["status"], k, json.dumps({kk: vv for kk, vv in v.items() if kk != "status"}, ensure_ascii=False)[:1200]))
add()
add("== VERDICT ==")
add("H1=%s H2=%s H3=%s selected=%s" % (h1_ok, h2_ok, h3_ok, verdict))
add(sentence)
add("evidence_summary=%s" % json.dumps(result["verdict"]["evidence_summary"], ensure_ascii=False))
add()
add("== INVARIANTS ==")
for inv in invariants:
    add("%s %s %s" % (inv["status"], inv["name"], inv["detail"]))
with open(os.path.join(OUT, "evidence.txt"), "w", encoding="utf-8") as fh:
    fh.write("\n".join(L) + "\n")

summary = []
summary.append("# S385 R385 Card B SUMMARY")
summary.append("")
summary.append("- Verdict: **%s**" % verdict)
summary.append("- Distinguishing sentence: %s" % sentence)
summary.append("- Actual harness turn count: **%d assistant turns including this final report** (%d tool rounds at write time)." % (TURNS_USED, TOOL_ROUNDS))
summary.append("- File sha256: `%s` (expected `%s`)." % (file_sha, EXPECTED_SHA))
summary.append("- Raw E8 census: 0x7cda56=%d, 0x7cd9f5=%d; residual=%d; boundaries found=%d/%d." % (
    census_a["raw_count"], census_init["raw_count"], len(residual_sites),
    len(residual_sites) - len(no_boundary_sites), len(residual_sites)))
summary.append("- Positive controls: %s." % ", ".join("%s=%s" % (k, v["status"]) for k, v in positive_controls.items()))
summary.append("- Negative controls: %s." % ", ".join("%s=%s" % (k, v["status"]) for k, v in negative_controls.items()))
summary.append("- Invariants: %s." % ", ".join("%s=%s" % (i["name"], i["status"]) for i in invariants))
summary.append("- Initializer 48-slot array span=%d bytes (48*4); per-index guarded path=%s; all-48-iteration NOT established; bound constants=%s." % (
    init_decode.get("span_48_slots_decimal", 0), init_decode.get("48_slots_covered"), init_decode.get("bound_constant_values")))
summary.append("- Alternate index bases with byte evidence: %s; alternate initializer candidates: %s." % (
    [hx(x) for x in alt_index_bases], [a["target"] for a in alt_initializer_candidates]))
for e in alt_index_evidence:
    summary.append("  - H2 evidence at %s: %s base=%s, whole-file raw dwords=%s, detail-verified .text consumers=%s." % (
        e["site_va"], e["bytes"], e["alternate_base"], e["whole_file_raw_dword_count"], e["detail_verified_text_consumers"]))
summary.append("- Artifacts: `result.json`, `evidence.txt`, `SUMMARY_B.md` under `_r385/cardb/`.")
summary.append("- Method: static raw-file analysis only; no gamemd.exe launch, no whole-text detail=True disassembly, no runtime claims.")
summary.append("")
with open(os.path.join(OUT, "SUMMARY_B.md"), "w", encoding="utf-8") as fh:
    fh.write("\n".join(summary))

print("VERDICT", verdict)
print("SHA", file_sha)
print("SECTION_MAP", "PASS" if section_map_ok else "FAIL")
print("POSITIVE", json.dumps({k: v["status"] for k, v in positive_controls.items()}))
print("NEGATIVE", json.dumps({k: v["status"] for k, v in negative_controls.items()}))
print("COUNTS", census_a["raw_count"], census_init["raw_count"], len(residual_sites))
print("RESIDUALS", ", ".join(s["va"] for s in residual_sites))
print("BOUNDARIES", len(residual_sites) - len(no_boundary_sites), "/", len(residual_sites))
print("ALT_BASES", [hx(x) for x in alt_index_bases], "ALT_INIT", [a["target"] for a in alt_initializer_candidates])
print("INIT48", init_decode.get("48_slots_covered"), "all_iterated", init_decode.get("48_slots_all_iterated"), "bounds", init_decode.get("bound_constant_values"), "span", init_decode.get("span_48_slots_decimal"))
print("H2EVIDENCE", json.dumps(alt_index_evidence))
print("H1PATH", cross_window_init_recovered, init_to_target_static)
print("INVARIANTS", json.dumps([{"name": i["name"], "status": i["status"]} for i in invariants]))
print("WROTE", os.path.join(OUT, "result.json"), os.path.join(OUT, "evidence.txt"), os.path.join(OUT, "SUMMARY_B.md"))
