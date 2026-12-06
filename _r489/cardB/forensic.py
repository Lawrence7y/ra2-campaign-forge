#!/usr/bin/env python3
"""R489 Card B - independent call-site field-origin test for disp 0x60 (80 rounds).

Single consolidated, rerunnable, self-checking forensic run.
Static-only: never starts gamemd.exe. Full .text scan uses disasm_lite in <=64KB chunks.
detail=True is used only on the bounded candidate list produced by this run.
Writes only: _r489/cardB/forensic.py, evidence.json, summary.md.
"""

import hashlib
import json
import os
import platform
import re
import struct
import sys
from collections import Counter

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_REG, X86_OP_MEM, X86_OP_IMM

TASK_ID = "R489 Card B"
ROUNDS_REQUESTED = 80
EXE = "ra2bench/gamemd.exe"
OUT_DIR = "_r489/cardB"
CHUNK_SIZE = 0x10000  # 65536 bytes, the hard <=64KB cap
IMAGE_BASE_EXPECTED = 0x400000
CONSTS = (0x7E8B38, 0x7E8B1C)
DEADBEEF = 0xDEADBEEF
KNOWN_CALL_VA = 0x4D266E
KNOWN_DEF_VA = 0x4D2665
KNOWN_DEF_TEXT = "mov edx, dword ptr [edi]"
R488_CALL_COUNT = 234

REGS = {"eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"}
IMM_RE = re.compile(r"^(?:0x[0-9a-fA-F]+|-?\d+)$")
UNKNOWN_WRITERS = {
    "add", "sub", "adc", "sbb", "and", "or", "xor", "inc", "dec", "neg", "not",
    "shl", "shr", "sal", "sar", "rol", "ror", "rcl", "rcr", "imul", "mul",
    "movzx", "movsx", "xchg", "xadd", "bsf", "bsr",
}


def is_unknown_writer(mnem):
    return mnem in UNKNOWN_WRITERS or mnem.startswith("set") or mnem.startswith("cmov")


def parse_int(s):
    s = s.strip()
    if not IMM_RE.match(s):
        return None
    try:
        return int(s, 0)
    except ValueError:
        return None


def parse_mem(opstr):
    """Parse Intel-syntax memory operand into base/index/scale/disp."""
    if not opstr:
        return None
    s = opstr.strip()
    for pref in ("dword ptr ", "qword ptr ", "word ptr ", "byte ptr "):
        if s.startswith(pref):
            s = s[len(pref):]
            break
    s = s.strip()
    if not (s.startswith("[") and s.endswith("]")):
        return None
    inner = s[1:-1].replace(" ", "")
    if not inner:
        return None
    base = index = None
    scale = 1
    disp = 0
    has_disp = False
    for sign, term in re.findall(r"([+-]?)([^+-]+)", inner):
        if not term:
            continue
        m = re.match(r"^([a-z]{3})\*(\d+)$", term)
        if m and m.group(1) in REGS:
            index = m.group(1)
            scale = int(m.group(2))
            continue
        if term in REGS:
            if base is None:
                base = term
            else:
                index = term
            continue
        val = parse_int(term)
        if val is None:
            continue
        if sign == "-":
            val = -val
        disp += val
        has_disp = True
    if base is None and index is None:
        return None
    return {"base": base, "index": index, "scale": scale, "disp": disp, "has_disp": has_disp}


def split_ops(opstr):
    return [x.strip() for x in opstr.split(",") if x.strip()]


def classify_def(mnem, opstr, call_reg):
    """Classify an instruction only when it actually defines the call register."""
    ops = split_ops(opstr)
    text = (mnem + " " + opstr).strip()
    if not ops or ops[0] != call_reg:
        return None
    dst = ops[0]
    if mnem == "mov" and len(ops) == 2:
        mem = parse_mem(ops[1])
        if mem and mem["base"] is not None and mem["index"] is None:
            return {
                "kind": "mov_reg_mem",
                "base": mem["base"],
                "disp": mem["disp"],
                "has_disp": mem["has_disp"],
                "text": text,
            }
        imm = parse_int(ops[1])
        if imm is not None:
            return {"kind": "mov_reg_imm", "value": imm, "text": text}
        return {"kind": "unknown", "reason": "mov_noncanonical", "text": text}
    if mnem == "lea" and len(ops) == 2:
        mem = parse_mem(ops[1])
        if mem:
            return {
                "kind": "lea_reg_mem",
                "base": mem["base"],
                "index": mem["index"],
                "disp": mem["disp"],
                "text": text,
            }
        return {"kind": "unknown", "reason": "lea_noncanonical", "text": text}
    if mnem == "pop" and len(ops) == 1 and ops[0] == dst:
        return {"kind": "pop_reg", "text": text}
    if is_unknown_writer(mnem):
        return {"kind": "unknown", "reason": "writer_" + mnem, "text": text}
    return None


def parse_call(opstr):
    """Return (call_reg, has_disp, disp, index) for call dword ptr [reg...]."""
    if not opstr.startswith("dword ptr ["):
        return None
    mem = parse_mem(opstr)
    if not mem or mem["base"] not in REGS:
        return None
    return (mem["base"], mem["has_disp"], mem["disp"], mem["index"])


def pattern_key(d):
    k = d["kind"]
    if k == "mov_reg_mem":
        return "mov_reg_mem(base=%s,disp=%s)" % (d["base"], hex(d["disp"]))
    if k == "mov_reg_imm":
        return "mov_reg_imm(value=%s)" % hex(d["value"])
    if k == "lea_reg_mem":
        return "lea_reg_mem(base=%s,index=%s,disp=%s)" % (
            d.get("base"), d.get("index"), hex(d["disp"])
        )
    if k == "pop_reg":
        return "pop_reg"
    if k == "unknown":
        return "unknown"
    return "no_definition_in_window"


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    self_tests = []
    controls = []

    def test(name, cond, detail=""):
        self_tests.append({"name": name, "pass": bool(cond), "detail": str(detail)})

    def control(name, cond, detail=""):
        controls.append({"name": name, "pass": bool(cond), "detail": str(detail)})

    # ---- 1. independent file identity and PE layout ----
    raw = open(EXE, "rb").read()
    sha = hashlib.sha256(raw).hexdigest()
    size = len(raw)
    pe = pefile.PE(EXE, fast_load=True)
    image_base = pe.OPTIONAL_HEADER.ImageBase
    sections = [{
        "name": s.Name.decode("ascii", "replace").rstrip("\x00"),
        "virtual_address": hex(s.VirtualAddress),
        "virtual_size": hex(s.Misc_VirtualSize),
        "pointer_to_raw_data": hex(s.PointerToRawData),
        "size_of_raw_data": hex(s.SizeOfRawData),
    } for s in pe.sections]
    text_sec = next(s for s in pe.sections if s.Name.rstrip(b"\x00") == b".text")
    text_va = image_base + text_sec.VirtualAddress
    text_raw = text_sec.PointerToRawData
    text_end = text_raw + text_sec.SizeOfRawData

    def va2off(va):
        return text_raw + (va - text_va)

    def off2va(off):
        return text_va + (off - text_raw)

    test("sha256_matches_preflight", sha == "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476", sha)
    test("image_base_0x400000", image_base == IMAGE_BASE_EXPECTED, hex(image_base))
    test("chunk_size_within_64KB", CHUNK_SIZE <= 65536, CHUNK_SIZE)

    # ---- 2. raw dword scan (whole file) and shifted installer controls ----
    pats = {c: struct.pack("<I", c) for c in CONSTS}
    raw_hits = {}
    for c, pat in pats.items():
        offs = []
        pos = 0
        while True:
            k = raw.find(pat, pos)
            if k < 0:
                break
            offs.append(k)
            pos = k + 1
        raw_hits[c] = offs

    def deadbeef_offsets():
        pat = struct.pack("<I", DEADBEEF)
        offs = []
        pos = 0
        while True:
            k = raw.find(pat, pos)
            if k < 0:
                break
            offs.append(k)
            pos = k + 1
        return offs

    deadbeef_hits = deadbeef_offsets()
    control("raw_dword_0x7e8b38_has_hit", len(raw_hits[0x7E8B38]) >= 1,
            "count=%d" % len(raw_hits[0x7E8B38]))
    control("raw_dword_deadbeef_zero_hits", len(deadbeef_hits) == 0,
            "count=%d" % len(deadbeef_hits))

    shift_checks = []
    for off, const in ((0xD255E, 0x7E8B38), (0xD2565, 0x7E8B1C)):
        pat = pats[const]
        rec = {
            "installer_raw_offset": hex(off),
            "expected_dword": hex(const),
            "exact_match": raw[off:off + 4] == pat,
            "plus1_match": raw[off + 1:off + 5] == pat,
            "plus2_match": raw[off + 2:off + 6] == pat,
            "deadbeef_at_offset": raw[off:off + 4] == struct.pack("<I", DEADBEEF),
        }
        shift_checks.append(rec)
        control("shift_plus1_zero_at_" + hex(off), not rec["plus1_match"], repr(rec))
        control("shift_plus2_zero_at_" + hex(off), not rec["plus2_match"], repr(rec))
        control("deadbeef_zero_at_" + hex(off), not rec["deadbeef_at_offset"], repr(rec))
        control("exact_match_at_" + hex(off), rec["exact_match"], repr(rec))

    # ---- 3. full .text linear disasm_lite scan in <=64KB chunks ----
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.skipdata = False
    md_detail = Cs(CS_ARCH_X86, CS_MODE_32)
    md_detail.detail = True

    total_instructions = 0
    resync_count = 0
    chunk_count = 0
    call_with_disp = 0
    call_no_disp = 0
    disp_counter = Counter()
    sites = []
    writers = []

    for chunk_start in range(text_raw, text_end, CHUNK_SIZE):
        chunk_end = min(chunk_start + CHUNK_SIZE, text_end)
        chunk = raw[chunk_start:chunk_end]
        chunk_va = off2va(chunk_start)
        insns = []
        pos = 0
        while pos < len(chunk):
            for addr, sz, mnem, opstr in md.disasm_lite(chunk[pos:], chunk_va + pos):
                off_in_chunk = addr - chunk_va
                insns.append({
                    "va": addr,
                    "off": off_in_chunk,
                    "size": sz,
                    "mnem": mnem,
                    "op": opstr,
                    "text": (mnem + " " + opstr).strip(),
                })
                pos = off_in_chunk + sz
            if pos < len(chunk):
                resync_count += 1
                pos += 1
        chunk_count += 1
        total_instructions += len(insns)

        # collect decoded immediate-dword writers for the two table constants
        for ins in insns:
            if ins["mnem"] != "mov":
                continue
            ops = split_ops(ins["op"])
            if len(ops) != 2:
                continue
            dst_mem = parse_mem(ops[0])
            imm = parse_int(ops[1])
            if not dst_mem or dst_mem["base"] is None or imm not in CONSTS:
                continue
            ins_raw_off = chunk_start + ins["off"]
            ibytes = raw[ins_raw_off:ins_raw_off + ins["size"]]
            pat = pats[imm]
            k = ibytes.find(pat)
            if k < 0:
                continue  # constant must be inside this decoded mov instruction
            const_raw_off = ins_raw_off + k
            writers.append({
                "va": hex(ins["va"]),
                "va_int": ins["va"],
                "raw_offset": const_raw_off,
                "raw_offset_hex": hex(const_raw_off),
                "constant": hex(imm),
                "base": dst_mem["base"],
                "disp": dst_mem["disp"],
                "bytes_hex": ibytes.hex(),
                "text": ins["text"],
            })

        # call sites and backward definitions, strictly inside this chunk
        for idx, ins in enumerate(insns):
            if ins["mnem"] != "call":
                continue
            cp = parse_call(ins["op"])
            if not cp:
                continue
            call_reg, has_disp, disp, index_reg = cp
            if index_reg is not None:
                continue
            if has_disp:
                call_with_disp += 1
                disp_counter[disp] += 1
            else:
                call_no_disp += 1
            if disp != 0x60 or not has_disp:
                continue
            defn = None
            def_va = None
            back_dist = None
            lo = max(0, idx - 32)
            for j in range(idx - 1, lo - 1, -1):
                cand = classify_def(insns[j]["mnem"], insns[j]["op"], call_reg)
                if cand is not None:
                    defn = cand
                    def_va = insns[j]["va"]
                    back_dist = idx - j
                    break
            if defn is None:
                defn = {"kind": "no_definition_in_window", "text": ""}
            sites.append({
                "va": hex(ins["va"]),
                "va_int": ins["va"],
                "raw_offset": hex(chunk_start + ins["off"]),
                "chunk_index": chunk_count - 1,
                "call_reg": call_reg,
                "call_text": ins["text"],
                "def": defn,
                "def_va": hex(def_va) if def_va is not None else None,
                "def_back_distance": back_dist,
            })

    sites.sort(key=lambda s: s["va_int"])
    writers.sort(key=lambda w: w["raw_offset"])

    test("total_instructions_positive", total_instructions > 0, total_instructions)
    test("disp_0x60_count_matches_R488_234", len(sites) == R488_CALL_COUNT, len(sites))

    # ---- 4. raw 64-byte locality: 64 bytes immediately preceding the call ----
    # The known 0x4d266e dispatch sits 268 bytes after the 0x7e8b1c write and
    # 274 bytes after the 0x7e8b38 write, so a literal 64-byte window excludes it.
    # We report that honestly rather than widening the window to fit the hypothesis.
    writer_by_raw = {w["raw_offset"]: w for w in writers}
    for site in sites:
        site_off = va2off(site["va_int"])
        lo, hi = site_off - 64, site_off
        nearby = [w for w in writers if lo <= w["raw_offset"] < hi]
        if nearby:
            w = min(nearby, key=lambda x: abs(site_off - x["raw_offset"]))
            site["locality"] = {
                "writer_va": w["va"],
                "writer_raw_offset": w["raw_offset_hex"],
                "constant": w["constant"],
                "distance_bytes": abs(site_off - w["raw_offset"]),
                "writer_text": w["text"],
            }
        else:
            site["locality"] = None
        d = site["def"]
        if d["kind"] == "mov_reg_mem":
            same = [w for w in nearby if w["base"] == d["base"] and w["disp"] == d["disp"]]
            if same:
                w = min(same, key=lambda x: abs(site_off - x["raw_offset"]))
                site["same_base_locality"] = {
                    "writer_va": w["va"],
                    "writer_raw_offset": w["raw_offset_hex"],
                    "constant": w["constant"],
                    "distance_bytes": abs(site_off - w["raw_offset"]),
                    "load_text": d["text"],
                    "writer_text": w["text"],
                }
            else:
                site["same_base_locality"] = None
        else:
            site["same_base_locality"] = None

    locality_sites = [s for s in sites if s["locality"] is not None]
    same_base_sites = [s for s in sites if s["same_base_locality"] is not None]
    def_disp04 = [s for s in sites if s["def"]["kind"] == "mov_reg_mem" and s["def"]["disp"] in (0, 4)]
    unknown_count = sum(1 for s in sites if s["def"]["kind"] == "unknown")
    no_def_count = sum(1 for s in sites if s["def"]["kind"] == "no_definition_in_window")

    patterns = Counter(pattern_key(s["def"]) for s in sites)
    top20 = [{"pattern": p, "count": c} for p, c in sorted(patterns.items(), key=lambda kv: (-kv[1], kv[0]))[:20]]

    # ---- 5. positive control: 0x4d266e definition must be 0x4d2665 ----
    known_site = next((s for s in sites if s["va_int"] == KNOWN_CALL_VA), None)
    known_def_ok = bool(
        known_site
        and known_site["def_va"] == hex(KNOWN_DEF_VA)
        and known_site["def"]["text"] == KNOWN_DEF_TEXT
    )
    control("known_0x4d266e_def_is_0x4d2665_mov_edx_edi", known_def_ok,
            repr(known_site["def"] if known_site else None))

    # ---- 6. bounded detail=True pass ----
    filtered = [s for s in sites
                if s["va_int"] != KNOWN_CALL_VA
                and s["def"]["kind"] == "mov_reg_mem"
                and s["def"]["disp"] in (0, 4)
                and s["locality"] is not None]
    filtered = sorted(filtered, key=lambda s: s["va_int"])[:12]
    detail_sites = ([known_site] if known_site else []) + filtered

    def bounded_lite_window(call_va):
        call_off = va2off(call_va)
        start_off = max(text_raw, call_off - 0x100)
        end_off = min(text_end, call_off + 0x40)
        start_va = off2va(start_off)
        buf = raw[start_off:end_off]
        out = []
        pos = 0
        while pos < len(buf):
            for addr, sz, mnem, opstr in md.disasm_lite(buf[pos:], start_va + pos):
                out.append({"va": addr, "size": sz, "mnem": mnem, "op": opstr})
                pos = (addr - start_va) + sz
            if pos < len(buf):
                pos += 1
        return out

    detail_records = []
    for site in detail_sites:
        call_va = site["va_int"]
        win = bounded_lite_window(call_va)
        idxs = [i for i, x in enumerate(win) if x["va"] == call_va]
        if not idxs:
            detail_records.append({
                "site_va": site["va"],
                "error": "call address not found in bounded lite window",
            })
            continue
        idx = idxs[0]
        lo = max(0, idx - 24)
        hi = min(len(win) - 1, idx + 8)
        sub = win[lo:hi + 1]
        s_off = va2off(sub[0]["va"])
        e_off = va2off(sub[-1]["va"]) + sub[-1]["size"]
        dinsns = list(md_detail.disasm(raw[s_off:e_off], sub[0]["va"]))

        call_reg = site["call_reg"]
        last_def = None
        for ins in dinsns:
            if ins.address >= call_va:
                break
            if not ins.operands:
                continue
            op0 = ins.operands[0]
            if op0.type == X86_OP_REG and ins.reg_name(op0.reg) == call_reg:
                last_def = ins

        chain = False
        chain_writer = None
        if last_def is not None and last_def.operands and len(last_def.operands) == 2:
            op1 = last_def.operands[1]
            if last_def.mnemonic == "mov" and op1.type == X86_OP_MEM:
                base = ins.reg_name(op1.mem.base) if op1.mem.base else None
                disp = op1.mem.disp
                for ins in dinsns:
                    if ins.address >= last_def.address:
                        break
                    if ins.mnemonic != "mov" or len(ins.operands) != 2:
                        continue
                    o0, o1 = ins.operands
                    if o0.type == X86_OP_MEM and o1.type == X86_OP_IMM and o1.imm in CONSTS:
                        b = ins.reg_name(o0.mem.base) if o0.mem.base else None
                        if b == base and o0.mem.disp == disp:
                            chain = True
                            chain_writer = {
                                "va": hex(ins.address),
                                "constant": hex(o1.imm),
                                "base": b,
                                "disp": disp,
                            }
                            break

        detail_records.append({
            "site_va": site["va"],
            "reason": "known_control" if site["va_int"] == KNOWN_CALL_VA else "filtered_candidate",
            "call_reg": call_reg,
            "call_text": site["call_text"],
            "lite_definition": site["def"],
            "lite_def_va": site["def_va"],
            "locality": site["locality"],
            "same_base_locality": site["same_base_locality"],
            "window_instruction_count_lite": len(sub),
            "window_instruction_count_detail": len(dinsns),
            "chain_last_def_text": (last_def.mnemonic + " " + last_def.op_str) if last_def else None,
            "source_chain_reaches_table_constant": chain,
            "chain_writer": chain_writer,
            "instructions": [{
                "va": hex(ins.address),
                "bytes_hex": ins.bytes.hex(),
                "mnemonic": ins.mnemonic,
                "op_str": ins.op_str,
            } for ins in dinsns],
        })

    test("detail_selection_bounded", len(detail_sites) <= 13, len(detail_sites))

    # ---- 7. evidence assembly ----
    evidence = {
        "task": {
            "id": TASK_ID,
            "rounds_requested": ROUNDS_REQUESTED,
            "mode": "static-only",
            "statement": "independent call-site field-origin test for call dword ptr [reg+0x60]",
        },
        "environment": {
            "python": platform.python_version(),
            "capstone": __import__("capstone").__version__,
            "pefile": pefile.__version__,
            "platform": platform.platform(),
        },
        "file": {
            "path": EXE,
            "sha256": sha,
            "size_bytes": size,
            "expected_sha256_from_preflight": "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",
        },
        "pe": {
            "image_base": hex(image_base),
            "sections": sections,
            "text_va": hex(text_va),
            "text_raw_offset": hex(text_raw),
            "text_raw_size": hex(text_sec.SizeOfRawData),
        },
        "scan": {
            "decoder": "capstone disasm_lite, detail=False, manual byte resync",
            "chunk_size_bytes": CHUNK_SIZE,
            "chunk_count": chunk_count,
            "total_instruction_count": total_instructions,
            "resync_count": resync_count,
            "call_reg_with_disp_count": call_with_disp,
            "call_reg_no_disp_count": call_no_disp,
            "disp_histogram_restricted": {
                "0x60": disp_counter.get(0x60, 0),
                "0xc": disp_counter.get(0xC, 0),
            },
            "call_source_register_histogram_for_0x60": dict(
                Counter(s["call_reg"] for s in sites)
            ),
        },
        "definitions": {
            "site_count": len(sites),
            "window_instructions": 32,
            "window_scope": "same 64KB chunk only",
            "pattern_top20": top20,
            "unknown_definition_count": unknown_count,
            "no_definition_in_window_count": no_def_count,
            "mov_reg_mem_disp0_or4_count": len(def_disp04),
            "sites": sites,
        },
        "locality": {
            "window_definition": "64 bytes immediately preceding call raw offset: [call_off-64, call_off)",
            "constants": [hex(c) for c in CONSTS],
            "raw_hit_counts": {hex(c): len(raw_hits[c]) for c in CONSTS},
            "raw_hit_offsets": {hex(c): [hex(x) for x in raw_hits[c]] for c in CONSTS},
            "decoded_immediate_writer_count": len(writers),
            "decoded_immediate_writers": writers,
            "sites_with_locality_count": len(locality_sites),
            "sites_with_locality": [{
                "site_va": s["va"],
                "site_raw_offset": s["raw_offset"],
                "writer_va": s["locality"]["writer_va"],
                "writer_raw_offset": s["locality"]["writer_raw_offset"],
                "constant": s["locality"]["constant"],
                "distance_bytes": s["locality"]["distance_bytes"],
            } for s in locality_sites],
            "same_base_table_constant_locality_count": len(same_base_sites),
            "same_base_table_constant_locality": [{
                "site_va": s["va"],
                "call_reg": s["call_reg"],
                "load_text": s["same_base_locality"]["load_text"],
                "writer_va": s["same_base_locality"]["writer_va"],
                "constant": s["same_base_locality"]["constant"],
                "distance_bytes": s["same_base_locality"]["distance_bytes"],
            } for s in same_base_sites],
            "caveat": "Raw locality is byte proximity only; it does not establish runtime object identity.",
        },
        "detail": {
            "detail_true_scope": "bounded candidates only",
            "before_instructions": 24,
            "after_instructions": 8,
            "selected_count": len(detail_sites),
            "known_selected": known_site is not None,
            "filtered_candidate_count": len(filtered),
            "chain_reaches_constant_count": sum(
                1 for r in detail_records if r.get("source_chain_reaches_table_constant")
            ),
            "sites": detail_records,
        },
        "controls": controls,
        "shift_checks": shift_checks,
        "self_tests": self_tests,
        "verdict": {
            "disp_0x60_site_count": len(sites),
            "mov_reg_mem_disp0_or4_definition_count": len(def_disp04),
            "same_base_table_constant_locality_count": len(same_base_sites),
            "known_site_definition_control_passed": known_def_ok,
            "interpretation": (
                "Static byte locality and a single-level register definition are not sufficient "
                "to prove a shared vtable interface or object identity."
            ),
        },
    }

    with open(os.path.join(OUT_DIR, "evidence.json"), "w", encoding="utf-8") as f:
        json.dump(evidence, f, indent=2, sort_keys=False)
        f.write("\n")

    # ---- 8. summary.md (no backticks anywhere) ----
    failed_controls = [c["name"] for c in controls if not c["pass"]]
    failed_tests = [t["name"] for t in self_tests if not t["pass"]]
    top20_lines = "\n".join(
        "%2d. %s : %d" % (i + 1, p["pattern"], p["count"])
        for i, p in enumerate(top20)
    )
    locality_sample = "\n".join(
        "- %s -> writer %s constant %s distance %d bytes"
        % (r["site_va"], r["writer_va"], r["constant"], r["distance_bytes"])
        for r in evidence["locality"]["sites_with_locality"][:12]
    ) or "- none"
    same_sample = "\n".join(
        "- %s load %s writer %s constant %s distance %d bytes"
        % (r["site_va"], r["load_text"], r["writer_va"], r["constant"], r["distance_bytes"])
        for r in evidence["locality"]["same_base_table_constant_locality"][:12]
    ) or "- none"
    detail_sample = "\n".join(
        "- %s reason=%s chain_to_constant=%s last_def=%s"
        % (r["site_va"], r.get("reason"), r.get("source_chain_reaches_table_constant"),
           r.get("chain_last_def_text"))
        for r in detail_records
    ) or "- none"
    control_lines = "\n".join(
        "- %s : %s (%s)" % (c["name"], "PASS" if c["pass"] else "FAIL", c["detail"])
        for c in controls
    )
    test_lines = "\n".join(
        "- %s : %s (%s)" % (t["name"], "PASS" if t["pass"] else "FAIL", t["detail"])
        for t in self_tests
    )

    summary = """# R489 Card B - 80 rounds - independent call-site field-origin test for disp 0x60

Static-only run. gamemd.exe was never started. All numbers below are measured by this script.

## File and PE identity

- path: {path}
- size: {size} bytes
- sha256: {sha}
- image base: {image_base}
- sections: {sections}

## Full .text linear scan

- decoder: disasm_lite, detail=False, manual byte resync
- chunk size: {chunk} bytes; chunk count: {chunks}
- total instructions decoded: {total_insns}
- resync events: {resync}
- call dword ptr [reg + disp]: {call_disp}
- call dword ptr [reg] with no displacement: {call_nodisp}
- displacement histogram restricted to 0x60 / 0xc: 0x60 = {d60}, 0xc = {dc}
- 0x60 call source registers: {srcregs}

## Backward definition analysis (32 decoded instructions, same chunk only)

- disp 0x60 sites: {sites}
- mov reg,[base+disp] with disp 0 or 4: {d04}
- unknown definitions: {unknown}
- no definition in 32-instruction window: {nodef}
- top 20 definition patterns:
{top20}

## Raw 64-byte locality (64 bytes immediately before each call offset)

- table constants: 0x7e8b38, 0x7e8b1c
- raw dword hit counts: 0x7e8b38 = {h38}, 0x7e8b1c = {h1c}
- decoded immediate dword writers mapped from raw hits: {writers}
- sites with any table-constant writer in the 64-byte locality: {loc_count}
{locality_sample}
- sites where a same-base writer matches a mov reg,[base+0 or +4] definition: {same_count}
{same_sample}

Locality is raw byte proximity. It is not proof that two sites dispatch on the same runtime object or vtable.

## Bounded detail=True pass

- selected: {detail_count} sites (known call plus up to 12 filtered candidates), 24 instructions before and 8 after
- sites whose source chain reaches a table constant in that bounded window: {chain_count}
{detail_sample}

## Controls and self-tests

{control_lines}

{test_lines}

## Verdict

Among {sites} independent call dword ptr [reg+0x60] sites, {d04} have a mov reg,[base+0] or mov reg,[base+4] definition in the 32-instruction backward window, and {same_count} have a same-base table-constant immediate write in the measured preceding locality. The known site 0x4d266e was recovered with its 0x4d2665 mov edx,[edi] definition: {known_ok}.

A shared vtable interface cannot be confirmed from these observations alone. To distinguish a shared interface from unrelated objects, get a runtime trace or memory dump at each call: the actual pointer value loaded into the call register, the object base and its constructor path, the table address stored at that base, and a target-address comparison against the eight installer vtables. Cross-function data-flow and a control-flow graph would also be needed, because the 32-instruction window deliberately stops at chunk and function-unknown boundaries.

Failed controls: {failed_controls}
Failed self-tests: {failed_tests}
""".format(
        path=EXE,
        size=size,
        sha=sha,
        image_base=hex(image_base),
        sections="; ".join(
            "%s va=%s vs=%s raw=%s rs=%s" % (
                s["name"], s["virtual_address"], s["virtual_size"],
                s["pointer_to_raw_data"], s["size_of_raw_data"]
            ) for s in sections
        ),
        chunk=CHUNK_SIZE,
        chunks=chunk_count,
        total_insns=total_instructions,
        resync=resync_count,
        call_disp=call_with_disp,
        call_nodisp=call_no_disp,
        d60=disp_counter.get(0x60, 0),
        dc=disp_counter.get(0xC, 0),
        srcregs=json.dumps(dict(Counter(s["call_reg"] for s in sites)), sort_keys=True),
        sites=len(sites),
        d04=len(def_disp04),
        unknown=unknown_count,
        nodef=no_def_count,
        top20=top20_lines,
        h38=len(raw_hits[0x7E8B38]),
        h1c=len(raw_hits[0x7E8B1C]),
        writers=len(writers),
        loc_count=len(locality_sites),
        locality_sample=locality_sample,
        same_count=len(same_base_sites),
        same_sample=same_sample,
        detail_count=len(detail_sites),
        chain_count=sum(1 for r in detail_records if r.get("source_chain_reaches_table_constant")),
        detail_sample=detail_sample,
        control_lines=control_lines,
        test_lines=test_lines,
        known_ok="PASS" if known_def_ok else "FAIL",
        failed_controls="none" if not failed_controls else ", ".join(failed_controls),
        failed_tests="none" if not failed_tests else ", ".join(failed_tests),
    )

    with open(os.path.join(OUT_DIR, "summary.md"), "w", encoding="utf-8") as f:
        f.write(summary)

    print("=== R489 Card B consolidated run complete (80 rounds) ===")
    print("sha256=%s size=%d" % (sha, size))
    print("chunks=%d instructions=%d resync=%d" % (chunk_count, total_instructions, resync_count))
    print("call_disp=%d call_nodisp=%d disp60=%d disp0c=%d" % (
        call_with_disp, call_no_disp, disp_counter.get(0x60, 0), disp_counter.get(0xC, 0)))
    print("sites_60=%d def_disp04=%d unknown=%d no_def=%d" % (
        len(sites), len(def_disp04), unknown_count, no_def_count))
    print("raw_hits=%s decoded_writers=%d locality_sites=%d same_base=%d" % (
        {hex(c): len(raw_hits[c]) for c in CONSTS}, len(writers),
        len(locality_sites), len(same_base_sites)))
    print("detail_selected=%d chain_true=%d" % (
        len(detail_sites), sum(1 for r in detail_records if r.get("source_chain_reaches_table_constant"))))
    print("controls_failed=%s tests_failed=%s known_def_control=%s" % (
        failed_controls, failed_tests, "PASS" if known_def_ok else "FAIL"))
    print("=== summary.md ===")
    print(summary)
    return 0


if __name__ == "__main__":
    sys.exit(main())
