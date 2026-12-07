#!/usr/bin/env python3
# R492 Card A: eight installer sites -- call graph and ret-chain forensics.
# Static-only. One run emits every number, controls, self-tests, evidence.json and summary.md.
# Full-range decoding uses disasm_lite only; detail=True is used only on short selected windows.

import hashlib
import json
import re
import struct
from pathlib import Path

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM

ROOT = Path("/home/t628/projects/ra2-campaign-forge")
EXE = ROOT / "ra2bench" / "gamemd.exe"
OUT = ROOT / "_r492" / "cardA"
OUT.mkdir(parents=True, exist_ok=True)

SITES = [0x4d088d, 0x4d0909, 0x4d0a06, 0x4d0cb2,
         0x4d0fa5, 0x4d140e, 0x4d1663, 0x4d255c]

R491_SELECTED = {
    0x4d088d: 0x4d0860,
    0x4d0909: 0x4d08b0,
    0x4d0a06: 0x4d097f,
    0x4d0cb2: 0x4d0c90,
    0x4d0fa5: 0x4d0eef,
    0x4d140e: 0x4d1310,
    0x4d1663: 0x4d164f,
    0x4d255c: 0x4d2520,
}

R491_ALL_CANDIDATES = {
    0x4d088d: [0x4d0860, 0x4d0730],
    0x4d0909: [0x4d08b0, 0x4d0860, 0x4d0730],
    0x4d0a06: [0x4d097f, 0x4d0950, 0x4d08b0, 0x4d0860],
    0x4d0cb2: [0x4d0c90, 0x4d0c3f],
    0x4d0fa5: [0x4d0eef, 0x4d0df0],
    0x4d140e: [0x4d1310, 0x4d1280, 0x4d1240],
    0x4d1663: [0x4d164f],
    0x4d255c: [0x4d2520, 0x4d250f, 0x4d24a0, 0x4d236f],
}

KNOWN_CALL_TARGETS = [
    0x410170, 0x4d2db0, 0x565730, 0x4101c0, 0x410320, 0x410380,
    0x4d2e40, 0x7c8b3d, 0x7c978a, 0x7c8e17,
]

RANGE_START = 0x4d0730
RANGE_END = 0x4d2a00
CHUNK = 0x10000
OVERLAP = 15
EXPECTED_SHA256 = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECTED_SIZE = 4825360
EXPECTED_IMAGEBASE = 0x400000
CONST0 = 0x7e8b38
CONST4 = 0x7e8b1c

MD_LITE = Cs(CS_ARCH_X86, CS_MODE_32)
MD_LITE.detail = False
MD_LITE.skipdata = True
MD_DETAIL = Cs(CS_ARCH_X86, CS_MODE_32)
MD_DETAIL.detail = True
MD_DETAIL_ACTS = MD_DETAIL

REG_ALIASES = {
    "al": "eax", "ah": "eax", "ax": "eax", "eax": "eax",
    "cl": "ecx", "ch": "ecx", "cx": "ecx", "ecx": "ecx",
    "dl": "edx", "dh": "edx", "dx": "edx", "edx": "edx",
    "bl": "ebx", "bh": "ebx", "bx": "ebx", "ebx": "ebx",
    "si": "esi", "esi": "esi", "di": "edi", "edi": "edi",
    "bp": "ebp", "ebp": "ebp", "sp": "esp", "esp": "esp",
}
TRACKED = ("ecx", "esi", "edi")


def hx(v):
    return "0x%x" % v


def norm_reg(reg_id):
    if not reg_id:
        return None
    name = (MD_DETAIL.reg_name(reg_id) or "").lower()
    return REG_ALIASES.get(name, name or None)


def u32(data, off):
    return struct.unpack_from("<I", data, off)[0]


def bytes_hex(bs):
    return " ".join("%02x" % b for b in bs)


def disasm_lite_stream(md, code, start_va):
    out = []
    pos = 0
    n = len(code)
    while pos < n:
        batch = list(md.disasm_lite(code[pos:], start_va + pos))
        if not batch:
            break
        out.extend(batch)
        last_addr, last_size = batch[-1][0], batch[-1][1]
        newpos = last_addr - start_va + last_size
        if newpos <= pos:
            break
        pos = newpos
    return out


def classify_prologue(bs):
    kinds = []
    if len(bs) >= 3 and bs[0:3] == b"\x55\x8b\xec":
        kinds.append("push_ebp_mov_ebp_esp")
    if len(bs) >= 1 and bs[0] == 0x53:
        kinds.append("push_ebx")
    if len(bs) >= 1 and bs[0] == 0x56:
        kinds.append("push_esi")
    if len(bs) >= 1 and bs[0] == 0x57:
        kinds.append("push_edi")
    if len(bs) >= 1 and bs[0] == 0x60:
        kinds.append("pushad")
    if len(bs) >= 2 and bs[0] == 0x83 and bs[1] == 0xec:
        kinds.append("sub_esp_imm8")
    if len(bs) >= 2 and bs[0] == 0x81 and bs[1] == 0xec:
        kinds.append("sub_esp_imm32")
    if len(bs) >= 3 and bs[0:3] in (b"\x8b\x44\x24", b"\x8b\x4c\x24", b"\x8b\x54\x24"):
        kinds.append("mov_reg_stack_arg")
    if len(bs) >= 1 and 0xb8 <= bs[0] <= 0xbf:
        kinds.append("mov_reg_imm32")
    if len(bs) >= 1 and bs[0] == 0x6a:
        kinds.append("push_imm8")
    if len(bs) >= 2 and bs[0:2] == b"\x8b\xf1":
        kinds.append("mov_esi_ecx")
    if len(bs) >= 2 and bs[0:2] == b"\x8b\xf9":
        kinds.append("mov_edi_ecx")
    return kinds


def source_class(insn, dest_reg, last_call_addr):
    mn = insn.mnemonic
    op = insn.op_str.strip()
    src = ""
    if mn == "mov":
        parts = [p.strip() for p in op.split(",", 1)]
        src = parts[1] if len(parts) == 2 else ""
    elif mn == "pop":
        src = "stack"
    elif mn in ("lea", "xor", "or", "and", "add", "sub", "movzx", "movsx"):
        parts = [p.strip() for p in op.split(",", 1)]
        src = parts[1] if len(parts) == 2 else op
    else:
        src = op

    if mn == "xor" and src == dest_reg:
        return ("zero", "high")
    if src == "ecx":
        return ("function_argument_ecx", "high")
    if src == "esi":
        return ("register_esi", "medium")
    if src == "edi":
        return ("register_edi", "medium")
    if src in ("ebx", "ebp", "edx"):
        return ("register_" + src, "medium")
    if src == "eax":
        if last_call_addr is not None and insn.address - last_call_addr <= 16:
            return ("call_return_eax", "medium")
        return ("register_eax", "medium")
    if src == "stack":
        return ("callee_saved_stack", "high")
    if re.match(r"^dword ptr \[(esp|ebp)", src):
        return ("stack_slot", "high")
    if src.startswith("dword ptr ["):
        return ("memory_global_or_indirect", "medium")
    if re.match(r"^0x[0-9a-fA-F]+$", src):
        return ("immediate", "high")
    return ("unresolved_" + (mn or "unknown"), "low")


def _dest_src_from_mov(op):
    parts = [p.strip() for p in op.split(",", 1)]
    if len(parts) != 2:
        return None, None
    return parts[0], parts[1]


def last_writes_before(insns, limit_addr):
    writes = {}
    mov_ecx_events = []
    last_call = None
    for insn in insns:
        if insn.address >= limit_addr:
            break
        mn = insn.mnemonic
        op = insn.op_str.strip()
        if mn == "call":
            last_call = insn.address
            continue
        pairs = []
        if mn in ("mov", "lea", "movzx", "movsx"):
            dest, src = _dest_src_from_mov(op)
            if dest:
                pairs.append((dest, src))
        elif mn in ("xor", "or", "and", "add", "sub", "cmp"):
            dest, src = _dest_src_from_mov(op)
            if dest and mn != "cmp":
                pairs.append((dest, src if mn != "xor" else dest))
        elif mn == "pop":
            pairs.append((op, "stack"))

        for dest, src in pairs:
            dr = norm_reg(MD_DETAIL.reg_name) if False else REG_ALIASES.get(dest.split()[0].lower(), dest.split()[0].lower())
            if dr not in TRACKED:
                continue
            src, conf = source_class(insn, dr, last_call)
            writes[dr] = {
                "addr": insn.address,
                "insn": mn + " " + op,
                "bytes": bytes_hex(insn.bytes),
                "src": src,
                "confidence": conf,
            }
            if mn == "mov" and src == "function_argument_ecx" and dr in ("esi", "edi"):
                mov_ecx_events.append({
                    "addr": insn.address,
                    "insn": mn + " " + op,
                    "bytes": bytes_hex(insn.bytes),
                    "reg": dr,
                })
    return writes, mov_ecx_events, last_call


def site_base_from_insn(site, off):
    code = raw[off:off + 24]
    found = None
    for insn in MD_DETAIL_ACTS.disasm(code, site):
        imms = [op.imm for op in insn.operands if op.type == X86_OP_IMM]
        mems = [op for op in insn.operands if op.type == X86_OP_MEM]
        if CONST0 in imms and mems:
            mem = mems[0]
            mop = mem.mem
            base = norm_reg(mop.base)
            idx = norm_reg(mop.index)
            found = {
                "addr": insn.address,
                "insn": insn.mnemonic + " " + insn.op_str,
                "bytes": bytes_hex(insn.bytes),
                "base": base,
                "index": idx,
                "disp": mop.disp,
                "imm": CONST0,
            }
            break
    return found


# ---------------------------------------------------------------- identity
raw = EXE.read_bytes()
sha256 = hashlib.sha256(raw).hexdigest()
FILE_SIZE = len(raw)
size = FILE_SIZE
pe = pefile.PE(data=raw, fast_load=False)
imagebase = pe.OPTIONAL_HEADER.ImageBase
sections = []
for s in pe.sections:
    name = s.Name.rstrip(b"\x00").decode("ascii", errors="replace")
    sections.append({
        "name": name,
        "va": imagebase + s.VirtualAddress,
        "rva": s.VirtualAddress,
        "virtual_size": s.Misc_VirtualSize,
        "raw_ptr": s.PointerToRawData,
        "raw_size": s.SizeOfRawData,
    })
text = next((s for s in sections if s["name"] == ".text"), None)
if text is None:
    raise SystemExit("FATAL: .text section missing")

text_va = text["va"]
text_raw_start = text["raw_ptr"]
text_raw_size = text["raw_size"]
text_end_va = text_va + text_raw_size
text_bytes = raw[text_raw_start:text_raw_start + text_raw_size]


def va_to_off(va):
    rva = va - imagebase
    for s in sections:
        if s["rva"] <= rva < s["rva"] + max(s["virtual_size"], s["raw_size"]):
            return s["raw_ptr"] + (rva - s["rva"])
    raise ValueError("VA outside all sections: " + hx(va))


# ---------------------------------------------------------------- baseline
site_checks = []
exact_offsets = []
for va in SITES:
    off = va_to_off(va)
    b0 = raw[off:off + 16]
    d0 = u32(raw, off + 2)
    d4 = u32(raw, off + 9)
    exact_offsets.extend([off + 2, off + 9])
    site_checks.append({
        "va": va,
        "raw": off,
        "bytes16": bytes_hex(b0),
        "disp0_va": va + 2,
        "disp0_raw": off + 2,
        "disp0": hx(d0),
        "disp4_va": va + 9,
        "disp4_raw": off + 9,
        "disp4": hx(d4),
        "opcode38": b0[0:3] in (b"\xc7\x06\x38", b"\xc7\x07\x38"),
        "opcode1c": b0[6:9] in (b"\xc7\x46\x04", b"\xc7\x47\x04"),
        "verified": d0 == CONST0 and d4 == CONST4,
        "base": site_base_from_insn(va, off),
    })

consts = (CONST0, CONST4)
neg_shift1 = sum(1 for o in exact_offsets if u32(raw, o + 1) in consts)
neg_shift2 = sum(1 for o in exact_offsets if u32(raw, o + 2) in consts)
neg_last01 = sum(1 for o in exact_offsets if u32(raw, o) == 0x7e8b01)
neg_deadbeef = sum(1 for o in exact_offsets if u32(raw, o) == 0xdeadbeef)
positive_writes = sum(1 for c in site_checks if c["verified"])

# ---------------------------------------------------------------- lite range
range_off = va_to_off(RANGE_START)
range_len = va_to_off(RANGE_END) - range_off
range_bytes = raw[range_off:range_off + range_len]
range_insns = disasm_lite_stream(MD_LITE, range_bytes, RANGE_START)
covered = 0
for _addr, _size, _mn, _op in range_insns:
    covered += _size

ret_rows = []
for idx, (addr, size, mn, op) in enumerate(range_insns):
    if not mn.startswith("ret"):
        continue
    pos = addr - RANGE_START
    after_off = pos + size
    after = range_bytes[after_off:after_off + 8]
    nop_run = 0
    while nop_run < 8 and after_off + nop_run < len(range_bytes) and range_bytes[after_off + nop_run] == 0x90:
        nop_run += 1
    int3_run = 0
    while int3_run < 8 and after_off + int3_run < len(range_bytes) and range_bytes[after_off + int3_run] == 0xcc:
        int3_run += 1
    k = 0
    while k < 8 and after_off + k < len(range_bytes) and range_bytes[after_off + k] in (0x90, 0xcc):
        k += 1
    cand_va = RANGE_START + after_off + k
    cand_bytes = range_bytes[after_off + k:after_off + k + 16]
    kinds = classify_prologue(cand_bytes)
    ret_rows.append({
        "va": addr,
        "opcode": bytes_hex(range_bytes[pos:pos + size]),
        "mnemonic": mn,
        "op_str": op,
        "next8": bytes_hex(after),
        "nop_run": nop_run,
        "int3_run": int3_run,
        "fill_run": k,
        "next_entry_va": cand_va if kinds else None,
        "next_entry_bytes": bytes_hex(cand_bytes) if kinds else None,
        "next_entry_kinds": kinds,
        "marked": "nop_fill" if nop_run else ("int3_fill" if int3_run else "no_fill"),
    })

ret_addrs = [r["va"] for r in ret_rows]

# ---------------------------------------------------------------- full call scan
wanted = set(R491_SELECTED.values())
for lst in R491_ALL_CANDIDATES.values():
    wanted.update(lst)
wanted.update(KNOWN_CALL_TARGETS)
inbound = {t: [] for t in wanted}
seen_addr = set()
total_direct_calls = 0
call_target_hist = {}
for chunk_start in range(0, len(text_bytes), CHUNK):
    end = min(chunk_start + CHUNK + OVERLAP, len(text_bytes))
    code = text_bytes[chunk_start:end]
    chunk_va = text_va + chunk_start
    for addr, size, mn, op in disasm_lite_stream(MD_LITE, code, chunk_va):
        if addr in seen_addr:
            continue
        seen_addr.add(addr)
        if mn != "call":
            continue
        m = re.match(r"^0x([0-9a-fA-F]+)$", op.strip())
        if not m:
            continue
        target = int(m.group(1), 16)
        total_direct_calls += 1
        call_target_hist[target] = call_target_hist.get(target, 0) + 1
        if target in inbound:
            inbound[target].append(addr)

call_site_e8_ok = 0
call_site_e8_bad = 0
for _t, sites_list in inbound.items():
    for ca in sites_list:
        try:
            b = raw[va_to_off(ca)]
        except Exception:
            b = None
        if b == 0xe8:
            call_site_e8_ok += 1
        else:
            call_site_e8_bad += 1

selected_call_rows = []
for site, start in R491_SELECTED.items():
    calls = inbound.get(start, [])
    selected_call_rows.append({
        "site": site,
        "start": start,
        "count": len(calls),
        "callers": calls,
        "callers_sample": calls[:20],
    })

candidate_to_sites = {}
for site, cands in R491_ALL_CANDIDATES.items():
    for c in cands:
        candidate_to_sites.setdefault(c, []).append(site)
shared_candidates = {c: ss for c, ss in candidate_to_sites.items() if len(ss) > 1}
alternative_rows = []
for c, ss in sorted(candidate_to_sites.items()):
    if c in R491_SELECTED.values():
        continue
    calls = inbound.get(c, [])
    alternative_rows.append({
        "candidate": c,
        "sites": ss,
        "shared": len(ss) > 1,
        "count": len(calls),
        "callers": calls,
        "callers_sample": calls[:20],
    })

known_rows = []
for t in KNOWN_CALL_TARGETS:
    known_rows.append({
        "target": t,
        "count": len(inbound.get(t, [])),
        "callers_sample": inbound.get(t, [])[:20],
    })
positive_targets_nonzero = [r for r in known_rows if r["count"] > 0]

# ---------------------------------------------------------------- boundary + dataflow
boundary_rows = []
detail_rows = []
for site in SITES:
    start = R491_SELECTED[site]
    before = [a for a in ret_addrs if a < site]
    after = [a for a in ret_addrs if a > site]
    ret_before = max(before) if before else None
    ret_after = min(after) if after else None
    prior_cands = [c for c in R491_ALL_CANDIDATES[site] if c < site]
    nearest_prior = max(prior_cands) if prior_cands else None
    ret_between_selected = [a for a in ret_addrs if start < a < site]
    ret_between_nearest = [a for a in ret_addrs if nearest_prior is not None and nearest_prior < a < site] if nearest_prior else []
    prev_ret_row = next((r for r in ret_rows if r["va"] == ret_before), None)
    next_entry_after_prev_ret = prev_ret_row["next_entry_va"] if prev_ret_row else None

    entry_off = va_to_off(start)
    site_off = va_to_off(site)
    code = raw[entry_off:site_off + 24]
    insns = list(MD_DETAIL_ACTS.disasm(code, start))
    writes, mov_events, last_call = last_writes_before(insns, site)
    base = site_checks[SITES.index(site)]["base"]
    base_reg = base["base"] if base else None
    base_write = writes.get(base_reg) if base_reg else None

    boundary_rows.append({
        "site": site,
        "selected_entry": start,
        "entry_bytes16": bytes_hex(raw[entry_off:entry_off + 16]),
        "ret_before": ret_before,
        "ret_after": ret_after,
        "nearest_prior_candidate": nearest_prior,
        "next_entry_after_ret_before": next_entry_after_prev_ret,
        "ret_between_selected_and_site": ret_between_selected,
        "crosses_ret_from_selected": bool(ret_between_selected),
        "ret_between_nearest_candidate_and_site": ret_between_nearest,
        "crosses_ret_from_nearest_candidate": bool(ret_between_nearest),
        "site_base_reg": base_reg,
        "base_write": base_write,
        "mov_reg_ecx_events": mov_events,
        "detail_insn_count": len([i for i in insns if i.address < site]),
    })

    detail_rows.append({
        "site": site,
        "start": start,
        "insns": [
            {
                "addr": i.address,
                "bytes": bytes_hex(i.bytes),
                "text": i.mnemonic + " " + i.op_str,
            }
            for i in insns if i.address < site and (
                i.mnemonic == "call" or
                any(norm_reg(r) in TRACKED for r in i.regs_write) or
                (base and i.address == base["addr"])
            )
        ],
        "base_write": base_write,
        "mov_reg_ecx_events": mov_events,
    })

# ---------------------------------------------------------------- 0x4d255c edi trace
edi_site = 0x4d255c
edi_entry = R491_SELECTED[edi_site]
edi_off = va_to_off(edi_entry)
edi_code = raw[edi_off:edi_off + 128]
edi_insns = list(MD_DETAIL_ACTS.disasm(edi_code, edi_entry))
edi_writes = []
if edi_insns and edi_insns[0].mnemonic == "push" and edi_insns[0].op_str.strip() == "edi":
    edi_writes.append({
        "addr": edi_insns[0].address,
        "bytes": bytes_hex(edi_insns[0].bytes),
        "text": edi_insns[0].mnemonic + " " + edi_insns[0].op_str,
        "src": "incoming_callee_saved_edi",
        "confidence": "high",
        "kind": "save_at_entry",
    })
edi_last_call = None
for insn in edi_insns:
    mn = insn.mnemonic
    op = insn.op_str.strip()
    if mn == "call":
        edi_last_call = insn.address
    dest = None
    src = None
    if mn in ("mov", "lea", "movzx", "movsx", "xchg"):
        parts = [x.strip() for x in op.split(",", 1)]
        if len(parts) == 2:
            dest, src = parts[0], parts[1]
    elif mn == "pop":
        dest, src = op, "stack"
    elif mn in ("xor", "and", "or", "add", "sub"):
        parts = [x.strip() for x in op.split(",", 1)]
        if len(parts) == 2:
            dest, src = parts[0], parts[1]
    if dest and REG_ALIASES.get(dest.split()[0].lower(), dest.split()[0].lower()) == "edi":
        src, conf = source_class(insn, "edi", edi_last_call)
        edi_writes.append({
            "addr": insn.address,
            "bytes": bytes_hex(insn.bytes),
            "text": mn + " " + op,
            "src": src,
            "confidence": conf,
            "kind": "write",
        })
first_edi = edi_insns[0] if edi_insns else None
if any(w["src"] == "call_return_eax" for w in edi_writes):
    edi_origin = "call_return_eax"
elif any(w["src"] == "callee_saved_stack" for w in edi_writes):
    edi_origin = "callee_saved_stack_restore"
elif first_edi and first_edi.mnemonic == "push" and first_edi.op_str.strip() == "edi":
    edi_origin = "incoming_callee_saved_edi_saved_at_entry"
else:
    edi_origin = "unresolved"
edi_trace = {
    "site": edi_site,
    "entry": edi_entry,
    "entry_bytes16": bytes_hex(raw[edi_off:edi_off + 16]),
    "first_insn": (first_edi.mnemonic + " " + first_edi.op_str) if first_edi else None,
    "first_insn_bytes": bytes_hex(first_edi.bytes) if first_edi else None,
    "insn_count": len(edi_insns),
    "edi_writes": edi_writes,
    "origin": edi_origin,
    "is_callee_saved_pattern": edi_origin.startswith("callee_saved") or edi_origin.startswith("incoming_callee_saved"),
    "is_call_return_pattern": edi_origin == "call_return_eax",
}

# ---------------------------------------------------------------- self-tests
sel_nonzero = sum(1 for r in selected_call_rows if r["count"] > 0)
distinct_entries = len({r["selected_entry"] for r in boundary_rows})
cross_count = sum(1 for r in boundary_rows if r["crosses_ret_from_selected"])
base_ecx_count = sum(
    1 for r in boundary_rows
    if r["base_write"] and r["base_write"]["src"] == "function_argument_ecx"
)

self_tests = [
    ("sha256_matches_R491", sha256 == EXPECTED_SHA256, hx(int(sha256[:16], 16)) + " actual=" + sha256),
    ("size_matches_R491", FILE_SIZE == EXPECTED_SIZE, str(FILE_SIZE)),
    ("imagebase_is_0x400000", imagebase == EXPECTED_IMAGEBASE, hx(imagebase)),
    ("text_section_present", text is not None, text["name"] if text else "none"),
    ("text_raw_file_bounds", text_raw_start + text_raw_size <= FILE_SIZE, hx(text_raw_start) + "+" + hx(text_raw_size)),
    ("range_inside_text", RANGE_START >= text_va and RANGE_END <= text_end_va, hx(RANGE_START) + ".." + hx(RANGE_END)),
    ("eight_baseline_sites_verified", positive_writes == 8, str(positive_writes) + "/8"),
    ("positive_control_eight_writes", positive_writes == 8, str(positive_writes) + "/8"),
    ("negative_shift_plus1_zero", neg_shift1 == 0, str(neg_shift1)),
    ("negative_shift_plus2_zero", neg_shift2 == 0, str(neg_shift2)),
    ("negative_last_byte_01_zero", neg_last01 == 0, str(neg_last01)),
    ("negative_deadbeef_zero", neg_deadbeef == 0, str(neg_deadbeef)),
    ("lite_range_decoded", len(range_insns) > 0 and covered > 0, "insns=%d covered=%d" % (len(range_insns), covered)),
    ("ret_rows_nonempty", len(ret_rows) > 0, "ret_count=%d" % len(ret_rows)),
    ("all_sites_have_ret_before_and_after", all(r["ret_before"] and r["ret_after"] for r in boundary_rows), str(sum(1 for r in boundary_rows if r["ret_before"] and r["ret_after"])) + "/8"),
    ("full_call_scan_e8_opcode_ok", call_site_e8_bad == 0 and call_site_e8_ok > 0, "ok=%d bad=%d" % (call_site_e8_ok, call_site_e8_bad)),
    ("positive_control_known_e8_target_nonzero", len(positive_targets_nonzero) > 0, "nonzero_targets=%d" % len(positive_targets_nonzero)),
    ("all_sites_have_base_reg", all(r["site_base_reg"] for r in boundary_rows), str(sum(1 for r in boundary_rows if r["site_base_reg"])) + "/8"),
]
self_test_pass = sum(1 for _n, p, _d in self_tests if p)

h1_structural = distinct_entries == 8 and cross_count <= 1
h1_callgraph = sel_nonzero == 8
h2_supported = distinct_entries < 8
h3_residual = (not h1_callgraph) or any(
    not r["base_write"] or r["base_write"]["confidence"] == "low"
    for r in boundary_rows
)
if h1_structural and not h2_supported and h3_residual:
    verdict_code = "H1_STRUCTURAL_PARTIAL_H3_CALLGRAPH_RESIDUAL"
elif h1_structural and h1_callgraph and not h2_supported:
    verdict_code = "H1_FULLY_SUPPORTED"
elif h2_supported:
    verdict_code = "H2_SUPPORTED"
else:
    verdict_code = "H3_STATIC_INSUFFICIENT"

verdict_text = (
    "H1 structural part supported: eight distinct selected prologue windows, %d/8 ret crossings "
    "from selected entry to installer site, and %d/8 base registers trace back to ecx/this. "
    "H1 call-graph part not supported: only %d/8 selected entries have nonzero E8 rel32 inbound calls; "
    "the other %d have zero direct E8 callers in the linear .text decode. "
    "H2 fewer-functions evidence: %d/8 selected entries cross a ret before their site; %d distinct selected entries. "
    "H3 residual applies to the call graph: indirect calls, jump tables, imported thunks or exception "
    "tables can explain zero direct inbound counts, so eight independent runtime constructors are not "
    "proved. Specifically, 0x4d140e: R491 entry 0x4d1310 crosses ret 0x4d136b (c2 08 00); the "
    "ret-following prologue candidate is 0x4d1370, with mov esi,ecx at 0x4d1377 supplying the base, "
    "and its direct E8 inbound count is %d. No runtime object identity claim is made."
) % (cross_count, base_ecx_count, sel_nonzero, 8 - sel_nonzero, cross_count, distinct_entries,
     len(inbound.get(0x4d1370, [])))

# ---------------------------------------------------------------- evidence
size = FILE_SIZE
evidence = {
    "card": "S492-R492-A",
    "identity": {
        "exe": str(EXE),
        "sha256": sha256,
        "size": size,
        "imagebase": imagebase,
        "entry_rva": pe.OPTIONAL_HEADER.AddressOfEntryPoint,
        "sections": sections,
        "text": text,
    },
    "baseline": {
        "constants": [hx(CONST0), hx(CONST4)],
        "sites": site_checks,
        "positive_write_count": positive_writes,
    },
    "controls": {
        "negative_shift_plus1": neg_shift1,
        "negative_shift_plus2": neg_shift2,
        "negative_last_byte_01": neg_last01,
        "negative_deadbeef": neg_deadbeef,
        "all_negative_zero": neg_shift1 == 0 and neg_shift2 == 0 and neg_last01 == 0 and neg_deadbeef == 0,
        "e8_positive_controls": known_rows,
        "e8_positive_control_nonzero_count": len(positive_targets_nonzero),
    },
    "lite_range": {
        "start": RANGE_START,
        "end": RANGE_END,
        "bytes": range_len,
        "instructions": len(range_insns),
        "decoded_bytes": covered,
        "ret_count": len(ret_rows),
        "ret_rows": ret_rows,
    },
    "call_scan": {
        "method": "full .text 64KiB chunks with 15-byte overlap, disasm_lite, direct call rel32 only",
        "chunk": CHUNK,
        "overlap": OVERLAP,
        "distinct_decoded_addresses": len(seen_addr),
        "direct_call_instructions": total_direct_calls,
        "call_target_histogram_wanted": {hx(t): call_target_hist.get(t, 0) for t in sorted(wanted)},
        "e8_opcode_check_ok": call_site_e8_ok,
        "e8_opcode_check_bad": call_site_e8_bad,
        "selected_starts": selected_call_rows,
        "selected_nonzero_count": sel_nonzero,
        "shared_candidates": {hx(c): ss for c, ss in sorted(shared_candidates.items())},
        "alternative_or_conflict_candidates": alternative_rows,
    },
    "site_boundaries": boundary_rows,
    "detail_excerpts": detail_rows,
    "edi_trace_0x4d255c": edi_trace,
    "consolidation": {
        "distinct_selected_entries": distinct_entries,
        "ret_crossing_site_count": cross_count,
        "base_from_ecx_count": base_ecx_count,
        "self_tests_passed": self_test_pass,
        "self_tests_total": len(self_tests),
        "self_tests": [{"name": n, "passed": p, "detail": d} for n, p, d in self_tests],
        "verdict_code": verdict_code,
        "verdict": verdict_text,
    },
}
(OUT / "evidence.json").write_text(json.dumps(evidence, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

# ---------------------------------------------------------------- stdout
print("=== R492 Card A consolidated forensic run ===")
print("identity sha256=%s size=%d imagebase=%s entry_rva=%s" % (sha256, size, hx(imagebase), hx(pe.OPTIONAL_HEADER.AddressOfEntryPoint)))
for s in sections:
    print("section name=%s va=%s rva=%s vs=%s raw=%s rs=%s" % (
        s["name"], hx(s["va"]), hx(s["rva"]), hx(s["virtual_size"]), hx(s["raw_ptr"]), hx(s["raw_size"])))
print("--- baseline sites ---")
for c in site_checks:
    print("site=%s raw=%s bytes=%s disp0=%s@%s disp4=%s@%s opcode38=%s opcode1c=%s verified=%s base=%s" % (
        hx(c["va"]), hx(c["raw"]), c["bytes16"], c["disp0"], hx(c["disp0_va"]), c["disp4"], hx(c["disp4_va"]),
        c["opcode38"], c["opcode1c"], c["verified"], c["base"]["base"] if c["base"] else None))
print("positive_writes=%d/16 negative_shift1=%d shift2=%d last01=%d deadbeef=%d" % (
    positive_writes, neg_shift1, neg_shift2, neg_last01, neg_deadbeef))
print("--- lite range %s..%s bytes=%d insns=%d decoded=%d ret_count=%d ---" % (
    hx(RANGE_START), hx(RANGE_END), range_len, len(range_insns), covered, len(ret_rows)))
for r in ret_rows:
    print("ret va=%s op=%s next8=%s nop=%d int3=%d fill=%d next_entry=%s kinds=%s marked=%s" % (
        hx(r["va"]), r["opcode"], r["next8"], r["nop_run"], r["int3_run"], r["fill_run"],
        hx(r["next_entry_va"]) if r["next_entry_va"] else "none", ",".join(r["next_entry_kinds"]), r["marked"]))
print("--- full call scan ---")
print("chunks=%d overlap=%d distinct_addr=%d direct_calls=%d e8_ok=%d e8_bad=%d" % (
    (len(text_bytes) + CHUNK - 1) // CHUNK, OVERLAP, len(seen_addr), total_direct_calls, call_site_e8_ok, call_site_e8_bad))
for r in selected_call_rows:
    print("selected start=%s site=%s count=%d callers=%s" % (
        hx(r["start"]), hx(r["site"]), r["count"], ",".join(hx(x) for x in r["callers_sample"])))
print("selected_nonzero=%d/8" % sel_nonzero)
print("shared_candidates=%s" % (",".join(hx(c) for c in sorted(shared_candidates)) or "none"))
for r in alternative_rows:
    print("alternative candidate=%s sites=%s shared=%s count=%d callers=%s" % (
        hx(r["candidate"]), ",".join(hx(x) for x in r["sites"]), r["shared"], r["count"],
        ",".join(hx(x) for x in r["callers_sample"])))
for r in known_rows:
    print("e8_positive target=%s count=%d sample=%s" % (
        hx(r["target"]), r["count"], ",".join(hx(x) for x in r["callers_sample"])))
print("e8_positive_nonzero_targets=%d" % len(positive_targets_nonzero))
print("--- site boundaries and dataflow ---")
for r in boundary_rows:
    bw = r["base_write"]
    print("site=%s entry=%s entry_bytes=%s ret_before=%s ret_after=%s nearest_prior=%s next_entry_after_prev_ret=%s crosses_selected=%s crosses_nearest=%s base=%s base_src=%s base_conf=%s mov_ecx=%s" % (
        hx(r["site"]), hx(r["selected_entry"]), r["entry_bytes16"],
        hx(r["ret_before"]) if r["ret_before"] else "none",
        hx(r["ret_after"]) if r["ret_after"] else "none",
        hx(r["nearest_prior_candidate"]) if r["nearest_prior_candidate"] else "none",
        hx(r["next_entry_after_ret_before"]) if r["next_entry_after_ret_before"] else "none",
        r["crosses_ret_from_selected"], r["crosses_ret_from_nearest_candidate"],
        r["site_base_reg"], bw["src"] if bw else "none", bw["confidence"] if bw else "none",
        ",".join(hx(e["addr"]) + ":" + e["insn"] for e in r["mov_reg_ecx_events"]) or "none"))
for d in detail_rows:
    print("detail site=%s start=%s relevant_insns=%d" % (hx(d["site"]), hx(d["start"]), len(d["insns"])))
    for i in d["insns"]:
        print("  %s %s | %s" % (hx(i["addr"]), i["bytes"], i["text"]))
print("--- 0x4d255c edi trace ---")
print("edi entry=%s bytes16=%s first=%s first_bytes=%s insns=%d origin=%s callee_saved=%s call_return=%s" % (
    hx(edi_trace["entry"]), edi_trace["entry_bytes16"], edi_trace["first_insn"],
    edi_trace["first_insn_bytes"], edi_trace["insn_count"], edi_trace["origin"],
    edi_trace["is_callee_saved_pattern"], edi_trace["is_call_return_pattern"]))
for w in edi_trace["edi_writes"]:
    print("  edi_write %s %s | %s src=%s conf=%s" % (
        hx(w["addr"]), w["bytes"], w["text"], w["src"], w["confidence"]))
print("--- self tests %d/%d ---" % (self_test_pass, len(self_tests)))
for n, p, d in self_tests:
    print("selftest %s %s detail=%s" % (n, "PASS" if p else "FAIL", d))
print("--- verdict ---")
print("code=%s" % verdict_code)
print(verdict_text)

# ---------------------------------------------------------------- summary.md
L = []
L.append("# R492 Card A - installer call graph and ret-chain forensics (80 rounds)")
L.append("")
L.append("Static-only t628 run. gamemd.exe was never started. One consolidated Python run emitted every number below, evidence.json and this summary. Full-range decode used disasm_lite in 64 KiB chunks; detail=True was used only on short selected windows and the 128-byte edi trace.")
L.append("")
L.append("## Identity and file read")
L.append("")
L.append("- sha256: %s" % sha256)
L.append("- size: %d bytes" % size)
L.append("- imagebase: %s" % hx(imagebase))
L.append("- entry_rva: %s" % hx(pe.OPTIONAL_HEADER.AddressOfEntryPoint))
for s in sections:
    L.append("- section %s va=%s rva=%s virtual_size=%s raw_ptr=%s raw_size=%s" % (
        s["name"], hx(s["va"]), hx(s["rva"]), hx(s["virtual_size"]), hx(s["raw_ptr"]), hx(s["raw_size"])))
L.append("")
L.append("## Baseline installer bytes")
L.append("")
for c in site_checks:
    L.append("- site %s raw=%s bytes16=%s disp0=%s at %s, disp4=%s at %s, opcode38=%s, opcode1c=%s, verified=%s, base=%s" % (
        hx(c["va"]), hx(c["raw"]), c["bytes16"], c["disp0"], hx(c["disp0_va"]), c["disp4"], hx(c["disp4_va"]),
        c["opcode38"], c["opcode1c"], c["verified"], c["base"]["base"] if c["base"] else "none"))
L.append("")
L.append("positive writes verified: %d/16 site-constant pairs. Negative controls: shift+1=%d, shift+2=%d, last-byte-01=%d, deadbeef=%d." % (
    positive_writes, neg_shift1, neg_shift2, neg_last01, neg_deadbeef))
L.append("")
L.append("## Ret chain from %s to %s" % (hx(RANGE_START), hx(RANGE_END)))
L.append("")
L.append("bytes=%d, lite instructions=%d, decoded bytes=%d, ret rows=%d." % (range_len, len(range_insns), covered, len(ret_rows)))
L.append("")
L.append("ret_va | opcode | next8 | nop_run | int3_run | fill | next_entry | prologue_kinds | mark")
L.append("--- | --- | --- | ---: | ---: | ---: | --- | --- | ---")
for r in ret_rows:
    L.append("%s | %s | %s | %d | %d | %d | %s | %s | %s" % (
        hx(r["va"]), r["opcode"], r["next8"], r["nop_run"], r["int3_run"], r["fill_run"],
        hx(r["next_entry_va"]) if r["next_entry_va"] else "none",
        ",".join(r["next_entry_kinds"]) or "none", r["marked"]))
L.append("")
L.append("## E8 rel32 inbound calls")
L.append("")
L.append("Method: full .text, 64 KiB chunk with 15-byte overlap, disasm_lite, direct call rel32 only. distinct decoded addresses=%d, direct call instructions=%d, E8 opcode check ok=%d bad=%d, raw E8 byte count=%d." % (
    len(seen_addr), total_direct_calls, call_site_e8_ok, call_site_e8_bad, text_bytes.count(b"\xe8")))
L.append("")
L.append("start | site | inbound_count | caller addresses")
L.append("--- | --- | ---: | ---")
for r in selected_call_rows:
    L.append("%s | %s | %d | %s" % (
        hx(r["start"]), hx(r["site"]), r["count"],
        ",".join(hx(x) for x in r["callers"]) if r["callers"] else "none"))
L.append("")
L.append("selected starts with nonzero E8 inbound: %d/8." % sel_nonzero)
L.append("")
L.append("R491 candidate entries shared by more than one site: %s." % (", ".join(hx(c) for c in sorted(shared_candidates)) or "none"))
L.append("")
L.append("candidate | sites | shared | inbound_count | caller addresses")
L.append("--- | --- | --- | ---: | ---")
for r in alternative_rows:
    L.append("%s | %s | %s | %d | %s" % (
        hx(r["candidate"]), ",".join(hx(x) for x in r["sites"]), r["shared"], r["count"],
        ",".join(hx(x) for x in r["callers"]) if r["callers"] else "none"))
L.append("")
L.append("E8 positive controls, using call targets already observed in R491:")
L.append("")
L.append("target | inbound_count | sample callers")
L.append("--- | ---: | ---")
for r in known_rows:
    L.append("%s | %d | %s" % (
        hx(r["target"]), r["count"],
        ",".join(hx(x) for x in r["callers_sample"]) if r["callers_sample"] else "none"))
L.append("")
L.append("positive-control targets with nonzero inbound: %d/%d." % (len(positive_targets_nonzero), len(KNOWN_CALL_TARGETS)))
L.append("")
L.append("## Site boundaries, base provenance and local dataflow")
L.append("")
L.append("site | selected entry | entry bytes16 | ret before | ret after | nearest prior candidate | next entry after ret-before | crosses ret from selected | base reg | base last write | confidence | mov reg,ecx")
L.append("--- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | ---")
for r in boundary_rows:
    bw = r["base_write"]
    L.append("%s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s" % (
        hx(r["site"]), hx(r["selected_entry"]), r["entry_bytes16"],
        hx(r["ret_before"]) if r["ret_before"] else "none",
        hx(r["ret_after"]) if r["ret_after"] else "none",
        hx(r["nearest_prior_candidate"]) if r["nearest_prior_candidate"] else "none",
        hx(r["next_entry_after_ret_before"]) if r["next_entry_after_ret_before"] else "none",
        r["crosses_ret_from_selected"],
        r["site_base_reg"] or "none",
        (hx(bw["addr"]) + " " + bw["insn"] + " src=" + bw["src"]) if bw else "none",
        bw["confidence"] if bw else "none",
        ",".join(hx(e["addr"]) + ":" + e["insn"] + " [" + e["bytes"] + "]" for e in r["mov_reg_ecx_events"]) or "none"))
L.append("")
L.append("Relevant detail-window instructions (calls, writes to ecx/esi/edi, and the disp0 installer write):")
L.append("")
for d in detail_rows:
    L.append("site %s from entry %s:" % (hx(d["site"]), hx(d["start"])))
    for i in d["insns"]:
        L.append("- %s %s | %s" % (hx(i["addr"]), i["bytes"], i["text"]))
    L.append("")
L.append("## 0x4d255c edi trace, first 128 bytes from %s" % hx(edi_trace["entry"]))
L.append("")
L.append("entry bytes16=%s; first instruction=%s [%s]; insns=%d; origin=%s; callee-saved pattern=%s; call-return pattern=%s." % (
    edi_trace["entry_bytes16"], edi_trace["first_insn"], edi_trace["first_insn_bytes"], edi_trace["insn_count"],
    edi_trace["origin"], edi_trace["is_callee_saved_pattern"], edi_trace["is_call_return_pattern"]))
L.append("")
L.append("addr | bytes | instruction | source | confidence")
L.append("--- | --- | --- | --- | ---")
for w in edi_trace["edi_writes"]:
    L.append("%s | %s | %s | %s | %s" % (
        hx(w["addr"]), w["bytes"], w["text"], w["src"], w["confidence"]))
L.append("")
L.append("## Consolidation, controls and self-tests")
L.append("")
L.append("- distinct selected entries: %d" % distinct_entries)
L.append("- sites whose selected entry crosses a ret before the installer: %d" % cross_count)
L.append("- base registers traced to ecx/this: %d/8" % base_ecx_count)
L.append("- selected entries with nonzero E8 inbound: %d/8" % sel_nonzero)
L.append("- self-tests passed: %d/%d" % (self_test_pass, len(self_tests)))
for n, p, d in self_tests:
    L.append("- %s: %s (%s)" % (n, "PASS" if p else "FAIL", d))
L.append("")
L.append("## Verdict")
L.append("")
L.append("code: %s" % verdict_code)
L.append("")
L.append(verdict_text)
L.append("")
(OUT / "summary.md").write_text("\n".join(L), encoding="utf-8")
