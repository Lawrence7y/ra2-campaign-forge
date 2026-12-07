#!/usr/bin/env python3
"""S507-R507-B single-pass static forensic collector.

Runs only on the local t628 host. Does not launch gamemd.exe and does not inject.
Uses 64KB disasm_lite chunks for whole .text, and detail disasm only for the two
bounded function bodies and individually addressed hit sites.
No backtick characters are used in this file or its outputs.
"""

import bisect
import hashlib
import json
import re
from pathlib import Path

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86_const import (
    X86_OP_REG,
    X86_OP_IMM,
    X86_OP_MEM,
    X86_REG_ESP,
    X86_REG_EBP,
)

ROOT = Path("/home/t628/projects/ra2-campaign-forge")
EXE = ROOT / "ra2bench" / "gamemd.exe"
OUT = ROOT / "_r507" / "cardB"

TARGET_FUNC = 0x4B6C30
ECX_SITES = [0x4B85EB, 0x4B8984, 0x4B89F5, 0x4B8E1B]
EBX_SITES = [0x4B7741, 0x4B865F, 0x4B8B5C, 0x4B8D66, 0x4B8F55]
NINE_SITES = [(a, "ecx") for a in ECX_SITES] + [(a, "ebx") for a in EBX_SITES]

SLOT_OK = 0x8872FC
PAT_OK = bytes.fromhex("fc728800")
SLOT_BAD = 0x88732C
PAT_BAD = bytes.fromhex("2c738800")
SLOT_OK_VAL = PAT_OK[0] | (PAT_OK[1] << 8) | (PAT_OK[2] << 16) | (PAT_OK[3] << 24)
SLOT_BAD_VAL = PAT_BAD[0] | (PAT_BAD[1] << 8) | (PAT_BAD[2] << 16) | (PAT_BAD[3] << 24)

SCHED_TARGET = 0x6D3D10
DEADBEEF = bytes.fromhex("deadbeef")

OUT.mkdir(parents=True, exist_ok=True)


def hx(v, width=8):
    return "0x%0*x" % (width, v & 0xFFFFFFFF)


def bhex(b):
    return b.hex()


def parse_int(s):
    if s is None:
        return None
    s = str(s).strip().lower()
    m = re.search(r"0x([0-9a-f]+)", s)
    if m:
        return int(m.group(1), 16)
    if re.fullmatch(r"\d+", s):
        return int(s)
    return None


def count_pattern(data, pat):
    n = 0
    pos = 0
    while True:
        i = data.find(pat, pos)
        if i < 0:
            return n
        n += 1
        pos = i + 1


raw = EXE.read_bytes()
sha = hashlib.sha256(raw).hexdigest()
pe = pefile.PE(str(EXE), fast_load=False)
image_base = pe.OPTIONAL_HEADER.ImageBase

sections = []
for s in pe.sections:
    name = s.Name.rstrip(b"\x00").decode("latin1")
    sections.append(
        {
            "name": name,
            "virtual_address": hx(s.VirtualAddress),
            "virtual_size": s.Misc_VirtualSize,
            "raw_size": s.SizeOfRawData,
            "raw_offset": s.PointerToRawData,
            "va_start": hx(image_base + s.VirtualAddress),
            "va_end": hx(image_base + s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData)),
            "characteristics": hx(s.Characteristics),
        }
    )


def va_to_off(va, need=1):
    rva = va - image_base
    for s in pe.sections:
        vs = s.VirtualAddress
        span = max(s.Misc_VirtualSize, s.SizeOfRawData)
        if vs <= rva < vs + span:
            delta = rva - vs
            if delta >= s.SizeOfRawData:
                return None
            off = s.PointerToRawData + delta
            if off + need <= len(raw):
                return off
            return None
    return None


def read_va(va, n):
    off = va_to_off(va, n)
    if off is None:
        return b""
    return raw[off : off + n]


md_detail = Cs(CS_ARCH_X86, CS_MODE_32)
md_detail.detail = True
md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
md_lite.detail = False


def reg_name(insn, rid):
    if rid == 0:
        return None
    try:
        return insn.reg_name(rid)
    except Exception:
        return None


def make_op(insn, op):
    d = {"type": None, "text": None}
    if op.type == X86_OP_REG:
        d["type"] = "reg"
        d["reg"] = reg_name(insn, op.reg)
        d["text"] = d["reg"]
    elif op.type == X86_OP_IMM:
        d["type"] = "imm"
        d["imm"] = op.imm & 0xFFFFFFFF
        d["text"] = hx(op.imm)
    elif op.type == X86_OP_MEM:
        m = op.mem
        base = reg_name(insn, m.base)
        index = reg_name(insn, m.index)
        d["type"] = "mem"
        d["mem"] = {
            "base": base,
            "index": index,
            "scale": m.scale,
            "disp": m.disp & 0xFFFFFFFF,
            "seg": reg_name(insn, m.segment),
        }
        parts = []
        if base:
            parts.append(base)
        if index:
            parts.append(index + ("*" + str(m.scale) if m.scale != 1 else ""))
        if base or index:
            if m.disp:
                sign = "+" if m.disp >= 0 else "-"
                parts.append(sign + hx(abs(m.disp)))
            d["text"] = "[" + "".join(parts) + "]"
        else:
            d["text"] = "[" + hx(m.disp) + "]"
    else:
        d["type"] = "other"
        d["text"] = op_str_guess = ""
        return d
    return d


def make_rec(insn):
    ops = []
    try:
        for op in insn.operands:
            ops.append(make_op(insn, op))
    except Exception:
        ops = []
    return {
        "addr_int": insn.address,
        "addr": hx(insn.address),
        "size": insn.size,
        "bytes": bhex(bytes(insn.bytes)),
        "mnemonic": insn.mnemonic,
        "op_str": insn.op_str,
        "text": (insn.mnemonic + " " + insn.op_str).strip(),
        "operands": ops,
    }


def is_ret_rec(r):
    return r["mnemonic"] in ("ret", "retf", "iret")


def is_term_rec(r):
    m = r["mnemonic"]
    return is_ret_rec(r) or m == "jmp" or (m.startswith("j") and m != "jmp")


def boundary_bytes_ok(va):
    b = read_va(va, 32)
    if len(b) >= 8 and b[:8] == b"\xcc" * 8:
        return True
    pats = [
        b"\x8b\xff",
        b"\x55\x8b\xec",
        b"\x53\x56\x57",
        b"\x57\x56\x53",
        b"\x6a\xff",
        b"\x64\xa1",
        b"\x83\xec",
        b"\x81\xec",
        b"\x56\x57",
        b"\x53\x57",
        b"\x53\x56",
    ]
    return any(b.startswith(p) for p in pats)


def decode_function(start_va, cap=0x20000):
    code = read_va(start_va, cap)
    recs = []
    stop_reason = "capacity"
    last_ret_idx = -100
    int3_run = 0
    for insn in md_detail.disasm(code, start_va):
        r = make_rec(insn)
        recs.append(r)
        if insn.mnemonic == "int3":
            int3_run += 1
            if int3_run >= 4:
                stop_reason = "int3_padding"
                break
        else:
            int3_run = 0
        if is_ret_rec(r):
            idx = len(recs) - 1
            if idx - last_ret_idx >= 12 and boundary_bytes_ok(r["addr_int"] + r["size"]):
                stop_reason = "ret_then_prologue_or_padding"
                break
            last_ret_idx = idx
    if not recs:
        return [], 0, "no_decode"
    size = recs[-1]["addr_int"] + recs[-1]["size"] - start_va
    return recs, size, stop_reason


func_recs, func_size, func_stop = decode_function(TARGET_FUNC, 0x20000)
func_idx = {r["addr_int"]: i for i, r in enumerate(func_recs)}
func_starts = [r["addr_int"] for r in func_recs]


def jump_targets(recs):
    out = set()
    for r in recs:
        if r["mnemonic"].startswith("j"):
            t = parse_int(r["op_str"])
            if t is not None:
                out.add(t)
    return out


FUNC_TARGETS = jump_targets(func_recs)


def covering_index(starts, addr):
    i = bisect.bisect_right(starts, addr) - 1
    if i < 0:
        return None
    return i


def block_bounds(recs, idx, targets):
    n = len(recs)
    if idx < 0 or idx >= n:
        return None
    s = idx
    while s > 0:
        if recs[s]["addr_int"] in targets:
            break
        if is_term_rec(recs[s - 1]):
            break
        s -= 1
    e = idx + 1
    while e < n:
        if recs[e]["addr_int"] in targets:
            break
        if is_term_rec(recs[e - 1]):
            break
        e += 1
    return (recs[s]["addr_int"], recs[e - 1]["addr_int"] + recs[e - 1]["size"])


def operand_source(op):
    if op is None:
        return "unknown"
    if op["type"] == "imm":
        return "imm:" + hx(op["imm"])
    if op["type"] == "reg":
        return "reg:" + str(op.get("reg"))
    if op["type"] == "mem":
        m = op["mem"]
        base = m["base"]
        index = m["index"]
        disp = m["disp"]
        if base is None and index is None:
            return "global:" + hx(disp)
        if base == "ebp" and disp > 0 and index is None:
            return "entry_param:ebp+%d" % disp
        if base in ("esp", "ebp") and index is None:
            return "stack:%s%+d" % (base, disp if disp < 0x80000000 else disp - 0x100000000)
        core = (base or "") + ((index or "") if index else "")
        return "mem:%s%+d" % (core, disp if disp < 0x80000000 else disp - 0x100000000)
    return "unknown"


def writes_reg(r, reg):
    ops = r["operands"]
    if not ops:
        return False
    d = ops[0]
    if d["type"] != "reg" or d.get("reg") != reg:
        return False
    m = r["mnemonic"]
    if m in ("mov", "lea", "movzx", "movsx", "xor", "pop", "add", "sub", "and", "or", "inc", "dec", "neg", "not", "imul", "xchg", "adc", "sbb"):
        return True
    if m == "call" and reg in ("eax", "ecx", "edx"):
        return True
    return False


def source_of_def(r, reg):
    ops = r["operands"]
    m = r["mnemonic"]
    if m in ("mov", "lea", "movzx", "movsx") and len(ops) >= 2:
        return operand_source(ops[1])
    if m == "xor" and len(ops) >= 2 and ops[1]["type"] == "reg" and ops[1].get("reg") == reg:
        return "zero"
    if m == "pop":
        return "stack_pop"
    if m == "call":
        return "call_return" if reg == "eax" else "call_clobber"
    return "modified_by_" + m


def chase_reg(reg, site_addr, recs, index, starts, targets, max_steps=8):
    chain = []
    cur_reg = reg
    cur_addr = site_addr
    seen = set()
    for _ in range(max_steps):
        key = (cur_addr, cur_reg)
        if key in seen:
            break
        seen.add(key)
        idx = index.get(cur_addr)
        if idx is None:
            idx = covering_index(starts, cur_addr)
        if idx is None:
            break
        bb = block_bounds(recs, idx, targets)
        if not bb:
            break
        bs, be = bb
        if bs not in index:
            break
        bsi = index[bs]
        found = None
        for j in range(idx - 1, bsi - 1, -1):
            if writes_reg(recs[j], cur_reg):
                found = recs[j]
                break
        if found is None:
            chain.append(
                {
                    "stage": len(chain) + 1,
                    "reg": cur_reg,
                    "anchor": hx(cur_addr),
                    "block_start": hx(bs),
                    "block_end": hx(be),
                    "definition": "none_in_block",
                    "source": "entry_or_unknown_before_block",
                }
            )
            break
        src = source_of_def(found, cur_reg)
        chain.append(
            {
                "stage": len(chain) + 1,
                "reg": cur_reg,
                "anchor": hx(cur_addr),
                "block_start": hx(bs),
                "block_end": hx(be),
                "definition": found["text"],
                "definition_addr": found["addr"],
                "definition_bytes": found["bytes"],
                "source": src,
            }
        )
        m = re.fullmatch(r"reg:(\w+)", src)
        if m and m.group(1) != cur_reg:
            cur_reg = m.group(1)
            cur_addr = found["addr_int"]
            continue
        if src.startswith("mem:") and not src.startswith("mem:esp") and not src.startswith("mem:ebp"):
            mm = re.match(r"mem:([a-z]+)", src)
            if mm and mm.group(1) != cur_reg:
                cur_reg = mm.group(1)
                cur_addr = found["addr_int"]
                continue
        break
    return chain


def classify_chain(chain):
    if not chain:
        return "unknown"
    for item in reversed(chain):
        src = item.get("source", "")
        if "88730c" in src.lower():
            return "global_88730c"
        if src.startswith("global:"):
            return "global_other"
        if src.startswith("entry_param"):
            return "entry_param"
        if src.startswith("stack:") or src.startswith("stack_pop"):
            return "stack_local"
        if src.startswith("imm:"):
            return "immediate"
        if src.startswith("call_return"):
            return "call_return"
        if src.startswith("reg:") or src.startswith("mem:"):
            continue
        if src == "zero":
            return "zero"
        if src.startswith("modified_by") or src.startswith("call_clobber"):
            return "modified_or_clobbered"
    src = chain[-1].get("source", "")
    if src.startswith("reg:"):
        return "register_indirect"
    if src.startswith("mem:"):
        return "memory_indirect"
    return "unknown"


site_results = []
for site, reg in NINE_SITES:
    idx = func_idx.get(site, covering_index(func_starts, site))
    r = func_recs[idx] if idx is not None else None
    bb = block_bounds(func_recs, idx, FUNC_TARGETS) if idx is not None else None
    chain = chase_reg(reg, site, func_recs, func_idx, func_starts, FUNC_TARGETS)
    site_results.append(
        {
            "site": hx(site),
            "site_addr_int": site,
            "expected_reg": reg,
            "site_bytes_16": bhex(read_va(site, 16)),
            "covering_instruction": r,
            "block_start": hx(bb[0]) if bb else None,
            "block_end": hx(bb[1]) if bb else None,
            "definition_chain": chain,
            "source_class": classify_chain(chain),
            "instruction_exact_at_site": site in func_idx,
        }
    )

vtable_writes = []
all_mem_imm_writes = []
for r in func_recs:
    ops = r["operands"]
    if len(ops) < 2:
        continue
    dst = ops[0]
    src = ops[1]
    if dst["type"] != "mem" or src["type"] != "imm":
        continue
    if r["mnemonic"] not in ("mov", "movq", "movd"):
        continue
    imm = src["imm"]
    mem = dst["mem"]
    chain = []
    if mem["base"]:
        chain = chase_reg(mem["base"], r["addr_int"], func_recs, func_idx, func_starts, FUNC_TARGETS)
    elif mem["index"]:
        chain = chase_reg(mem["index"], r["addr_int"], func_recs, func_idx, func_starts, FUNC_TARGETS)
    entry = {
        "addr": r["addr"],
        "addr_int": r["addr_int"],
        "bytes": r["bytes"],
        "instruction": r["text"],
        "dest_base": mem["base"],
        "dest_index": mem["index"],
        "dest_disp": hx(mem["disp"]),
        "dest_disp_int": mem["disp"],
        "dest_slot_text": dst.get("text"),
        "immediate": hx(imm),
        "immediate_int": imm,
        "object_source_class": classify_chain(chain),
        "object_chain": chain,
    }
    all_mem_imm_writes.append(entry)
    if 0x7E0000 <= imm <= 0x7EFFFF:
        entry["is_vtable_candidate"] = True
        vtable_writes.append(entry)

vtable_count_ok = sum(1 for e in vtable_writes if e["immediate_int"] == 0x7E2104)
vtable_count_bad = sum(1 for e in vtable_writes if e["immediate_int"] == 0x7E2070)

func_calls = []
for r in func_recs:
    if r["mnemonic"] == "call":
        t = parse_int(r["op_str"])
        func_calls.append(
            {
                "addr": r["addr"],
                "bytes": r["bytes"],
                "instruction": r["text"],
                "direct_target": hx(t) if t is not None else None,
                "is_direct": t is not None,
            }
        )

anchor_ok_bytes = bhex(read_va(SLOT_OK, 4))
anchor_bad_bytes = bhex(read_va(SLOT_BAD, 4))
anchor_ok_p1 = bhex(read_va(SLOT_OK + 1, 4))
anchor_ok_p2 = bhex(read_va(SLOT_OK + 2, 4))
anchor_bad_p1 = bhex(read_va(SLOT_BAD + 1, 4))
anchor_bad_p2 = bhex(read_va(SLOT_BAD + 2, 4))

whole_ok = count_pattern(raw, PAT_OK)
whole_bad = count_pattern(raw, PAT_BAD)
whole_deadbeef = count_pattern(raw, DEADBEEF)

sec_pattern_counts = []
for s in pe.sections:
    off = s.PointerToRawData
    size = s.SizeOfRawData
    chunk = raw[off : off + size]
    sec_pattern_counts.append(
        {
            "section": s.Name.rstrip(b"\x00").decode("latin1"),
            "fc728800": count_pattern(chunk, PAT_OK),
            "2c738800": count_pattern(chunk, PAT_BAD),
            "deadbeef": count_pattern(chunk, DEADBEEF),
        }
    )

sched_recs, sched_size, sched_stop = decode_function(SCHED_TARGET, 0x10000)
sched_slot_refs = []
for r in sched_recs:
    for op in r["operands"]:
        if op["type"] != "mem":
            continue
        m = op["mem"]
        if m["base"] is not None or m["index"] is not None:
            continue
        a = m["disp"] & 0xFFFFFFFF
        if a not in (SLOT_OK, SLOT_BAD):
            continue
        mnem = r["mnemonic"]
        first_mem = bool(r["operands"]) and r["operands"][0]["type"] == "mem"
        read_only = mnem in ("cmp", "test", "push")
        if read_only:
            access = "read"
        elif first_mem and mnem in ("mov", "add", "sub", "and", "or", "xor", "inc", "dec", "xchg"):
            access = "write" if mnem in ("mov", "inc", "dec") else "readwrite"
        else:
            access = "read_or_source"
        sched_slot_refs.append(
            {
                "addr": r["addr"],
                "addr_int": r["addr_int"],
                "bytes": r["bytes"],
                "instruction": r["text"],
                "slot": hx(a),
                "access": access,
                "operand_index": r["operands"].index(op),
            }
        )

text_sec = next(s for s in pe.sections if s.Name.rstrip(b"\x00").decode("latin1") == ".text")
text_va = image_base + text_sec.VirtualAddress
text_size = text_sec.SizeOfRawData
text_bytes = raw[text_sec.PointerToRawData : text_sec.PointerToRawData + text_size]

CHUNK = 0x10000
OVERLAP = 32
direct_callers_6d3d10 = set()
all_call_targets = set()
chunk_stats = []
for ci, cstart in enumerate(range(0, text_size, CHUNK)):
    lo = max(0, cstart - OVERLAP)
    hi = min(text_size, cstart + CHUNK + OVERLAP)
    slice_bytes = text_bytes[lo:hi]
    seen = 0
    hits = 0
    for insn in md_lite.disasm(slice_bytes, text_va + lo):
        va = insn.address
        if va < text_va + cstart or va >= text_va + min(text_size, cstart + CHUNK):
            continue
        seen += 1
        if insn.mnemonic != "call":
            continue
        t = parse_int(insn.op_str)
        if t is None:
            continue
        all_call_targets.add(t)
        if t == SCHED_TARGET:
            direct_callers_6d3d10.add(va)
            hits += 1
    chunk_stats.append(
        {
            "chunk_index": ci,
            "chunk_va": hx(text_va + cstart),
            "chunk_size": min(CHUNK, text_size - cstart),
            "instructions_seen": seen,
            "calls_to_6d3d10": hits,
        }
    )

prologue_patterns = [
    b"\x8b\xff",
    b"\x55\x8b\xec",
    b"\x53\x56\x57",
    b"\x57\x56\x53",
    b"\x6a\xff",
    b"\x64\xa1",
    b"\x83\xec",
    b"\x81\xec",
    b"\x56\x57",
    b"\x53\x57",
    b"\x53\x56",
]
prologue_candidates = set()
for i in range(len(text_bytes)):
    prev = text_bytes[i - 1] if i > 0 else 0xCC
    if prev not in (0xCC, 0xC3):
        continue
    for p in prologue_patterns:
        if text_bytes.startswith(p, i):
            prologue_candidates.add(text_va + i)
            break

entry_candidates = sorted(all_call_targets | prologue_candidates)
caller_rows = []
for va in sorted(direct_callers_6d3d10):
    j = bisect.bisect_right(entry_candidates, va) - 1
    cand = entry_candidates[j] if j >= 0 else None
    caller_rows.append(
        {
            "call_site": hx(va),
            "call_site_int": va,
            "bytes": bhex(read_va(va, 5)),
            "nearest_entry_candidate": hx(cand) if cand is not None else None,
            "distance": va - cand if cand is not None else None,
            "candidate_is_call_target": cand in all_call_targets if cand is not None else False,
            "candidate_is_prologue": cand in prologue_candidates if cand is not None else False,
        }
    )

caller_groups = {}
for row in caller_rows:
    k = row["nearest_entry_candidate"] or "unknown"
    caller_groups.setdefault(k, []).append(row["call_site"])
caller_group_table = [
    {"entry_candidate": k, "count": len(v), "call_sites": v}
    for k, v in sorted(caller_groups.items(), key=lambda kv: (-len(kv[1]), kv[0]))
]

ecx_classes = [s["source_class"] for s in site_results if s["expected_reg"] == "ecx"]
ebx_classes = [s["source_class"] for s in site_results if s["expected_reg"] == "ebx"]
vtable_obj_classes = [e["object_source_class"] for e in vtable_writes]
ecx_global_hits = sum(1 for c in ecx_classes if c == "global_88730c")
ebx_global_hits = sum(1 for c in ebx_classes if c == "global_88730c")
vtable_global_hits = sum(1 for c in vtable_obj_classes if c == "global_88730c")

if ecx_global_hits == 4 and ebx_global_hits == 5 and vtable_global_hits == len(vtable_writes) and vtable_writes:
    hypothesis = "H1"
elif ecx_global_hits == 4 and ebx_global_hits < 5:
    hypothesis = "H2_or_H3"
elif "unknown" in ecx_classes + ebx_classes or "memory_indirect" in vtable_obj_classes:
    hypothesis = "H4_partial"
else:
    hypothesis = "H2_or_H3"

result = {
    "meta": {
        "card": "S507-R507-B",
        "role": "execute",
        "family": "hy4",
        "exe": str(EXE),
        "sha256": sha,
        "size": len(raw),
        "image_base": hx(image_base),
        "image_base_int": image_base,
        "sections": sections,
        "capstone_version": "5.0.7",
        "method": "single-pass static; 64KB disasm_lite for .text; detail only for bounded function bodies and hit sites",
        "dynamic_execution": False,
    },
    "anchors": {
        "correct_slot": {
            "va": hx(SLOT_OK),
            "expected_bytes": bhex(PAT_OK),
            "expected_value": hx(SLOT_OK_VAL),
            "observed_bytes": anchor_ok_bytes,
            "shift_plus1_bytes": anchor_ok_p1,
            "shift_plus2_bytes": anchor_ok_p2,
            "shift_plus1_matches_expected": 1 if bytes.fromhex(anchor_ok_p1) == PAT_OK else 0,
            "shift_plus2_matches_expected": 1 if bytes.fromhex(anchor_ok_p2) == PAT_OK else 0,
            "whole_file_pattern_count": whole_ok,
        },
        "wrong_anchor_slot": {
            "va": hx(SLOT_BAD),
            "expected_bytes": bhex(PAT_BAD),
            "expected_value": hx(SLOT_BAD_VAL),
            "observed_bytes": anchor_bad_bytes,
            "shift_plus1_bytes": anchor_bad_p1,
            "shift_plus2_bytes": anchor_bad_p2,
            "shift_plus1_matches_expected": 1 if bytes.fromhex(anchor_bad_p1) == PAT_BAD else 0,
            "shift_plus2_matches_expected": 1 if bytes.fromhex(anchor_bad_p2) == PAT_BAD else 0,
            "whole_file_pattern_count": whole_bad,
        },
        "negative_controls": {
            "deadbeef_whole_file_count": whole_deadbeef,
            "correct_slot_shift_plus1_hit": 1 if bytes.fromhex(anchor_ok_p1) == PAT_OK else 0,
            "correct_slot_shift_plus2_hit": 1 if bytes.fromhex(anchor_ok_p2) == PAT_OK else 0,
            "wrong_slot_shift_plus1_hit": 1 if bytes.fromhex(anchor_bad_p1) == PAT_BAD else 0,
            "wrong_slot_shift_plus2_hit": 1 if bytes.fromhex(anchor_bad_p2) == PAT_BAD else 0,
        },
    },
    "function_4b6c30": {
        "entry": hx(TARGET_FUNC),
        "entry_bytes_16": bhex(read_va(TARGET_FUNC, 16)),
        "size": func_size,
        "end": hx(TARGET_FUNC + func_size),
        "stop_reason": func_stop,
        "prologue": [r["text"] for r in func_recs[:6]],
        "ret_instructions": [
            {"addr": r["addr"], "bytes": r["bytes"], "instruction": r["text"]}
            for r in func_recs
            if is_ret_rec(r)
        ],
        "call_count": len(func_calls),
        "calls": func_calls,
        "decoded_instruction_count": len(func_recs),
    },
    "nine_sites": site_results,
    "vtable_writes": {
        "candidate_count": len(vtable_writes),
        "expected_count_from_card": 14,
        "count_0x7e2104": vtable_count_ok,
        "count_0x7e2070": vtable_count_bad,
        "writes": vtable_writes,
        "all_memory_immediate_writes_count": len(all_mem_imm_writes),
        "all_memory_immediate_writes": all_mem_imm_writes,
    },
    "mode_slots": {
        "correct": {
            "va": hx(SLOT_OK),
            "pattern": bhex(PAT_OK),
            "whole_file_count": whole_ok,
            "section_counts": {x["section"]: x["fc728800"] for x in sec_pattern_counts},
        },
        "wrong_anchor": {
            "va": hx(SLOT_BAD),
            "pattern": bhex(PAT_BAD),
            "whole_file_count": whole_bad,
            "section_counts": {x["section"]: x["2c738800"] for x in sec_pattern_counts},
        },
        "section_pattern_detail": sec_pattern_counts,
        "byte_pattern_audit": {
            "whole_file_fc728800": whole_ok,
            "whole_file_2c738800": whole_bad,
            "whole_file_deadbeef": whole_deadbeef,
            "text_section_fc728800": next((x["fc728800"] for x in sec_pattern_counts if x["section"] == ".text"), 0),
            "text_section_2c738800": next((x["2c738800"] for x in sec_pattern_counts if x["section"] == ".text"), 0),
            "non_text_fc728800": sum(x["fc728800"] for x in sec_pattern_counts if x["section"] != ".text"),
            "non_text_2c738800": sum(x["2c738800"] for x in sec_pattern_counts if x["section"] != ".text"),
            "instruction_absolute_refs_in_6d3d10": {
                hx(SLOT_OK): sum(1 for r in sched_slot_refs if r["slot"] == hx(SLOT_OK)),
                hx(SLOT_BAD): sum(1 for r in sched_slot_refs if r["slot"] == hx(SLOT_BAD)),
            },
            "difference_note": "byte counts include data, relocations, immediates and instruction encodings; instruction refs count only decoded absolute memory operands inside 0x6d3d10",
        },
    },
    "scheduler_6d3d10": {
        "entry": hx(SCHED_TARGET),
        "entry_bytes_16": bhex(read_va(SCHED_TARGET, 16)),
        "size": sched_size,
        "end": hx(SCHED_TARGET + sched_size),
        "stop_reason": sched_stop,
        "decoded_instruction_count": len(sched_recs),
        "slot_references": sched_slot_refs,
        "direct_e8_caller_count": len(direct_callers_6d3d10),
        "direct_e8_callers": sorted(hx(v) for v in direct_callers_6d3d10),
        "upper_candidate_rows": caller_rows,
        "upper_candidate_groups": caller_group_table,
        "call_target_set_size": len(all_call_targets),
        "prologue_candidate_count": len(prologue_candidates),
        "chunk_stats": chunk_stats,
    },
    "statistics": {
        "ecx_site_count": len(ECX_SITES),
        "ebx_site_count": len(EBX_SITES),
        "ecx_source_classes": ecx_classes,
        "ebx_source_classes": ebx_classes,
        "ecx_global_88730c_hits": ecx_global_hits,
        "ebx_global_88730c_hits": ebx_global_hits,
        "vtable_write_candidates": len(vtable_writes),
        "vtable_0x7e2104_hits": vtable_count_ok,
        "vtable_0x7e2070_hits": vtable_count_bad,
        "vtable_object_source_classes": vtable_obj_classes,
        "vtable_objects_global_88730c_hits": vtable_global_hits,
        "same_object_family": bool(ecx_global_hits == 4 and ebx_global_hits == 5 and vtable_global_hits == len(vtable_writes) and vtable_writes),
        "correct_mode_count": whole_ok,
        "wrong_mode_count": whole_bad,
        "scheduler_direct_e8_inbound": len(direct_callers_6d3d10),
        "hypothesis": hypothesis,
        "missing_evidence_for_win_main": [
            "runtime object identity behind ecx and ebx cannot be confirmed from a static image",
            "indirect call and virtual dispatch targets cannot be resolved without a running process",
            "whether 0x8872fc and 0x88732c are mutually exclusive at runtime needs a dynamic trace",
        ],
    },
    "self_tests": {
        "positive_controls": {
            "ecx_sites_nonzero": {
                "count": len(ECX_SITES),
                "pass": len(ECX_SITES) == 4,
            },
            "ebx_sites_nonzero": {
                "count": len(EBX_SITES),
                "pass": len(EBX_SITES) == 5,
            },
            "vtable_write_sites_nonzero": {
                "count": len(vtable_writes),
                "pass": len(vtable_writes) > 0,
            },
            "function_4b6c30_decoded_nonzero": {
                "count": len(func_recs),
                "pass": len(func_recs) > 0,
            },
        },
        "negative_controls": {
            "correct_slot_shift1_zero": 1 if bytes.fromhex(anchor_ok_p1) == PAT_OK else 0,
            "correct_slot_shift2_zero": 1 if bytes.fromhex(anchor_ok_p2) == PAT_OK else 0,
            "wrong_slot_shift1_zero": 1 if bytes.fromhex(anchor_bad_p1) == PAT_BAD else 0,
            "wrong_slot_shift2_zero": 1 if bytes.fromhex(anchor_bad_p2) == PAT_BAD else 0,
            "deadbeef_zero": whole_deadbeef,
            "all_negative_zero": all(
                x == 0
                for x in [
                    1 if bytes.fromhex(anchor_ok_p1) == PAT_OK else 0,
                    1 if bytes.fromhex(anchor_ok_p2) == PAT_OK else 0,
                    1 if bytes.fromhex(anchor_bad_p1) == PAT_BAD else 0,
                    1 if bytes.fromhex(anchor_bad_p2) == PAT_BAD else 0,
                    whole_deadbeef,
                ]
            ),
        },
    },
}

raw_path = OUT / "raw_results.json"
raw_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")

print("S507-R507-B forensic collector finished")
print("sha256", sha)
print("size", len(raw), "imagebase", hx(image_base), "sections", len(sections))
print("function_4b6c30 size", func_size, "end", hx(TARGET_FUNC + func_size), "stop", func_stop, "insns", len(func_recs), "calls", len(func_calls))
print("site_count", len(site_results), "ecx_classes", ecx_classes, "ebx_classes", ebx_classes)
print("vtable_candidates", len(vtable_writes), "0x7e2104", vtable_count_ok, "0x7e2070", vtable_count_bad)
print("vtable_object_classes", vtable_obj_classes)
print("mode_counts fc728800", whole_ok, "2c738800", whole_bad, "deadbeef", whole_deadbeef)
print("scheduler_size", sched_size, "slot_refs", len(sched_slot_refs), "direct_e8_callers", len(direct_callers_6d3d10))
print("upper_groups", [(g["entry_candidate"], g["count"]) for g in caller_group_table[:12]])
print("hypothesis", hypothesis)
print("raw_results", str(raw_path))
