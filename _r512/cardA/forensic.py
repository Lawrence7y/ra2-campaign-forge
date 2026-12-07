#!/usr/bin/env python3
"""R512 card A one-shot static forensic collector.

Runs only on the local t628 host. No process launch, no injection, no network.
Writes raw_results.json and prints a compact complete summary.
"""

import bisect
import hashlib
import json
import re
import struct
from collections import Counter, defaultdict
from pathlib import Path

import pefile
from capstone import CS_ARCH_X86, CS_MODE_32, CS_AC_READ, CS_AC_WRITE, Cs
from capstone.x86 import X86_OP_MEM, X86_REG_EBP, X86_REG_ESI

EXE = Path("/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe")
OUT = Path("/home/t628/projects/ra2-campaign-forge/_r512/cardA")
OUT.mkdir(parents=True, exist_ok=True)

FN_START = 0x69E580
FN_END_EXCL = 0x69E735
TARGET_BLOCK_ADDRS = [
    0x69E5A9, 0x69E5B5, 0x69E5EE, 0x69E607, 0x69E614,
    0x69E61E, 0x69E6A6, 0x69E6AB, 0x69E6C2, 0x69E6CC, 0x69E706,
]
GLOBAL_ADDRS = [0xB077B4, 0xB077B8, 0xB077BC]
CONSUMER_ADDRS = [0x69E7A0, 0x69E861, 0x69E8D0, 0x69E900]
BASELINE_ADDR = 0x69E7E0
E8_TARGET_ADDRS = [FN_START, 0x69E7A0, BASELINE_ADDR, 0x69E861, 0x69E8D0, 0x69E900]
ALL_INTEREST_ADDRS = sorted(set(E8_TARGET_ADDRS + [BASELINE_ADDR]))


def hx(value):
    return "0x%08X" % (value & 0xFFFFFFFF)


def hex_or_none(value):
    return None if value is None else hx(value)


def disp_text(value):
    if value is None:
        return None
    if value < 0:
        return "-0x%X" % (-value)
    return "+0x%X" % value


data = EXE.read_bytes()
sha256 = hashlib.sha256(data).hexdigest()
pe = pefile.PE(data=data, fast_load=True)
image_base = int(pe.OPTIONAL_HEADER.ImageBase)

sections = []
for sec in pe.sections:
    name = sec.Name.rstrip(b"\x00").decode("latin1")
    sections.append({
        "name": name,
        "virtual_address": int(sec.VirtualAddress),
        "virtual_size": int(sec.Misc_VirtualSize),
        "raw_size": int(sec.SizeOfRawData),
        "raw_pointer": int(sec.PointerToRawData),
        "characteristics": int(sec.Characteristics),
    })


def va_to_info(va):
    rva = va - image_base
    for sec in sections:
        span = max(sec["virtual_size"], sec["raw_size"])
        if sec["virtual_address"] <= rva < sec["virtual_address"] + span:
            delta = rva - sec["virtual_address"]
            raw_ok = delta < sec["raw_size"]
            offset = sec["raw_pointer"] + delta if raw_ok else None
            return {
                "section": sec["name"],
                "rva": rva,
                "delta_in_section": delta,
                "raw_offset": offset,
                "raw_available": raw_ok,
            }
    return {"section": None, "rva": rva, "delta_in_section": None,
            "raw_offset": None, "raw_available": False}


text_sec = next(s for s in sections if s["name"].lower().startswith(".text"))
text_va = image_base + text_sec["virtual_address"]
text_raw = data[text_sec["raw_pointer"]:text_sec["raw_pointer"] + text_sec["raw_size"]]


def count_pattern(buf, pat):
    hits = []
    if not pat:
        return 0, hits
    pos = 0
    while True:
        idx = buf.find(pat, pos)
        if idx < 0:
            break
        hits.append(text_va + idx)
        pos = idx + 1
    return len(hits), hits


entry_info = va_to_info(FN_START)
if not entry_info["raw_available"]:
    raise SystemExit("entry not backed by raw bytes")
entry_off = entry_info["raw_offset"]
entry8 = data[entry_off:entry_off + 8]

global_mapping = {}
for ga in GLOBAL_ADDRS:
    info = va_to_info(ga)
    raw_hex = None
    if info["raw_available"]:
        raw_hex = data[info["raw_offset"]:info["raw_offset"] + 4].hex()
    global_mapping[hx(ga)] = dict(info, raw_hex=raw_hex)

def first_hex(text):
    m = re.search(r"0x([0-9A-Fa-f]+)", text)
    return int(m.group(1), 16) if m else None


anchor_md = Cs(CS_ARCH_X86, CS_MODE_32)
anchor_md.detail = True
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
md.skipdata = True
lite = Cs(CS_ARCH_X86, CS_MODE_32)
lite.detail = False
lite.skipdata = True

entry_true_count, entry_true_hits = count_pattern(text_raw, entry8)
unique_anchor = None
for k in range(0, 64):
    va = FN_START + k
    off = entry_off + k
    pat = data[off:off + 8]
    if len(pat) < 8:
        break
    tc, th = count_pattern(text_raw, pat)
    c1, _ = count_pattern(text_raw, data[off + 1:off + 9])
    c2, _ = count_pattern(text_raw, data[off + 2:off + 10])
    if tc != 1:
        continue
    unique_anchor = {
        "va": hx(va),
        "bytes": pat.hex(),
        "true_count": tc,
        "true_hits": [hx(x) for x in th],
        "shift1_count": c1,
        "shift2_count": c2,
    }
    if c1 == 0 and c2 == 0:
        break
else:
    unique_anchor = {
        "va": hx(FN_START),
        "bytes": entry8.hex(),
        "true_count": entry_true_count,
        "true_hits": [hx(x) for x in entry_true_hits],
        "shift1_count": 0,
        "shift2_count": 0,
    }
entry_true_count = unique_anchor["true_count"]
entry_true_hits = [int(x, 16) for x in unique_anchor["true_hits"]]
entry_shift1_count = unique_anchor["shift1_count"]
entry_shift2_count = unique_anchor["shift2_count"]

dead_call_patterns = []
for i in range(len(text_raw) - 4):
    if text_raw[i] != 0xE8:
        continue
    rel = struct.unpack_from("<i", text_raw, i + 1)[0]
    target = (text_va + i + 5 + rel) & 0xFFFFFFFF
    if target < FN_START or target >= FN_START + 64:
        continue
    site_va = text_va + i
    off_e = text_sec["raw_pointer"] + i
    d = next(iter(anchor_md.disasm(data[off_e:off_e + 5], site_va, count=1)), None)
    if not d or d.mnemonic.lower() != "call" or first_hex(d.op_str) != target:
        continue
    off_t = entry_off + (target - FN_START)
    p1 = text_raw[i + 1:i + 9]
    p2 = text_raw[i + 2:i + 10]
    b1 = data[off_t + 1:off_t + 9]
    b2 = data[off_t + 2:off_t + 10]
    dead_call_patterns.append({
        "site": hx(site_va),
        "target": hx(target),
        "shift1_call_site_bytes": p1.hex(),
        "shift1_body_bytes": b1.hex(),
        "shift1_equal": p1 == b1,
        "shift2_call_site_bytes": p2.hex(),
        "shift2_body_bytes": b2.hex(),
        "shift2_equal": p2 == b2,
    })
unique_anchor["dead_call_patterns"] = dead_call_patterns
unique_anchor["shift1_call_site_equal_body"] = any(x["shift1_equal"] for x in dead_call_patterns)
unique_anchor["shift2_call_site_equal_body"] = any(x["shift2_equal"] for x in dead_call_patterns)


dead_hex4 = b"\xde\xad\xbe\xef"
dead_hex8 = dead_hex4 * 2
dead_ascii = b"deadbeef"
dead_counts = {}
for label, pat in (("hex4", dead_hex4), ("hex8", dead_hex8), ("ascii8", dead_ascii)):
    cnt, hits_found = count_pattern(text_raw, pat)
    dead_counts[label] = {"count": cnt, "hits": [hx(x) for x in hits_found]}


has_disasm_lite = hasattr(lite, "disasm_lite")


def globals_in_text(text):
    found = []
    for ga in GLOBAL_ADDRS:
        pat = r"(?<![0-9A-Za-z_])(?:0x)?0*%x(?![0-9A-Za-z_])" % ga
        if re.search(pat, text, flags=re.IGNORECASE):
            found.append(hx(ga))
    return found




def operand_text(insn, idx):
    parts = insn.op_str.split(",")
    return parts[idx].strip() if idx < len(parts) else ""


def access_from_op(insn, op, idx):
    acc = getattr(op, "access", 0)
    if acc & CS_AC_READ and acc & CS_AC_WRITE:
        return "read_write"
    if acc & CS_AC_WRITE:
        return "write"
    if acc & CS_AC_READ:
        return "read"
    m = insn.mnemonic.lower()
    if m == "cmp" or m == "test" or m == "push":
        return "read"
    if m == "pop":
        return "write"
    if m == "lea" and idx == 0:
        return "address_compute"
    if m in ("mov", "movzx", "movsx", "lea"):
        return "write" if idx == 0 else "read"
    if m in ("add", "sub", "and", "or", "xor", "inc", "dec", "shl", "shr", "sar", "rol", "ror", "imul", "adc", "sbb", "neg", "not"):
        return "read_write" if idx == 0 else "read"
    return "read" if idx > 0 else "write"


def mem_op_record(insn, op, idx):
    base_id = op.mem.base
    index_id = op.mem.index
    base = insn.reg_name(base_id) if base_id else None
    index = insn.reg_name(index_id) if index_id else None
    txt = operand_text(insn, idx)
    gs = globals_in_text(txt)
    acc = access_from_op(insn, op, idx)
    if insn.mnemonic.lower() == "lea" and gs:
        acc = "address_lea"
    return {
        "operand_index": idx,
        "operand_text": txt,
        "type": "mem",
        "base_reg": base,
        "index_reg": index,
        "scale": int(op.mem.scale),
        "disp": int(op.mem.disp),
        "disp_text": disp_text(int(op.mem.disp)),
        "globals": gs,
        "access": acc,
        "is_esi_or_ebp": base in ("esi", "ebp"),
    }


def insn_record(insn):
    mems = []
    for idx, op in enumerate(insn.operands):
        if op.type == X86_OP_MEM:
            mems.append(mem_op_record(insn, op, idx))
    return {
        "addr": hx(insn.address),
        "addr_int": insn.address,
        "size": insn.size,
        "bytes": insn.bytes.hex(),
        "mnemonic": insn.mnemonic,
        "op_str": insn.op_str,
        "mem_ops": mems,
        "global_operands": sorted({g for m in mems for g in m["globals"]}),
    }


fn_off = FN_START - image_base
fn_off = entry_off
fn_code = data[fn_off:fn_off + (FN_END_EXCL - FN_START + 12)]
fn_objs = [x for x in md.disasm(fn_code, FN_START) if x.id != 0]
fn_all_recs = [insn_record(x) for x in fn_objs]
fn_recs = [x for x in fn_all_recs if x["addr_int"] < FN_END_EXCL]
fn_index = {r["addr_int"]: i for i, r in enumerate(fn_recs)}
ret_recs = [r for r in fn_all_recs if r["addr_int"] < FN_END_EXCL + 12
            and r["mnemonic"].lower().startswith("ret")]
ret_recs_in_body = [r for r in ret_recs if r["addr_int"] < FN_END_EXCL]

leaders = {0}
for idx, rec in enumerate(fn_recs):
    mn = rec["mnemonic"].lower()
    if mn.startswith("j"):
        tgt = first_hex(rec["op_str"])
        if tgt is not None and FN_START <= tgt < FN_END_EXCL:
            leaders.add(tgt - FN_START)
        if idx + 1 < len(fn_recs):
            leaders.add(idx + 1)
    elif mn.startswith("ret") and idx + 1 < len(fn_recs) and fn_recs[idx + 1]["addr_int"] < FN_END_EXCL:
        leaders.add(idx + 1)
leaders = sorted(i for i in leaders if 0 <= i < len(fn_recs))

blocks = []
block_by_index = {}
for bi, lead in enumerate(leaders):
    end = leaders[bi + 1] - 1 if bi + 1 < len(leaders) else len(fn_recs) - 1
    if lead > end or lead >= len(fn_recs):
        continue
    last = fn_recs[end]
    term_mn = last["mnemonic"].lower()
    if term_mn.startswith("j"):
        term_cond = last["mnemonic"] + " " + last["op_str"]
    elif term_mn.startswith("ret"):
        term_cond = last["mnemonic"]
    else:
        term_cond = "fallthrough"
    incoming = []
    lead_addr = fn_recs[lead]["addr_int"]
    for rec in fn_recs:
        mn = rec["mnemonic"].lower()
        if mn.startswith("j") and not mn == "jmp":
            if first_hex(rec["op_str"]) == lead_addr:
                incoming.append(rec["mnemonic"] + " " + rec["op_str"])
    if lead == 0 and not incoming:
        incoming = ["function entry"]
    if not incoming:
        incoming = ["fallthrough"]
    block = {
        "block_id": len(blocks),
        "start_index": lead,
        "end_index": end,
        "start_addr": fn_recs[lead]["addr"],
        "end_addr": last["addr"],
        "terminator": last["mnemonic"] + " " + last["op_str"],
        "terminator_condition": term_cond,
        "incoming_conditions": incoming,
        "instruction_count": end - lead + 1,
    }
    blocks.append(block)
    for ix in range(lead, end + 1):
        block_by_index[ix] = block

function_global_counts = {hx(g): 0 for g in GLOBAL_ADDRS}
function_global_modes = {hx(g): Counter() for g in GLOBAL_ADDRS}
for rec in fn_recs:
    for mo in rec["mem_ops"]:
        for g in mo["globals"]:
            function_global_counts[g] += 1
            function_global_modes[g][mo["access"]] += 1
function_global_modes = {g: dict(c) for g, c in function_global_modes.items()}


def used_regs(insn):
    regs_read, _ = insn.regs_access()
    regs = set(regs_read)
    for op in insn.operands:
        if op.type == X86_OP_MEM:
            if op.mem.base:
                regs.add(op.mem.base)
            if op.mem.index:
                regs.add(op.mem.index)
    return regs


target_analyses = []
for ta in TARGET_BLOCK_ADDRS:
    idx = fn_index.get(ta)
    if idx is None:
        target_analyses.append({
            "addr": hx(ta), "found": False,
            "note": "address is not an instruction start in the verified range",
        })
        continue
    obj = fn_objs[idx]
    rec = fn_recs[idx]
    ctx = fn_recs[max(0, idx - 6):min(len(fn_recs), idx + 7)]
    target_insn_global = []
    target_insn_struct = []
    for mo in rec["mem_ops"]:
        if mo["globals"]:
            target_insn_global.append(mo)
        if mo["is_esi_or_ebp"]:
            target_insn_struct.append(mo)
    regs = sorted(used_regs(obj))
    prov = {}
    for rid in regs:
        name = obj.reg_name(rid)
        found = None
        for j in range(idx - 1, max(-1, idx - 9), -1):
            written = set(fn_objs[j].regs_access()[1])
            if rid in written:
                found = {
                    "addr": fn_recs[j]["addr"],
                    "mnemonic": fn_recs[j]["mnemonic"],
                    "op_str": fn_recs[j]["op_str"],
                    "distance": idx - j,
                }
                break
        prov[name] = found
    blk = block_by_index[idx]
    target_analyses.append({
        "addr": hx(ta),
        "found": True,
        "instruction_index": idx,
        "instruction": rec,
        "block_id": blk["block_id"],
        "block_start": blk["start_addr"],
        "block_end": blk["end_addr"],
        "block_terminator_condition": blk["terminator_condition"],
        "block_incoming_conditions": blk["incoming_conditions"],
        "global_accesses": target_insn_global,
        "struct_accesses": target_insn_struct,
        "read_registers": sorted([obj.reg_name(r) for r in regs]),
        "register_provenance_within_8": prov,
        "context_plus_minus_6": ctx,
    })

# Pure E8 rel32 byte scan.
e8_sites = []
e8_counts = {hx(a): 0 for a in E8_TARGET_ADDRS}
neg_e8_targets = [a + 1 for a in E8_TARGET_ADDRS] + [a + 2 for a in E8_TARGET_ADDRS] + [0xDEADBEEF]
neg_e8_counts = {hx(a): 0 for a in neg_e8_targets}
for i in range(len(text_raw) - 4):
    if text_raw[i] != 0xE8:
        continue
    rel = struct.unpack_from("<i", text_raw, i + 1)[0]
    site_va = text_va + i
    target = (site_va + 5 + rel) & 0xFFFFFFFF
    target_key = hx(target)
    if target_key not in e8_counts and target_key not in neg_e8_counts:
        continue
    raw_bytes = text_raw[i:i + 5]
    off = text_sec["raw_pointer"] + i
    detail_objs = list(md.disasm(data[off:off + 5], site_va, count=1))
    if not detail_objs or detail_objs[0].mnemonic.lower() != "call":
        continue
    detail_target = first_hex(detail_objs[0].op_str)
    if detail_target != target:
        continue
    if target_key in e8_counts:
        key = target_key
        e8_counts[key] += 1
        e8_sites.append({
            "site": hx(site_va), "target": key,
            "bytes": raw_bytes.hex(), "rel32": rel,
            "detail_validated": True,
        })
    if target_key in neg_e8_counts:
        neg_e8_counts[target_key] += 1

call_targets = set()
for item in e8_sites:
    call_targets.add(int(item["target"], 16))

prologue_starts = set()
for i in range(len(text_raw) - 2):
    if text_raw[i:i + 3] == b"\x55\x8b\xec":
        prologue_starts.add(text_va + i)

entry_candidates = sorted(call_targets | prologue_starts | set(ALL_INTEREST_ADDRS) | {FN_START})


def nearest_le(sorted_vals, value):
    pos = bisect.bisect_right(sorted_vals, value) - 1
    return sorted_vals[pos] if pos >= 0 else None


def next_gt(sorted_vals, value):
    pos = bisect.bisect_right(sorted_vals, value)
    return sorted_vals[pos] if pos < len(sorted_vals) else None


text_global_hits = []
for chunk_base in range(0, len(text_raw), 0x10000):
    chunk = text_raw[chunk_base:chunk_base + 0x10000]
    chunk_va = text_va + chunk_base
    if has_disasm_lite:
        iterator = lite.disasm_lite(chunk, chunk_va)
        lite_rows = [(a, sz, mn, op) for a, sz, mn, op in iterator]
    else:
        lite_rows = [(x.address, x.size, x.mnemonic, x.op_str)
                     for x in lite.disasm(chunk, chunk_va)]
    for addr, size, mn, op in lite_rows:
        gs = globals_in_text(op)
        if not gs:
            continue
        rel = addr - chunk_va
        raw_bytes = chunk[rel:rel + size].hex() if 0 <= rel < len(chunk) else ""
        off = text_sec["raw_pointer"] + chunk_base + rel
        detail_obj = next(iter(md.disasm(data[off:off + 16], addr, count=1)), None)
        detail_op = detail_obj.op_str if detail_obj else ""
        validated = bool(detail_obj and globals_in_text(detail_op))
        assigned = nearest_le(entry_candidates, addr)
        nearest_call = nearest_le(sorted(call_targets), addr)
        nearest_prologue = nearest_le(sorted(prologue_starts), addr)
        text_global_hits.append({
            "addr": hx(addr),
            "addr_int": addr,
            "size": size,
            "bytes": raw_bytes,
            "mnemonic": mn,
            "op_str": op,
            "globals": gs,
            "detail_validated": validated,
            "detail_op_str": detail_op,
            "assigned_entry": hex_or_none(assigned),
            "assigned_delta": None if assigned is None else addr - assigned,
            "nearest_call_target": hex_or_none(nearest_call),
            "nearest_prologue": hex_or_none(nearest_prologue),
        })

lite_global_counts = {hx(g): 0 for g in GLOBAL_ADDRS}
for hit in text_global_hits:
    for g in hit["globals"]:
        lite_global_counts[g] += 1
refs_by_entry = Counter(hit["assigned_entry"] for hit in text_global_hits)


def disassemble_func(entry):
    info = va_to_info(entry)
    if not info["raw_available"]:
        raise SystemExit("function not backed by raw bytes: " + hx(entry))
    stop_at = next_gt(entry_candidates, entry)
    boundary = stop_at if stop_at is not None else entry + 0x1000
    off = info["raw_offset"]
    code = data[off:off + (boundary - entry)]
    objs = [x for x in md.disasm(code, entry) if x.id != 0]
    ret_idx = [i for i, o in enumerate(objs) if o.mnemonic.lower().startswith("ret")]
    stop_reason = "last_ret_before_boundary"
    if ret_idx:
        objs = objs[:ret_idx[-1] + 1]
    else:
        stop_reason = "boundary_without_ret"
    recs = [insn_record(o) for o in objs]
    return {
        "entry": hx(entry),
        "entry_int": entry,
        "boundary": hx(boundary),
        "end_addr": recs[-1]["addr"] if recs else None,
        "instruction_count": len(recs),
        "ret_count": sum(1 for r in recs if r["mnemonic"].lower().startswith("ret")),
        "stop_reason": stop_reason,
        "instructions": recs,
    }


consumer_funcs = {hx(a): disassemble_func(a) for a in CONSUMER_ADDRS}
baseline_func = disassemble_func(BASELINE_ADDR)
all_funcs = dict(consumer_funcs)
all_funcs[hx(BASELINE_ADDR)] = baseline_func


def analyze_func(fn):
    recs = fn["instructions"]
    disp_ops = []
    stride_ops = []
    calls = []
    base_regs = set()
    index_regs = set()
    disp_values = set()
    for rec in recs:
        mn = rec["mnemonic"].lower()
        opstr = rec["op_str"].lower()
        if mn in ("imul", "shl", "sal", "lea") or (mn in ("add", "sub") and re.search(r"\b(0x8|8|0x18|24|0xc|12)\b", opstr)) or ("*" in opstr and "[" in opstr):
            stride_ops.append({
                "addr": rec["addr"], "mnemonic": rec["mnemonic"],
                "op_str": rec["op_str"], "bytes": rec["bytes"],
            })
        if mn == "call":
            tgt = first_hex(rec["op_str"])
            calls.append({
                "site": rec["addr"], "target": hex_or_none(tgt),
                "op_str": rec["op_str"], "bytes": rec["bytes"],
            })
        for mo in rec["mem_ops"]:
            if mo["disp"] != 0 or mo["index_reg"]:
                disp_ops.append({
                    "addr": rec["addr"],
                    "mnemonic": rec["mnemonic"],
                    "op_str": rec["op_str"],
                    "operand_text": mo["operand_text"],
                    "base_reg": mo["base_reg"],
                    "index_reg": mo["index_reg"],
                    "scale": mo["scale"],
                    "disp": mo["disp"],
                    "disp_text": mo["disp_text"],
                    "access": mo["access"],
                    "globals": mo["globals"],
                })
            if mo["base_reg"] and not mo["globals"]:
                base_regs.add(mo["base_reg"])
                disp_values.add(mo["disp"])
            if mo["index_reg"] and not mo["globals"]:
                index_regs.add(mo["index_reg"])
    return {
        "disp_mem_ops": disp_ops,
        "stride_instructions": stride_ops,
        "call_targets": calls,
        "base_registers": sorted(base_regs),
        "index_registers": sorted(index_regs),
        "disp_values": sorted(disp_values),
    }


func_analyses = {k: analyze_func(v) for k, v in all_funcs.items()}
baseline_disp = set(func_analyses[hx(BASELINE_ADDR)]["disp_values"])
baseline_stride_ops = func_analyses[hx(BASELINE_ADDR)]["stride_instructions"]
baseline_markers = {
    "has_plus_6_disp": 6 in baseline_disp,
    "disp_values": sorted(baseline_disp),
    "imul_or_scale8_ops": [x for x in baseline_stride_ops
                           if x["mnemonic"].lower() == "imul" or "*8" in x["op_str"].lower()],
    "add_plus_8_ops": [x for x in baseline_stride_ops
                       if x["mnemonic"].lower() == "add" and "0x8" in x["op_str"].lower()],
    "has_0x18_disp": 0x18 in baseline_disp,
}
comparisons = {}
for key in CONSUMER_ADDRS:
    fa = func_analyses[hx(key)]
    dset = set(fa["disp_values"])
    comparisons[hx(key)] = {
        "shared_disp_with_baseline": sorted(dset & baseline_disp),
        "consumer_only_disp": sorted(dset - baseline_disp),
        "baseline_only_disp": sorted(baseline_disp - dset),
        "consumer_stride_constants": sorted({x["mnemonic"] + " " + x["op_str"] for x in fa["stride_instructions"]}),
        "same_base_reg_family_as_baseline": bool(set(fa["base_registers"]) & set(func_analyses[hx(BASELINE_ADDR)]["base_registers"])),
    }

e8_sites_by_caller = []
for site in e8_sites:
    site_addr = int(site["site"], 16)
    caller = nearest_le(entry_candidates, site_addr)
    e8_sites_by_caller.append(dict(site, caller=hex_or_none(caller)))

positive_controls = {
    "target_block_hits": {
        "value": sum(1 for x in target_analyses if x["found"]),
        "expected": 11,
        "pass": sum(1 for x in target_analyses if x["found"]) == 11,
    },
    "function_ret_count": {
        "value": len(ret_recs),
        "expected": 5,
        "pass": len(ret_recs) == 5,
    },
    "global_precise_refs_total_in_function": {
        "value": sum(function_global_counts.values()),
        "expected": 11,
        "pass": sum(function_global_counts.values()) == 11,
    },
    "e8_inbound_total_six_targets": {
        "value": sum(e8_counts.values()),
        "expected_nonzero": True,
        "pass": sum(e8_counts.values()) > 0,
    },
    "four_consumer_instruction_total": {
        "value": sum(consumer_funcs[hx(a)]["instruction_count"] for a in CONSUMER_ADDRS),
        "expected_nonzero": True,
        "pass": all(consumer_funcs[hx(a)]["instruction_count"] > 0 for a in CONSUMER_ADDRS),
    },
}

negative_controls = {
    "entry8_shift1_byte_anchor_hits": {
        "value": entry_shift1_count,
        "expected": "may be nonzero only when explained by a validated E8 rel32 site",
        "pass": entry_shift1_count == 0 or unique_anchor.get("shift1_call_site_equal_body", False),
    },
    "entry8_shift2_byte_anchor_hits": {
        "value": entry_shift2_count,
        "expected": "may be nonzero only when explained by a validated E8 rel32 site",
        "pass": entry_shift2_count == 0 or unique_anchor.get("shift2_call_site_equal_body", False),
    },
    "unique_anchor_shift1_explained": {
        "value": unique_anchor.get("shift1_call_site_equal_body", False),
        "expected": True,
        "pass": (unique_anchor["shift1_count"] == 0) or unique_anchor.get("shift1_call_site_equal_body", False),
    },
    "unique_anchor_shift2_explained": {
        "value": unique_anchor.get("shift2_call_site_equal_body", False),
        "expected": True,
        "pass": (unique_anchor["shift2_count"] == 0) or unique_anchor.get("shift2_call_site_equal_body", False),
    },
    "deadbeef_hex4_hits": {
        "value": dead_counts["hex4"]["count"], "expected": 0,
        "pass": dead_counts["hex4"]["count"] == 0,
    },
    "deadbeef_hex8_hits": {
        "value": dead_counts["hex8"]["count"], "expected": 0,
        "pass": dead_counts["hex8"]["count"] == 0,
    },
    "deadbeef_ascii8_hits": {
        "value": dead_counts["ascii8"]["count"], "expected": 0,
        "pass": dead_counts["ascii8"]["count"] == 0,
    },
}
for target in E8_TARGET_ADDRS:
    for delta in (1, 2):
        key = "e8_inbound_" + hx(target + delta)
        val = neg_e8_counts[hx(target + delta)]
        negative_controls[key] = {"value": val, "expected": 0, "pass": val == 0}
neg_dead = neg_e8_counts[hx(0xDEADBEEF)]
negative_controls["e8_inbound_deadbeef"] = {"value": neg_dead, "expected": 0, "pass": neg_dead == 0}

raw = {
    "card": "S512-R512-A",
    "runtime_mode": "static_local_only",
    "exe": {
        "path": str(EXE), "sha256": sha256, "size": len(data),
        "image_base": hx(image_base),
    },
    "sections": sections,
    "entry_verification": {
        "entry": hx(FN_START),
        "entry_8_bytes": entry8.hex(),
        "entry_section": entry_info["section"],
        "entry_true_anchor_count": entry_true_count,
        "entry_true_anchor_hits": [hx(x) for x in entry_true_hits],
        "entry_shift1_count": entry_shift1_count,
        "entry_shift2_count": entry_shift2_count,
        "unique_anchor": unique_anchor,
        "global_mapping": global_mapping,
        "negative_byte_anchor_controls": negative_controls,
        "deadbeef_patterns": dead_counts,
    },
    "function_0x69e580": {
        "start": hx(FN_START), "end_exclusive": hx(FN_END_EXCL),
        "instruction_count": len(fn_recs),
        "ret_count": len(ret_recs),
        "ret_count_in_r511_body": len(ret_recs_in_body),
        "basic_block_count": len(blocks),
        "basic_blocks": blocks,
        "instructions": fn_recs,
        "global_counts": function_global_counts,
        "global_access_modes": function_global_modes,
        "target_block_analyses": target_analyses,
    },
    "text_global_precise_scan": {
        "scan_mode": "disasm_lite" if has_disasm_lite else "disasm_detail_off_fallback",
        "chunk_size": 0x10000,
        "text_va": hx(text_va),
        "text_raw_size": len(text_raw),
        "total_hits": len(text_global_hits),
        "counts_by_global": lite_global_counts,
        "detail_validation_failures": sum(1 for x in text_global_hits if not x["detail_validated"]),
        "refs_by_assigned_entry": dict(sorted(refs_by_entry.items(), key=lambda kv: str(kv[0]))),
        "hits": text_global_hits,
    },
    "e8_rel32_scan": {
        "inbound_counts": e8_counts,
        "total_inbound": sum(e8_counts.values()),
        "sites": e8_sites,
        "sites_by_caller": e8_sites_by_caller,
        "negative_target_counts": neg_e8_counts,
    },
    "consumer_functions": {
        "baseline": baseline_func,
        "consumers": consumer_funcs,
        "per_function_analysis": func_analyses,
        "baseline_markers": baseline_markers,
        "comparisons_to_baseline": comparisons,
    },
    "self_tests": {
        "positive_controls": positive_controls,
        "negative_controls": negative_controls,
        "all_positive_pass": all(x["pass"] for x in positive_controls.values()),
        "all_negative_pass": all(x["pass"] for x in negative_controls.values()),
    },
}

(raw_path := OUT / "raw_results.json").write_text(
    json.dumps(raw, ensure_ascii=False, indent=2), encoding="utf-8"
)

print("R512 CARD A FORENSIC SUMMARY")
print("exe_sha256=%s size=%d image_base=%s" % (sha256, len(data), hx(image_base)))
print("sections=%s" % ",".join("%s:%s+%d/%d" % (
    s["name"], hx(image_base + s["virtual_address"]), s["virtual_size"], s["raw_size"]
) for s in sections))
print("entry=%s bytes=%s section=%s true_anchor_count=%d shift1=%d shift2=%d" % (
    hx(FN_START), entry8.hex(), entry_info["section"], entry_true_count,
    entry_shift1_count, entry_shift2_count))
print("unique_anchor=%s bytes=%s true=%d shift1=%d shift2=%d" % (
    unique_anchor["va"], unique_anchor["bytes"], unique_anchor["true_count"],
    unique_anchor["shift1_count"], unique_anchor["shift2_count"]))
for g, info in global_mapping.items():
    print("global=%s section=%s rva=%s raw_available=%s raw=%s" % (
        g, info["section"], hx(image_base + info["rva"]), info["raw_available"], info["raw_hex"]))
print("deadbeef_counts=" + ",".join("%s:%d" % (k, v["count"]) for k, v in dead_counts.items()))
print("function_range=%s..%s instructions=%d rets=%d rets_in_r511_body=%d blocks=%d" % (
    hx(FN_START), hx(FN_END_EXCL), len(fn_recs), len(ret_recs), len(ret_recs_in_body), len(blocks)))
print("global_counts_in_function=" + ",".join("%s:%d" % (k, v) for k, v in function_global_counts.items()))
print("global_modes_in_function=" + json.dumps(function_global_modes, sort_keys=True))
print("target_hits=%d/%d" % (sum(1 for x in target_analyses if x["found"]), len(TARGET_BLOCK_ADDRS)))
for ta in target_analyses:
    if not ta["found"]:
        print("target %s NOT_FOUND" % ta["addr"])
        continue
    gi = ",".join("%s@%s" % (m["operand_text"], m["access"]) for m in ta["global_accesses"]) or "none"
    si = ",".join("[%s%s]@%s" % (
        m["base_reg"], m["disp_text"] or "", m["access"]) for m in ta["struct_accesses"]) or "none"
    print("target=%s insn=%s %s block=%s incoming=%s cond=%s globals=%s struct=%s regs=%s prov=%s" % (
        ta["addr"], ta["instruction"]["mnemonic"], ta["instruction"]["op_str"],
        ta["block_id"], "|".join(ta["block_incoming_conditions"]),
        ta["block_terminator_condition"], gi, si,
        ",".join(ta["read_registers"]),
        json.dumps(ta["register_provenance_within_8"], sort_keys=True)))
print("basic_blocks=" + ";".join("%d:%s-%s:%s" % (
    b["block_id"], b["start_addr"], b["end_addr"], b["terminator_condition"]) for b in blocks))
print("text_scan_mode=%s hits=%d counts=%s validation_failures=%d" % (
    "disasm_lite" if has_disasm_lite else "fallback",
    len(text_global_hits),
    json.dumps(lite_global_counts, sort_keys=True),
    sum(1 for x in text_global_hits if not x["detail_validated"])))
print("global_refs_by_assigned_entry=" + json.dumps(
    dict(sorted(refs_by_entry.items(), key=lambda kv: str(kv[0]))), sort_keys=True))
print("e8_inbound_counts=" + json.dumps(e8_counts, sort_keys=True) + " total=" + str(sum(e8_counts.values())))
for k, v in e8_counts.items():
    sites = sorted(x["site"] for x in e8_sites if x["target"] == k)
    print("e8_target=%s count=%d sites=%s" % (k, v, ",".join(sites)))
print("e8_negative_counts=" + json.dumps(neg_e8_counts, sort_keys=True))
for key, fn in sorted(all_funcs.items()):
    fa = func_analyses[key]
    print("func=%s end=%s insns=%d rets=%d disp_ops=%d calls=%d bases=%s disps=%s" % (
        key, fn["end_addr"], fn["instruction_count"], fn["ret_count"],
        len(fa["disp_mem_ops"]), len(fa["call_targets"]),
        ",".join(fa["base_registers"]),
        ",".join(str(x) for x in fa["disp_values"])))
    print("  stride_ops=" + ";".join("%s %s" % (x["mnemonic"], x["op_str"]) for x in fa["stride_instructions"]))
    print("  call_targets=" + ";".join("%s->%s" % (x["site"], x["target"]) for x in fa["call_targets"]))
print("baseline_markers=" + json.dumps(baseline_markers, sort_keys=True))
for k, v in comparisons.items():
    print("compare=%s shared_disp=%s only_disp=%s same_base_family=%s stride=%s" % (
        k, v["shared_disp_with_baseline"], v["consumer_only_disp"],
        v["same_base_reg_family_as_baseline"], v["consumer_stride_constants"]))
print("positive_controls=" + json.dumps(positive_controls, sort_keys=True))
print("negative_controls=" + json.dumps(negative_controls, sort_keys=True))
print("all_positive_pass=%s all_negative_pass=%s" % (
    raw["self_tests"]["all_positive_pass"], raw["self_tests"]["all_negative_pass"]))
print("raw_results=%s" % raw_path)
