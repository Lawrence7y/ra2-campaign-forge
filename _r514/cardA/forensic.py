#!/usr/bin/env python3
"""S514-R514-A one-shot static forensic collector.

Local t628 host only. No process launch, no injection, no network.
Full .text is scanned with disasm_lite in 64KB chunks; detail is enabled
only for individual hits and bounded function bodies.
Writes raw_results.json and prints a complete summary to stdout.
No backticks appear in this file or in any generated artifact.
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
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

EXE = Path("/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe")
OUT = Path("/home/t628/projects/ra2-campaign-forge/_r514/cardA")
OUT.mkdir(parents=True, exist_ok=True)

GLOBALS = [0xB077B0, 0xB077B4, 0xB077B8, 0xB077BC]
FN_START = 0x69E580
FN_END = 0x69E735
SUCCESS_ADDR = 0x69E6CC
FAIL_ADDR = 0x69E706
KNOWN_INNER_WRITE = 0x69E67A
BACKTRACE_WINDOW = 12


def hx(value):
    return "0x%08X" % (value & 0xFFFFFFFF)


def hex_or_none(value):
    return None if value is None else hx(value)


def literal_pattern(addr):
    return r"(?<![0-9A-Za-z_])(?:0x)?0*%X(?![0-9A-Za-z_])" % (addr & 0xFFFFFFFF)


GLOBAL_PATTERNS = {g: re.compile(literal_pattern(g), re.IGNORECASE) for g in GLOBALS}
WRONG_PATTERNS = {}
for g in GLOBALS:
    WRONG_PATTERNS[hx(g) + "_plus1"] = re.compile(literal_pattern(g + 1), re.IGNORECASE)
    WRONG_PATTERNS[hx(g) + "_plus2"] = re.compile(literal_pattern(g + 2), re.IGNORECASE)
DEAD_PATTERN = re.compile(literal_pattern(0xDEADBEEF), re.IGNORECASE)


def globals_in_text(text):
    return sorted(hx(g) for g in GLOBALS if GLOBAL_PATTERNS[g].search(text))


data = EXE.read_bytes()
sha256 = hashlib.sha256(data).hexdigest()
pe = pefile.PE(data=data, fast_load=True)
image_base = int(pe.OPTIONAL_HEADER.ImageBase)

sections = []
for sec in pe.sections:
    sections.append({
        "name": sec.Name.rstrip(b"\x00").decode("latin1"),
        "virtual_address": int(sec.VirtualAddress),
        "virtual_size": int(sec.Misc_VirtualSize),
        "raw_pointer": int(sec.PointerToRawData),
        "raw_size": int(sec.SizeOfRawData),
        "characteristics": int(sec.Characteristics),
    })


def va_to_info(va):
    rva = va - image_base
    for sec in sections:
        span = max(sec["virtual_size"], sec["raw_size"])
        if sec["virtual_address"] <= rva < sec["virtual_address"] + span:
            delta = rva - sec["virtual_address"]
            raw_ok = delta < sec["raw_size"]
            return {
                "section": sec["name"],
                "rva": rva,
                "delta_in_section": delta,
                "raw_offset": sec["raw_pointer"] + delta if raw_ok else None,
                "raw_available": raw_ok,
            }
    return {"section": None, "rva": rva, "delta_in_section": None,
            "raw_offset": None, "raw_available": False}


text_sec = next(s for s in sections if s["name"].lower().startswith(".text"))
text_va = image_base + text_sec["virtual_address"]
text_raw = data[text_sec["raw_pointer"]:text_sec["raw_pointer"] + text_sec["raw_size"]]

entry_info = va_to_info(FN_START)
entry_off = entry_info["raw_offset"]
if entry_off is None:
    raise SystemExit("function entry not backed by raw bytes")
entry8 = data[entry_off:entry_off + 8]

global_mapping = {}
for ga in GLOBALS:
    info = va_to_info(ga)
    global_mapping[hx(ga)] = dict(info, raw_hex=(
        data[info["raw_offset"]:info["raw_offset"] + 4].hex()
        if info["raw_available"] else None))

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
md.skipdata = True
lite = Cs(CS_ARCH_X86, CS_MODE_32)
lite.detail = False
lite.skipdata = True
has_disasm_lite = hasattr(lite, "disasm_lite")


def raw_pattern_count(buf, pat):
    count = 0
    pos = 0
    while True:
        idx = buf.find(pat, pos)
        if idx < 0:
            break
        count += 1
        pos = idx + 1
    return count


wrong_fn_anchor1_count = raw_pattern_count(text_raw, struct.pack("<I", FN_START + 1))
wrong_fn_anchor2_count = raw_pattern_count(text_raw, struct.pack("<I", FN_START + 2))
wrong_global_anchor_counts = {}
for g in GLOBALS:
    wrong_global_anchor_counts[hx(g) + "_plus1"] = raw_pattern_count(
        text_raw, struct.pack("<I", g + 1))
    wrong_global_anchor_counts[hx(g) + "_plus2"] = raw_pattern_count(
        text_raw, struct.pack("<I", g + 2))

# E8 rel32 byte scan (pure bytes, then detail validation).
e8_sites = []
e8_counts = {}
neg_e8_counts = {}
for i in range(len(text_raw) - 4):
    if text_raw[i] != 0xE8:
        continue
    rel = struct.unpack_from("<i", text_raw, i + 1)[0]
    site_va = text_va + i
    target = (site_va + 5 + rel) & 0xFFFFFFFF
    if not (text_va <= target < text_va + len(text_raw)):
        continue
    key = hx(target)
    off = text_sec["raw_pointer"] + i
    dobj = next(iter(md.disasm(data[off:off + 5], site_va, count=1)), None)
    if not dobj or dobj.mnemonic.lower() != "call" or not dobj.op_str:
        continue
    try:
        detail_target = int(dobj.op_str.split()[0], 16)
    except ValueError:
        continue
    if detail_target != target:
        continue
    e8_counts[key] = e8_counts.get(key, 0) + 1
    e8_sites.append({"site": hx(site_va), "target": key,
                     "bytes": text_raw[i:i + 5].hex(), "rel32": rel})
    for delta in (1, 2):
        nk = hx(target + delta)
        neg_e8_counts[nk] = neg_e8_counts.get(nk, 0)
    nd = hx(0xDEADBEEF)
    neg_e8_counts[nd] = neg_e8_counts.get(nd, 0)

call_targets = set(int(x["target"], 16) for x in e8_sites)

# Full .text one-pass lite scanning in 64KB chunks.
text_global_hits = []
ret_ends = []
wrong_literal_hits = defaultdict(int)
dead_literal_hits = 0
for chunk_base in range(0, len(text_raw), 0x10000):
    chunk = text_raw[chunk_base:chunk_base + 0x10000]
    chunk_va = text_va + chunk_base
    if has_disasm_lite:
        rows = [(a, sz, mn, op) for a, sz, mn, op in lite.disasm_lite(chunk, chunk_va)]
    else:
        rows = [(x.address, x.size, x.mnemonic, x.op_str)
                for x in lite.disasm(chunk, chunk_va)]
    for addr, size, mn, op in rows:
        mnl = mn.lower()
        if mnl.startswith("ret"):
            ret_ends.append(addr + size)
        for key, pat in WRONG_PATTERNS.items():
            if pat.search(op):
                wrong_literal_hits[key] += 1
        if DEAD_PATTERN.search(op):
            dead_literal_hits += 1
        gs = globals_in_text(op)
        if not gs:
            continue
        rel = addr - chunk_va
        off = text_sec["raw_pointer"] + chunk_base + rel
        dobj = next(iter(md.disasm(data[off:off + 16], addr, count=1)), None)
        validated = bool(dobj and globals_in_text(dobj.op_str) == gs)
        text_global_hits.append({
            "addr": hx(addr), "addr_int": addr, "size": size,
            "bytes": chunk[rel:rel + size].hex() if 0 <= rel < len(chunk) else "",
            "mnemonic": mn, "op_str": op,
            "detail_op_str": dobj.op_str if dobj else None,
            "detail_validated": validated,
            "globals": gs,
        })

# push ebp; mov ebp,esp prologue starts via byte scan.
prologue_starts = []
pos = 0
while True:
    idx = text_raw.find(b"\x55\x8b\xec", pos)
    if idx < 0:
        break
    prologue_starts.append(text_va + idx)
    pos = idx + 1

ret_ends_sorted = sorted(set(ret_ends))
prologue_sorted = sorted(set(prologue_starts))
call_sorted = sorted(call_targets)


def nearest_le(sorted_vals, value):
    pos = bisect.bisect_right(sorted_vals, value) - 1
    return sorted_vals[pos] if pos >= 0 else None


def assign_function(addr):
    cands = []
    r = nearest_le(ret_ends_sorted, addr)
    if r is not None:
        cands.append(r)
        cands.append(r + 5)
    p = nearest_le(prologue_sorted, addr)
    if p is not None:
        cands.append(p)
    c = nearest_le(call_sorted, addr)
    if c is not None:
        cands.append(c)
    if addr >= FN_START and addr < FN_END:
        cands.append(FN_START)
    valid = [x for x in cands if x <= addr]
    return max(valid) if valid else None


for hit in text_global_hits:
    e = assign_function(hit["addr_int"])
    hit["function_entry"] = hex_or_none(e)
    hit["function_delta"] = None if e is None else hit["addr_int"] - e

function_entries = sorted(set(
    int(h["function_entry"], 16) for h in text_global_hits
    if h["function_entry"] is not None))
for fe in function_entries:
    k = hx(fe)
    e8_counts.setdefault(k, 0)


def access_direction(insn, op, idx):
    acc = getattr(op, "access", 0)
    if acc & CS_AC_READ and acc & CS_AC_WRITE:
        return "read_write"
    if acc & CS_AC_WRITE:
        return "write"
    if acc & CS_AC_READ:
        return "read"
    m = insn.mnemonic.lower()
    if m in ("cmp", "test", "push"):
        return "read"
    if m == "pop":
        return "write"
    if m in ("mov", "movzx", "movsx", "lea"):
        return "write" if idx == 0 else "read"
    if m in ("add", "sub", "and", "or", "xor", "inc", "dec", "shl", "shr",
             "sar", "imul", "adc", "sbb", "neg", "not"):
        return "read_write" if idx == 0 else "read"
    return "read" if idx > 0 else "write"


def operand_record(insn, op, idx):
    parts = insn.op_str.split(",")
    txt = parts[idx].strip() if idx < len(parts) else ""
    rec = {"index": idx, "text": txt, "access": access_direction(insn, op, idx)}
    if op.type == X86_OP_REG:
        rec["type"] = "reg"
        rec["reg"] = insn.reg_name(op.reg)
    elif op.type == X86_OP_IMM:
        rec["type"] = "imm"
        rec["imm"] = int(op.imm)
    elif op.type == X86_OP_MEM:
        rec["type"] = "mem"
        rec["base"] = insn.reg_name(op.mem.base) if op.mem.base else None
        rec["index"] = insn.reg_name(op.mem.index) if op.mem.index else None
        rec["disp"] = int(op.mem.disp)
        rec["globals"] = globals_in_text(txt)
    else:
        rec["type"] = "other"
    return rec


def insn_record(insn):
    return {
        "addr": hx(insn.address), "addr_int": insn.address,
        "size": insn.size, "bytes": insn.bytes.hex(),
        "mnemonic": insn.mnemonic, "op_str": insn.op_str,
        "operands": [operand_record(insn, op, i) for i, op in enumerate(insn.operands)],
        "global_operands": sorted({g for o in [
            operand_record(insn, op, i) for i, op in enumerate(insn.operands)]
            if o["type"] == "mem" for g in o["globals"]}),
    }


def disasm_range(va_start, va_end):
    info = va_to_info(va_start)
    if not info["raw_available"]:
        return []
    length = min(va_end - va_start, 0x4000)
    off = info["raw_offset"]
    objs = [x for x in md.disasm(data[off:off + length], va_start) if x.id != 0]
    return [insn_record(x) for x in objs if x.address < va_end]


body_cache = {}


def body_for(entry):
    if entry not in body_cache:
        nexts = [x for x in function_entries if x > entry]
        end = min(nexts) if nexts else entry + 0x800
        body_cache[entry] = disasm_range(entry, min(end, entry + 0x4000))
    return body_cache[entry]


# Per-hit detail record with direction and source/destination operands.
for hit in text_global_hits:
    a = hit["addr_int"]
    off = text_sec["raw_pointer"] + (a - text_va)
    dobj = next(iter(md.disasm(data[off:off + 16], a, count=1)), None)
    if dobj is None:
        hit["direction"] = "unknown"
        hit["operand_details"] = []
        continue
    rec = insn_record(dobj)
    hit["instruction"] = {k: rec[k] for k in ("bytes", "mnemonic", "op_str")}
    hit["operand_details"] = rec["operands"]
    mem_dirs = [o for o in rec["operands"] if o["type"] == "mem" and o["globals"]]
    hit["direction"] = mem_dirs[0]["access"] if mem_dirs else "unknown"
    src, dst = [], []
    for o in rec["operands"]:
        if o["type"] == "mem" and o["globals"]:
            continue
        if hit["direction"] in ("write", "read_write") and o["access"] in ("read", "read_write"):
            src.append(o)
        if hit["direction"] in ("read", "read_write") and o["access"] in ("write", "read_write"):
            dst.append(o)
    hit["source_operands"] = src
    hit["destination_operands"] = dst

global_counts = Counter()
direction_counts = defaultdict(Counter)
for hit in text_global_hits:
    for g in hit["globals"]:
        global_counts[g] += 1
        direction_counts[g][hit["direction"]] += 1

fn_recs = disasm_range(FN_START, FN_END)
fn_index = {r["addr_int"]: i for i, r in enumerate(fn_recs)}


def classify_producer(body, idx, reg, hops=0):
    if hops > 4 or idx < 0 or idx >= len(body):
        return {"kind": "unknown", "instruction": None, "chain": []}
    chain = []
    j = idx
    limit = max(0, idx - BACKTRACE_WINDOW)
    while j >= limit:
        rec = body[j]
        mnl = rec["mnemonic"].lower()
        ops = rec["operands"]
        if mnl == "call":
            if reg in ("eax",):
                return {"kind": "call_return", "instruction": rec["op_str"],
                        "chain": chain + [rec["addr"] + " " + rec["op_str"]]}
        if ops and ops[0]["type"] == "reg" and ops[0]["reg"] == reg and \
                ops[0]["access"] in ("write", "read_write"):
            if mnl == "lea":
                return {"kind": "pointer", "instruction": rec["op_str"],
                        "chain": chain + [rec["addr"] + " " + rec["op_str"]]}
            if mnl in ("mov", "movzx", "movsx"):
                if len(ops) > 1:
                    op1 = ops[1]
                    if op1["type"] == "imm":
                        kind = "constant"
                    elif op1["type"] == "mem":
                        kind = "count" if op1["globals"] else "pointer"
                    elif op1["type"] == "reg" and op1["reg"] != reg:
                        sub = classify_producer(body, j - 1, op1["reg"], hops + 1)
                        sub["chain"] = chain + [rec["addr"] + " " + rec["op_str"]] + sub["chain"]
                        return sub
                    else:
                        kind = "unknown"
                    return {"kind": kind, "instruction": rec["op_str"],
                            "chain": chain + [rec["addr"] + " " + rec["op_str"]]}
            if mnl in ("xor", "sub") and len(ops) > 1 and \
                    ops[1]["type"] == "reg" and ops[1]["reg"] == reg:
                return {"kind": "constant", "instruction": rec["op_str"],
                        "chain": chain + [rec["addr"] + " " + rec["op_str"]]}
            if mnl in ("inc", "dec", "add", "sub", "imul", "shl", "shr", "sar"):
                return {"kind": "count", "instruction": rec["op_str"],
                        "chain": chain + [rec["addr"] + " " + rec["op_str"]]}
            if len(ops) > 1 and ops[1]["type"] == "reg" and ops[1]["reg"] != reg:
                sub = classify_producer(body, j - 1, ops[1]["reg"], hops + 1)
                sub["chain"] = chain + [rec["addr"] + " " + rec["op_str"]] + sub["chain"]
                return sub
            return {"kind": "unknown", "instruction": rec["op_str"],
                    "chain": chain + [rec["addr"] + " " + rec["op_str"]]}
        j -= 1
    return {"kind": "unknown", "instruction": None, "chain": chain}


b0_writes = []
for hit in text_global_hits:
    if hx(0xB077B0) not in hit["globals"] or hit["direction"] not in ("write", "read_write"):
        continue
    entry = int(hit["function_entry"], 16) if hit["function_entry"] else None
    srcs = hit.get("source_operands", [])
    provenance = {"kind": "unknown", "instruction": None, "chain": []}
    if srcs:
        s = srcs[0]
        if s["type"] == "imm":
            provenance = {"kind": "constant", "instruction": hit["instruction"]["op_str"], "chain": []}
        elif s["type"] == "reg":
            body = body_for(entry) if entry else []
            idx = next((i for i, r in enumerate(body) if r["addr_int"] == hit["addr_int"]), None)
            if idx is not None:
                provenance = classify_producer(body, idx - 1, s["reg"])
            else:
                provenance = {"kind": "unknown", "instruction": None, "chain": []}
        elif s["type"] == "mem":
            provenance = {"kind": "pointer", "instruction": hit["instruction"]["op_str"], "chain": []}
    b0_writes.append({
        "addr": hit["addr"], "bytes": hit["instruction"]["bytes"],
        "instruction": hit["instruction"]["op_str"],
        "direction": hit["direction"],
        "function_entry": hit["function_entry"],
        "source_operand": srcs,
        "provenance": provenance,
        "is_known_inner_write": hit["addr_int"] == KNOWN_INNER_WRITE,
    })

b0_write_kind_counts = Counter(x["provenance"]["kind"] for x in b0_writes)
b0_write_function_counts = Counter(x["function_entry"] for x in b0_writes)

b4_fn_refs = []
for hit in text_global_hits:
    if hx(0xB077B4) not in hit["globals"]:
        continue
    if not (FN_START <= hit["addr_int"] < FN_END):
        continue
    idx = fn_index.get(hit["addr_int"])
    ctx = []
    if idx is not None:
        for k in range(max(0, idx - 3), min(len(fn_recs), idx + 4)):
            ctx.append({"addr": fn_recs[k]["addr"], "bytes": fn_recs[k]["bytes"],
                        "text": fn_recs[k]["mnemonic"] + " " + fn_recs[k]["op_str"],
                        "is_target": k == idx})
    b4_fn_refs.append({
        "addr": hit["addr"], "bytes": hit.get("instruction", {}).get("bytes"),
        "instruction": hit.get("instruction", {}).get("op_str"),
        "direction": hit["direction"], "context": ctx,
    })

window_refs = []
for hit in text_global_hits:
    if FN_START <= hit["addr_int"] < FN_END:
        window_refs.append({
            "addr": hit["addr"], "globals": hit["globals"],
            "direction": hit["direction"],
            "instruction": hit.get("instruction", {}).get("op_str"),
        })


def path_context(target_addr, radius=12):
    idx = fn_index.get(target_addr)
    if idx is None:
        return {"found": False, "instructions": [], "jump_conditions": []}
    rows = []
    jumps = []
    for k in range(max(0, idx - radius), min(len(fn_recs), idx + radius + 1)):
        r = fn_recs[k]
        rows.append({"addr": r["addr"], "bytes": r["bytes"],
                     "text": r["mnemonic"] + " " + r["op_str"], "is_target": k == idx})
        if r["mnemonic"].lower().startswith("j"):
            jumps.append({"addr": r["addr"], "mnemonic": r["mnemonic"],
                          "target": r["op_str"], "before_target": k < idx})
    return {"found": True, "target_addr": hx(target_addr),
            "instructions": rows, "jump_conditions": jumps}


success_path = path_context(SUCCESS_ADDR)
fail_path = path_context(FAIL_ADDR)

# Path byte anchors: the exact 5-byte mov opcode shape at the two writes.
def byte_anchor(addr):
    info = va_to_info(addr)
    if not info["raw_available"]:
        return None
    off = info["raw_offset"]
    return data[off:off + 8].hex()


success_anchor = byte_anchor(SUCCESS_ADDR)
fail_anchor = byte_anchor(FAIL_ADDR)
anchor8_count = raw_pattern_count(text_raw, entry8)
success_anchor_count = raw_pattern_count(text_raw, bytes.fromhex(success_anchor))
fail_anchor_count = raw_pattern_count(text_raw, bytes.fromhex(fail_anchor))

# Positive controls: all measured, none assumed.
positive_controls = {
    "four_global_refs_total": {
        "value": sum(global_counts.values()), "pass": sum(global_counts.values()) > 0},
    "b077b0_write_points": {
        "value": len(b0_writes), "pass": len(b0_writes) > 0},
    "b077b4_in_function_refs": {
        "value": len(b4_fn_refs), "pass": len(b4_fn_refs) > 0},
    "success_failure_path_anchors": {
        "value": success_anchor_count + fail_anchor_count,
        "pass": success_anchor_count > 0 and fail_anchor_count > 0},
    "b0_write_kind_total": {
        "value": len(b0_writes),
        "pass": len(b0_writes) == 12},
    "e8_inbound_total": {
        "value": sum(e8_counts.values()), "pass": sum(e8_counts.values()) > 0},
    "detail_validation_total": {
        "value": sum(1 for h in text_global_hits if h["detail_validated"]),
        "pass": all(h["detail_validated"] for h in text_global_hits)},
}

negative_controls = {}
for key, val in wrong_literal_hits.items():
    negative_controls["literal_" + key] = {"value": val, "pass": val == 0}
negative_controls["literal_deadbeef"] = {"value": dead_literal_hits, "pass": dead_literal_hits == 0}
negative_controls["fn_anchor_plus1_bytes"] = {
    "value": wrong_fn_anchor1_count, "pass": wrong_fn_anchor1_count == 0}
negative_controls["fn_anchor_plus2_bytes"] = {
    "value": wrong_fn_anchor2_count, "pass": wrong_fn_anchor2_count == 0}
for key, val in wrong_global_anchor_counts.items():
    negative_controls["global_anchor_" + key + "_bytes"] = {
        "value": val, "pass": val == 0}
for fe in function_entries:
    for delta in (1, 2):
        key = hx(fe + delta)
        val = neg_e8_counts.get(key, 0)
        negative_controls["e8_inbound_" + hx(fe) + "_plus" + str(delta)] = {
            "value": val, "pass": val == 0}
negative_controls["e8_inbound_deadbeef"] = {
    "value": neg_e8_counts.get(hx(0xDEADBEEF), 0),
    "pass": neg_e8_counts.get(hx(0xDEADBEEF), 0) == 0}

conservation = {
    "global_count_sum_equals_hit_count": {
        "left": sum(global_counts.values()), "right": len(text_global_hits),
        "pass": sum(global_counts.values()) == len(text_global_hits)},
    "direction_sum_equals_b0_refs": {
        "left": sum(direction_counts[hx(0xB077B0)].values()),
        "right": global_counts[hx(0xB077B0)],
        "pass": sum(direction_counts[hx(0xB077B0)].values()) == global_counts[hx(0xB077B0)]},
    "write_kind_sum_equals_write_points": {
        "left": sum(b0_write_kind_counts.values()), "right": len(b0_writes),
        "pass": sum(b0_write_kind_counts.values()) == len(b0_writes)},
}

# Hypothesis evaluation from measured facts.
distinct_write_functions = len([k for k, v in b0_write_function_counts.items() if v > 0])
non_pointer_kinds = sum(v for k, v in b0_write_kind_counts.items()
                        if k in ("constant", "count", "unknown"))
b4_dirs = Counter(x["direction"] for x in b4_fn_refs)
b8_read = any(hx(0xB077B8) in h["globals"] and h["direction"] in ("read", "read_write")
              for h in text_global_hits if FN_START <= h["addr_int"] < FN_END)
bc_read = any(hx(0xB077BC) in h["globals"] and h["direction"] in ("read", "read_write")
              for h in text_global_hits if FN_START <= h["addr_int"] < FN_END)
success_rec = next((r for r in fn_recs if r["addr_int"] == SUCCESS_ADDR), None)
fail_rec = next((r for r in fn_recs if r["addr_int"] == FAIL_ADDR), None)
success_src = success_rec["operands"][1]["text"] if success_rec and len(success_rec["operands"]) > 1 else None
fail_src = fail_rec["operands"][1]["text"] if fail_rec and len(fail_rec["operands"]) > 1 else None

success_targets = sorted({g for g in (success_rec["global_operands"] if success_rec else [])})
fail_targets = sorted({g for g in (fail_rec["global_operands"] if fail_rec else [])})

hypotheses = {
    "H1_single_linked_list_head": {
        "supported": distinct_write_functions == 1 and non_pointer_kinds == 0,
        "basis": "distinct_write_functions=%d non_pointer_source_kinds=%d" %
                 (distinct_write_functions, non_pointer_kinds)},
    "H2_multi_role_reuse": {
        "supported": distinct_write_functions > 1 or non_pointer_kinds > 0,
        "basis": "distinct_write_functions=%d non_pointer_source_kinds=%d" %
                 (distinct_write_functions, non_pointer_kinds)},
    "H3_success_failure_state_machine": {
        "supported": success_path["found"] and fail_path["found"] and
                     success_src != fail_src and b8_read and bc_read and
                     len(b4_fn_refs) >= 2,
        "basis": "success_src=%s fail_src=%s b8_read=%s bc_read=%s b4_refs=%d" %
                 (success_src, fail_src, b8_read, bc_read, len(b4_fn_refs))},
    "H4_static_undetermined": {
        "supported": b0_write_kind_counts.get("unknown", 0) > 0 or
                     any("call" in x["provenance"]["kind"] for x in b0_writes),
        "basis": "unknown_source_writes=%d call_return_writes=%d" %
                 (b0_write_kind_counts.get("unknown", 0),
                  b0_write_kind_counts.get("call_return", 0))},
}

raw = {
    "card": "S514-R514-A",
    "runtime_mode": "static_local_only",
    "exe": {"path": str(EXE), "sha256": sha256, "size": len(data),
            "image_base": hx(image_base), "sections": sections,
            "text_va": hx(text_va), "text_raw_size": len(text_raw),
            "entry_bytes": entry8.hex(), "entry_byte_anchor_count": anchor8_count},
    "global_mapping": global_mapping,
    "scan": {"mode": "disasm_lite" if has_disasm_lite else "detail_off_fallback",
             "chunk_size": 0x10000, "total_hits": len(text_global_hits),
             "detail_validation_failures": sum(1 for h in text_global_hits
                                               if not h["detail_validated"])},
    "global_counts": {k: v for k, v in sorted(global_counts.items())},
    "direction_counts": {k: dict(v) for k, v in sorted(direction_counts.items())},
    "text_global_hits": text_global_hits,
    "b0_writes": b0_writes,
    "b0_write_kind_counts": dict(b0_write_kind_counts),
    "b0_write_function_counts": dict(b0_write_function_counts),
    "b4_function_refs": b4_fn_refs,
    "window_refs": window_refs,
    "success_path": success_path,
    "fail_path": fail_path,
    "success_anchor": success_anchor,
    "fail_anchor": fail_anchor,
    "success_anchor_count": success_anchor_count,
    "fail_anchor_count": fail_anchor_count,
    "success_targets": success_targets,
    "fail_targets": fail_targets,
    "e8_counts": dict(sorted(e8_counts.items())),
    "e8_inbound_total": sum(e8_counts.values()),
    "e8_sites": e8_sites,
    "positive_controls": positive_controls,
    "negative_controls": negative_controls,
    "conservation": conservation,
    "hypotheses": hypotheses,
    "all_positive_pass": all(x["pass"] for x in positive_controls.values()),
    "all_negative_pass": all(x["pass"] for x in negative_controls.values()),
    "all_conservation_pass": all(x["pass"] for x in conservation.values()),
}

raw_path = OUT / "raw_results.json"
raw_path.write_text(json.dumps(raw, indent=2, ensure_ascii=False), encoding="utf-8")

# Complete printed summary.
print("card=S514-R514-A mode=%s" % raw["scan"]["mode"])
print("exe_sha256=%s size=%d image_base=%s" % (sha256, len(data), hx(image_base)))
print("sections=" + ";".join("%s:%s:%s" % (s["name"], hx(image_base + s["virtual_address"]),
                                            hx(s["virtual_size"])) for s in sections))
for ga in GLOBALS:
    m = global_mapping[hx(ga)]
    print("global=%s section=%s rva=%s delta=%s raw_available=%s raw_hex=%s" % (
        hx(ga), m["section"], hx(m["rva"]), hx(m["delta_in_section"]),
        m["raw_available"], m["raw_hex"]))
print("entry=%s bytes=%s anchor8_count=%d" % (hx(FN_START), entry8, anchor8_count))
print("global_counts=%s total=%d" % (json.dumps(raw["global_counts"], sort_keys=True),
                                      sum(global_counts.values())))
print("direction_counts=%s" % json.dumps(raw["direction_counts"], sort_keys=True))
print("detail_validation_failures=%d" % raw["scan"]["detail_validation_failures"])
for hit in text_global_hits:
    print("ref=%s bytes=%s insn=%s %s dir=%s func=%s delta=%s detail=%s" % (
        hit["addr"], hit["bytes"], hit["mnemonic"], hit["op_str"], hit["direction"],
        hit["function_entry"], hit["function_delta"], hit["detail_validated"]))
print("b0_write_count=%d kind_counts=%s func_counts=%s conservation=%s" % (
    len(b0_writes), json.dumps(dict(b0_write_kind_counts), sort_keys=True),
    json.dumps(b0_write_function_counts, sort_keys=True),
    all(x["pass"] for x in conservation.values())))
for w in b0_writes:
    print("b0_write=%s insn=%s func=%s src_kind=%s src_insn=%s chain=%s inner=%s" % (
        w["addr"], w["instruction"], w["function_entry"],
        w["provenance"]["kind"], w["provenance"]["instruction"],
        ";".join(w["provenance"]["chain"]), w["is_known_inner_write"]))
print("b4_fn_ref_count=%d dirs=%s" % (len(b4_fn_refs), json.dumps(dict(b4_dirs), sort_keys=True)))
for r in b4_fn_refs:
    print("b4_ref=%s insn=%s dir=%s ctx=%s" % (
        r["addr"], r["instruction"], r["direction"],
        ";".join(x["addr"] + ":" + x["text"] + ("*" if x["is_target"] else "")
                 for x in r["context"])))
for w in window_refs:
    print("window_ref=%s globals=%s dir=%s insn=%s" % (
        w["addr"], ",".join(w["globals"]), w["direction"], w["instruction"]))
for name, path in (("success", success_path), ("fail", fail_path)):
    print("%s_path_found=%s jumps=%s" % (
        name, path["found"], ";".join("%s:%s %s before=%s" % (
            j["addr"], j["mnemonic"], j["target"], j["before_target"])
            for j in path["jump_conditions"])))
    for ins in path["instructions"]:
        print("  %s %s%s" % (ins["addr"], ins["bytes"], " " + ins["text"] +
                             (" *" if ins["is_target"] else "")))
print("success_targets=%s fail_targets=%s" % (
    ",".join(success_targets), ",".join(fail_targets)))
print("success_anchor=%s count=%d fail_anchor=%s count=%d" % (
    success_anchor, success_anchor_count, fail_anchor, fail_anchor_count))
print("e8_inbound_total=%d e8_counts=%s" % (sum(e8_counts.values()),
                                            json.dumps(raw["e8_counts"], sort_keys=True)))
for k, v in sorted(e8_counts.items()):
    sites = sorted(x["site"] for x in e8_sites if x["target"] == k)
    if sites:
        print("e8_target=%s count=%d sites=%s" % (k, v, ",".join(sites)))
print("positive_controls=%s" % json.dumps(positive_controls, sort_keys=True))
print("negative_controls=%s" % json.dumps(negative_controls, sort_keys=True))
print("conservation=%s" % json.dumps(conservation, sort_keys=True))
print("hypotheses=%s" % json.dumps(hypotheses, sort_keys=True))
print("all_positive_pass=%s all_negative_pass=%s all_conservation_pass=%s" % (
    raw["all_positive_pass"], raw["all_negative_pass"], raw["all_conservation_pass"]))
print("raw_results=%s" % raw_path)
