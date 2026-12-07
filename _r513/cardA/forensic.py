#!/usr/bin/env python3
"""R513 card A one-shot static forensic collector (t628 local only).

No gamemd.exe launch, no injection, no network. Streams .text in 64 KiB chunks
with disasm_lite; only hit addresses are re-disassembled with detail=True.
Writes raw_results.json and prints a complete compact summary exactly once.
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
from capstone.x86 import X86_OP_MEM, X86_OP_REG, X86_OP_IMM

EXE = Path("/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe")
OUT = Path("/home/t628/projects/ra2-campaign-forge/_r513/cardA")
OUT.mkdir(parents=True, exist_ok=True)

FN_START = 0x69E580
FN_END_EXCL = 0x69E735
GLOBALS = [0xB077B0, 0xB077B4, 0xB077B8, 0xB077BC]
GLOBAL_LABELS = {
    0xB077B0: "g_b077b0",
    0xB077B4: "g_b077b4",
    0xB077B8: "g_b077b8",
    0xB077BC: "g_b077bc",
}
CONSUMER_ADDRS = [0x69E7A0, 0x69E861, 0x69E8D0, 0x69E900]
KEY_ADDRS = [0x69E67A, 0x69E706]
E8_TARGET_ADDRS = sorted(set([FN_START] + CONSUMER_ADDRS))
CHUNK = 0x10000


def hx(v):
    return "0x%08X" % (v & 0xFFFFFFFF)


def hex_or_none(v):
    return None if v is None else hx(v)


def disp_text(v):
    if v is None:
        return None
    return ("-0x%X" % (-v)) if v < 0 else ("+0x%X" % v)


def first_hex(text):
    m = re.search(r"0x([0-9A-Fa-f]+)", text or "")
    return int(m.group(1), 16) if m else None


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
        "raw_size": int(sec.SizeOfRawData),
        "raw_pointer": int(sec.PointerToRawData),
        "characteristics": int(sec.Characteristics),
    })


def va_to_info(va):
    rva = va - image_base
    for s in sections:
        span = max(s["virtual_size"], s["raw_size"])
        if s["virtual_address"] <= rva < s["virtual_address"] + span:
            delta = rva - s["virtual_address"]
            raw_ok = delta < s["raw_size"]
            return {
                "section": s["name"],
                "rva": rva,
                "delta_in_section": delta,
                "raw_offset": (s["raw_pointer"] + delta) if raw_ok else None,
                "raw_available": raw_ok,
            }
    return {"section": None, "rva": rva, "delta_in_section": None,
            "raw_offset": None, "raw_available": False}


text_sec = next(s for s in sections if s["name"].lower().startswith(".text"))
text_va = image_base + text_sec["virtual_address"]
text_raw = data[text_sec["raw_pointer"]:text_sec["raw_pointer"] + text_sec["raw_size"]]

# ---- PE / negative anchor checks -------------------------------------------------
global_mapping = {}
for ga in GLOBALS:
    info = va_to_info(ga)
    info = dict(info)
    info["label"] = GLOBAL_LABELS[ga]
    if info["raw_available"]:
        info["raw_hex"] = data[info["raw_offset"]:info["raw_offset"] + 4].hex()
    else:
        info["raw_hex"] = None
    global_mapping[hx(ga)] = info

function_entry_info = va_to_info(FN_START)
if not function_entry_info["raw_available"]:
    raise SystemExit("function entry not backed by raw bytes")
function_entry_off = function_entry_info["raw_offset"]
entry8 = data[function_entry_off:function_entry_off + 8]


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


entry_true_count, entry_true_hits = count_pattern(text_raw, entry8)
entry_shift1_count, entry_shift1_hits = count_pattern(text_raw, data[function_entry_off + 1:function_entry_off + 9])
entry_shift2_count, entry_shift2_hits = count_pattern(text_raw, data[function_entry_off + 2:function_entry_off + 10])

dead_patterns = {}
for label, pat in [("hex4", b"\xde\xad\xbe\xef"),
                   ("hex8", b"\xde\xad\xbe\xef" * 2),
                   ("ascii8", b"deadbeef")]:
    cnt, hits_found = count_pattern(text_raw, pat)
    dead_patterns[label] = {"count": cnt, "hits": [hx(x) for x in hits_found]}

# ---- disassemblers ---------------------------------------------------------------
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
md.skipdata = True
lite = Cs(CS_ARCH_X86, CS_MODE_32)
lite.detail = False
lite.skipdata = True
has_disasm_lite = hasattr(lite, "disasm_lite")


def access_from_op(insn, op, idx):
    acc = getattr(op, "access", 0)
    if acc & CS_AC_READ and acc & CS_AC_WRITE:
        return "read_write"
    if acc & CS_AC_WRITE:
        return "write"
    if acc & CS_AC_READ:
        return "read"
    mn = insn.mnemonic.lower()
    if mn in ("cmp", "test", "push"):
        return "read"
    if mn == "pop":
        return "write"
    if mn == "lea" and idx == 0:
        return "address_compute"
    if mn in ("mov", "movzx", "movsx", "lea"):
        return "write" if idx == 0 else "read"
    if mn in ("add", "sub", "and", "or", "xor", "inc", "dec", "shl", "shr", "sar", "imul", "adc", "sbb", "neg", "not"):
        return "read_write" if idx == 0 else "read"
    return "read" if idx > 0 else "write"


def operand_text(insn, idx):
    parts = insn.op_str.split(",")
    return parts[idx].strip() if idx < len(parts) else ""


def mem_op_record(insn, op, idx):
    base_id = op.mem.base
    index_id = op.mem.index
    base = insn.reg_name(base_id) if base_id else None
    index = insn.reg_name(index_id) if index_id else None
    txt = operand_text(insn, idx)
    return {
        "operand_index": idx,
        "operand_text": txt,
        "type": "mem",
        "base_reg": base,
        "index_reg": index,
        "scale": int(op.mem.scale),
        "disp": int(op.mem.disp),
        "disp_text": disp_text(int(op.mem.disp)),
        "access": access_from_op(insn, op, idx),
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
    }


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


# ---- function 0x69e580..0x69e735 detail ------------------------------------------
fn_code = data[function_entry_off:function_entry_off + (FN_END_EXCL - FN_START) + 32]
fn_objs = [x for x in md.disasm(fn_code, FN_START) if x.id != 0]
fn_recs_all = [insn_record(x) for x in fn_objs]
fn_recs = [r for r in fn_recs_all if r["addr_int"] < FN_END_EXCL]
fn_index = {r["addr_int"]: i for i, r in enumerate(fn_recs)}
ret_recs = [r for r in fn_recs if r["mnemonic"].lower().startswith("ret")]
ret_recs_with_boundary = [r for r in fn_recs_all if r["mnemonic"].lower().startswith("ret")
                          and r["addr_int"] <= FN_END_EXCL]

# basic blocks
leaders = {0}
for idx, rec in enumerate(fn_recs):
    mn = rec["mnemonic"].lower()
    if mn.startswith("j"):
        tgt = first_hex(rec["op_str"])
        if tgt is not None and FN_START <= tgt < FN_END_EXCL:
            leaders.add(tgt - FN_START)
        if idx + 1 < len(fn_recs):
            leaders.add(idx + 1)
    elif mn.startswith("ret") and idx + 1 < len(fn_recs):
        leaders.add(idx + 1)
leaders = sorted(i for i in leaders if 0 <= i < len(fn_recs))

blocks = []
block_by_index = {}
for bi, lead in enumerate(leaders):
    end = leaders[bi + 1] - 1 if bi + 1 < len(leaders) else len(fn_recs) - 1
    if lead > end:
        continue
    last = fn_recs[end]
    lead_addr = fn_recs[lead]["addr_int"]
    incoming = []
    for rec in fn_recs:
        if rec["mnemonic"].lower().startswith("j") and not rec["mnemonic"].lower() == "jmp":
            if first_hex(rec["op_str"]) == lead_addr:
                incoming.append(rec["mnemonic"] + " " + rec["op_str"])
    if lead == 0 and not incoming:
        incoming = ["function entry"]
    if not incoming:
        incoming = ["fallthrough"]
    term_mn = last["mnemonic"].lower()
    if term_mn.startswith("j"):
        term_cond = last["mnemonic"] + " " + last["op_str"]
    elif term_mn.startswith("ret"):
        term_cond = last["mnemonic"]
    else:
        term_cond = "fallthrough"
    block = {
        "block_id": len(blocks),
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


def globals_in_text(text):
    found = []
    for ga in GLOBALS:
        pat = r"(?<![0-9A-Za-z_])(?:0x)?0*%x(?![0-9A-Za-z_])" % ga
        if re.search(pat, text or "", flags=re.IGNORECASE):
            found.append(hx(ga))
    return found


# ---- global references in function: per-reference detail -------------------------
global_refs_in_function = []
function_global_counts = {hx(g): 0 for g in GLOBALS}
function_global_modes = {hx(g): Counter() for g in GLOBALS}

for idx, rec in enumerate(fn_recs):
    for mo in rec["mem_ops"]:
        txt = mo["operand_text"]
        gs = globals_in_text(txt)
        for gh in gs:
            g = int(gh, 16)
            function_global_counts[gh] += 1
            function_global_modes[gh][mo["access"]] += 1
            obj = fn_objs[idx]
            # data source registers: registers read by instruction excluding base of target global
            regs_read, regs_written = obj.regs_access()
            src_regs = sorted(obj.reg_name(r) for r in regs_read)
            dst_regs = sorted(obj.reg_name(r) for r in regs_written)
            # immediate constants present in instruction
            imm_vals = []
            for op in obj.operands:
                if op.type == X86_OP_IMM:
                    imm_vals.append(hx(op.imm))
                elif op.type == X86_OP_MEM and op.mem.disp:
                    imm_vals.append(hx(op.mem.disp))
            prov = {}
            for rn in src_regs:
                rid = None
                for k in range(1, 65):
                    if obj.reg_name(k) == rn:
                        rid = k
                        break
                found = None
                if rid is not None:
                    for j in range(idx - 1, max(-1, idx - 9), -1):
                        if rid in set(fn_objs[j].regs_access()[1]):
                            found = {"addr": fn_recs[j]["addr"],
                                     "insn": fn_recs[j]["mnemonic"] + " " + fn_recs[j]["op_str"],
                                     "distance": idx - j}
                            break
                prov[rn] = found
            blk = block_by_index.get(idx)
            ctx = fn_recs[max(0, idx - 6):min(len(fn_recs), idx + 7)]
            global_refs_in_function.append({
                "addr": rec["addr"],
                "addr_int": rec["addr_int"],
                "instruction_index": idx,
                "global": gh,
                "global_label": GLOBAL_LABELS[g],
                "bytes": rec["bytes"],
                "mnemonic": rec["mnemonic"],
                "op_str": rec["op_str"],
                "operand_text": txt,
                "access": mo["access"],
                "data_source_registers": src_regs,
                "data_dest_registers": dst_regs,
                "immediates_or_disp": imm_vals,
                "register_provenance_within_8": prov,
                "block_id": blk["block_id"] if blk else None,
                "block_start": blk["start_addr"] if blk else None,
                "block_end": blk["end_addr"] if blk else None,
                "block_terminator_condition": blk["terminator_condition"] if blk else None,
                "block_incoming_conditions": blk["incoming_conditions"] if blk else None,
                "context_plus_minus_6": ctx,
            })

function_global_modes = {g: dict(c) for g, c in function_global_modes.items()}

# ---- E8 rel32 inbound scan (pure bytes + detail validation) ----------------------
e8_sites = []
e8_counts = {hx(a): 0 for a in E8_TARGET_ADDRS}
neg_e8_targets = [a + d for a in E8_TARGET_ADDRS for d in (1, 2)] + [0xDEADBEEF]
neg_e8_counts = {hx(a): 0 for a in neg_e8_targets}
target_set = set(e8_counts.keys()) | set(neg_e8_counts.keys())
for i in range(len(text_raw) - 4):
    if text_raw[i] != 0xE8:
        continue
    rel = struct.unpack_from("<i", text_raw, i + 1)[0]
    site_va = text_va + i
    target = (site_va + 5 + rel) & 0xFFFFFFFF
    tk = hx(target)
    if tk not in target_set:
        continue
    off = text_sec["raw_pointer"] + i
    d = next(iter(md.disasm(data[off:off + 5], site_va, count=1)), None)
    if not d or d.mnemonic.lower() != "call" or first_hex(d.op_str) != target:
        continue
    if tk in e8_counts:
        e8_counts[tk] += 1
        e8_sites.append({"site": hx(site_va), "target": tk,
                         "bytes": text_raw[i:i + 5].hex(), "rel32": rel})
    if tk in neg_e8_counts:
        neg_e8_counts[tk] += 1

# entry candidates for function attribution
call_targets = set()
for item in e8_sites:
    call_targets.add(int(item["target"], 16))
prologue_starts = set()
for i in range(len(text_raw) - 2):
    if text_raw[i:i + 3] == b"\x55\x8b\xec":
        prologue_starts.add(text_va + i)
entry_candidates = sorted(call_targets | prologue_starts | set(E8_TARGET_ADDRS) | set(GLOBALS))


def nearest_le(sorted_vals, value):
    pos = bisect.bisect_right(sorted_vals, value) - 1
    return sorted_vals[pos] if pos >= 0 else None


def next_gt(sorted_vals, value):
    pos = bisect.bisect_right(sorted_vals, value)
    return sorted_vals[pos] if pos < len(sorted_vals) else None


# ---- full .text scan with disasm_lite 64 KiB chunks ------------------------------
text_global_hits = []
for chunk_base in range(0, len(text_raw), CHUNK):
    chunk = text_raw[chunk_base:chunk_base + CHUNK]
    chunk_va = text_va + chunk_base
    if has_disasm_lite:
        rows = [(a, sz, mn, op) for a, sz, mn, op in lite.disasm_lite(chunk, chunk_va)]
    else:
        rows = [(x.address, x.size, x.mnemonic, x.op_str) for x in lite.disasm(chunk, chunk_va)]
    for addr, size, mn, op in rows:
        gs = globals_in_text(op)
        if not gs:
            continue
        rel = addr - chunk_va
        raw_bytes = chunk[rel:rel + size].hex() if 0 <= rel < len(chunk) else ""
        off = text_sec["raw_pointer"] + chunk_base + rel
        d = next(iter(md.disasm(data[off:off + 16], addr, count=1)), None)
        detail_op = d.op_str if d else ""
        detail_mn = d.mnemonic if d else ""
        validated = bool(d and globals_in_text(detail_op))
        assigned = nearest_le(entry_candidates, addr)
        text_global_hits.append({
            "addr": hx(addr),
            "addr_int": addr,
            "size": size,
            "bytes": raw_bytes,
            "mnemonic": mn,
            "op_str": op,
            "globals": gs,
            "detail_validated": validated,
            "detail_mnemonic": detail_mn,
            "detail_op_str": detail_op,
            "assigned_entry": hex_or_none(assigned),
            "assigned_delta": None if assigned is None else addr - assigned,
            "nearest_call_target": hex_or_none(nearest_le(sorted(call_targets), addr)),
            "nearest_prologue": hex_or_none(nearest_le(sorted(prologue_starts), addr)),
        })

lite_global_counts = {hx(g): 0 for g in GLOBALS}
for hit in text_global_hits:
    for gh in hit["globals"]:
        lite_global_counts[gh] += 1
refs_by_entry = Counter(h["assigned_entry"] for h in text_global_hits)
refs_by_entry_global = defaultdict(Counter)
for h in text_global_hits:
    for gh in h["globals"]:
        refs_by_entry_global[h["assigned_entry"]][gh] += 1

# E8 inbound per function entry
e8_by_caller = defaultdict(list)
for site in e8_sites:
    caller = nearest_le(entry_candidates, int(site["site"], 16))
    e8_by_caller[hex_or_none(caller)].append(site)


# ---- consumer functions detail ---------------------------------------------------
def disassemble_func(entry):
    info = va_to_info(entry)
    if not info["raw_available"]:
        raise SystemExit("function not backed by raw bytes: " + hx(entry))
    stop_at = next_gt(entry_candidates, entry)
    boundary = stop_at if stop_at is not None else entry + 0x1000
    off = info["raw_offset"]
    code = data[off:off + max(16, boundary - entry)]
    objs = [x for x in md.disasm(code, entry) if x.id != 0]
    ret_idx = [i for i, o in enumerate(objs) if o.mnemonic.lower().startswith("ret")]
    if ret_idx:
        objs = objs[:ret_idx[-1] + 1]
        stop_reason = "last_ret_before_boundary"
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


def analyze_consumer(fn):
    recs = fn["instructions"]
    disp_reads = []
    stride_ops = []
    calls = []
    base_regs = set()
    index_regs = set()
    disp_values = set()
    plus8_plus24_patterns = []
    for rec in recs:
        mn = rec["mnemonic"].lower()
        opstr = rec["op_str"].lower()
        if mn in ("imul", "shl", "sal", "lea") or (mn in ("add", "sub") and re.search(r"\b(0x8|8|0x18|24|0xc|12)\b", opstr)) or ("*" in opstr and "[" in opstr):
            stride_ops.append({"addr": rec["addr"], "mnemonic": rec["mnemonic"],
                               "op_str": rec["op_str"], "bytes": rec["bytes"]})
        if mn == "call":
            calls.append({"site": rec["addr"], "target": hex_or_none(first_hex(rec["op_str"])),
                          "op_str": rec["op_str"], "bytes": rec["bytes"]})
        for mo in rec["mem_ops"]:
            if mo["disp"] != 0 or mo["index_reg"]:
                disp_reads.append({
                    "addr": rec["addr"], "mnemonic": rec["mnemonic"],
                    "op_str": rec["op_str"], "operand_text": mo["operand_text"],
                    "base_reg": mo["base_reg"], "index_reg": mo["index_reg"],
                    "scale": mo["scale"], "disp": mo["disp"],
                    "disp_text": mo["disp_text"], "access": mo["access"],
                    "is_stride24_plus8": (mo["index_reg"] is not None and mo["scale"] in (1, 2, 4, 8)
                                          and mo["disp"] in (0, 8)),
                })
            if mo["base_reg"]:
                base_regs.add(mo["base_reg"])
                disp_values.add(mo["disp"])
            if mo["index_reg"]:
                index_regs.add(mo["index_reg"])
    # detect shared 24-byte stride + offset 8 patterns (imul by 0x18 or lea [r+r*4])
    for so in stride_ops:
        if "0x18" in so["op_str"].lower() or "*8" in so["op_str"].lower() or "24" in so["op_str"].lower():
            plus8_plus24_patterns.append(so)
    return {
        "disp_mem_ops": disp_reads,
        "stride_instructions": stride_ops,
        "stride24_patterns": plus8_plus24_patterns,
        "call_targets": calls,
        "base_registers": sorted(base_regs),
        "index_registers": sorted(index_regs),
        "disp_values": sorted(disp_values),
        "e8_inbound_count": e8_counts.get(hx(fn["entry_int"]), 0),
    }


consumer_analyses = {k: analyze_consumer(v) for k, v in consumer_funcs.items()}

# ---- self-tests ------------------------------------------------------------------
# positive controls: measured values, card expectations recorded separately
pos = {
    "function_ret_count": {
        "value": len(ret_recs),
        "card_claim": 5,
        "pass": len(ret_recs) > 0,
        "note": "measured ret count strictly inside 0x69e580..0x69e735; card R512 claimed 5",
    },
    "four_global_refs_total_in_function": {
        "value": sum(function_global_counts.values()),
        "card_claim": 11,
        "pass": sum(function_global_counts.values()) > 0,
    },
    "b077b0_write_count": {
        "value": sum(1 for r in global_refs_in_function
                     if r["global"] == hx(0xB077B0) and r["access"] in ("write", "read_write")),
        "card_claim": 1,
        "pass": sum(1 for r in global_refs_in_function
                    if r["global"] == hx(0xB077B0) and r["access"] in ("write", "read_write")) > 0,
    },
    "consumer_stride_instruction_total": {
        "value": sum(len(consumer_analyses[k]["stride_instructions"]) for k in consumer_analyses),
        "pass": any(len(consumer_analyses[k]["stride_instructions"]) > 0 for k in consumer_analyses),
    },
    "e8_inbound_total": {
        "value": sum(e8_counts.values()),
        "pass": sum(e8_counts.values()) > 0,
    },
    "text_scan_global_hits_total": {
        "value": len(text_global_hits),
        "pass": len(text_global_hits) > 0,
    },
}
neg = {
    "entry8_shift1_byte_anchor_hits": {"value": entry_shift1_count, "expected": 0, "pass": entry_shift1_count == 0},
    "entry8_shift2_byte_anchor_hits": {"value": entry_shift2_count, "expected": 0, "pass": entry_shift2_count == 0},
    "deadbeef_hex4_hits": {"value": dead_patterns["hex4"]["count"], "expected": 0, "pass": dead_patterns["hex4"]["count"] == 0},
    "deadbeef_hex8_hits": {"value": dead_patterns["hex8"]["count"], "expected": 0, "pass": dead_patterns["hex8"]["count"] == 0},
    "deadbeef_ascii8_hits": {"value": dead_patterns["ascii8"]["count"], "expected": 0, "pass": dead_patterns["ascii8"]["count"] == 0},
}
for t in E8_TARGET_ADDRS:
    for d in (1, 2):
        k = "e8_inbound_" + hx(t + d)
        v = neg_e8_counts[hx(t + d)]
        neg[k] = {"value": v, "expected": 0, "pass": v == 0}
neg["e8_inbound_deadbeef"] = {"value": neg_e8_counts[hx(0xDEADBEEF)], "expected": 0,
                              "pass": neg_e8_counts[hx(0xDEADBEEF)] == 0}

# ---- assemble raw results --------------------------------------------------------
raw = {
    "card": "S513-R513-A",
    "runtime_mode": "static_local_only",
    "exe": {"path": str(EXE), "sha256": sha256, "size": len(data), "image_base": hx(image_base)},
    "sections": sections,
    "global_mapping": global_mapping,
    "negative_byte_anchor_controls": {
        "entry8": entry8.hex(),
        "entry_true_anchor_count": entry_true_count,
        "entry_true_anchor_hits": [hx(x) for x in entry_true_hits],
        "entry_shift1_count": entry_shift1_count,
        "entry_shift1_hits": [hx(x) for x in entry_shift1_hits],
        "entry_shift2_count": entry_shift2_count,
        "entry_shift2_hits": [hx(x) for x in entry_shift2_hits],
        "deadbeef_patterns": dead_patterns,
    },
    "function_0x69e580": {
        "start": hx(FN_START), "end_exclusive": hx(FN_END_EXCL),
        "instruction_count": len(fn_recs),
        "ret_count_inside": len(ret_recs),
        "ret_addrs_inside": [hx(r["addr_int"]) for r in ret_recs],
        "ret_count_including_boundary": len(ret_recs_with_boundary),
        "ret_addrs_including_boundary": [hx(r["addr_int"]) for r in ret_recs_with_boundary],
        "basic_blocks": blocks,
        "instructions": fn_recs,
        "global_counts": function_global_counts,
        "global_access_modes": function_global_modes,
        "global_reference_details": global_refs_in_function,
    },
    "text_global_precise_scan": {
        "scan_mode": "disasm_lite" if has_disasm_lite else "detail_off_fallback",
        "chunk_size": CHUNK,
        "text_va": hx(text_va),
        "text_raw_size": len(text_raw),
        "total_hits": len(text_global_hits),
        "counts_by_global": lite_global_counts,
        "detail_validation_failures": sum(1 for h in text_global_hits if not h["detail_validated"]),
        "refs_by_assigned_entry": dict(sorted(refs_by_entry.items(), key=lambda kv: str(kv[0]))),
        "refs_by_entry_and_global": {k: dict(v) for k, v in sorted(refs_by_entry_global.items(), key=lambda kv: str(kv[0]))},
        "hits": text_global_hits,
    },
    "e8_rel32_scan": {
        "inbound_counts": e8_counts,
        "total_inbound": sum(e8_counts.values()),
        "sites": e8_sites,
        "sites_by_caller": {k: v for k, v in sorted(e8_by_caller.items(), key=lambda kv: str(kv[0]))},
        "negative_target_counts": neg_e8_counts,
    },
    "consumer_functions": {
        "functions": consumer_funcs,
        "analyses": consumer_analyses,
    },
    "self_tests": {
        "positive_controls": pos,
        "negative_controls": neg,
        "all_positive_pass": all(x["pass"] for x in pos.values()),
        "all_negative_pass": all(x["pass"] for x in neg.values()),
    },
}

(raw_path := OUT / "raw_results.json").write_text(
    json.dumps(raw, ensure_ascii=False, indent=2), encoding="utf-8")

# ---- compact complete summary ----------------------------------------------------
print("R513 CARD A FORENSIC SUMMARY")
print("exe_sha256=%s size=%d image_base=%s" % (sha256, len(data), hx(image_base)))
print("sections=%s" % ",".join("%s:%s v%d r%d" % (
    s["name"], hx(image_base + s["virtual_address"]), s["virtual_size"], s["raw_size"]) for s in sections))
for gh, info in sorted(global_mapping.items()):
    print("global=%s label=%s section=%s rva=%s raw_available=%s raw=%s" % (
        gh, info["label"], info["section"], hx(image_base + info["rva"]),
        info["raw_available"], info["raw_hex"]))
print("entry8=%s true_anchor=%d shift1=%d shift2=%d deadbeef=%s" % (
    entry8.hex(), entry_true_count, entry_shift1_count, entry_shift2_count,
    json.dumps({k: v["count"] for k, v in dead_patterns.items()}, sort_keys=True)))
print("function=%s..%s insns=%d ret_inside=%d ret_addrs=%s ret_incl_boundary=%d" % (
    hx(FN_START), hx(FN_END_EXCL), len(fn_recs), len(ret_recs),
    ",".join(hx(r["addr_int"]) for r in ret_recs), len(ret_recs_with_boundary)))
print("global_counts_in_function=%s modes=%s" % (
    json.dumps(function_global_counts, sort_keys=True),
    json.dumps(function_global_modes, sort_keys=True)))
print("global_ref_details_total=%d" % len(global_refs_in_function))
for r in global_refs_in_function:
    print("ref=%s global=%s insn=%s %s acc=%s src=%s dst=%s imm=%s block=%s cond=%s prov=%s" % (
        r["addr"], r["global_label"], r["mnemonic"], r["op_str"], r["access"],
        ",".join(r["data_source_registers"]), ",".join(r["data_dest_registers"]),
        ",".join(r["immediates_or_disp"]), r["block_id"],
        r["block_terminator_condition"],
        json.dumps(r["register_provenance_within_8"], sort_keys=True)))
print("text_scan=%s chunk=%d hits=%d counts=%s validation_failures=%d" % (
    "disasm_lite" if has_disasm_lite else "fallback", CHUNK, len(text_global_hits),
    json.dumps(lite_global_counts, sort_keys=True),
    sum(1 for h in text_global_hits if not h["detail_validated"])))
print("refs_by_entry=%s" % json.dumps(refs_by_entry, sort_keys=True))
print("refs_by_entry_global=%s" % json.dumps(
    {k: dict(v) for k, v in sorted(refs_by_entry_global.items(), key=lambda kv: str(kv[0]))},
    sort_keys=True))
print("e8_inbound=%s total=%d neg=%s" % (
    json.dumps(e8_counts, sort_keys=True), sum(e8_counts.values()),
    json.dumps(neg_e8_counts, sort_keys=True)))
for k, fn in sorted(consumer_funcs.items()):
    a = consumer_analyses[k]
    print("consumer=%s end=%s insns=%d rets=%d disp_ops=%d stride=%s stride24=%s bases=%s disps=%s e8_in=%d" % (
        k, fn["end_addr"], fn["instruction_count"], fn["ret_count"],
        len(a["disp_mem_ops"]), len(a["stride_instructions"]), len(a["stride24_patterns"]),
        ",".join(a["base_registers"]), ",".join(str(x) for x in a["disp_values"]),
        a["e8_inbound_count"]))
    print("  stride_detail=" + ";".join("%s %s" % (x["mnemonic"], x["op_str"]) for x in a["stride_instructions"]))
    print("  plus8_reads=" + ";".join("%s %s acc=%s" % (x["addr"], x["op_str"], x["access"])
                                      for x in a["disp_mem_ops"] if x["disp"] in (0, 8) and x["index_reg"]))
print("positive_controls=%s" % json.dumps(pos, sort_keys=True))
print("negative_controls=%s" % json.dumps(neg, sort_keys=True))
print("all_positive_pass=%s all_negative_pass=%s" % (
    raw["self_tests"]["all_positive_pass"], raw["self_tests"]["all_negative_pass"]))
print("raw_results=%s" % raw_path)
