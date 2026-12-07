#!/usr/bin/env python3
"""S515-R515-A one-shot static forensic collector.

Local t628 host only. No process launch, no injection, no network.
Full .text is scanned with disasm_lite in 64KB chunks; detail is enabled
only for individual hits, backtrace windows, and the bounded function body.
Writes raw_results.json and evidence.json and prints a complete summary.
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
OUT = Path("/home/t628/projects/ra2-campaign-forge/_r515/cardA")
OUT.mkdir(parents=True, exist_ok=True)

GLOBALS = [0xB077B0, 0xB077B4, 0xB077B8, 0xB077BC]
FN_START = 0x69E580
FN_END = 0x69E735
SUCCESS_ADDR = 0x69E6CC
FAIL_ADDR = 0x69E706
RET_ADDR = 0x69E701
BRANCH_CMP = 0x69E6B3
BRANCH_JE = 0x69E6B5
UNRESOLVED = [
    {"addr": 0x69E1FC, "reg": "ebx", "function_entry": "0x0069E180",
     "entry_int": 0x69E180},
    {"addr": 0x69E205, "reg": "ebx", "function_entry": "0x0069E205",
     "entry_int": 0x69E205},
    {"addr": 0x69E4BF, "reg": "esi", "function_entry": "0x0069E430",
     "entry_int": 0x69E430},
]
BACKTRACE_MAX = 24
SYNC_WINDOW = 0x180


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
                "section": sec["name"], "rva": rva, "delta_in_section": delta,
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

# Full .text one-pass lite scanning in 64KB chunks, detail only on hits.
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
            "detail_validated": validated, "globals": gs,
        })

# Synchronization points for bounded backtraces: prologues and rets.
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


def nearest_le(sorted_vals, value):
    pos = bisect.bisect_right(sorted_vals, value) - 1
    return sorted_vals[pos] if pos >= 0 else None


def assign_function(addr):
    cands = []
    r = nearest_le(ret_ends_sorted, addr)
    if r is not None:
        cands.extend([r, r + 5])
    p = nearest_le(prologue_sorted, addr)
    if p is not None:
        cands.append(p)
    if FN_START <= addr < FN_END:
        cands.append(FN_START)
    valid = [x for x in cands if x <= addr]
    return max(valid) if valid else None


for hit in text_global_hits:
    a = hit["addr_int"]
    e = assign_function(a)
    hit["function_entry"] = hex_or_none(e)
    hit["function_delta"] = None if e is None else a - e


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
    ops = [operand_record(insn, op, i) for i, op in enumerate(insn.operands)]
    return {
        "addr": hx(insn.address), "addr_int": insn.address,
        "size": insn.size, "bytes": insn.bytes.hex(),
        "mnemonic": insn.mnemonic, "op_str": insn.op_str,
        "operands": ops,
        "global_operands": sorted({g for o in ops if o["type"] == "mem"
                                   for g in o["globals"]}),
    }


def disasm_range(va_start, va_end):
    info = va_to_info(va_start)
    if not info["raw_available"]:
        return []
    length = min(va_end - va_start, 0x4000)
    off = info["raw_offset"]
    objs = [x for x in md.disasm(data[off:off + length], va_start) if x.id != 0]
    return [insn_record(x) for x in objs if x.address < va_end]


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

hit_by_addr = {h["addr_int"]: h for h in text_global_hits}


def compact(ins):
    return {"addr": ins["addr"], "bytes": ins["bytes"],
            "text": (ins["mnemonic"] + " " + ins["op_str"]).strip()}


def closest_prologue(target, max_back=0x600):
    candidates = [p for p in prologue_sorted
                  if target - max_back <= p <= target]
    return candidates[-1] if candidates else None


def sync_window(target, start=None):
    """Find the longest misalignment-free instruction stream ending at target."""
    hit = hit_by_addr.get(target)
    if not hit or not hit.get("instruction"):
        return []
    expected = hit["instruction"]["bytes"].lower()
    best = []
    delta = (target - start) if start is not None else SYNC_WINDOW
    if delta <= 0 or delta > 0x4000:
        return []
    start = target - delta
    info = va_to_info(start)
    if info["raw_available"]:
        off = info["raw_offset"]
        rows = list(lite.disasm(data[off:off + delta + 16], start))
        rows = [r for r in rows if r.id != 0 and r.address <= target]
        match = next((r for r in rows if r.address == target
                      and r.bytes.hex().lower() == expected), None)
        if match:
            prefix = [r for r in rows if r.address < target]
            detail_rows = []
            for r in prefix:
                off = info["raw_offset"] + (r.address - start)
                d = next(iter(md.disasm(data[off:off + r.size], r.address, count=1)), None)
                detail_rows.append(d if d is not None and d.id != 0 else r)
            best = detail_rows
    return [insn_record(r) for r in best]


def classify_def(rec):
    """Classify a register-defining instruction by source category."""
    m = rec["mnemonic"].lower()
    ops = rec["operands"]
    if not ops:
        return {"kind": "unknown", "object_field": None, "source": None}
    src = ops[1] if len(ops) > 1 else None
    if m in ("mov", "movzx", "movsx", "lea"):
        if src is None:
            return {"kind": "unknown", "object_field": None, "source": None}
        if src["type"] == "mem":
            base = src.get("base")
            base = src.get("base") or "?"
            idx_part = "+" + src["index"] if src.get("index") else ""
            disp_part = ("+0x%X" % src["disp"]) if src["disp"] else ""
            field = "[" + base + idx_part + disp_part + "]"
            kind = "frame_register" if base in ("ebp", "esp") else "object_pointer"
            return {"kind": kind, "object_field": field, "source": src["text"]}
        if src["type"] == "imm":
            return {"kind": "constant", "object_field": None, "source": src["text"]}
        if src["type"] == "reg":
            return {"kind": "register", "object_field": None, "source": src["text"],
                    "reg": src["reg"]}
    if m in ("xor", "sub") and len(ops) > 1 and ops[1]["type"] == "reg" \
            and ops[1]["reg"] == ops[0].get("reg"):
        return {"kind": "constant", "object_field": None, "source": ops[1]["text"]}
    if m in ("inc", "dec", "add", "sub", "shl", "shr", "sar", "imul"):
        return {"kind": "count", "object_field": None,
                "source": src["text"] if src else None}
    if m == "pop":
        return {"kind": "frame_register", "object_field": None, "source": "stack"}
    return {"kind": "unknown", "object_field": None,
            "source": rec["op_str"] if rec["op_str"] else None}


def resolve_chain(records, reg, max_hops=4, limit=BACKTRACE_MAX):
    """Walk backwards at most limit instructions, following register moves."""
    chain = []
    seen = set()
    for _ in range(max_hops + 1):
        found = None
        for i in range(len(records) - 1, max(-1, len(records) - limit - 1), -1):
            rec = records[i]
            ops = rec["operands"]
            if not ops or ops[0]["type"] != "reg" or ops[0]["reg"] != reg:
                continue
            if ops[0]["access"] in ("write", "read_write"):
                found = (i, rec)
                break
        if found is None:
            return {"kind": "unknown", "object_field": None, "source": None,
                    "chain": chain, "found": False}
        i, rec = found
        info = classify_def(rec)
        info["addr"] = rec["addr"]
        info["bytes"] = rec["bytes"]
        info["text"] = (rec["mnemonic"] + " " + rec["op_str"]).strip()
        chain.append({"addr": info["addr"], "bytes": info["bytes"],
                      "text": info["text"], "kind": info["kind"]})
        if info["kind"] == "register" and info["reg"] not in seen:
            seen.add(info["reg"])
            reg = info["reg"]
            records = records[:i]
            limit = BACKTRACE_MAX
            continue
        info["chain"] = chain
        info["found"] = True
        return info
    info = {"kind": "unknown", "object_field": None, "source": None,
            "chain": chain, "found": True, "text": "register chain exhausted"}
    return info


backtraces = []
for target_info in UNRESOLVED:
    target = target_info["addr"]
    reg = target_info["reg"]
    start = target_info["entry_int"]
    if start >= target:
        start = closest_prologue(target)
    window = sync_window(target, start)
    if not window and start is not None:
        window = sync_window(target, closest_prologue(start - 1))
    tail = window[-BACKTRACE_MAX:]
    info = resolve_chain(tail, reg)
    window_used = "24_instruction_tail"
    if not info["found"]:
        info = resolve_chain(window, reg)
        window_used = "full_function_fallback"
    calls_after_def = 0
    if info["found"]:
        source_records = tail if window_used == "24_instruction_tail" else window
        def_idx = next((i for i, r in enumerate(source_records)
                        if r["addr"] == info["addr"]), -1)
        calls_after_def = sum(1 for r in source_records[def_idx + 1:]
                              if r["mnemonic"].lower() == "call")
    # Cross-reference: last definition anywhere in the bounded function body.
    xref = resolve_chain(window, reg)
    xref_record = {
        "found": xref["found"],
        "addr": xref.get("addr"), "text": xref.get("text"),
        "bytes": xref.get("bytes"), "kind": xref.get("kind"),
        "object_field": xref.get("object_field"),
    }
    distance = None
    if xref["found"]:
        distance = sum(1 for r in window
                       if int(xref["addr"], 16) <= r["addr_int"] <= target) - 1
    kind = info["kind"]
    if kind == "register":
        kind = "unknown"
    backtraces.append({
        "addr": hx(target), "bytes": hit_by_addr[target]["instruction"]["bytes"],
        "write_instruction": hit_by_addr[target]["instruction"]["op_str"],
        "register": reg, "function_entry": target_info["function_entry"],
        "window_length": len(window), "tail_length": len(tail),
        "window_used": window_used,
        "full_function_last_definition": xref_record,
        "instructions_from_xref_def_to_write": distance,
        "last_definition_found": info["found"],
        "last_definition": {k: info.get(k) for k in
                            ("addr", "bytes", "text", "kind", "object_field",
                             "source", "chain")},
        "intervening_calls_after_def": calls_after_def,
        "call_return_unknown": kind == "unknown" and
                               any("call" in x["text"].split()[:1]
                                   for x in info.get("chain", [])),
        "tail_instructions": [compact(x) for x in tail],
    })

source_kind_counts = Counter(x["last_definition"]["kind"] for x in backtraces)
raw_category_counts = Counter()
for x in backtraces:
    k = x["last_definition"]["kind"]
    if k == "object_pointer":
        raw_category_counts["object_pointer"] += 1
    elif k == "constant":
        raw_category_counts["constant"] += 1
    elif k == "count":
        raw_category_counts["count"] += 1
    elif k == "frame_register":
        raw_category_counts["frame_register"] += 1
    else:
        raw_category_counts["unknown"] += 1

# Bounded function body detail disassembly and CFG.
fn_recs = disasm_range(FN_START, FN_END)
fn_index = {r["addr_int"]: i for i, r in enumerate(fn_recs)}
for r in fn_recs:
    r["is_target"] = r["addr_int"] in (SUCCESS_ADDR, FAIL_ADDR, RET_ADDR,
                                       BRANCH_CMP, BRANCH_JE)


def parse_branch_target(text):
    parts = text.replace(",", " ").split()
    for p in parts:
        if p.lower().startswith("0x"):
            try:
                return int(p, 16)
            except ValueError:
                pass
    return None


succ = {}
preds = defaultdict(list)
for i, r in enumerate(fn_recs):
    a = r["addr_int"]
    mn = r["mnemonic"].lower()
    nxt = fn_recs[i + 1]["addr_int"] if i + 1 < len(fn_recs) else None
    tgt = parse_branch_target(r["op_str"])
    if mn.startswith("ret"):
        out = []
    elif mn == "jmp":
        out = [tgt] if tgt in fn_index else []
    elif mn.startswith("j"):
        out = [x for x in (nxt, tgt) if x in fn_index]
    else:
        out = [nxt] if nxt in fn_index else []
    succ[a] = out
    for s in out:
        preds[s].append(a)

reachable = set()
stack = [FN_START]
while stack:
    a = stack.pop()
    if a in reachable or a not in fn_index:
        continue
    reachable.add(a)
    stack.extend(succ.get(a, []))

dom = {a: (set(reachable) if a != FN_START else {FN_START}) for a in reachable}
changed = True
while changed:
    changed = False
    for a in sorted(reachable):
        if a == FN_START:
            continue
        ps = [p for p in preds.get(a, []) if p in reachable]
        if not ps:
            continue
        new = set.intersection(*(dom[p] for p in ps)) | {a}
        if new != dom[a]:
            dom[a] = new
            changed = True


def is_jcc(a):
    return a in fn_index and fn_recs[fn_index[a]]["mnemonic"].lower().startswith("j") \
        and fn_recs[fn_index[a]]["mnemonic"].lower() != "jmp"


def write_path_info(addr):
    if addr not in fn_index:
        return {"reachable": False, "dominating_conditional_jumps": [],
                "nearest_gate": None, "window_conditional_jumps": []}
    idx = fn_index[addr]
    domj = sorted([a for a in dom.get(addr, set()) if is_jcc(a)])
    wstart = max(0, idx - 32)
    winj = [fn_recs[i]["addr"] for i in range(wstart, idx + 1)
            if fn_recs[i]["mnemonic"].lower().startswith("j")]
    return {
        "reachable": addr in reachable,
        "dominating_conditional_jumps": [hx(a) for a in domj],
        "dominating_conditional_jump_count": len(domj),
        "nearest_gate": hx(domj[-1]) if domj else None,
        "window_conditional_jumps": [hx(int(a, 16)) for a in winj],
        "window_conditional_jump_count": len(winj),
    }


success_path = write_path_info(SUCCESS_ADDR)
fail_path = write_path_info(FAIL_ADDR)


def instruction_window(lo, hi):
    return [compact(r) for r in fn_recs if lo <= r["addr_int"] <= hi]


success_preconditions = instruction_window(0x69E69F, SUCCESS_ADDR)
fail_preconditions = instruction_window(0x69E6C7, 0x69E735)
branch_records = [compact(r) for r in fn_recs
                  if r["mnemonic"].lower().startswith("j")]

fn_window_refs = []
fn_ref_counts = defaultdict(Counter)
for r in fn_recs:
    hits = [o for o in r["global_operands"]
            if o in (hx(0xB077B4), hx(0xB077B8), hx(0xB077BC))]
    if not hits:
        continue
    idx = fn_index[r["addr_int"]]
    ctx = []
    for k in range(max(0, idx - 3), min(len(fn_recs), idx + 4)):
        ctx.append({"addr": fn_recs[k]["addr"], "bytes": fn_recs[k]["bytes"],
                    "text": fn_recs[k]["mnemonic"] + " " + fn_recs[k]["op_str"],
                    "is_target": k == idx})
    source_texts = []
    dest_texts = []
    scan_hit = hit_by_addr.get(r["addr_int"])
    if scan_hit and "direction" in scan_hit:
        direction = scan_hit["direction"]
        source_texts = [o.get("text") for o in scan_hit.get("source_operands", [])]
        dest_texts = [o.get("text") for o in scan_hit.get("destination_operands", [])]
    else:
        for o in r["operands"]:
            if o["type"] == "mem" and o["globals"]:
                direction = o["access"]
                break
        else:
            direction = "unknown"
    for g in hits:
        rec = {
            "addr": r["addr"], "bytes": r["bytes"],
            "instruction": r["op_str"], "global": g,
            "direction": direction,
            "source_operands": source_texts,
            "destination_operands": dest_texts,
            "context": ctx,
        }
        fn_window_refs.append(rec)
        fn_ref_counts[g][rec["direction"]] += 1

fn_window_refs.sort(key=lambda x: int(x["addr"], 16))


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

positive_controls = {
    "four_global_refs_total": {
        "value": sum(global_counts.values()),
        "pass": sum(global_counts.values()) > 0},
    "three_write_backtrace_hits": {
        "value": sum(1 for x in backtraces if x["last_definition_found"]),
        "pass": sum(1 for x in backtraces if x["last_definition_found"]) > 0},
    "function_b4_b8_bc_refs": {
        "value": len(fn_window_refs), "pass": len(fn_window_refs) > 0},
    "two_write_path_byte_anchors": {
        "value": success_anchor_count + fail_anchor_count,
        "pass": success_anchor_count > 0 and fail_anchor_count > 0},
    "branch_condition_count": {
        "value": len(branch_records), "pass": len(branch_records) > 0},
    "entry_anchor_count": {
        "value": anchor8_count, "pass": anchor8_count > 0},
    "detail_validation_total": {
        "value": sum(1 for h in text_global_hits if h["detail_validated"]),
        "pass": all(h["detail_validated"] for h in text_global_hits)},
}

negative_controls = {}
for key, val in wrong_literal_hits.items():
    negative_controls["literal_" + key] = {"value": val, "pass": val == 0}
negative_controls["literal_deadbeef"] = {"value": dead_literal_hits,
                                         "pass": dead_literal_hits == 0}
negative_controls["fn_anchor_plus1_bytes"] = {
    "value": wrong_fn_anchor1_count, "pass": wrong_fn_anchor1_count == 0}
negative_controls["fn_anchor_plus2_bytes"] = {
    "value": wrong_fn_anchor2_count, "pass": wrong_fn_anchor2_count == 0}
for key, val in wrong_global_anchor_counts.items():
    negative_controls["global_anchor_" + key + "_bytes"] = {
        "value": val, "pass": val == 0}

conservation = {
    "global_count_sum_equals_hit_count": {
        "left": sum(global_counts.values()), "right": len(text_global_hits),
        "pass": sum(global_counts.values()) == len(text_global_hits)},
    "three_source_kind_sum": {
        "left": sum(raw_category_counts.values()), "right": len(UNRESOLVED),
        "pass": sum(raw_category_counts.values()) == len(UNRESOLVED)},
    "b4_b8_bc_ref_sum": {
        "left": sum(sum(v.values()) for v in fn_ref_counts.values()),
        "right": len(fn_window_refs),
        "pass": sum(sum(v.values()) for v in fn_ref_counts.values()) == len(fn_window_refs)},
}

# Hypotheses from measured facts only.
all_pointer = raw_category_counts.get("object_pointer", 0) == len(UNRESOLVED)
non_pointer = len(UNRESOLVED) - raw_category_counts.get("object_pointer", 0)
separable = bool(success_path["nearest_gate"] and fail_path["nearest_gate"] and
                 success_path["nearest_gate"] != fail_path["nearest_gate"])
both_writes_bc = all(
    hx(0xB077BC) in {o["global"] for o in fn_window_refs if o["addr"] == hx(a)}
    for a in (SUCCESS_ADDR, FAIL_ADDR))
success_rec = next((r for r in fn_recs if r["addr_int"] == SUCCESS_ADDR), None)
fail_rec = next((r for r in fn_recs if r["addr_int"] == FAIL_ADDR), None)


def second_operand(rec):
    if rec and len(rec["operands"]) > 1:
        return rec["operands"][1]["text"]
    return None


sources_differ = second_operand(success_rec) != second_operand(fail_rec)
hypotheses = {
    "H1_same_object_pointer": {
        "supported": all_pointer,
        "basis": "object_pointer=%d non_pointer=%d of 3 unresolved writes" %
                 (raw_category_counts.get("object_pointer", 0), non_pointer)},
    "H2_heterogeneous_state_value": {
        "supported": non_pointer > 0,
        "basis": "non_pointer_sources=%d of 3 unresolved writes" % non_pointer},
    "H3_success_failure_state_machine": {
        "supported": both_writes_bc and separable and sources_differ,
        "basis": "both_writes_target_b077bc=%s gates=%s/%s separable=%s sources_differ=%s" %
                 (both_writes_bc, success_path["nearest_gate"],
                  fail_path["nearest_gate"], separable, sources_differ)},
    "H4_static_undetermined": {
        "supported": raw_category_counts.get("unknown", 0) > 0 or
                     not (success_path["reachable"] and fail_path["reachable"]),
        "basis": "unknown_sources=%d success_reachable=%s fail_reachable=%s" %
                 (raw_category_counts.get("unknown", 0),
                  success_path["reachable"], fail_path["reachable"])},
}

raw = {
    "card": "S515-R515-A",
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
    "backtraces": backtraces,
    "source_kind_counts": dict(raw_category_counts),
    "function_body_instructions": [compact(r) for r in fn_recs],
    "function_window_refs": fn_window_refs,
    "function_ref_counts": {k: dict(v) for k, v in sorted(fn_ref_counts.items())},
    "success_path": dict(success_path, preconditions=success_preconditions,
                         byte_anchor=success_anchor, byte_anchor_count=success_anchor_count),
    "fail_path": dict(fail_path, preconditions=fail_preconditions,
                      byte_anchor=fail_anchor, byte_anchor_count=fail_anchor_count),
    "branch_instructions": branch_records,
    "branch_cmp": compact(next(r for r in fn_recs if r["addr_int"] == BRANCH_CMP)),
    "branch_je": compact(next(r for r in fn_recs if r["addr_int"] == BRANCH_JE)),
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

evidence = {
    "card": "S515-R515-A",
    "mode": "static_local_only",
    "exe_sha256": sha256,
    "exe_size": len(data),
    "image_base": hx(image_base),
    "sections": [{"name": s["name"], "va": hx(image_base + s["virtual_address"]),
                  "virtual_size": hx(s["virtual_size"])} for s in sections],
    "global_mapping": global_mapping,
    "entry_anchor": {"addr": hx(FN_START), "bytes": entry8.hex(),
                     "count": anchor8_count},
    "scan": raw["scan"],
    "global_ref_counts": raw["global_counts"],
    "direction_counts": raw["direction_counts"],
    "unresolved_write_backtraces": [
        {k: v for k, v in x.items() if k != "tail_instructions"} for x in backtraces],
    "source_kind_counts": dict(raw_category_counts),
    "function_ref_counts": raw["function_ref_counts"],
    "function_window_refs": fn_window_refs,
    "success_path": success_path,
    "fail_path": fail_path,
    "success_preconditions": success_preconditions,
    "fail_preconditions": fail_preconditions,
    "branch_instructions": branch_records,
    "branch_cmp": raw["branch_cmp"],
    "branch_je": raw["branch_je"],
    "path_byte_anchors": {"success": success_anchor, "success_count": success_anchor_count,
                          "fail": fail_anchor, "fail_count": fail_anchor_count},
    "positive_controls": positive_controls,
    "negative_controls": negative_controls,
    "conservation": conservation,
    "hypotheses": hypotheses,
    "all_positive_pass": raw["all_positive_pass"],
    "all_negative_pass": raw["all_negative_pass"],
    "all_conservation_pass": raw["all_conservation_pass"],
    "win_main_dynamic_needed": [
        "runtime identity of any unresolved ebx/esi/frame-register source",
        "whether object_pointer sources across functions share one object class",
        "runtime success/failure semantics of the b077bc state writes",
    ],
}
evidence_path = OUT / "evidence.json"
evidence_path.write_text(json.dumps(evidence, indent=2, ensure_ascii=False), encoding="utf-8")

print("card=S515-R515-A mode=%s" % raw["scan"]["mode"])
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
print("backtrace_count=%d source_kind_counts=%s conservation=%s" % (
    len(backtraces), json.dumps(dict(raw_category_counts), sort_keys=True),
    all(x["pass"] for x in conservation.values())))
for x in backtraces:
    d = x["last_definition"]
    print("backtrace=%s reg=%s insn=%s window=%d tail=%d found=%s def=%s defbytes=%s"
          " deftext=%s kind=%s field=%s source=%s calls_after=%d chain=%s"
          " xref_def=%s xref_text=%s xref_distance=%s" % (
              x["addr"], x["register"], x["write_instruction"], x["window_length"],
              x["tail_length"], x["last_definition_found"], d["addr"], d["bytes"],
              d["text"], d["kind"], d["object_field"], d["source"],
              x["intervening_calls_after_def"],
              ";".join("%s:%s" % (c["addr"], c["text"]) for c in d["chain"]),
              x["full_function_last_definition"]["addr"],
              x["full_function_last_definition"]["text"],
              x["instructions_from_xref_def_to_write"]))
for x in backtraces:
    print("tail=%s %s" % (x["addr"], ";".join("%s:%s" % (i["addr"], i["text"])
                                              for i in x["tail_instructions"])))
print("fn_ref_counts=%s total=%d" % (
    json.dumps(raw["function_ref_counts"], sort_keys=True), len(fn_window_refs)))
for r in fn_window_refs:
    print("fn_ref=%s global=%s bytes=%s insn=%s polarity=%s src=%s dst=%s ctx=%s" % (
        r["addr"], r["global"], r["bytes"], r["instruction"], r["direction"],
        ",".join(r["source_operands"]), ",".join(r["destination_operands"]),
        ";".join(x["addr"] + ":" + x["text"] + ("*" if x["is_target"] else "")
                 for x in r["context"])))
print("branch_cmp=%s branch_je=%s" % (raw["branch_cmp"], raw["branch_je"]))
print("branches=%s" % ";".join("%s:%s" % (b["addr"], b["text"]) for b in branch_records))
print("success_path=%s" % json.dumps(success_path, sort_keys=True))
print("fail_path=%s" % json.dumps(fail_path, sort_keys=True))
for name, rows in (("success_preconditions", success_preconditions),
                   ("fail_preconditions", fail_preconditions)):
    print("%s=%s" % (name, ";".join("%s:%s:%s" % (i["addr"], i["bytes"], i["text"])
                                    for i in rows)))
print("anchors=success:%s:%d fail:%s:%d" % (
    success_anchor, success_anchor_count, fail_anchor, fail_anchor_count))
print("positive_controls=%s" % json.dumps(positive_controls, sort_keys=True))
print("negative_controls=%s" % json.dumps(negative_controls, sort_keys=True))
print("conservation=%s" % json.dumps(conservation, sort_keys=True))
print("hypotheses=%s" % json.dumps(hypotheses, sort_keys=True))
print("all_positive_pass=%s all_negative_pass=%s all_conservation_pass=%s" % (
    raw["all_positive_pass"], raw["all_negative_pass"], raw["all_conservation_pass"]))
print("raw_results=%s evidence=%s" % (raw_path, evidence_path))
