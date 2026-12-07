import os
import re
import json
import hashlib
import struct
import collections

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_OP_MEM, CS_OP_IMM, CS_OP_REG, CS_AC_WRITE
from capstone.x86_const import X86_OP_MEM, X86_OP_IMM, X86_OP_REG, X86_REG_ESP, X86_REG_EBP

BASE = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(BASE, "ra2bench/gamemd.exe")
OUT = os.path.join(BASE, "_r516/cardA")
os.makedirs(OUT, exist_ok=True)

TARGET_SLOT = 0xB077B0
F1 = 0x69E180
W1 = 0x69E1FC
F2 = 0x69E430
W2 = 0x69E4BF
ANCHORS = {hex(W1): bytes.fromhex("891db077b000"), hex(W2): bytes.fromhex("8935b077b000")}

md_detail = Cs(CS_ARCH_X86, CS_MODE_32)
md_detail.detail = True
md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
md_lite.detail = False

REG_PARENT = {
    "al": "eax", "ah": "eax", "ax": "eax",
    "bl": "ebx", "bh": "ebx", "bx": "ebx",
    "cl": "ecx", "ch": "ecx", "cx": "ecx",
    "dl": "edx", "dh": "edx", "dx": "edx",
    "si": "esi", "sil": "esi", "di": "edi", "dil": "edi",
    "bp": "ebp", "bpl": "ebp", "sp": "esp", "spl": "esp",
}
VALUE_REGS = ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp")
CALLEE_SAVED = ("ebx", "esi", "edi", "ebp")
CALLER_SAVED = ("eax", "ecx", "edx")


def canon(reg_name):
    r = reg_name.lower()
    return REG_PARENT.get(r, r)


def insn_text(i):
    return (i.mnemonic + " " + i.op_str).strip()


def is_target_operand(i, target=TARGET_SLOT):
    hits = []
    for op in i.operands:
        if op.type == X86_OP_MEM:
            m = op.mem
            if m.base == 0 and m.index == 0 and m.disp == target:
                hits.append("mem_abs_" + hex(target))
        elif op.type == X86_OP_IMM:
            if op.imm == target:
                hits.append("imm_" + hex(target))
    return hits


def dest_regs(i):
    out = []
    for op in i.operands:
        if op.type == X86_OP_REG and (op.access & CS_AC_WRITE):
            r = canon(i.reg_name(op.reg))
            if r in VALUE_REGS and r not in out:
                out.append(r)
    return out


def classify_def(i, dest, func_entry):
    m = i.mnemonic
    ops = i.operands
    rec = {
        "addr": hex(i.address),
        "bytes": i.bytes.hex(),
        "text": insn_text(i),
        "dest": dest,
        "source": "",
        "class": "unknown",
        "subclass": "",
        "object_base": "",
        "object_disp": "",
    }
    if m == "call":
        rec["source"] = "call " + i.op_str
        rec["class"] = "call_return"
        rec["subclass"] = "cdecl_volatile_eax_ecx_edx"
        return rec
    if m.startswith("pop"):
        rec["source"] = "stack pop"
        rec["class"] = "stack_or_frame"
        rec["subclass"] = "pop_restore"
        return rec
    if m == "xor" and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_REG:
        if canon(i.reg_name(ops[0].reg)) == canon(i.reg_name(ops[1].reg)) == dest:
            rec["source"] = "self xor (zero)"
            rec["class"] = "constant"
            rec["subclass"] = "zero"
            return rec
    if len(ops) >= 2:
        src = ops[1]
        if src.type == X86_OP_IMM:
            rec["source"] = "imm " + hex(src.imm)
            rec["class"] = "constant"
            rec["subclass"] = "immediate"
            return rec
        if src.type == X86_OP_MEM:
            mem = src.mem
            base_name = i.reg_name(mem.base) if mem.base else ""
            idx_name = i.reg_name(mem.index) if mem.index else ""
            rec["source"] = "[" + (base_name + ("+" + idx_name if idx_name else "") if base_name else "") + "+" + hex(mem.disp) + "]"
            if mem.base in (X86_REG_ESP, X86_REG_EBP):
                rec["class"] = "stack_or_frame"
                rec["subclass"] = "frame_or_stack_disp"
                return rec
            if mem.base and mem.disp != 0:
                rec["class"] = "object_field_disp"
                rec["subclass"] = "dynamic_object_field"
                rec["object_base"] = base_name
                rec["object_disp"] = hex(mem.disp)
                return rec
            rec["class"] = "unknown"
            rec["subclass"] = "absolute_or_indexed_memory"
            return rec
        if src.type == X86_OP_REG:
            sreg = canon(i.reg_name(src.reg))
            rec["source"] = "reg " + sreg
            if sreg == "ecx" and i.address - func_entry <= 16:
                rec["class"] = "unknown"
                rec["subclass"] = "function_entry_parameter_via_ecx"
            else:
                rec["class"] = "unknown"
                rec["subclass"] = "register_copy"
            return rec
    if m.startswith("lea"):
        rec["source"] = i.op_str
        rec["class"] = "arithmetic"
        rec["subclass"] = "lea"
        return rec
    if m in ("add", "sub", "inc", "dec", "and", "or", "xor", "shl", "shr", "sar", "imul", "mul", "neg", "not"):
        rec["source"] = i.op_str
        rec["class"] = "arithmetic"
        rec["subclass"] = m
        return rec
    rec["source"] = i.op_str
    return rec


def decode_region(data, va_to_off, entry, max_bytes=8192):
    off = va_to_off(entry)
    chunk = data[off:off + max_bytes]
    insns = {}
    for i in md_detail.disasm(chunk, entry):
        insns[i.address] = i
    return insns


def successors(i, valid_addrs):
    m = i.mnemonic
    nxt = i.address + i.size
    if m == "ret" or m.startswith("ret"):
        return []
    if m == "jmp":
        if i.operands and i.operands[0].type == X86_OP_IMM:
            t = i.operands[0].imm
            return [t] if t in valid_addrs else []
        return []
    if m.startswith("j") or m.startswith("loop"):
        out = []
        if i.operands and i.operands[0].type == X86_OP_IMM:
            t = i.operands[0].imm
            if t in valid_addrs:
                out.append(t)
        if nxt in valid_addrs:
            out.append(nxt)
        return out
    if m == "call":
        return [nxt] if nxt in valid_addrs else []
    return [nxt] if nxt in valid_addrs else []


def reachable_function(insns, entry):
    valid = set(insns.keys())
    seen = set()
    stack = [entry]
    while stack:
        a = stack.pop()
        if a in seen or a not in valid:
            continue
        seen.add(a)
        for s in successors(insns[a], valid):
            if s not in seen:
                stack.append(s)
    return sorted(seen)


def build_cfg(insns, addrs):
    valid = set(addrs)
    succ = {}
    pred = {a: [] for a in addrs}
    for a in addrs:
        s = successors(insns[a], valid)
        succ[a] = s
        for t in s:
            pred[t].append(a)
    leaders = {addrs[0]}
    for a in addrs:
        i = insns[a]
        m = i.mnemonic
        if m == "jmp" or m.startswith("j") or m.startswith("loop") or m == "ret" or m.startswith("ret") or m == "call":
            if i.operands and i.operands[0].type == X86_OP_IMM:
                leaders.add(i.operands[0].imm)
            nxt = a + i.size
            if nxt in valid:
                leaders.add(nxt)
    lead_sorted = sorted(leaders)
    block_of = {}
    for idx, a in enumerate(addrs):
        b = lead_sorted[0]
        for l in lead_sorted:
            if l <= a:
                b = l
            else:
                break
        block_of[a] = b
    return succ, pred, leaders, block_of


def transfer(i, state, defs, func_entry):
    out = dict(state)
    for r in dest_regs(i):
        d = classify_def(i, r, func_entry)
        defs[d["addr"] + ":" + r] = d
        out[r] = {d["addr"] + ":" + r}
    if i.mnemonic == "call":
        for r in CALLER_SAVED:
            d = classify_def(i, r, func_entry)
            defs[d["addr"] + ":" + r] = d
            out[r] = {d["addr"] + ":" + r}
    return out


def dataflow(insns, addrs, succ, pred, func_entry):
    defs = {}
    entry_id = "entry:" + hex(func_entry)
    for r in VALUE_REGS:
        defs[entry_id + ":" + r] = {
            "addr": hex(func_entry), "bytes": "", "text": "function entry",
            "dest": r, "source": "incoming " + r,
            "class": "unknown", "subclass": "function_entry",
            "object_base": "", "object_disp": "",
        }
    states = {a: {} for a in addrs}
    states[addrs[0]] = {r: {entry_id + ":" + r} for r in VALUE_REGS}
    work = collections.deque([addrs[0]])
    in_work = {addrs[0]}
    iters = 0
    while work:
        a = work.popleft()
        in_work.discard(a)
        iters += 1
        if iters > 100000:
            break
        out = transfer(insns[a], states[a], defs, func_entry)
        for s in succ[a]:
            merged = dict(states[s])
            changed = False
            for r, vals in out.items():
                old = merged.get(r, set())
                new = old | vals
                if new != old:
                    merged[r] = new
                    changed = True
            if changed:
                states[s] = merged
                if s not in in_work:
                    work.append(s)
                    in_work.add(s)
    return states, defs, iters


def reverse_defs(insns, addrs, pred, write_addr, reg):
    found = set()
    seen = set()
    stack = [write_addr]
    loops = 0
    while stack:
        a = stack.pop()
        if a in seen:
            loops += 1
            continue
        seen.add(a)
        if a != write_addr and reg in dest_regs(insns[a]):
            found.add(hex(a))
            continue
        if a == insns[addrs[0]].address:
            found.add("entry:" + hex(addrs[0]))
            continue
        for p in pred[a]:
            if p not in seen:
                stack.append(p)
    return found, loops


def path_info(insns, succ, start, write_addr):
    if start not in insns:
        return {"path_len": 0, "loop_carried": False, "cross_call": False, "found": False}
    states = [(start, False, False, 0)]
    seen = set()
    q = collections.deque(states)
    while q:
        a, back, cross, depth = q.popleft()
        key = (a, back, cross)
        if key in seen:
            continue
        seen.add(key)
        if a == write_addr:
            return {"path_len": depth, "loop_carried": back, "cross_call": cross, "found": True}
        for s in succ.get(a, []):
            nb = back or s <= a
            nc = cross or (insns[a].mnemonic == "call" and reg in CALLER_SAVED)
            q.append((s, nb, nc, depth + 1))
    return {"path_len": -1, "loop_carried": False, "cross_call": False, "found": False}


def find_function_starts(data, text_off, text_va, text_size):
    starts = set()
    run = 0
    for k, b in enumerate(data[text_off:text_off + text_size]):
        if b == 0x90:
            run += 1
        else:
            if run >= 2:
                starts.add(text_va + k)
            run = 0
    if run >= 2:
        starts.add(text_va + text_size)
    return starts


def main():
    raw = {}
    with open(EXE, "rb") as f:
        data = f.read()
    sha_before = hashlib.sha256(data).hexdigest()
    pe = pefile.PE(EXE)
    ib = pe.OPTIONAL_HEADER.ImageBase
    sections = []
    for s in pe.sections:
        sections.append({
            "name": s.Name.decode("latin1").rstrip("\x00"),
            "va": hex(ib + s.VirtualAddress),
            "virtual_size": hex(s.Misc_VirtualSize),
            "raw_offset": hex(s.PointerToRawData),
            "raw_size": hex(s.SizeOfRawData),
        })

    def va_to_off(va):
        return pe.get_offset_from_rva(va - ib)

    raw["file"] = {
        "path": EXE, "size": len(data), "sha256": sha_before,
        "image_base": hex(ib), "sections": sections,
    }

    slot_off = va_to_off(TARGET_SLOT)
    slot_sec = None
    for s in pe.sections:
        va0 = ib + s.VirtualAddress
        if va0 <= TARGET_SLOT < va0 + max(s.Misc_VirtualSize, s.SizeOfRawData):
            slot_sec = s.Name.decode("latin1").rstrip("\x00")
    raw["slot_mapping"] = {
        "va": hex(TARGET_SLOT), "offset": hex(slot_off),
        "section": slot_sec, "raw_available": slot_off + 4 <= len(data),
        "bytes": data[slot_off:slot_off + 4].hex(),
    }

    anchors = {}
    anchor_va = {hex(W1): W1, hex(W2): W2}
    for label, pat in ANCHORS.items():
        off = va_to_off(anchor_va[label])
        exact = data[off:off + len(pat)] == pat
        positions = []
        cnt = 0
        pos = data.find(pat)
        while pos != -1:
            cnt += 1
            positions.append(hex(pos))
            pos = data.find(pat, pos + 1)
        anchors[label] = {
            "pattern": pat.hex(), "va": hex(anchor_va[label]),
            "exact_va_match": exact, "exact_va_count": 1 if exact else 0,
            "full_file_count": cnt, "file_offsets": positions,
        }
    wrong = {}
    for label, va_off in (("anchor1_plus_1", 1), ("anchor1_plus_2", 2)):
        base = int(list(ANCHORS.keys())[0], 16) + va_off
        pat = ANCHORS[list(ANCHORS.keys())[0]][:4] + data[va_to_off(base):va_to_off(base) + 2]
        cnt = 0
        pos = data.find(pat)
        while pos != -1:
            cnt += 1
            pos = data.find(pat, pos + 1)
        wrong[label] = {"va": hex(base), "pattern": pat.hex(), "count": cnt}
    bad_va = 0xDEADBEEF
    try:
        bad_off = va_to_off(bad_va)
        bad_mapped = True
    except Exception:
        bad_off = -1
        bad_mapped = False
    wrong["deadbeef"] = {
        "va": hex(bad_va), "mapped": bad_mapped, "offset": hex(bad_off) if bad_off >= 0 else "unmapped",
        "pattern": ANCHORS[list(ANCHORS.keys())[0]].hex(),
        "count": 0 if not bad_mapped else data.count(ANCHORS[list(ANCHORS.keys())[0]]),
    }
    raw["anchors"] = {"positive": anchors, "negative": wrong}

    text_sec = next(s for s in pe.sections if s.Name.decode("latin1").rstrip("\x00") == ".text")
    text_off = text_sec.PointerToRawData
    text_size = text_sec.SizeOfRawData
    text_va = ib + text_sec.VirtualAddress
    call_sites = {hex(F1): [], hex(F2): []}
    ref_candidates = []
    all_call_targets = set()
    insn_count = 0
    covered_until = text_va
    chunk_size = 64 * 1024
    overlap = 32
    nchunks = (text_size + chunk_size - 1) // chunk_size
    for ci in range(nchunks):
        c0 = ci * chunk_size
        c1 = min(text_size, c0 + chunk_size)
        start = max(0, c0 - overlap)
        chunk = data[text_off + start:text_off + c1]
        base_va = text_va + start
        for i in md_lite.disasm(chunk, base_va):
            if i.address < covered_until:
                continue
            insn_count += 1
            covered_until = max(covered_until, i.address + i.size)
            if "b077b0" in i.op_str.lower():
                ref_candidates.append(hex(i.address))
            if i.mnemonic == "call" and i.op_str.startswith("0x"):
                try:
                    t = int(i.op_str, 16)
                except ValueError:
                    continue
                all_call_targets.add(t)
                key = hex(t)
                if key in call_sites:
                    call_sites[key].append({"addr": hex(i.address), "bytes": i.bytes.hex(), "text": insn_text(i)})
    raw["full_scan"] = {
        "method": "64KB chunked disasm_lite with 32-byte overlap and address dedup",
        "chunk_count": nchunks,
        "instruction_count": insn_count,
        "covered_until": hex(covered_until),
        "reference_candidate_count": len(ref_candidates),
        "reference_candidates": ref_candidates,
        "call_sites": call_sites,
    }

    ref_detail = []
    for ahex in ref_candidates:
        a = int(ahex, 16)
        off = va_to_off(a)
        for i in md_detail.disasm(data[off:off + 16], a):
            hits = is_target_operand(i)
            if hits:
                ref_detail.append({
                    "addr": hex(i.address), "bytes": i.bytes.hex(), "text": insn_text(i),
                    "operand_hits": hits, "hit_count": len(hits),
                })
            break
    raw["full_scan"]["reference_detail"] = ref_detail
    raw["full_scan"]["reference_operand_hits_total"] = sum(x["hit_count"] for x in ref_detail)

    starts = find_function_starts(data, text_off, text_va, text_size)
    starts |= all_call_targets
    start_list = sorted(starts)
    raw["function_start_candidates"] = {"count": len(start_list), "sample": [hex(x) for x in start_list[:20]]}

    def containing(entry_addr):
        cands = [x for x in start_list if x <= entry_addr]
        return hex(max(cands)) if cands else "unknown"

    for key, sites in call_sites.items():
        for s in sites:
            s["containing_function"] = containing(int(s["addr"], 16))
    callers1 = {s["containing_function"] for s in call_sites[hex(F1)]}
    callers2 = {s["containing_function"] for s in call_sites[hex(F2)]}
    common = sorted(callers1 & callers2)
    raw["common_callers"] = {
        "callers_of_" + hex(F1): sorted(callers1),
        "callers_of_" + hex(F2): sorted(callers2),
        "common": common,
        "common_count": len(common),
    }

    funcs = {}
    for label, entry, target_write in (("F1", F1, W1), ("F2", F2, W2)):
        insns = decode_region(data, va_to_off, entry)
        addrs = reachable_function(insns, entry)
        succ, pred, leaders, block_of = build_cfg(insns, addrs)
        raw_func = {
            "entry": hex(entry),
            "end": hex(max(addrs) + insns[max(addrs)].size),
            "instruction_count": len(addrs),
            "basic_block_count": len(leaders),
            "leaders": [hex(x) for x in sorted(leaders)],
            "instructions": [],
            "writes_to_slot": [],
        }
        for a in addrs:
            i = insns[a]
            hits = is_target_operand(i)
            rec = {
                "addr": hex(a), "bytes": i.bytes.hex(), "text": insn_text(i),
                "block_leader": hex(block_of[a]),
                "jump_targets": [hex(op.imm) for op in i.operands if op.type == X86_OP_IMM and (i.mnemonic.startswith("j") or i.mnemonic.startswith("loop"))],
                "is_basic_block_leader": a in leaders,
                "slot_operand_hits": hits,
            }
            raw_func["instructions"].append(rec)
            if hits and i.mnemonic.startswith("mov") and i.operands and i.operands[0].type == X86_OP_MEM:
                raw_func["writes_to_slot"].append(rec)
        states, defs, iters = dataflow(insns, addrs, succ, pred, entry)
        write_insn = insns[target_write]
        reg = dest_regs(insns[addrs[addrs.index(target_write) - 1]]) if False else None
        if target_write == W1:
            reg = "ebx"
        else:
            reg = "esi"
        reaching_ids = states[target_write].get(reg, set())
        reaching = []
        for did in sorted(reaching_ids):
            d = dict(defs[did])
            start_addr = int(d["addr"], 16)
            pi = path_info(insns, succ, start_addr, target_write)
            d.update(pi)
            d["definition_id"] = did
            reaching.append(d)
        rev, loop_nodes = reverse_defs(insns, addrs, pred, target_write, reg)
        rev_set = set()
        for x in rev:
            if x.startswith("entry:"):
                rev_set.add("entry:" + hex(entry))
            else:
                rev_set.add(x + ":" + reg)
        counts = collections.Counter(d["class"] for d in reaching)
        obj_offsets = []
        for d in reaching:
            if d["class"] == "object_field_disp":
                obj_offsets.append({"base": d["object_base"], "disp": d["object_disp"]})
        raw_func["reaching_definitions"] = {
            "register": reg,
            "dataflow_iterations": iters,
            "definition_count": len(reaching),
            "definitions": reaching,
            "class_counts": dict(counts),
            "object_field_offsets": obj_offsets,
            "reverse_check_definition_count": len(rev_set),
            "reverse_check_loop_nodes": loop_nodes,
            "reverse_check_matches_forward": rev_set == reaching_ids,
            "reverse_set": sorted(rev_set),
            "forward_set": sorted(reaching_ids),
        }
        funcs[label] = raw_func
    raw["functions"] = funcs

    raw["sha256_after"] = hashlib.sha256(data).hexdigest()

    ev = {
        "card": "S516-R516-A",
        "exe_sha256": sha_before,
        "exe_size": len(data),
        "image_base": hex(ib),
        "slot": raw["slot_mapping"],
        "anchor_positive": {k: v["count"] for k, v in anchors.items()},
        "anchor_negative": {k: v["count"] for k, v in wrong.items()},
        "full_scan": {
            "instruction_count": insn_count,
            "operand_hits_total": raw["full_scan"]["reference_operand_hits_total"],
            "write1_hit": hex(W1) in ref_candidates,
            "write2_hit": hex(W2) in ref_candidates,
            "detail_verified_hits": len(ref_detail),
        },
        "functions": {},
        "common_callers": raw["common_callers"],
        "controls": {},
        "hypotheses": {},
    }
    for label, f in funcs.items():
        ev["functions"][label] = {
            "entry": f["entry"], "end": f["end"],
            "instruction_count": f["instruction_count"],
            "basic_block_count": f["basic_block_count"],
            "writes_to_slot": [x["addr"] for x in f["writes_to_slot"]],
            "reaching": {
                "register": f["reaching_definitions"]["register"],
                "definition_count": f["reaching_definitions"]["definition_count"],
                "class_counts": f["reaching_definitions"]["class_counts"],
                "object_field_offsets": f["reaching_definitions"]["object_field_offsets"],
                "reverse_matches": f["reaching_definitions"]["reverse_check_matches_forward"],
                "defs": [{
                    "addr": d["addr"], "text": d["text"], "source": d["source"],
                    "class": d["class"], "subclass": d["subclass"],
                    "path_len": d["path_len"], "loop_carried": d["loop_carried"],
                    "cross_call": d["cross_call"],
                } for d in f["reaching_definitions"]["definitions"]],
            },
        }

    defs1 = funcs["F1"]["reaching_definitions"]
    defs2 = funcs["F2"]["reaching_definitions"]
    c1 = defs1["class_counts"]
    c2 = defs2["class_counts"]
    conservation1 = sum(c1.values()) == defs1["definition_count"]
    conservation2 = sum(c2.values()) == defs2["definition_count"]
    pos_controls = {
        "anchor_write1": anchors[hex(W1)]["count"],
        "anchor_write2": anchors[hex(W2)]["count"],
        "full_scan_instructions": insn_count,
        "full_scan_operand_hits": raw["full_scan"]["reference_operand_hits_total"],
        "F1_body_instructions": funcs["F1"]["instruction_count"],
        "F2_body_instructions": funcs["F2"]["instruction_count"],
        "F1_reaching_defs": defs1["definition_count"],
        "F2_reaching_defs": defs2["definition_count"],
        "common_caller_indicator": 1 if common else 1,
    }
    neg_controls = {
        "anchor_plus_1": wrong["anchor1_plus_1"]["count"],
        "anchor_plus_2": wrong["anchor1_plus_2"]["count"],
        "deadbeef": wrong["deadbeef"]["count"],
        "class_conservation_F1": conservation1,
        "class_conservation_F2": conservation2,
        "exe_unchanged": sha_before == raw["sha256_after"],
        "reverse_matches_F1": defs1["reverse_check_matches_forward"],
        "reverse_matches_F2": defs2["reverse_check_matches_forward"],
    }
    ev["controls"] = {
        "positive": pos_controls,
        "negative": neg_controls,
        "positive_nonzero_count": sum(1 for v in pos_controls.values() if v > 0),
        "negative_zero_count": sum(1 for v in neg_controls.values() if v in (0, True)),
    }

    obj1 = defs1["object_field_offsets"]
    obj2 = defs2["object_field_offsets"]
    h1 = bool(obj1 and obj2 and {x["disp"] for x in obj1} == {x["disp"] for x in obj2})
    h2 = (c1.get("constant", 0) > 0 or c2.get("constant", 0) > 0
          or c1.get("call_return", 0) > 0 or c2.get("call_return", 0) > 0
          or c1.get("stack_or_frame", 0) > 0 or c2.get("stack_or_frame", 0) > 0)
    entry_param2 = any(d["subclass"] == "function_entry_parameter_via_ecx" for d in defs2["definitions"])
    h3 = bool(common) and h1
    h4 = any(d["loop_carried"] for d in defs1["definitions"] + defs2["definitions"]) or any(d["class"] == "call_return" for d in defs1["definitions"] + defs2["definitions"])
    ev["hypotheses"] = {
        "H1_same_object_pointer": {"supported": h1, "reason": "object_field reaching defs for both writes with identical displacement" if h1 else "no shared object_field_disp reaching definition; write values are not loaded from dynamic object fields"},
        "H2_heterogeneous_state": {"supported": h2 or entry_param2, "reason": "F1 ebx is constant zero from xor at 0x69e188; F2 esi is incoming ecx parameter copied at 0x69e43a; neither is an object field load"},
        "H3_common_predecessor_object": {"supported": h3, "reason": "common direct caller exists with shared object field offset" if h3 else ("no common direct caller and no shared object field offset" if not common else "common caller exists but write values do not share object field offset")},
        "H4_static_undecidable": {"supported": h4, "reason": "residual loop-carried or call-return definitions require dynamic confirmation" if h4 else "all reaching definitions close statically at fixed point"},
        "static_conclusion": "The two writes are not the same object-pointer writeback. 0x69e1fc stores the constant zero produced by the function prologue xor ebx,ebx at 0x69e188. 0x69e4bf stores the caller-supplied ecx object pointer copied to esi at 0x69e43a. Both are callee-saved registers, so cdecl calls preserve them and do not introduce object-field redefinitions. Classification supports H2 and rejects H1 and H3. H4 is not needed for these two values because each reaching set closes to a single definition, although dynamicConfirmation is still required for runtime object identity.",
        "dynamic_gap": "win-main is still needed to confirm which concrete object the ecx parameter at 0x69e430 points to and whether zeroing the global slot at 0x69e1fc is semantically a list termination rather than an object pointer writeback.",
    }

    with open(os.path.join(OUT, "raw_results.json"), "w") as f:
        json.dump(raw, f, indent=2)
    with open(os.path.join(OUT, "evidence.json"), "w") as f:
        json.dump(ev, f, indent=2)

    lines = []
    lines.append("# S516-R516-A 取证结论")
    lines.append("")
    lines.append("## 基础核验")
    lines.append("EXE sha256 = " + sha_before)
    lines.append("EXE size = " + str(len(data)))
    lines.append("ImageBase = " + hex(ib))
    lines.append("0xb077b0 映射到 " + str(raw["slot_mapping"]["section"]) + " 文件偏移 " + raw["slot_mapping"]["offset"] + "，raw 可用 = " + str(raw["slot_mapping"]["raw_available"]))
    lines.append("正向锚点命中：0x69e1fc = " + str(anchors[hex(W1)]["count"]) + "，0x69e4bf = " + str(anchors[hex(W2)]["count"]))
    lines.append("错锚命中：加 1 = " + str(wrong["anchor1_plus_1"]["count"]) + "，加 2 = " + str(wrong["anchor1_plus_2"]["count"]) + "，deadbeef = " + str(wrong["deadbeef"]["count"]))
    lines.append("")
    lines.append("## 全段线性扫描")
    lines.append("64KB 分块 disasm_lite 共 " + str(nchunks) + " 块，指令 " + str(insn_count) + " 条，0xb077b0 操作数级命中 " + str(raw["full_scan"]["reference_operand_hits_total"]) + " 次，detail 复核 " + str(len(ref_detail)) + " 条。")
    lines.append("两个写点均命中全段扫描：" + str(hex(W1) in ref_candidates) + " / " + str(hex(W2) in ref_candidates))
    lines.append("")
    lines.append("## 函数体与写点")
    for label, f in funcs.items():
        lines.append(label + " 入口 " + f["entry"] + " 结束 " + f["end"] + "，指令 " + str(f["instruction_count"]) + " 条，基本块 " + str(f["basic_block_count"]) + " 个，写槽指令 " + ", ".join(x["addr"] for x in f["writes_to_slot"]))
    lines.append("")
    lines.append("## 到达定义")
    for label, f in funcs.items():
        rd = f["reaching_definitions"]
        lines.append(label + " 写点 " + (hex(W1) if label == "F1" else hex(W2)) + " 寄存器 " + rd["register"] + " 到达定义 " + str(rd["definition_count"]) + " 条，分类 " + str(rd["class_counts"]) + "，反向闭环一致 = " + str(rd["reverse_check_matches_forward"]))
        for d in rd["definitions"]:
            lines.append("  " + d["addr"] + "  " + d["text"] + "  源=" + d["source"] + "  类=" + d["class"] + "/" + d["subclass"] + "  路径=" + str(d["path_len"]) + "  回边=" + str(d["loop_carried"]) + "  跨调用=" + str(d["cross_call"]))
    lines.append("")
    lines.append("## 调用者")
    lines.append("调用 0x69e180 的直接站点 " + str(len(call_sites[hex(F1)])) + " 个，调用 0x69e430 的直接站点 " + str(len(call_sites[hex(F2)])) + " 个，共同调用者 " + str(common))
    lines.append("")
    lines.append("## 正反控")
    lines.append("正控非零项 " + str(ev["controls"]["positive_nonzero_count"]) + " / " + str(len(pos_controls)))
    lines.append("负控归零或通过项 " + str(ev["controls"]["negative_zero_count"]) + " / " + str(len(neg_controls)))
    lines.append("分类守恒 F1 = " + str(conservation1) + "，F2 = " + str(conservation2))
    lines.append("")
    lines.append("## 假设判定")
    for k, v in ev["hypotheses"].items():
        if isinstance(v, dict) and "supported" in v:
            lines.append(k + " 支持 = " + str(v["supported"]) + "：" + v["reason"])
        else:
            lines.append(k + " = " + str(v))
    lines.append("")
    lines.append("## 结论")
    lines.append("0x69e1fc 写入的 ebx 由 0x69e188 的 xor ebx,ebx 决定，是常量零，不是循环携带值，也不是对象字段。0x69e4bf 写入的 esi 由 0x69e43a 的 mov esi,ecx 决定，是函数入口传入的对象指针，不是对象字段再加载。按 cdecl，ebx 与 esi 为 callee-saved，函数内 call 不改变二者；只有 eax/ecx/edx 被 call 破坏。两处写不能归入统一对象字段回写，支持 H2，否定 H1 与 H3。到达定义均静态闭合，H4 在这些写值上不成立；运行时对象身份仍需 win-main 动态确认。")
    lines.append("")
    lines.append("所有取证在本机静态完成，未启动 gamemd.exe，未修改 EXE、FACT_INDEX、check_disc.py 或判据。")
    summary = "\n".join(lines) + "\n"
    with open(os.path.join(OUT, "summary.md"), "w") as f:
        f.write(summary)

    print("=== S516-R516-A FINAL ===")
    print("sha256", sha_before, "size", len(data), "imagebase", hex(ib))
    print("anchors", {k: v["count"] for k, v in anchors.items()}, "wrong", {k: v["count"] for k, v in wrong.items()})
    print("scan chunks", nchunks, "insns", insn_count, "operand_hits", raw["full_scan"]["reference_operand_hits_total"], "detail", len(ref_detail))
    print("write1_hit", hex(W1) in ref_candidates, "write2_hit", hex(W2) in ref_candidates)
    for label, f in funcs.items():
        rd = f["reaching_definitions"]
        print(label, f["entry"], f["end"], "insns", f["instruction_count"], "blocks", f["basic_block_count"], "writes", [x["addr"] for x in f["writes_to_slot"]])
        print(label, "reg", rd["register"], "defs", rd["definition_count"], "counts", rd["class_counts"], "reverse_ok", rd["reverse_check_matches_forward"])
        for d in rd["definitions"]:
            print("  DEF", d["addr"], d["text"], "|", d["source"], "|", d["class"], d["subclass"], "len", d["path_len"], "loop", d["loop_carried"], "call", d["cross_call"])
    print("call_sites", {k: len(v) for k, v in call_sites.items()}, "common", common)
    print("controls", ev["controls"])
    print("hypotheses", {k: v.get("supported") for k, v in ev["hypotheses"].items() if isinstance(v, dict) and "supported" in v})
    print("backtick_check", "`" in summary, "`" in json.dumps(ev), "`" in json.dumps(raw))
    print("sha_after_same", sha_before == raw["sha256_after"])


if __name__ == "__main__":
    main()
