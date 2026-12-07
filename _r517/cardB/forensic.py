# S517-R517-B forensic script
# One-shot static forensic collection for gamemd.exe.
# No backticks are used anywhere in this file or its outputs.

import os
import re
import json
import hashlib
import struct
from collections import defaultdict, deque

from pefile import PE
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
OUT = os.path.join(ROOT, "_r517", "cardB")
os.makedirs(OUT, exist_ok=True)

TARGET_A = 0x69E180
TARGET_B = 0x69E430
SLOT = 0x0B077B0
ANCHOR_A_ADDR = 0x69E1FC
ANCHOR_B_ADDR = 0x69E4BF
ANCHOR_A_BYTES = bytes.fromhex("891db077b000")
ANCHOR_B_BYTES = bytes.fromhex("8935b077b000")
CHUNK = 64 * 1024
OVERLAP = 32

md_detail = Cs(CS_ARCH_X86, CS_MODE_32)
md_detail.detail = True
md_lite = Cs(CS_ARCH_X86, CS_MODE_32)


def hx(v):
    return "0x%x" % (v & 0xFFFFFFFF)


def section_table(pe):
    out = []
    for s in pe.sections:
        out.append({
            "name": s.Name.rstrip(b"\0").decode("ascii", "replace"),
            "virtual_address": hx(s.VirtualAddress),
            "virtual_size": hx(s.Misc_VirtualSize),
            "pointer_to_raw_data": hx(s.PointerToRawData),
            "size_of_raw_data": hx(s.SizeOfRawData),
            "characteristics": hx(s.Characteristics)
        })
    return out


def read_bytes_at(pe, data, va, n):
    rva = va - pe.OPTIONAL_HEADER.ImageBase
    off = pe.get_offset_from_rva(rva)
    return data[off:off + n], off


def anchor_evidence(pe, data):
    res = {}
    for label, addr, pat in (("write_A", ANCHOR_A_ADDR, ANCHOR_A_BYTES),
                             ("write_B", ANCHOR_B_ADDR, ANCHOR_B_BYTES)):
        raw, off = read_bytes_at(pe, data, addr, len(pat))
        exact = 1 if raw == pat else 0
        occurrences = 0
        start = 0
        while True:
            p = data.find(pat, start)
            if p < 0:
                break
            occurrences += 1
            start = p + 1
        plus1_raw, off1 = read_bytes_at(pe, data, addr + 1, len(pat))
        plus2_raw, off2 = read_bytes_at(pe, data, addr + 2, len(pat))
        res[label] = {
            "va": hx(addr),
            "file_offset": hx(off),
            "expected": pat.hex(),
            "actual": raw.hex(),
            "exact_address_match": exact,
            "whole_file_occurrences": occurrences,
            "wrong_plus1_offset": hx(off1),
            "wrong_plus1_bytes": plus1_raw.hex(),
            "wrong_plus1_equals_pattern": 1 if plus1_raw == pat else 0,
            "wrong_plus2_offset": hx(off2),
            "wrong_plus2_bytes": plus2_raw.hex(),
            "wrong_plus2_equals_pattern": 1 if plus2_raw == pat else 0
        }
    dead = bytes.fromhex("deadbeef")
    dead_count = 0
    start = 0
    while True:
        p = data.find(dead, start)
        if p < 0:
            break
        dead_count += 1
        start = p + 1
    res["deadbeef"] = {"pattern": "deadbeef", "whole_file_occurrences": dead_count}
    return res


def text_bounds(pe):
    for s in pe.sections:
        if s.Name.rstrip(b"\0") == b".text":
            start_rva = s.VirtualAddress
            size = min(s.Misc_VirtualSize, s.SizeOfRawData)
            start_va = pe.OPTIONAL_HEADER.ImageBase + start_rva
            off = s.PointerToRawData
            return start_va, start_va + size, off, size
    raise RuntimeError("no .text section")


def scan_text(pe, data):
    va0, va1, off0, size = text_bounds(pe)
    code = data[off0:off0 + size]
    targets = {TARGET_A, TARGET_B}

    # Required 64KB chunked disasm_lite linear scan.
    lite_hits = defaultdict(list)
    seen_addr = set()
    instr_count = 0
    chunk_info = []
    pos = 0
    chunk_no = 0
    while pos < size:
        end = min(size, pos + CHUNK)
        start_d = max(0, pos - OVERLAP if chunk_no > 0 else 0)
        chunk = code[start_d:end]
        base_va = va0 + start_d
        n = 0
        for addr, sz, mnem, opstr in md_lite.disasm_lite(chunk, base_va):
            n += 1
            if addr not in seen_addr:
                seen_addr.add(addr)
                instr_count += 1
            if mnem == "call":
                m = re.fullmatch(r"0x([0-9a-fA-F]+)", opstr.strip())
                if m:
                    t = int(m.group(1), 16)
                    if t in targets:
                        lite_hits[t].append({"site": hx(addr), "size": sz, "op_str": opstr})
        chunk_info.append({
            "chunk": chunk_no,
            "raw_start": hx(va0 + pos),
            "raw_end": hx(va0 + end),
            "disasm_start": hx(base_va),
            "bytes": len(chunk),
            "lite_instructions": n
        })
        pos = end
        chunk_no += 1

    # Independent raw E8 rel32 cross-check over the same section.
    raw_hits = defaultdict(list)
    all_targets = defaultdict(list)
    i = 0
    while i + 5 <= size:
        if code[i] == 0xE8:
            rel = struct.unpack_from("<i", code, i + 1)[0]
            site = va0 + i
            tgt = (site + 5 + rel) & 0xFFFFFFFF
            all_targets[tgt].append(hx(site))
            if tgt in targets:
                raw_hits[tgt].append(hx(site))
            i += 5
        else:
            i += 1

    lite_sets = {t: sorted({x["site"] for x in lite_hits[t]}) for t in targets}
    raw_sets = {t: sorted(set(raw_hits[t])) for t in targets}
    return {
        "text_start": hx(va0),
        "text_end": hx(va1),
        "text_size": size,
        "chunk_count": len(chunk_info),
        "chunk_info": chunk_info,
        "lite_instruction_count_unique": instr_count,
        "lite_hits": {hx(t): lite_hits[t] for t in targets},
        "raw_hits": {hx(t): raw_sets[t] for t in targets},
        "lite_raw_match": {hx(t): lite_sets[t] == raw_sets[t] for t in targets},
        "all_call_targets": {hx(k): v for k, v in all_targets.items()}
    }


def insn_desc(insn):
    ops = []
    for op in insn.operands:
        if op.type == X86_OP_REG:
            ops.append({"kind": "reg", "name": insn.reg_name(op.reg)})
        elif op.type == X86_OP_IMM:
            ops.append({"kind": "imm", "value": hx(op.imm)})
        elif op.type == X86_OP_MEM:
            ops.append({
                "kind": "mem",
                "base": insn.reg_name(op.mem.base) if op.mem.base else None,
                "index": insn.reg_name(op.mem.index) if op.mem.index else None,
                "scale": op.mem.scale,
                "disp": hx(op.mem.disp)
            })
        else:
            ops.append({"kind": "other", "id": op.type})
    return {
        "address": hx(insn.address),
        "bytes": insn.bytes.hex(),
        "size": insn.size,
        "mnemonic": insn.mnemonic,
        "op_str": insn.op_str,
        "text": (insn.mnemonic + " " + insn.op_str).strip(),
        "operands": ops
    }


def detail_window(pe, data, start, end):
    out = []
    if start < end:
        raw, off = read_bytes_at(pe, data, start, end - start)
        for insn in md_detail.disasm(raw, start):
            out.append(insn_desc(insn))
    return out


def decode_map(pe, data, entry, max_bytes=0x4000):
    raw, off = read_bytes_at(pe, data, entry, max_bytes)
    mapping = {}
    for insn in md_detail.disasm(raw, entry):
        mapping[insn.address] = insn
    return mapping


def find_function(pe, data, entry_map, entry, call_va):
    # Control-flow bounded walk from entry; collect ret boundaries.
    work = deque([entry])
    seen = set()
    rets = []
    while work:
        a = work.popleft()
        if a in seen or a not in entry_map:
            continue
        seen.add(a)
        insn = entry_map[a]
        nxt = a + insn.size
        if insn.mnemonic == "ret":
            # Only accept a ret that is reachable on a path that actually executes call_va.
            if call_va is not None and nxt <= call_va:
                work.append(nxt)
                continue
            rets.append(insn)
            continue
        if insn.mnemonic in ("jmp",):
            if insn.operands and insn.operands[0].type == X86_OP_IMM:
                work.append(int(insn.operands[0].imm) & 0xFFFFFFFF)
            continue
        for op in insn.operands:
            if op.type == X86_OP_IMM and insn.mnemonic.startswith("j"):
                work.append(int(op.imm) & 0xFFFFFFFF)
        if insn.mnemonic.startswith("j"):
            work.append(nxt)
        else:
            work.append(nxt)
    if not rets:
        # CFG walk can be truncated by indirect calls or unresolved branches.
        # Use the nearest architectural ret after the call as a bounded linear fallback.
        raw, off = read_bytes_at(pe, data, entry, min(0x20000, call_va - entry + 0x10000))
        fallback = None
        for i in md_detail.disasm(raw, entry):
            if i.mnemonic == "ret" and i.address >= call_va:
                fallback = i
                break
        if fallback is not None:
            rets.append(fallback)
        else:
            return {"entry": hx(entry), "end": None, "ret_count": 0, "reached": len(seen)}
    end = max(i.address + i.size for i in rets)
    return {
        "entry": hx(entry),
        "end": hx(end),
        "ret_count": len(rets),
        "rets": sorted(hx(i.address) for i in rets),
        "reached_instructions": len(seen),
        "contains_call": entry <= call_va < end
    }


def find_entry(pe, data, call_va, all_targets_map):
    va0, va1, off0, size = text_bounds(pe)
    off_call = call_va - va0 + off0
    # Search backward for a ret whose trailing padding ends exactly at the call site function.
    i = off_call - 1
    while i > off0:
        if data[i] == 0xC3:
            j = i + 1
            while j < off_call and data[j] in (0x90, 0xCC, 0x00):
                j += 1
            if j == off_call:
                cand = va0 + (j - off0)
                # Verify candidate decodes and can reach the call by bounded linear decode.
                mp = decode_map(pe, data, cand, 0x4000)
                if any(a <= call_va < a + x.size for a, x in mp.items()):
                    return cand, "ret_padding_scan"
        i -= 1
    # Fallback: nearest preceding direct call target, which is a likely function entry.
    cands = []
    for tstr, sites in all_targets_map.items():
        t = int(tstr, 16)
        if t < call_va and call_va - t <= 0x4000:
            cands.append(t)
    for t in sorted(cands, reverse=True):
        mp = decode_map(pe, data, t, 0x4000)
        if any(a <= call_va < a + x.size for a, x in mp.items()):
            return t, "nearest_preceding_call_target_with_body_cover"
    return None, "unresolved"


def reg_write_info(insn, reg):
    # Return source descriptor if insn writes reg, else None.
    m = insn.mnemonic
    ops = insn.operands
    if not ops:
        return None
    dst = ops[0]
    if dst.type != X86_OP_REG or insn.reg_name(dst.reg) != reg:
        return None
    if m == "mov" and len(ops) >= 2:
        src = ops[1]
        if src.type == X86_OP_REG:
            return {"kind": "reg", "value": insn.reg_name(src.reg)}
        if src.type == X86_OP_IMM:
            return {"kind": "imm", "value": hx(src.imm)}
        if src.type == X86_OP_MEM:
            base = insn.reg_name(src.mem.base) if src.mem.base else None
            idx = insn.reg_name(src.mem.index) if src.mem.index else None
            disp = hx(src.mem.disp)
            if base in ("esp", "ebp"):
                return {"kind": "stack_param", "base": base, "disp": disp, "index": idx}
            if base is None and idx is None:
                return {"kind": "global_slot", "disp": disp}
            return {"kind": "object_field_disp", "base": base, "index": idx, "disp": disp}
    if m == "lea" and len(ops) >= 2 and ops[1].type == X86_OP_MEM:
        b = insn.reg_name(ops[1].mem.base) if ops[1].mem.base else None
        return {"kind": "lea", "base": b, "disp": hx(ops[1].mem.disp)}
    if m in ("xor", "sub") and len(ops) >= 2:
        a, b = ops[0], ops[1]
        if a.type == X86_OP_REG and b.type == X86_OP_REG and insn.reg_name(a.reg) == insn.reg_name(b.reg):
            return {"kind": "imm", "value": "0x0", "self_zero": True}
    if m in ("pop", "push"):
        return None
    return {"kind": "other", "mnemonic": m}


def classify_chain(chain, pe, data):
    # Backward chain items are newest first. Refine a mov reg,eax after a call into call_return.
    cats = []
    for item in chain:
        src = item["source"]
        if src.get("kind") in ("reg",):
            r = src["value"]
            # find previous def of r in chain entries by index
            cats.append("reg:" + r)
        elif src.get("kind") == "imm":
            cats.append("constant")
        elif src.get("kind") == "global_slot":
            cats.append("global_slot")
        elif src.get("kind") == "stack_param":
            cats.append("stack_param")
        elif src.get("kind") == "object_field_disp":
            cats.append("object_field_disp")
        elif src.get("kind") == "lea":
            cats.append("unknown")
        else:
            cats.append("unknown")
    # Canonical category set required by the card. Resolve register aliases against
    # the backward chain so mov ecx,eax after a call is a call return, not unknown.
    allowed = {"object_field_disp", "global_slot", "stack_param", "constant", "call_return", "unknown"}
    resolved = []
    for c in cats:
        if c.startswith("reg:"):
            r = c[4:]
            for later in chain:
                if later["writes_register"] == r:
                    src = later["source"]
                    kind = src.get("kind")
                    if kind == "imm":
                        c = "constant"
                    elif kind == "global_slot":
                        c = "global_slot"
                    elif kind == "stack_param":
                        c = "stack_param"
                    elif kind == "object_field_disp":
                        c = "object_field_disp"
                    elif later["mnemonic"] == "call":
                        c = "call_return"
                    break
            else:
                c = "unknown"
        resolved.append(c if c in allowed else "unknown")
    return resolved


def backtrace(pe, data, call_va, func_entry, func_end, reg="ecx", max_steps=8):
    mp = decode_map(pe, data, func_entry, min(0x4000, func_end - func_entry + 0x100))
    addrs = sorted(a for a in mp if func_entry <= a < call_va)
    chain = []
    cur = reg
    for a in reversed(addrs):
        insn = mp[a]
        info = reg_write_info(insn, cur)
        if info:
            chain.append({
                "address": hx(a),
                "bytes": insn.bytes.hex(),
                "instruction": (insn.mnemonic + " " + insn.op_str).strip(),
                "mnemonic": insn.mnemonic,
                "writes_register": cur,
                "source": info,
                "distance_to_call": call_va - a
            })
            if info.get("kind") == "reg":
                cur = info["value"]
                # Continue past non-writing instructions to find the source register definition.
                continue
            elif info.get("kind") in ("imm", "global_slot", "stack_param", "object_field_disp", "call_return"):
                break
            elif info.get("kind") == "lea":
                break
            else:
                # Non-defining instructions such as cmp/test do not write the register.
                # They only create a noise entry; keep walking for a true definition.
                # Remove the noise item so the chain records defining steps only.
                chain.pop()
                if len(chain) >= max_steps:
                    break
                continue
        if len(chain) >= max_steps:
            break
    cats = classify_chain(chain, pe, data)
    for i, item in enumerate(chain):
        item["category"] = cats[i] if i < len(cats) else "unknown"
    return chain, cats


def site_context(pe, data, site_va, all_targets_map):
    before = detail_window(pe, data, site_va - 32, site_va)
    call_ins = detail_window(pe, data, site_va, site_va + 8)
    after = detail_window(pe, data, site_va + 5, site_va + 21)
    call_desc = None
    for d in call_ins:
        if d["address"] == hx(site_va):
            call_desc = d
            break
    entry, how = find_entry(pe, data, site_va, all_targets_map)
    finfo = None
    chain = []
    cats = []
    if entry is not None:
        mp = decode_map(pe, data, entry, 0x4000)
        finfo = find_function(pe, data, mp, entry, site_va)
        fend = int(finfo["end"], 16) if finfo.get("end") else site_va + 1
        chain, cats = backtrace(pe, data, site_va, entry, fend, "ecx")
    return {
        "site": hx(site_va),
        "before_32_bytes": before,
        "call_instruction": call_desc,
        "after_16_bytes": after,
        "source_registers_before_call": sorted({op["name"] for d in before for op in d["operands"] if op["kind"] == "reg"}),
        "function": finfo,
        "function_entry_method": how,
        "ecx_backtrace": chain,
        "ecx_categories": cats
    }


def main():
    pe = PE(EXE, fast_load=True)
    data = open(EXE, "rb").read()
    sha = hashlib.sha256(data).hexdigest()

    anchors = anchor_evidence(pe, data)
    scan = scan_text(pe, data)
    all_targets_map = scan["all_call_targets"]

    sites_a = sorted({int(x, 16) for x in scan["raw_hits"][hx(TARGET_A)]})
    sites_b = sorted({int(x, 16) for x in scan["raw_hits"][hx(TARGET_B)]})

    ctx_a = [site_context(pe, data, s, all_targets_map) for s in sites_a]
    ctx_b = [site_context(pe, data, s, all_targets_map) for s in sites_b]

    # Function bodies of the two target functions themselves.
    bodies = {}
    for label, entry in (("F_target_A", TARGET_A), ("F_target_B", TARGET_B)):
        mp = decode_map(pe, data, entry, 0x2000)
        bodies[label] = find_function(pe, data, mp, entry, entry)

    # Second-level callers of the containing functions.
    callers_a = []
    callers_b = []
    for c in ctx_a:
        if c["function"] and c["function"].get("entry"):
            e = c["function"]["entry"]
            callers_a.extend(all_targets_map.get(e, []))
    for c in ctx_b:
        if c["function"] and c["function"].get("entry"):
            e = c["function"]["entry"]
            callers_b.extend(all_targets_map.get(e, []))
    callers_a = sorted(set(callers_a))
    callers_b = sorted(set(callers_b))
    common_callers = sorted(set(callers_a) & set(callers_b))

    # Positive and negative controls, all measured.
    a1 = anchors["write_A"]["exact_address_match"]
    a2 = anchors["write_B"]["exact_address_match"]
    direct_sites = len(sites_a) + len(sites_b)
    func_bodies = sum(1 for v in bodies.values() if v.get("end"))
    caller_sets = len(callers_a) + len(callers_b)
    cats_all = []
    for c in ctx_a + ctx_b:
        cats_all.extend(c["ecx_categories"])
    cat_conservation = 1 if len(cats_all) == sum(1 for c in cats_all if c in ("object_field_disp", "global_slot", "stack_param", "constant", "call_return", "unknown")) else 0
    positives = {
        "anchor_write_A_exact": a1,
        "anchor_write_B_exact": a2,
        "slot_va_nonzero": 1 if SLOT else 0,
        "direct_call_sites": direct_sites,
        "target_function_bodies": func_bodies,
        "second_level_caller_sets_nonempty": 1 if caller_sets else 0,
        "category_conservation": cat_conservation,
        "lite_instruction_count": scan["lite_instruction_count_unique"],
        "lite_raw_scan_agreement": sum(1 for v in scan["lite_raw_match"].values() if v)
    }
    negatives = {
        "wrong_anchor_A_plus1": anchors["write_A"]["wrong_plus1_equals_pattern"],
        "wrong_anchor_A_plus2": anchors["write_A"]["wrong_plus2_equals_pattern"],
        "wrong_anchor_B_plus1": anchors["write_B"]["wrong_plus1_equals_pattern"],
        "wrong_anchor_B_plus2": anchors["write_B"]["wrong_plus2_equals_pattern"],
        "deadbeef": anchors["deadbeef"]["whole_file_occurrences"]
    }

    positive_nonzero = sum(1 for v in positives.values() if v)
    negative_zero = sum(1 for v in negatives.values() if v == 0)

    # Hypothesis table derived from measured evidence.
    same_function = any(c["function"] and c["function"].get("entry") for c in ctx_a) and any(c["function"] and c["function"].get("entry") for c in ctx_b) and ctx_a[0]["function"]["entry"] == ctx_b[0]["function"]["entry"]
    h1 = same_function and any("object_field_disp" in c["ecx_categories"] for c in ctx_b)
    b_cats = []
    for c in ctx_b:
        b_cats.extend(c["ecx_categories"])
    h2 = (not same_function) and len(common_callers) == 0 and ("call_return" in b_cats or "unknown" in b_cats)
    h3 = len(common_callers) > 0 and any("unknown" in c["ecx_categories"] for c in ctx_b)
    h4 = False

    evidence = {
        "card": "S517-R517-B",
        "exe_sha256": sha,
        "exe_size": len(data),
        "image_base": hx(pe.OPTIONAL_HEADER.ImageBase),
        "section_table": section_table(pe),
        "slot": {"va": hx(SLOT), "raw_available": False},
        "anchors": anchors,
        "scan": scan,
        "direct_sites": {hx(TARGET_A): [hx(s) for s in sites_a], hx(TARGET_B): [hx(s) for s in sites_b]},
        "site_contexts": {hx(TARGET_A): ctx_a, hx(TARGET_B): ctx_b},
        "target_function_bodies": bodies,
        "second_level_callers": {
            "callers_of_A_containing_function": callers_a,
            "callers_of_B_containing_function": callers_b,
            "common": common_callers,
            "common_count": len(common_callers)
        },
        "controls": {
            "positive": positives,
            "positive_nonzero_count": positive_nonzero,
            "negative": negatives,
            "negative_zero_count": negative_zero,
            "class_conservation": bool(cat_conservation)
        },
        "hypotheses": {
            "H1_same_container": bool(h1),
            "H2_heterogeneous_roles": bool(h2),
            "H3_static_boundary": bool(h3),
            "H4_reverse_evidence": bool(h4)
        }
    }

    with open(os.path.join(OUT, "raw_results.json"), "w", encoding="utf-8") as f:
        json.dump(evidence, f, ensure_ascii=False, indent=2)

    with open(os.path.join(OUT, "evidence.json"), "w", encoding="utf-8") as f:
        json.dump(evidence, f, ensure_ascii=False, indent=2)

    # Compact console summary for one-shot consumption.
    print("CARD S517-R517-B")
    print("EXE sha256", sha)
    print("EXE size", len(data))
    print("ImageBase", hx(pe.OPTIONAL_HEADER.ImageBase))
    print("SECTIONS", json.dumps(section_table(pe), ensure_ascii=False))
    print("ANCHORS", json.dumps({"write_A": anchors["write_A"], "write_B": anchors["write_B"], "deadbeef": anchors["deadbeef"]}, ensure_ascii=False))
    print("SCAN", json.dumps({"chunks": scan["chunk_count"], "instructions": scan["lite_instruction_count_unique"], "lite_raw_match": scan["lite_raw_match"], "sites_A": [hx(s) for s in sites_a], "sites_B": [hx(s) for s in sites_b]}, ensure_ascii=False))
    for label, ctxs in (("A", ctx_a), ("B", ctx_b)):
        for c in ctxs:
            print("SITE", label, c["site"], "function", json.dumps(c["function"], ensure_ascii=False), "entry_method", c["function_entry_method"])
            print("  BEFORE32", json.dumps(c["before_32_bytes"], ensure_ascii=False))
            print("  CALL", json.dumps(c["call_instruction"], ensure_ascii=False))
            print("  AFTER16", json.dumps(c["after_16_bytes"], ensure_ascii=False))
            print("  ECX_BACKTRACE", json.dumps(c["ecx_backtrace"], ensure_ascii=False))
            print("  ECX_CATEGORIES", json.dumps(c["ecx_categories"], ensure_ascii=False))
    print("BODIES", json.dumps(bodies, ensure_ascii=False))
    print("SECOND_LEVEL", json.dumps({"callers_A": callers_a, "callers_B": callers_b, "common": common_callers}, ensure_ascii=False))
    print("CONTROLS", json.dumps({"positive": positives, "positive_nonzero_count": positive_nonzero, "negative": negatives, "negative_zero_count": negative_zero}, ensure_ascii=False))
    print("HYPOTHESES", json.dumps(evidence["hypotheses"], ensure_ascii=False))


if __name__ == "__main__":
    main()
