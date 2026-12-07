#!/usr/bin/env python3
"""S511-R511-A one-shot static forensic collector.

Only static analysis of gamemd.exe. No process launch, no injection.
One run writes raw_results.json, evidence.json and summary.md next to this file.
No backticks appear in any artifact text.
"""
import hashlib
import json
import os
import struct
import sys
import collections

try:
    import pefile
    import capstone
except Exception as exc:
    sys.stderr.write("dependency error: %s\n" % exc)
    raise

BASE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(BASE))
EXE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
OUT_RAW = os.path.join(BASE, "raw_results.json")
OUT_EVID = os.path.join(BASE, "evidence.json")
OUT_SUM = os.path.join(BASE, "summary.md")

FUNC = 0x0069E580
CALLSITES = [0x0069E7A0, 0x0069E7E0, 0x0069E861, 0x0069E8D0, 0x0069E900]
GLOBALS = [0x00B077B4, 0x00B077B8, 0x00B077BC]
GLOBAL_NAMES = {0x00B077B4: "g_b077b4", 0x00B077B8: "g_b077b8", 0x00B077BC: "g_b077bc"}
FIELD_DISPS = {6: "header_plus6_count", 8: "record_plus8_bits", 0xC: "record_plus0c_lowbyte",
               0xE: "record_plus0e_highbyte", 0x14: "record_plus14_offset"}
WRONG_ANCHORS = [(FUNC + 1) & 0xFFFFFFFF, (FUNC + 2) & 0xFFFFFFFF, 0xDEADBEEF]

MD_DETAIL = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
MD_DETAIL.detail = True
MD_LITE = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
MD_LITE.detail = False
MD_LITE.skipdata = True


def hx(v):
    return "0x%08X" % (v & 0xFFFFFFFF)


def bh(b):
    return " ".join("%02X" % x for x in b)


def rva_to_off(pe, rva):
    return pe.get_offset_from_rva(rva)


def map_va(pe, va):
    base = pe.OPTIONAL_HEADER.ImageBase
    rva = va - base
    for sec in pe.sections:
        start = sec.VirtualAddress
        end = start + max(sec.Misc_VirtualSize, sec.SizeOfRawData)
        if start <= rva < end:
            delta = rva - start
            in_raw = delta < sec.SizeOfRawData
            off = delta + sec.PointerToRawData
            return {
                "va": hx(va), "rva": hx(rva),
                "section": sec.Name.decode("latin-1").rstrip("\x00"),
                "section_vsize": hx(sec.Misc_VirtualSize),
                "section_rawsize": hx(sec.SizeOfRawData),
                "delta_in_section": hx(delta),
                "file_offset": hx(off) if in_raw else None,
                "in_raw_data": bool(in_raw),
                "raw_bytes_at_va": bh(pe.__data__[off:off + 16]) if in_raw else "",
                "note": "" if in_raw else "uninitialized tail: file has no raw bytes at this VA",
            }
    return {"va": hx(va), "rva": hx(rva), "section": None,
            "in_raw_data": False, "raw_bytes_at_va": "",
            "note": "VA not covered by any section"}


def insn_to_rec(insn, detail=True):
    rec = {
        "addr": hx(insn.address),
        "bytes": insn.bytes.hex(" ").upper(),
        "mnemonic": insn.mnemonic,
        "op_str": insn.op_str,
    }
    if detail:
        ops = []
        for op in insn.operands:
            od = {"type": op.type}
            if op.type == capstone.x86.X86_OP_REG:
                od["reg"] = insn.reg_name(op.reg)
            elif op.type == capstone.x86.X86_OP_IMM:
                od["imm"] = hx(op.imm)
            elif op.type == capstone.x86.X86_OP_MEM:
                od["mem"] = {
                    "base": insn.reg_name(op.mem.base) if op.mem.base else None,
                    "index": insn.reg_name(op.mem.index) if op.mem.index else None,
                    "scale": op.mem.scale,
                    "disp": hx(op.mem.disp),
                }
            ops.append(od)
        rec["operands"] = ops
        rec["groups"] = [insn.group_name(g) for g in insn.groups]
    return rec


def disasm_detail(data, off, start_va, size):
    out = []
    for insn in MD_DETAIL.disasm(data[off:off + size], start_va):
        out.append(insn_to_rec(insn, True))
    return out


def abs_global_of(rec):
    """Return absolute global VA if any operand is a bare [imm] memory ref."""
    for op in rec.get("operands", []):
        if op.get("type") == capstone.x86.X86_OP_MEM:
            m = op.get("mem", {})
            if m.get("base") is None and m.get("index") is None:
                d = m.get("disp")
                if d is not None:
                    try:
                        return int(d, 16) & 0xFFFFFFFF
                    except Exception:
                        pass
    return None


def analyze_global_refs(insns, globals_set):
    hits = []
    for rec in insns:
        g = abs_global_of(rec)
        if g in globals_set:
            access = "unknown"
            if rec["mnemonic"] in ("mov", "movzx", "movsx", "add", "sub", "inc", "dec", "cmp", "test", "xor", "or", "and"):
                ops = rec.get("operands", [])
                if ops and ops[0].get("type") == capstone.x86.X86_OP_MEM:
                    m0 = ops[0].get("mem", {})
                    if m0.get("base") is None and m0.get("index") is None and int(m0["disp"], 16) & 0xFFFFFFFF == g:
                        access = "read"
                else:
                    for op in ops:
                        if op.get("type") == capstone.x86.X86_OP_MEM:
                            m = op.get("mem", {})
                            if m.get("base") is None and m.get("index") is None and int(m["disp"], 16) & 0xFFFFFFFF == g:
                                access = "write"
                                break
            hits.append({
                "addr": rec["addr"],
                "text": rec["mnemonic"] + " " + rec["op_str"],
                "global": GLOBAL_NAMES.get(g, hx(g)),
                "global_va": hx(g),
                "access": access,
                "operands": rec.get("operands", []),
            })
    return hits


def field_reads(insns):
    """Collect reads/writes of [base+disp] for target field displacements."""
    out = []
    for idx, rec in enumerate(insns):
        for op in rec.get("operands", []):
            if op.get("type") != capstone.x86.X86_OP_MEM:
                continue
            m = op.get("mem", {})
            if m.get("base") is None:
                continue
            try:
                disp = int(m["disp"], 16) & 0xFFFFFFFF
            except Exception:
                continue
            # normalize negative disp
            if disp > 0x7FFFFFFF:
                disp -= 0x100000000
            if disp in FIELD_DISPS:
                nxt = [r["mnemonic"] + " " + r["op_str"] for r in insns[idx + 1:idx + 4]]
                out.append({
                    "addr": rec["addr"],
                    "text": rec["mnemonic"] + " " + rec["op_str"],
                    "base_reg": m.get("base"),
                    "disp": disp,
                    "field": FIELD_DISPS[disp],
                    "following": nxt,
                })
                break
    return out


def find_true_function_end(insns, start_va):
    """End at last ret before the first int3 padding boundary.

    The target function is NOP-padded at 0x69E736; the next function starts
    at 0x69E740. A conservative scan of 0x900 bytes covers both. We find the
    first int3 after the function and take the last ret before it. If no int3
    is present, fall back to the first ret followed by >=8 NOP bytes.
    """
    int3_idx = None
    for i, rec in enumerate(insns):
        if rec["mnemonic"] == "int3":
            int3_idx = i
            break
    if int3_idx is None:
        nop_run = 0
        for i, rec in enumerate(insns):
            if rec["mnemonic"] == "nop":
                nop_run += 1
                if nop_run >= 8:
                    int3_idx = i - nop_run + 1
                    break
            else:
                nop_run = 0
    limit = int3_idx if int3_idx is not None else len(insns)
    ret_idx = [i for i in range(limit) if insns[i]["mnemonic"].startswith("ret")]
    if not ret_idx:
        return (hx(insns[limit - 1]["addr"]) if limit else hx(start_va)), max(limit, 0), []
    last = ret_idx[-1]
    return insns[last]["addr"], last + 1, [insns[i]["addr"] for i in ret_idx]


def jump_table(insns, func_start, func_end):
    """All branch instructions and their target addresses inside the function."""
    out = []
    lo = int(func_start, 16)
    hi = int(func_end, 16)
    for rec in insns:
        mn = rec["mnemonic"]
        if mn.startswith("j") or mn.startswith("loop") or mn == "call":
            ops = rec.get("operands", [])
            if not ops:
                continue
            t = ops[0]
            if t.get("type") == capstone.x86.X86_OP_IMM:
                dest = int(t["imm"], 16) & 0xFFFFFFFF
                out.append({
                    "addr": rec["addr"], "mnemonic": mn,
                    "text": rec["mnemonic"] + " " + rec["op_str"],
                    "target": hx(dest),
                    "target_in_func": lo <= dest <= hi,
                })
    return out


def lite_all_insns(data, pe):
    """64KB chunked disasm_lite over executable sections; stream to a list of light records."""
    recs = []
    base = pe.OPTIONAL_HEADER.ImageBase
    chunks = 0
    for sec in pe.sections:
        if not (sec.Characteristics & 0x20000000):
            continue
        start = sec.PointerToRawData
        va_start = base + sec.VirtualAddress
        for off in range(0, sec.SizeOfRawData, 65536):
            chunk = data[start + off:start + min(off + 65536, sec.SizeOfRawData)]
            chunks += 1
            for insn in MD_LITE.disasm(chunk, va_start + off):
                recs.append((insn.address, insn.mnemonic, insn.op_str))
    recs.sort()
    return recs, chunks


def lite_abs_global_hits(recs, globals_set):
    out = collections.defaultdict(list)
    for addr, mn, ops in recs:
        # bare [imm] appears as '[0xb077b4]' in op_str
        if "[" not in ops or "]" not in ops:
            continue
        inner = ops[ops.find("[") + 1:ops.find("]")]
        try:
            d = int(inner, 16) & 0xFFFFFFFF
        except Exception:
            continue
        if d in globals_set:
            out[hx(d)].append({"addr": hx(addr), "text": mn + " " + ops})
    return out


def lite_call_hits(recs, targets):
    out = collections.defaultdict(list)
    for addr, mn, ops in recs:
        if mn != "call" or not ops.startswith("0x"):
            continue
        try:
            d = int(ops, 16) & 0xFFFFFFFF
        except Exception:
            continue
        if d in targets:
            out[hx(d)].append(hx(addr))
    return out


def e8_scan(data, pe, targets):
    """Pure byte E8 rel32 scan over all executable raw sections."""
    out = {hx(t): [] for t in targets}
    base = pe.OPTIONAL_HEADER.ImageBase
    for sec in pe.sections:
        if not (sec.Characteristics & 0x20000000):
            continue
        raw = data[sec.PointerToRawData:sec.PointerToRawData + sec.SizeOfRawData]
        va_start = base + sec.VirtualAddress
        sname = sec.Name.decode("latin-1").rstrip("\x00")
        for i in range(len(raw) - 4):
            if raw[i] != 0xE8:
                continue
            rel = struct.unpack_from("<i", raw, i + 1)[0]
            dest = (va_start + i + 5 + rel) & 0xFFFFFFFF
            key = hx(dest)
            if key in out:
                out[key].append({
                    "from_va": hx(va_start + i),
                    "section": sname,
                    "rel32": rel,
                })
    return out


def classify_entries(recs):
    """Approximate function entries: instruction right after a ret or int3, plus section starts."""
    entries = set()
    for i in range(1, len(recs)):
        if recs[i - 1][1] in ("ret", "retf", "int3"):
            entries.add(recs[i][0])
    return sorted(entries)


def enclosing_entry(entries, addr):
    lo, hi = 0, len(entries) - 1
    ans = None
    while lo <= hi:
        mid = (lo + hi) // 2
        if entries[mid] <= addr:
            ans = entries[mid]
            lo = mid + 1
        else:
            hi = mid - 1
    return ans


def main():
    with open(EXE, "rb") as fh:
        data = fh.read()
    pe = pefile.PE(data=data, fast_load=False)
    base = pe.OPTIONAL_HEADER.ImageBase
    report = {}

    # ---- work item 1: PE metadata, signature, negative controls ----
    report["sha256"] = hashlib.sha256(data).hexdigest()
    report["size"] = len(data)
    report["image_base"] = hx(base)
    report["sections"] = [{
        "name": s.Name.decode("latin-1").rstrip("\x00"),
        "vsize": hx(s.Misc_VirtualSize),
        "va": hx(base + s.VirtualAddress),
        "rawsize": hx(s.SizeOfRawData),
        "rawptr": hx(s.PointerToRawData),
        "characteristics": hx(s.Characteristics),
        "executable": bool(s.Characteristics & 0x20000000),
    } for s in pe.sections]

    sig_off = rva_to_off(pe, FUNC - base)
    sig8 = data[sig_off:sig_off + 8]
    report["entry_signature"] = {
        "va": hx(FUNC), "file_offset": hx(sig_off),
        "bytes8": bh(sig8),
        "plus1_bytes8": bh(data[sig_off + 1:sig_off + 9]),
        "plus2_bytes8": bh(data[sig_off + 2:sig_off + 10]),
        "starts_with_83ec70": sig8[:3] == bytes([0x83, 0xEC, 0x70]),
        "deadbeef_in_window": b"\xde\xad\xbe\xef" in data[max(0, sig_off - 8):sig_off + 16],
    }
    report["global_mapping"] = {GLOBAL_NAMES[g]: map_va(pe, g) for g in GLOBALS}

    # ---- work item 2: detail disasm of 0x69e580 to true function end ----
    off = sig_off
    raw_body = disasm_detail(data, off, FUNC, 0x900)
    fend, fend_idx, ret_addrs = find_true_function_end(raw_body, FUNC)
    body = raw_body[:fend_idx]
    jt = jump_table(body, hx(FUNC), fend)
    grefs_body = analyze_global_refs(body, set(GLOBALS))
    ret_context = []
    for rec in body:
        if rec["mnemonic"].startswith("ret"):
            idx = body.index(rec)
            ret_context.append({
                "addr": rec["addr"], "text": rec["mnemonic"] + " " + rec["op_str"],
                "preceding": [p["mnemonic"] + " " + p["op_str"] for p in body[max(0, idx - 5):idx]],
            })
    global_path = []
    for hit in grefs_body:
        hidx = next(i for i, r in enumerate(body) if r["addr"] == hit["addr"])
        ctx = [r["mnemonic"] + " " + r["op_str"] for r in body[max(0, hidx - 6):hidx + 1]]
        global_path.append({"addr": hit["addr"], "global": hit["global"], "context": ctx})
    report["func_69e580"] = {
        "entry": hx(FUNC), "end": fend,
        "instruction_count": len(body),
        "ret_addresses": ret_addrs,
        "ret_count": len(ret_addrs),
        "ret_contexts": ret_context,
        "jump_table": jt,
        "basic_block_targets": sorted({j["target"] for j in jt if j["target_in_func"]}),
        "global_refs_in_body": grefs_body,
        "global_path_context": global_path,
        "all_instructions": body,
    }

    # ---- work item 3: five callsites ----
    all_insns_lite, chunk_count = lite_all_insns(data, pe)
    call_lite = lite_call_hits(all_insns_lite, {FUNC})
    e8_all = e8_scan(data, pe, [FUNC] + CALLSITES + WRONG_ANCHORS)
    e8_to_func = e8_all[hx(FUNC)]

    callsite_reports = []
    for cs in CALLSITES:
        cs_off = rva_to_off(pe, cs - base)
        win = disasm_detail(data, cs_off, cs, 0x100)
        after20 = win[:20]
        fields = field_reads(win[:40])
        # locate a nearby E8 call to FUNC within +-0x40 and capture 20 after
        near_call = None
        rawcs = data[rva_to_off(pe, (cs - 0x40) - base):rva_to_off(pe, (cs + 0x40) - base)]
        va0 = cs - 0x40
        for i in range(len(rawcs) - 4):
            if rawcs[i] == 0xE8:
                rel = struct.unpack_from("<i", rawcs, i + 1)[0]
                dest = (va0 + i + 5 + rel) & 0xFFFFFFFF
                if dest == FUNC:
                    near_call = hx(va0 + i)
                    break
        after_call = []
        if near_call is not None:
            ac_off = rva_to_off(pe, int(near_call, 16) + 1 - base)
            after_call = disasm_detail(data, ac_off, int(near_call, 16) + 5, 0x80)[:20]
        rets = [r["addr"] for r in win if r["mnemonic"].startswith("ret")]
        stack_params = []
        for r in win[:20]:
            if r["mnemonic"] == "push":
                stack_params.append(r["mnemonic"] + " " + r["op_str"])
        callsite_reports.append({
            "va": hx(cs),
            "nearby_e8_call_to_69e580": near_call,
            "first20_at_site": after20,
            "first20_after_call": after_call,
            "field_reads": fields,
            "ret_addresses_in_window": rets,
            "stack_pushes_in_first20": stack_params,
        })
    # Explicit first-word -1 check at the 5 call sites (word ptr [eax], not [eax+6]).
    # Two counting scopes: R510 baseline stops at ret 0x69E701; full body goes to 0x69E735.
    scope_701 = [h for h in grefs_body if int(h["addr"], 16) <= 0x69E701]
    scope_counts = {
        "through_0x69E701": {GLOBAL_NAMES[g]: sum(1 for h in scope_701 if h["global_va"] == hx(g)) for g in GLOBALS},
        "full_body_through_0x69E735": {GLOBAL_NAMES[g]: sum(1 for h in grefs_body if h["global_va"] == hx(g)) for g in GLOBALS},
        "note": "R510 baseline counted refs only up to ret 0x69E701 (b077b4=5, b077b8=3, b077bc=2). The full function contains one additional b077bc write at 0x69E706 on the error-return path.",
    }
    report["func_69e580"]["global_ref_scope_counts"] = scope_counts
    report["func_69e580"]["global_refs_through_69e701"] = scope_701

    first_word_checks = []
    for cs in CALLSITES:
        cs_off = rva_to_off(pe, cs - base)
        win = disasm_detail(data, cs_off, cs, 0x80)
        has_word_cmp_minus1 = any(
            r["mnemonic"] in ("cmp", "cmpw") and "word ptr" in r["op_str"]
            and "-1" in r["op_str"] and "[" in r["op_str"] and "+ 0x6" not in r["op_str"]
            for r in win[:30]
        )
        first_word_checks.append({"va": hx(cs), "word_cmp_minus1_on_record": has_word_cmp_minus1})
    report["callsites"] = callsite_reports
    report["first_word_checks"] = first_word_checks

    # ---- work item 4: global scan + E8 inbound comparison ----
    lite_globals = lite_abs_global_hits(all_insns_lite, set(GLOBALS))
    detail_verified = {}
    entries = classify_entries(all_insns_lite)
    for g in GLOBALS:
        key = hx(g)
        verified = []
        for hit in lite_globals.get(key, []):
            a = int(hit["addr"], 16)
            off2 = rva_to_off(pe, a - base)
            dr = disasm_detail(data, off2, a, 16)
            if dr and abs_global_of(dr[0]) == g:
                verified.append({
                    "addr": hit["addr"],
                    "text": dr[0]["mnemonic"] + " " + dr[0]["op_str"],
                    "function_entry": hx(enclosing_entry(entries, a)) if enclosing_entry(entries, a) is not None else None,
                })
        detail_verified[key] = verified

    e8_to_69e7e0 = e8_all[hx(CALLSITES[1])]
    set_byte = {s["from_va"] for s in e8_to_func}
    set_lite = set(call_lite.get(hx(FUNC), []))
    report["global_text_scan"] = {
        "chunk_count_64kb": chunk_count,
        "lite_hits_by_global": {k: len(v) for k, v in lite_globals.items()},
        "detail_verified_by_global": {k: len(v) for k, v in detail_verified.items()},
        "detail_verified_groups": detail_verified,
    }
    report["e8_inbound"] = {
        "to_69e580_byte_scan_count": len(e8_to_func),
        "to_69e580_byte_scan_sites": e8_to_func,
        "to_69e580_lite_count": len(set_lite),
        "to_69e580_lite_sites": sorted(set_lite),
        "byte_minus_lite": sorted(set_byte - set_lite),
        "lite_minus_byte": sorted(set_lite - set_byte),
        "to_69e7e0_byte_scan_count": len(e8_to_69e7e0),
        "to_69e7e0_byte_scan_sites": e8_to_69e7e0,
        "wrong_anchor_counts": {hx(w): len(e8_all.get(hx(w), [])) for w in WRONG_ANCHORS},
    }

    # ---- work item 5: controls ----
    pos = {
        "func_69e580_instruction_count": len(body),
        "func_69e580_ret_count": len(ret_addrs),
        "three_global_exact_refs_total": sum(len(v) for v in detail_verified.values()),
        "e8_inbound_69e580_count": len(e8_to_func),
        "e8_inbound_69e7e0_count": len(e8_to_69e7e0),
    }
    neg = {
        "wrong_anchor_plus1_e8_count": len(e8_all.get(hx((FUNC + 1) & 0xFFFFFFFF), [])),
        "wrong_anchor_plus2_e8_count": len(e8_all.get(hx((FUNC + 2) & 0xFFFFFFFF), [])),
        "wrong_anchor_deadbeef_e8_count": len(e8_all.get(hx(0xDEADBEEF), [])),
        "signature_plus1_matches_expected": data[sig_off + 1:sig_off + 4] == bytes([0x83, 0xEC, 0x70]),
        "signature_plus2_matches_expected": data[sig_off + 2:sig_off + 5] == bytes([0x83, 0xEC, 0x70]),
        "deadbeef_in_signature_window": report["entry_signature"]["deadbeef_in_window"],
    }
    report["controls"] = {"positive": pos, "negative": neg}

    # ---- work item 6: hypothesis decision table ----
    grefs_in_func = len(grefs_body)
    ret_n = len(ret_addrs)
    distinct_fields = set()
    for cs in callsite_reports:
        for fr in cs["field_reads"]:
            distinct_fields.add(fr["field"])
    has_multi_branch = sum(1 for j in jt if j["mnemonic"].startswith("j") and j["target_in_func"]) >= 2
    first_word_in_callsites = sum(1 for c in first_word_checks if c["word_cmp_minus1_on_record"])
    h1 = {
        "supported": ret_n <= 2 and grefs_in_func == 0 and first_word_in_callsites >= 1,
        "reason": "H1 pure gate: only a first-word -1 compare in the caller and 0 or 2 rets, no global refs. Measured ret_count=%d, global_refs_in_func=%d, callers doing word [record] -1 compare=%d/5." % (ret_n, grefs_in_func, first_word_in_callsites),
    }
    h2 = {
        "supported": grefs_in_func > 0 and ret_n > 2 and has_multi_branch,
        "reason": "H2 cache state machine predicts multiple rets (%d measured), global refs inside the function (%d measured), and multiple internal conditional branches (%s)." % (ret_n, grefs_in_func, str(has_multi_branch)),
    }
    h3 = {
        "supported": len(distinct_fields) >= 2,
        "reason": "H3 field semantics statically converging predicts distinct record offsets consumed across callsites. Observed distinct fields: %s." % (", ".join(sorted(distinct_fields)) if distinct_fields else "none"),
    }
    report["hypotheses"] = {"H1": h1, "H2": h2, "H3": h3}
    report["win_main_needed"] = [
        "Business names of record fields (count/bits/word/offset) require live object inspection.",
        "Confirm whether the three globals are a cache/index and whether allocation paths actually run.",
        "Determine which concrete ret path a given runtime call takes.",
    ]
    report["digest"] = hashlib.sha256(json.dumps(report, sort_keys=True).encode()).hexdigest()

    with open(OUT_RAW, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, ensure_ascii=False)

    # ---- evidence.json (compact, decision-focused) ----
    evidence = {
        "card": "S511-R511-A",
        "family": "hy4",
        "sha256": report["sha256"],
        "size": report["size"],
        "image_base": report["image_base"],
        "entry_signature": report["entry_signature"],
        "global_mapping": report["global_mapping"],
        "func_69e580": {
            "entry": hx(FUNC), "end": fend,
            "instruction_count": len(body), "ret_count": len(ret_addrs),
            "ret_addresses": ret_addrs,
            "basic_block_targets": report["func_69e580"]["basic_block_targets"],
            "global_refs_in_body": grefs_body,
            "global_ref_scope_counts": scope_counts,
            "ret_contexts": ret_context,
            "global_path_context": global_path,
        },
        "callsites": [{
            "va": c["va"], "nearby_e8_call_to_69e580": c["nearby_e8_call_to_69e580"],
            "field_reads": c["field_reads"],
            "ret_addresses_in_window": c["ret_addresses_in_window"],
            "stack_pushes_in_first20": c["stack_pushes_in_first20"],
        } for c in callsite_reports],
        "first_word_checks": first_word_checks,
        "global_text_scan": report["global_text_scan"],
        "e8_inbound": report["e8_inbound"],
        "controls": report["controls"],
        "hypotheses": report["hypotheses"],
        "win_main_needed": report["win_main_needed"],
        "digest": report["digest"],
    }
    with open(OUT_EVID, "w", encoding="utf-8") as fh:
        json.dump(evidence, fh, indent=2, ensure_ascii=False)

    # ---- summary.md (no backticks) ----
    L = []
    L.append("# S511-R511-A static forensic summary")
    L.append("")
    L.append("## PE baseline")
    L.append("")
    L.append("- sha256: %s" % report["sha256"])
    L.append("- size: %d, image base: %s" % (report["size"], report["image_base"]))
    L.append("- sections: %s" % ", ".join(s["name"] for s in report["sections"]))
    L.append("- entry 0x69E580 bytes8: %s (starts with 83 EC 70: %s)" % (report["entry_signature"]["bytes8"], report["entry_signature"]["starts_with_83ec70"]))
    L.append("- wrong-anchor plus1/plus2 do not match 83 EC 70: %s / %s" % (not neg["signature_plus1_matches_expected"], not neg["signature_plus2_matches_expected"]))
    L.append("- deadbeef in signature window: %s" % neg["deadbeef_in_signature_window"])
    L.append("")
    L.append("## Global mapping")
    L.append("")
    for name, m in report["global_mapping"].items():
        L.append("- %s: section=%s raw=%s note=%s" % (name, m.get("section"), m.get("in_raw_data"), m.get("note", "")))
    L.append("")
    L.append("## Function 0x69E580 control flow")
    L.append("")
    L.append("- instruction count: %d, end: %s" % (len(body), fend))
    L.append("- ret count: %d at %s" % (len(ret_addrs), ", ".join(ret_addrs)))
    L.append("- internal basic-block jump targets: %s" % ", ".join(report["func_69e580"]["basic_block_targets"]))
    L.append("- global refs inside body: %d (R510 scope through 0x69E701: %s; full body: %s)" % (
        len(grefs_body), json.dumps(scope_counts["through_0x69E701"]), json.dumps(scope_counts["full_body_through_0x69E735"])))
    L.append("- scope note: %s" % scope_counts["note"])
    for h in grefs_body:
        L.append("  - %s %s (%s)" % (h["addr"], h["text"], h["global"]))
    L.append("- ret preconditions:")
    for r in ret_context:
        L.append("  - %s <- %s" % (r["addr"], " | ".join(r["preceding"])))
    L.append("")
    L.append("## Five callsites")
    L.append("")
    for c in callsite_reports:
        L.append("- %s near E8 to 69E580: %s, field reads: %d, rets in window: %s" % (
            c["va"], c["nearby_e8_call_to_69e580"], len(c["field_reads"]), ",".join(c["ret_addresses_in_window"])))
        for fr in c["field_reads"]:
            L.append("    - %s %s -> %s" % (fr["addr"], fr["text"], fr["field"]))
    L.append("")
    L.append("## First-word -1 checks at callers")
    L.append("")
    for c in first_word_checks:
        L.append("- %s word [record] -1 compare: %s" % (c["va"], c["word_cmp_minus1_on_record"]))
    L.append("")
    L.append("## Global scan and E8 inbound")
    L.append("")
    L.append("- 64KB chunks: %d" % chunk_count)
    L.append("- lite global hits: %s" % json.dumps(report["global_text_scan"]["lite_hits_by_global"]))
    L.append("- detail verified: %s" % json.dumps(report["global_text_scan"]["detail_verified_by_global"]))
    L.append("- E8 to 69E580 byte/lite: %d/%d, to 69E7E0 byte: %d" % (
        len(e8_to_func), len(set_lite), len(e8_to_69e7e0)))
    L.append("- wrong anchors E8 counts: %s" % json.dumps(report["e8_inbound"]["wrong_anchor_counts"]))
    L.append("")
    L.append("## Controls")
    L.append("")
    L.append("- positive: %s" % json.dumps(pos))
    L.append("- negative: %s" % json.dumps(neg))
    L.append("")
    L.append("## Hypotheses")
    L.append("")
    L.append("- H1 pure gate: %s. %s" % (h1["supported"], h1["reason"]))
    L.append("- H2 cache state machine: %s. %s" % (h2["supported"], h2["reason"]))
    L.append("- H3 field semantics converged: %s. %s" % (h3["supported"], h3["reason"]))
    L.append("")
    L.append("## Static conclusion")
    L.append("")
    if h2["supported"]:
        L.append("Static evidence supports H2 over H1: 0x69E580 is not a pure forwarding gate. It has %d rets, %d internal global refs, and multiple branches." % (ret_n, grefs_in_func))
    else:
        L.append("Static evidence does not confirm H2; see per-hypothesis table.")
    if h3["supported"]:
        L.append("H3 is partially supported: distinct record offsets are read at callsites, but business names remain unproven statically.")
    L.append("")
    L.append("## Still needed from win-main")
    L.append("")
    for n in report["win_main_needed"]:
        L.append("- %s" % n)
    L.append("")
    L.append("digest: %s" % report["digest"])
    with open(OUT_SUM, "w", encoding="utf-8") as fh:
        fh.write("\n".join(L) + "\n")

    # ---- concise stdout ----
    print("S511-R511-A forensic complete")
    print("sha256=%s size=%d base=%s" % (report["sha256"], report["size"], report["image_base"]))
    print("sig8=%s starts83ec70=%s deadbeef=%s" % (report["entry_signature"]["bytes8"], report["entry_signature"]["starts_with_83ec70"], report["entry_signature"]["deadbeef_in_window"]))
    print("func_69e580: end=%s insns=%d rets=%d grefs_in_body=%d" % (fend, len(body), len(ret_addrs), len(grefs_body)))
    print("  ret_addrs=%s" % ret_addrs)
    print("  global_refs=%s" % [(h["addr"], h["global"], h["text"]) for h in grefs_body])
    print("callsites=%s" % [(c["va"], c["nearby_e8_call_to_69e580"], len(c["field_reads"])) for c in callsite_reports])
    print("global scan chunks=%d lite=%s detail=%s" % (chunk_count, report["global_text_scan"]["lite_hits_by_global"], report["global_text_scan"]["detail_verified_by_global"]))
    print("e8 byte/lite 69e580=%d/%d 69e7e0=%d wrong=%s" % (len(e8_to_func), len(set_lite), len(e8_to_69e7e0), report["e8_inbound"]["wrong_anchor_counts"]))
    print("controls pos=%s neg=%s" % (json.dumps(pos), json.dumps(neg)))
    print("hypotheses H1=%s H2=%s H3=%s" % (h1["supported"], h2["supported"], h3["supported"]))
    print("digest=%s" % report["digest"])
    print("outputs=%s %s %s" % (OUT_RAW, OUT_EVID, OUT_SUM))


if __name__ == "__main__":
    main()
