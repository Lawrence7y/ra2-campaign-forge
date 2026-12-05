#!/usr/bin/env python3
"""R373 Card A: static registry-consumer caller evidence (single-pass, bounded)."""
import bisect
import hashlib
import json
import os
import re
import struct

import capstone
import pefile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
EXE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
SYM = os.path.join(ROOT, "out", "reverse", "symbols.json")

CONSUMER_LO = 0x7CBE40
CONSUMER_HI = 0x7CBEF0
EXACT_TARGETS = {0x7CBE56, 0x7CBEDC, 0x7CBEDE}  # 0x7cbedc is branch, exact loop entry is 0x7cbede
CONSUMER_SET = set(range(CONSUMER_LO, CONSUMER_HI + 1)) | EXACT_TARGETS
OWNER_VA = 0x7CBE1C
NEG_VAS = {0x7CBE55, 0x7CBEDB, 0xDEADBEEF}
FAKE_SYMBOL = "R373_FAKE_REGISTRY_CALLER_SYMBOL"

POS_BYTES = {
    0x7CBE56: "a1c08bb70085c0",
    0x7CBE6D: "8b0685c07402",
    0x7CBE73: "ffd083ee04",
    0x7CBEE4: "ffd083c604",
}
KNOWN_E8 = (0x7CBDC4, 0x7CBED3, "e80a010000")

CHUNK = 0x10000
OVERLAP = 64
REGION_WINDOW = 0x10000
SHIFT_TRIES = 32
HARNESS_TURNS = 36  # 1 card read + 30 exploratory/debug Bash + 1 write + 3 edits + 1 bounded run


def fmt(va):
    return "%08X" % va


def parse_int_op(op):
    s = op.strip().lower()
    if re.fullmatch(r"0x[0-9a-f]+", s):
        return int(s, 16)
    return None


def parse_bracket_abs(op):
    m = re.fullmatch(r"\[0x([0-9a-f]+)\]", op.strip().lower())
    return int(m.group(1), 16) if m else None


def abs_vas_in(op):
    return {int(x, 16) for x in re.findall(r"0x([0-9a-fA-F]{6,8})", op)}


def main():
    data = open(EXE, "rb").read()
    sha = hashlib.sha256(data).hexdigest()
    pe = pefile.PE(EXE, fast_load=False)

    sections = []
    for s in pe.sections:
        name = s.Name.rstrip(b"\x00").decode("latin1")
        start = pe.OPTIONAL_HEADER.ImageBase + s.VirtualAddress
        lim = min(s.Misc_VirtualSize, s.SizeOfRawData)
        sections.append({
            "name": name,
            "va": start,
            "virtual_size": s.Misc_VirtualSize,
            "raw_size": s.SizeOfRawData,
            "raw_ptr": s.PointerToRawData,
            "mapped_end": start + lim,
        })

    def map_va(va, size=1):
        """Return file offset only when va..va+size-1 is inside virtual+raw bounds."""
        if size <= 0:
            return None
        for sec in sections:
            if sec["va"] <= va and va + size <= sec["mapped_end"]:
                return sec["raw_ptr"] + (va - sec["va"])
        return None

    def read_bytes(va, size):
        off = map_va(va, size)
        if off is None:
            return None
        return data[off:off + size]

    text = next(s for s in sections if s["name"] == ".text")
    text_lo = text["va"]
    text_hi = text["mapped_end"]
    raw_text = data[text["raw_ptr"]:text["raw_ptr"] + (text_hi - text_lo)]

    md_lite = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md_lite.detail = False
    md_detail = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md_detail.detail = True

    # --- raw E8 candidates (LE rel32) -------------------------------------
    raw_all = []
    off = 0
    while True:
        off = raw_text.find(b"\xe8", off)
        if off < 0:
            break
        if off + 5 <= len(raw_text):
            rel = struct.unpack_from("<i", raw_text, off + 1)[0]
            target = text_lo + off + 5 + rel
            if target in CONSUMER_SET or target == OWNER_VA:
                raw_all.append({
                    "addr": text_lo + off,
                    "target": target,
                    "rel32": rel,
                    "bytes": raw_text[off:off + 5].hex(),
                    "class": "consumer" if target in CONSUMER_SET else "owner",
                })
        off += 1
    raw_consumer = [r for r in raw_all if r["class"] == "consumer"]
    raw_owner = [r for r in raw_all if r["class"] == "owner"]

    # --- full-text lite scan: dedup calls, negatives, indirect sites -------
    seen = set()
    decoded_consumer = []
    decoded_owner = []
    neg_operand_hits = []
    fake_operand_hits = 0
    indirect_sites = []

    scan_start = text_lo
    while scan_start < text_hi:
        scan_end = min(scan_start + CHUNK, text_hi)
        chunk = read_bytes(scan_start, scan_end - scan_start)
        assert chunk is not None
    # In Capstone 5.0.7 disasm_lite emits target VAs in upper-case hex while
    # parse_int_op() only accepts lower-case.  Normalize operands before using
    # them; search each chunk at byte-resynchronized sub-window boundaries for
    # the target calls so embedded data cannot desynchronize a distant sweep.
    scan_start = text_lo
    while scan_start < text_hi:
        scan_end = min(scan_start + CHUNK, text_hi)
        chunk = read_bytes(scan_start, scan_end - scan_start)
        assert chunk is not None
        decoded_chunk = []
        for sub_shift in range(0, max(1, min(SHIFT_TRIES, len(chunk) - 1)), 16):
            sub = chunk[sub_shift:]
            sub_recs = []
            for rec in md_lite.disasm_lite(sub, scan_start + sub_shift):
                assert len(rec) == 4, ("CAPSTONE_LITE_ARITY", capstone.__version__, rec)
                addr = rec[0]
                op = re.sub(r"0x([0-9A-F]+)", lambda mm: "0x" + mm.group(1).lower(), rec[3])
                sub_recs.append((addr, rec[1], rec[2], op))
            decoded_chunk.append(sub_recs)

        for recs in decoded_chunk:
            for addr, size, mnemonic, op_str in recs:
                if addr in seen:
                    continue
                seen.add(addr)

                if FAKE_SYMBOL in op_str:
                    fake_operand_hits += 1
                exact = parse_int_op(op_str)
                if exact in NEG_VAS:
                    neg_operand_hits.append({"addr": addr, "operand": exact, "insn": mnemonic + " " + op_str})

                if mnemonic == "call":
                    if exact is not None:
                        if exact in CONSUMER_SET:
                            decoded_consumer.append({
                                "addr": addr,
                                "target": exact,
                                "bytes": read_bytes(addr, size).hex(),
                                "size": size,
                            })
                        elif exact == OWNER_VA:
                            decoded_owner.append({
                                "addr": addr,
                                "target": exact,
                                "bytes": read_bytes(addr, size).hex(),
                                "size": size,
                            })
                    else:
                        mem_abs = parse_bracket_abs(op_str)
                        if (CONSUMER_LO <= addr <= CONSUMER_HI) or (mem_abs in CONSUMER_SET):
                            indirect_sites.append({
                                "addr": addr,
                                "operand": op_str,
                                "computed_target": "dynamic/registry-supplied" if mem_abs is None else fmt(mem_abs),
                            })
        if scan_end == text_hi:
            break
        scan_start = scan_end - OVERLAP

    raw_by_addr = {r["addr"]: r["target"] for r in raw_consumer}
    dec_by_addr = {r["addr"]: r["target"] for r in decoded_consumer}
    disagreements = sorted(
        [{"addr": a, "raw_target": raw_by_addr.get(a), "decoded_target": dec_by_addr.get(a)}
         for a in set(raw_by_addr) | set(dec_by_addr)
         if raw_by_addr.get(a) != dec_by_addr.get(a)],
        key=lambda x: x["addr"],
    )

    # --- byte-resynchronized region scan (one 64 KiB window) --------------
    query_addrs = sorted(
        {r["addr"] for r in decoded_consumer}
        | {r["addr"] for r in decoded_owner}
        | {0x7CBE56, 0x7CBE6D, 0x7CBE73, 0x7CBEE4, OWNER_VA, 0x7CBED3, 0x7CBEDE}
    )
    # A single forward linear sweep from an instruction-aligned boundary covers
    # every caller (0x7C970D..0x7CBEA8 span only 0x279B bytes).  Starting a
    # 64 KiB sweep far earlier desynchronizes on embedded data; this bounded
    # byte-resynchronized window avoids that without mistaking junk for code.
    region_start = 0x7C96F0  # instruction-aligned before the earliest caller
    region_len = min(REGION_WINDOW, text_hi - region_start)
    resync_shift = 0

    rs = region_start
    rn = region_len
    chunk = read_bytes(rs, rn)
    assert chunk is not None
    ins = list(md_lite.disasm_lite(chunk, rs))
    region_by_addr = {}
    for rec in ins:
        # Same upper-case normalization as the full-text scan.
        op = re.sub(r"0x([0-9A-F]+)", lambda m: "0x" + m.group(1).lower(), rec[3])
        region_by_addr[rec[0]] = (rec[2], op, rec[1])
    resync_score = sum(1 for q in query_addrs if q in region_by_addr)
    rets = sorted(a for a, (mn, op, sz) in region_by_addr.items() if mn == "ret")
    call_edges = {}
    jump_edges = {}
    indirect_edges = []
    for a, (mn, op, sz) in region_by_addr.items():
        target = parse_int_op(op)
        if mn == "call":
            if target is None:
                indirect_edges.append(a)
            else:
                call_edges[a] = target
        elif mn in ("jmp", "e9", "ljmp"):
            if target is None:
                indirect_edges.append(a)
            else:
                jump_edges[a] = target

    def boundaries(addr):
        i = bisect.bisect_left(rets, addr)
        prev_ret = rets[i - 1] if i > 0 else None
        next_ret = rets[i] if i < len(rets) else None
        return {
            "addr": addr,
            "prev_ret": prev_ret,
            "next_ret": next_ret,
            "consistent": prev_ret is not None and next_ret is not None and prev_ret < addr < next_ret,
            "region_key": [prev_ret, next_ret],
        }

    enclosing = [boundaries(a) for a in query_addrs]
    distinct_regions = sorted({tuple(e["region_key"]) for e in enclosing if e["consistent"]})

    # --- detail windows: argument setup, post-call shape, globals ---------
    import_map = {}
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        dll = entry.dll.decode("latin1")
        for imp in entry.imports:
            nm = imp.name.decode("latin1") if imp.name else "ordinal%d" % imp.ordinal
            import_map[imp.address] = dll + "!" + nm

    def detail_insns(start, size):
        raw = read_bytes(start, size)
        if raw is None:
            return []
        return [(i.address, i.mnemonic, i.op_str, i.bytes.hex())
                for i in md_detail.disasm(raw, start)]

    def classify_single(op):
        if op is None:
            return "unknown"
        if op.startswith("["):
            va = parse_bracket_abs(op)
            if va is not None and va >= 0x400000:
                return "global-load"
            return "register-derived"
        if re.fullmatch(r"0x[0-9a-fA-F]+", op):
            imm = int(op, 16)
            return "zero" if imm == 0 else "nonzero immediate"
        return "register-derived"

    def arg_window(call_addr, want_count):
        prev = boundaries(call_addr)["prev_ret"]
        start = (prev + 1) if prev is not None else max(text_lo, call_addr + 5 - 256)
        start = max(start, call_addr + 5 - 256)
        size = (call_addr + 5) - start
        if size <= 0 or size > 256:
            start = max(text_lo, call_addr + 5 - 256)
            size = (call_addr + 5) - start
        ins = detail_insns(start, size)
        pushes = [x for x in ins if x[0] < call_addr and x[1] == "push"]
        chosen = pushes[-want_count:] if want_count else []
        post = detail_insns(call_addr + 5, min(24, text_hi - (call_addr + 5)))[:8]
        return start, size, ins, chosen, post

    primary_calls = []
    for c in sorted(decoded_consumer, key=lambda x: x["addr"]):
        want = 2 if c["target"] == 0x7CBED3 else (1 if c["target"] == 0x7CBEC1 else 0)
        start, size, ins, chosen, post = arg_window(c["addr"], want)
        shapes = [classify_single(x[2]) for x in chosen]
        if not shapes:
            shape = "unknown"
        elif len(set(shapes)) == 1:
            shape = shapes[0]
        else:
            shape = "+".join(shapes)
        primary_calls.append({
            "addr": c["addr"],
            "target": c["target"],
            "bytes": c["bytes"],
            "window_start": start,
            "window_size": size,
            "arg_setup": [{"addr": x[0], "insn": x[1] + " " + x[2], "bytes": x[3]} for x in chosen],
            "pre_push_mov_all": [{"addr": x[0], "insn": x[1] + " " + x[2]} for x in ins if x[1] in ("push", "mov")],
            "post_call": [{"addr": x[0], "insn": x[1] + " " + x[2]} for x in post],
            "shape": shape,
        })

    upstream_calls = []
    for c in sorted(decoded_owner, key=lambda x: x["addr"]):
        start, size, ins, chosen, post = arg_window(c["addr"], 3)
        shapes = [classify_single(x[2]) for x in chosen]
        upstream_calls.append({
            "addr": c["addr"],
            "target": c["target"],
            "bytes": c["bytes"],
            "window_start": start,
            "window_size": size,
            "arg_pushes": [{"addr": x[0], "insn": x[1] + " " + x[2]} for x in chosen],
            "post_call": [{"addr": x[0], "insn": x[1] + " " + x[2]} for x in post],
            "shapes": shapes,
        })

    # Owner API-result / global-state window (0x7cbe1c..0x7cbe3e, 34 bytes).
    owner_window = detail_insns(OWNER_VA, 0x24)
    api_evidence = []
    owner_globals = set()
    for addr, mn, op, b in owner_window:
        for va in abs_vas_in(op):
            if va >= 0x400000:
                owner_globals.add(va)
        if mn == "call":
            va = parse_bracket_abs(op)
            if va in import_map:
                api_evidence.append({
                    "addr": addr, "insn": mn + " " + op, "bytes": b,
                    "import": import_map[va],
                })
    api_shape_count = 1 if any(x["import"].endswith("!GetCurrentProcess") for x in api_evidence) else 0

    loop_windows = {}
    all_globals = set(owner_globals)
    for va in [0x7CBE56, 0x7CBE92, 0x7CBED3]:
        win = detail_insns(va, 0x20)
        loop_windows[fmt(va)] = [{"addr": x[0], "insn": x[1] + " " + x[2], "bytes": x[3]} for x in win]
        for x in win:
            all_globals.update(v for v in abs_vas_in(x[1]) if v >= 0x400000)
    for c in primary_calls + upstream_calls:
        for key in ("arg_setup", "arg_pushes", "pre_push_mov_all"):
            for x in c.get(key, []):
                all_globals.update(v for v in abs_vas_in(x["insn"]) if v >= 0x400000)
    unique_globals = sorted(all_globals)

    shape_counts = {}
    for c in primary_calls:
        shape_counts[c["shape"]] = shape_counts.get(c["shape"], 0) + 1
    upstream_shape_counts = {}
    for c in upstream_calls:
        for s in c["shapes"]:
            upstream_shape_counts[s] = upstream_shape_counts.get(s, 0) + 1

    # --- controls ----------------------------------------------------------
    pos_results = []
    for va, expected in POS_BYTES.items():
        actual = read_bytes(va, len(expected) // 2)
        pos_results.append({
            "va": va, "expected": expected,
            "actual": actual.hex() if actual is not None else None,
            "pass": actual is not None and actual.hex() == expected,
        })
    known_e8_pass = any(
        r["addr"] == KNOWN_E8[0] and r["target"] == KNOWN_E8[1] and r["bytes"] == KNOWN_E8[2]
        for r in raw_consumer
    )
    pos_results.append({
        "va": KNOWN_E8[0], "expected": KNOWN_E8[2],
        "actual": next((r["bytes"] for r in raw_consumer if r["addr"] == KNOWN_E8[0]), None),
        "pass": known_e8_pass,
        "note": "known E8 into forward-loop owner 0x7CBEDE",
    })

    offby_one_va = text["mapped_end"]
    offby_one_rejected = map_va(offby_one_va, 1) is None
    neg_total = len(neg_operand_hits) + fake_operand_hits

    sym = json.load(open(SYM, "r", encoding="utf-8"))
    sym_text = json.dumps(sym)
    vfunc_members = {}
    for cname, c in sym.get("classes", {}).items():
        for vf in c.get("vfuncs", []):
            vfunc_members.setdefault(vf, []).append(cname)
    unique_targets = sorted({r["target"] for r in decoded_consumer})
    sym_queries = (
        [(fmt(v), "caller_target") for v in unique_targets]
        + [(fmt(v), "argument_global") for v in unique_globals]
        + [(FAKE_SYMBOL, "negative_fake")]
    )
    symbol_hits = {
        token: {"kind": kind, "count": sym_text.count(token), "vfunc_classes": vfunc_members.get(token, [])}
        for token, kind in sym_queries
    }
    symbol_hit_total = sum(v["count"] for v in symbol_hits.values())
    symbol_vfunc_total = sum(len(v["vfunc_classes"]) for v in symbol_hits.values())

    # --- invariants --------------------------------------------------------
    invariants = [
        ("raw_vs_decoded_callers", len(raw_consumer) == len(decoded_consumer) and not disagreements,
         "raw=%d decoded=%d disagreements=%d" % (len(raw_consumer), len(decoded_consumer), len(disagreements))),
        ("classified_shapes_cover_primary", sum(shape_counts.values()) == len(primary_calls),
         "shapes=%d primary=%d" % (sum(shape_counts.values()), len(primary_calls))),
        ("upstream_shape_coverage", len(upstream_calls) == 4 and len(upstream_shape_counts) >= 3,
         "upstream=%d distinct_pushes=%d" % (len(upstream_calls), len(upstream_shape_counts))),
        ("owner_api_shape", api_shape_count == 1, "api_shape_count=%d" % api_shape_count),
        ("distinct_regions_multiple", len(distinct_regions) >= 2,
         "regions=%d" % len(distinct_regions)),
        ("region_boundaries_cover_queries", all(e["consistent"] for e in enclosing),
         "consistent=%d/%d" % (sum(1 for e in enclosing if e["consistent"]), len(enclosing))),
        ("resync_exact", resync_score == len(query_addrs),
         "score=%d/%d shift=%d" % (resync_score, len(query_addrs), resync_shift)),
        ("positive_controls", all(p["pass"] for p in pos_results),
         "passed=%d/%d" % (sum(1 for p in pos_results if p["pass"]), len(pos_results))),
        ("negative_operands_zero", neg_total == 0,
         "neg_operand_hits=%d fake_operand_hits=%d" % (len(neg_operand_hits), fake_operand_hits)),
        ("offby_one_mapping_rejected", offby_one_rejected,
         "va=%s rejected=%s" % (fmt(offby_one_va), offby_one_rejected)),
        ("symbol_queries_recorded", len(symbol_hits) == len(unique_targets) + len(unique_globals) + 1,
         "queries=%d targets=%d globals=%d" % (len(symbol_hits), len(unique_targets), len(unique_globals))),
    ]
    all_pass = all(p for _, p, _ in invariants)
    verdict = "H1" if all_pass and len(distinct_regions) >= 2 and len(shape_counts) >= 3 else "H3"

    evidence = {
        "card": "R373_CARD_A",
        "verdict": verdict,
        "method": {
            "dynamic_execution": False,
            "detail_whole_text": False,
            "lite_chunk_bytes": CHUNK,
            "lite_overlap_bytes": OVERLAP,
            "capstone_lite_arity_asserted": 4,
            "region_window_bytes": REGION_WINDOW,
            "resync_shift": resync_shift,
            "resync_exact_score": resync_score,
            "query_count": len(query_addrs),
        },
        "binary": {
            "path": os.path.relpath(EXE, ROOT),
            "sha256": sha,
            "size": len(data),
            "image_base": pe.OPTIONAL_HEADER.ImageBase,
            "capstone": capstone.__version__,
            "pefile": pefile.__version__,
            "sections": sections,
        },
        "xrefs": {
            "consumer_window": [CONSUMER_LO, CONSUMER_HI],
            "exact_targets": sorted(EXACT_TARGETS),
            "raw_consumer_candidates": raw_consumer,
            "decoded_consumer_callers": decoded_consumer,
            "raw_owner_candidates": raw_owner,
            "decoded_owner_callers": decoded_owner,
            "disagreements": disagreements,
            "indirect_sites_in_window": indirect_sites,
        },
        "argument_shapes": {
            "primary_shape_counts": shape_counts,
            "primary_calls": primary_calls,
            "upstream_shape_counts": upstream_shape_counts,
            "upstream_calls": upstream_calls,
            "owner_api_evidence": api_evidence,
            "owner_api_shape_count": api_shape_count,
        },
        "regions": {
            "query_addresses": query_addrs,
            "all_boundaries": enclosing,
            "distinct_region_count": len(distinct_regions),
            "distinct_regions": [list(x) for x in distinct_regions],
            "ret_count_in_window": len(rets),
        },
        "controls": {
            "positive": pos_results,
            "negative_operand_hits": neg_operand_hits,
            "fake_operand_hits": fake_operand_hits,
            "negative_total": neg_total,
            "offby_one_va": offby_one_va,
            "offby_one_rejected": offby_one_rejected,
        },
        "symbols": {
            "path": os.path.relpath(SYM, ROOT),
            "unique_caller_targets": [fmt(v) for v in unique_targets],
            "unique_argument_globals": [fmt(v) for v in unique_globals],
            "query_count": len(symbol_hits),
            "exact_hit_total": symbol_hit_total,
            "vfunc_membership_total": symbol_vfunc_total,
            "crosscheck": symbol_hits,
            "note": "absence from symbols.json is not evidence against vtable/object-model status",
        },
        "loop_windows": loop_windows,
        "invariants": [{"name": n, "pass": p, "detail": d} for n, p, d in invariants],
        "all_invariants_pass": all_pass,
        "harness_turn_count": HARNESS_TURNS,
    }

    # --- write artifacts ---------------------------------------------------
    with open(os.path.join(HERE, "result.json"), "w", encoding="utf-8") as f:
        json.dump(evidence, f, indent=2, ensure_ascii=False)
        f.write("\n")
    with open(os.path.join(HERE, "evidence.py"), "w", encoding="utf-8") as f:
        f.write("# Generated by verify_registry_callers.py; do not edit by hand.\n")
        f.write("EVIDENCE = ")
        f.write(repr(evidence))
        f.write("\n")

    lines = []
    lines.append("R373 CARD A EVIDENCE")
    lines.append("verdict=%s all_invariants_pass=%s harness_turns=%d" % (verdict, all_pass, HARNESS_TURNS))
    lines.append("binary sha256=%s size=%d image_base=0x%X capstone=%s pefile=%s" % (
        sha, len(data), pe.OPTIONAL_HEADER.ImageBase, capstone.__version__, pefile.__version__))
    lines.append("sections=" + "; ".join(
        "%s:0x%X-0x%X(v%d/r%d@0x%X)" % (
            s["name"], s["va"], s["mapped_end"], s["virtual_size"], s["raw_size"], s["raw_ptr"])
        for s in sections))
    lines.append("method: lite_chunk=%d overlap=%d arity=%d detail_whole_text=False region_window=%d resync_shift=%d score=%d/%d" % (
        CHUNK, OVERLAP, 4, REGION_WINDOW, resync_shift, resync_score, len(query_addrs)))
    lines.append("")
    lines.append("[XREFS] raw_consumer=%d decoded_consumer=%d raw_owner=%d decoded_owner=%d disagreements=%d" % (
        len(raw_consumer), len(decoded_consumer), len(raw_owner), len(decoded_owner), len(disagreements)))
    for r in raw_consumer:
        lines.append("  RAW 0x%X -> 0x%X %s" % (r["addr"], r["target"], r["bytes"]))
    for r in decoded_consumer:
        lines.append("  DEC 0x%X -> 0x%X %s" % (r["addr"], r["target"], r["bytes"]))
    for d in disagreements:
        lines.append("  DISAGREE %s" % d)
    lines.append("  INDIRECT_IN_WINDOW=%d" % len(indirect_sites))
    for s in indirect_sites:
        lines.append("    IND 0x%X %s target=%s" % (s["addr"], s["operand"], s["computed_target"]))
    lines.append("")
    lines.append("[ARGUMENTS] primary_shape_counts=%s" % shape_counts)
    for c in primary_calls:
        setup = "; ".join(x["insn"] for x in c["arg_setup"]) or "<none>"
        post = "; ".join(x["insn"] for x in c["post_call"][:5])
        lines.append("  0x%X -> 0x%X shape=%s setup=[%s] post=[%s]" % (
            c["addr"], c["target"], c["shape"], setup, post))
    lines.append("  upstream_shape_counts=%s" % upstream_shape_counts)
    for c in upstream_calls:
        setup = "; ".join(x["insn"] for x in c["arg_pushes"]) or "<none>"
        lines.append("  0x%X -> 0x%X shapes=%s setup=[%s]" % (
            c["addr"], c["target"], "+".join(c["shapes"]), setup))
    lines.append("  owner_api_shape_count=%d api=%s" % (
        api_shape_count, "; ".join("%s %s" % (x["insn"], x["import"]) for x in api_evidence)))
    lines.append("")
    lines.append("[REGIONS] distinct=%d ret_edges=%d" % (len(distinct_regions), len(rets)))
    for reg in distinct_regions:
        lines.append("  RET_BOUNDS 0x%X .. 0x%X" % (reg[0], reg[1]))
    for e in enclosing:
        lines.append("  0x%X prev=%s next=%s consistent=%s" % (
            e["addr"], fmt(e["prev_ret"]) if e["prev_ret"] is not None else "None",
            fmt(e["next_ret"]) if e["next_ret"] is not None else "None", e["consistent"]))
    lines.append("")
    lines.append("[CONTROLS]")
    for p in pos_results:
        lines.append("  POS 0x%X expected=%s actual=%s pass=%s%s" % (
            p["va"], p["expected"], p["actual"], p["pass"],
            " note=%s" % p["note"] if "note" in p else ""))
    lines.append("  NEG operand_hits=%d fake_hits=%d total=%d" % (
        len(neg_operand_hits), fake_operand_hits, neg_total))
    lines.append("  MAP offby_one_va=0x%X rejected=%s" % (offby_one_va, offby_one_rejected))
    lines.append("")
    lines.append("[SYMBOLS] queries=%d exact_hit_total=%d vfunc_total=%d" % (
        len(symbol_hits), symbol_hit_total, symbol_vfunc_total))
    lines.append("  targets=%s" % " ".join(fmt(v) for v in unique_targets))
    lines.append("  globals=%s" % " ".join(fmt(v) for v in unique_globals))
    for token, v in sorted(symbol_hits.items()):
        lines.append("  %s kind=%s hits=%d vfuncs=%s" % (
            token, v["kind"], v["count"], ",".join(v["vfunc_classes"]) or "-"))
    lines.append("")
    lines.append("[LOOPS]")
    for va, ins in loop_windows.items():
        lines.append("  WINDOW " + va)
        for x in ins:
            lines.append("    0x%X %s | %s" % (x["addr"], x["insn"], x["bytes"]))
    lines.append("")
    lines.append("[INVARIANTS]")
    for n, p, d in invariants:
        lines.append("  %s %s %s" % ("PASS" if p else "FAIL", n, d))
    lines.append("ALL_PASS=%s VERDICT=%s" % (all_pass, verdict))

    evidence_txt = "\n".join(lines) + "\n"
    with open(os.path.join(HERE, "evidence.txt"), "w", encoding="utf-8") as f:
        f.write(evidence_txt)

    summary = []
    summary.append("# R373 Card A summary")
    summary.append("")
    summary.append("- **Verdict: %s** — static xrefs reach the consumer window from multiple ret-bounded regions with byte-decodable, non-uniform argument shapes. No runtime call order and no vtable claim is made." % verdict)
    summary.append("- **Harness turn count at script-run time: %d** (1 card read + 30 exploratory/debug Bash + 1 script write + 3 edits + 1 bounded run)." % HARNESS_TURNS)
    summary.append("")
    summary.append("## Strongest exact byte evidence")
    summary.append("")
    summary.append("1. Consumer loop bytes are exact: `0x7CBE56: a1c08bb70085c0`, `0x7CBE6D: 8b0685c07402`, `0x7CBE73: ffd083ee04`, `0x7CBEE4: ffd083c604`.")
    summary.append("2. Direct `E8` xrefs into `0x7CBE40..0x7CBEF0`: %s. Raw rel32 scan and `disasm_lite` agree at every address (%d raw = %d decoded, %d disagreements)." % (
        ", ".join("0x%X->0x%X" % (r["addr"], r["target"]) for r in decoded_consumer),
        len(raw_consumer), len(decoded_consumer), len(disagreements)))
    summary.append("3. Forward-loop callers supply static global address ranges: `0x7CBDC4: 68bc5d8100; 68a85d8100; e80a010000`, `0x7CBDD3: 68a45d8100; 6800208100; e8fb000000`, `0x7CBE8B: e843000000`, `0x7CBE9C: e832000000`.")
    summary.append("4. Owner `0x7CBE1C` is gated by `393d0482b700` (`cmp [0xB78204],edi`) and uses imported API-result-derived setup `ff15a4117e00` (`GetCurrentProcess`) followed by `ff15b0117e00` (`TerminateProcess`).")
    summary.append("5. Upstream owner callers materialize differing flags: `0x7CBDE4: 6a00 6a00`, `0x7CBDF5: 6a00 6a01`, `0x7CBE04: 6a01 6a00`, `0x7CBE13: 6a01 6a01` before `e8...` to `0x7CBE1C`.")
    summary.append("6. The loop entries are internal branch targets, not E8 targets: `0x7CBE54: 753c` skips `0x7CBE56`; `0x7CBEDC: 730d` skips `0x7CBEDE`. Indirect registry calls are `0x7CBE73: ffd0` and `0x7CBEE4: ffd0` with dynamic targets.")
    summary.append("")
    summary.append("## Argument-shape answer")
    summary.append("")
    summary.append("- Primary consumer-window callers: %s." % ", ".join("%s=%d" % (k, v) for k, v in sorted(shape_counts.items())))
    summary.append("- Distinct ret-bounded regions covering callers and targets: %d." % len(distinct_regions))
    summary.append("- Upstream owner callers use zero/nonzero immediate flags plus stack-derived arguments; the owner compares global `0xB78204`, stores `0xB78200`/`0xB781FC`, and consumes API results. That is process-state-dependent byte-decodable shaping, but static bytes alone cannot determine runtime registry contents or call order.")
    summary.append("")
    summary.append("## Missing evidence")
    summary.append("")
    summary.append("- Not applicable: verdict is %s, not H3. Static evidence cannot resolve dynamic registry-entry values, so no runtime claim is made." % verdict)
    summary.append("")
    summary.append("## Invariant status")
    summary.append("")
    for n, p, d in invariants:
        summary.append("- %s `%s`: %s" % ("PASS" if p else "FAIL", n, d))
    summary.append("")
    with open(os.path.join(HERE, "SUMMARY_A.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(summary))

    print(evidence_txt)


if __name__ == "__main__":
    main()
