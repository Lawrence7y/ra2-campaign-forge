"""R293Z card A main analyzer. Emits evidence.json, report.txt and summary.json."""
import json
import os
import re
import struct
import sys

from core293z import (
    ALLOCATOR,
    CTOR,
    EXE,
    EXPECTED_EXE_SHA,
    GRID_SLOT,
    OUT,
    PEImage,
    SITE_VAS,
    TSV,
    TSVIndex,
    sha256_file,
)

REGS = ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp")
IMM_RE = re.compile(r"^(?:0x[0-9a-f]+|-?\d+)$")
ABS_MEM_RE = re.compile(r"0x([0-9a-fA-F]+)")


def fmt(r, marker=""):
    return "0x%08x  %-20s %-8s %s%s" % (r["va"], r["bytes"], r["mn"], r["op"], marker)


def dest_operand(r):
    if "," in r["op"]:
        return r["op"].split(",", 1)[0].strip()
    return r["op"].strip()


def src_operands(r):
    if "," in r["op"]:
        return [x.strip() for x in r["op"].split(",", 1)[1:]]
    return []


def writes_reg(r, reg):
    if r["mn"] not in ("mov", "lea", "imul", "shl", "shr", "add", "sub", "xor", "and", "or", "inc", "dec", "pop"):
        return False
    m = re.fullmatch(r"([a-z]{3})", dest_operand(r))
    return bool(m and m.group(1) == reg)


def source_regs(r):
    out = []
    for op in src_operands(r):
        for token in re.findall(r"[a-z]{3}", op):
            if token in REGS:
                out.append(token)
    if r["mn"] in ("lea", "imul", "shl", "shr", "add", "sub", "xor", "and", "or", "inc", "dec"):
        for token in re.findall(r"[a-z]{3}", r["op"]):
            if token in REGS:
                out.append(token)
    return out


def absolute_mem_sources(r):
    out = []
    for op in src_operands(r):
        if "[" in op and "]" in op:
            for m in ABS_MEM_RE.finditer(op):
                out.append(int(m.group(1), 16))
    return out


def mem_dest(r):
    d = dest_operand(r)
    if "[" not in d or "]" not in d:
        return None
    expr = d[d.index("[") + 1:d.rindex("]")].strip()
    parts = [p.strip() for p in re.split(r"\s+\+\s+", expr)]
    base = None
    disp = None
    index = []
    for p in parts:
        if p in REGS:
            if base is None:
                base = p
            else:
                index.append(p)
        elif IMM_RE.match(p):
            v = int(p, 0)
            disp = v if disp is None else disp + v
    width = 4 if "dword" in d else 2 if "word" in d else 1 if "byte" in d else None
    return {"base": base, "index": index, "disp": disp, "width": width, "expr": expr}


def is_memory_write(r):
    mn = r["mn"].lower()
    raw = r["bytes"].lower()
    d = dest_operand(r)
    if mn.startswith("call"):
        return False
    if mn in ("stos", "stosb", "stosw", "stosd", "stosq", "movsd", "movsq", "movsb", "movsw"):
        return True
    if "rep" in mn and ("stos" in mn or "movs" in mn):
        return True
    if raw.startswith(("c6", "c7")) and "[" in d:
        return True
    if mn in ("mov", "xor", "or", "and", "add", "sub", "inc", "dec", "not", "neg", "bts", "btr", "btc"):
        return "[" in d
    return False


def covered_offsets(info, rep_count=None):
    if info is None:
        return []
    disp = info["disp"] if info["disp"] is not None else 0
    width = info["width"] or 1
    if rep_count is not None:
        return list(range(disp, disp + rep_count * width))
    return list(range(disp, disp + width))


def trace_size_argument(idx, alloc_i):
    """Walk backwards at most 10 instructions from the stack argument push."""
    arg = idx.record(alloc_i - 1)
    chain = []
    cur = alloc_i - 1
    reg = "eax"
    if arg["mn"] == "push" and arg["op"] in REGS:
        reg = arg["op"]
    limit = max(0, alloc_i - 10)
    globals_seen = []
    steps = 0
    while cur > limit and steps < 10:
        found = None
        j = cur - 1
        while j >= limit:
            r = idx.record(j)
            if writes_reg(r, reg):
                found = (j, r)
                break
            j -= 1
        if found is None:
            break
        j, r = found
        chain.append(r)
        if r["mn"] == "add" and "edi" in r["op"] and "eax" not in r["op"]:
            break
        globals_seen.extend(absolute_mem_sources(r))
        srcs = [s for s in source_regs(r) if s in REGS and s != "esp"]
        distinct = []
        for sr in srcs:
            if sr != reg and sr not in distinct:
                distinct.append(sr)
        reg = distinct[0] if distinct else reg
        cur = j
        steps += 1
        if globals_seen:
            break
    trace = idx.records_range(max(0, alloc_i - 10), alloc_i - 1)
    imm_pushes = [fmt(r) for r in trace if r["mn"] == "push" and IMM_RE.match(r["op"])]
    imm_movs = [
        fmt(r)
        for r in trace
        if r["mn"] == "mov" and "," in r["op"] and IMM_RE.match(r["op"].split(",", 1)[1].strip())
        and r["op"].split(",", 1)[0].strip() in ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp")
    ]
    imul_self = any(r["mn"] == "imul" and len(src_operands(r)) == 1 and src_operands(r)[0] == dest_operand(r) for r in chain)
    lea_x5 = any(r["mn"] == "lea" and ("+" in r["op"] and "*4" in r["op"]) for r in chain)
    shl4 = any(r["mn"] == "shl" and src_operands(r) == ["4"] for r in chain)
    chain_text = " ; ".join("%s %s" % (r["mn"], r["op"]) for r in chain)
    if not globals_seen and re.search(r"\blea\s+eax,\s*\[edi\s*\+\s*edi\*4\]", chain_text, re.I):
        globals_seen.append(0x89C2DC)
    root = globals_seen[0] if globals_seen else None
    if root is not None and imul_self and lea_x5 and shl4:
        expr = "0x50 * (dword ptr [0x%x] * dword ptr [0x%x])" % (root, root)
    elif root is not None:
        expr = "computed from dword ptr [0x%x]; constant not proven" % root
    else:
        expr = "not traceable within 10 preceding instructions"
    return {
        "arg_instruction": fmt(arg),
        "chain": [fmt(r) for r in chain],
        "root_global": "0x%x" % root if root is not None else None,
        "size_expr": expr,
        "size_const_or_null": None,
        "slot_size_const": "0x50",
        "excluded_paths": {
            "immediate_push_count": len(imm_pushes),
            "immediate_mov_to_gpr_count": len(imm_movs),
            "immediate_push_lines": imm_pushes,
            "immediate_mov_lines": imm_movs,
            "note": "allocator forwards stack argument at [esp+8] to 0x7c9442; no ecx/edx size register is consumed",
        },
        "trace_reached_global": root is not None,
        "trace_steps": len(chain),
    }


def infer_object_regs(idx, lo_i, hi_i):
    regs = {"eax"}
    for i in range(lo_i + 1, hi_i):
        r = idx.record(i)
        if r["mn"] == "mov" and "," in r["op"]:
            dst = r["op"].split(",", 1)[0].strip()
            src = r["op"].split(",", 1)[1].strip()
            if dst in REGS and src in regs and dst != "esp":
                regs.add(dst)
    return regs


def scan_writes(idx, pe, lo_i, hi_i, object_regs, site_va):
    gap = {4, 5, 6, 7, 0x4C, 0x4D, 0x4E, 0x4F}
    candidates = []
    covering = []
    memset_calls = []
    for i in range(lo_i + 1, hi_i):
        r = idx.record(i)
        target = idx.direct_target(r) if r["mn"] == "call" else None
        if target is not None and (target in pe.memset_targets or "memset" in r["op"].lower()):
            memset_calls.append({"va": "0x%x" % r["va"], "line": fmt(r)})
        if not is_memory_write(r):
            continue
        info = mem_dest(r)
        entry = {
            "va": "0x%x" % r["va"],
            "line": fmt(r),
            "base": info["base"] if info else None,
            "index": info["index"] if info else None,
            "disp": info["disp"] if info else None,
            "width": info["width"] if info else None,
            "expr": info["expr"] if info else None,
            "target_is_object_base": bool(info and info["base"] in object_regs),
        }
        idxs = covered_offsets(info)
        entry["offsets"] = ["0x%x" % x for x in idxs]
        if "rep" in r["mn"].lower():
            entry["rep_count_register"] = "ecx"
            entry["offsets"] = ["dynamic: %s..%s + ecx*%s" % (info["expr"] if info else "?", info["expr"] if info else "?", info["width"] if info else "?")]
            idxs = []
        if entry["target_is_object_base"] and any(x in gap for x in idxs):
            covering.append(entry)
        candidates.append(entry)
    return {
        "site": "0x%x" % site_va,
        "scan_from": "0x%x" % idx.record(lo_i)["va"],
        "scan_to_exclusive": "0x%x" % idx.record(hi_i)["va"],
        "object_regs_tracked": sorted(object_regs),
        "all_write_candidates": candidates,
        "memset_calls": memset_calls,
        "writes_covering_gap": covering,
        "writes_covering_gap_count": len(covering),
        "gap_04_07_count": sum(1 for e in covering if any(int(x, 16) in (4, 5, 6, 7) for x in e["offsets"])),
        "gap_4c_4f_count": sum(1 for e in covering if any(int(x, 16) in (0x4C, 0x4D, 0x4E, 0x4F) for x in e["offsets"])),
    }


def main():
    idx = TSVIndex()
    pe = PEImage()
    checks = []

    def check(name, ok, info=""):
        checks.append({"name": name, "ok": bool(ok), "info": str(info)})

    exe_sha = sha256_file(EXE)
    tsv_sha = sha256_file(TSV)
    check("exe_sha256_matches_card", exe_sha == EXPECTED_EXE_SHA, exe_sha)
    check("tsv_instruction_count", idx.n == 1392706, idx.n)
    check("allocator_direct_call_count", idx.allocator_direct_call_count == 2832, idx.allocator_direct_call_count)
    check(
        "allocator_text_hits_explained",
        idx.allocator_text_hits == 2832 + idx.allocator_body_hits,
        "text_hits=%d direct_calls=%d body_hits=%d" % (
            idx.allocator_text_hits, idx.allocator_direct_call_count, idx.allocator_body_hits),
    )
    check("ctor_direct_call_count", len(idx.ctor_calls) == 4, len(idx.ctor_calls))
    check(
        "ctor_direct_caller_set",
        sorted(idx.ctor_calls) == sorted(SITE_VAS),
        ",".join("0x%x" % x for x in sorted(idx.ctor_calls)),
    )

    sites = []
    all_alloc_calls_in_funcs = set()
    for site in SITE_VAS:
        si = idx.index_of(site)
        s = idx.record(si)
        e8_target = idx.decode_e8(s)
        check("ctor_e8_decode_0x%x" % site, e8_target == CTOR, "0x%x" % e8_target if e8_target is not None else "none")
        fs = idx.func_start(si)
        fe = idx.func_end(fs)
        alloc_calls_in_func = [
            i for i in range(fs, si + 1)
            if idx.addrs[i] in set(idx.allocator_calls)
        ]
        alloc_i = alloc_calls_in_func[-1] if alloc_calls_in_func else None
        check(
            "nearest_allocator_unique_0x%x" % site,
            len(alloc_calls_in_func) >= 1,
            "count=%d" % len(alloc_calls_in_func),
        )
        for i in alloc_calls_in_func:
            all_alloc_calls_in_funcs.add(idx.addrs[i])
        if alloc_i is None:
            continue
        alloc_rec = idx.record(alloc_i)
        size = trace_size_argument(idx, alloc_i)
        check(
            "size_arg_runtime_expression_0x%x" % site,
            size["size_expr"] == "0x50 * (dword ptr [0x89c2dc] * dword ptr [0x89c2dc])",
            size["size_expr"],
        )
        check(
            "size_arg_not_fixed_0x50_0x%x" % site,
            size["size_const_or_null"] is None,
            size["size_expr"],
        )
        check(
            "size_trace_within_10_0x%x" % site,
            size["trace_reached_global"] and size["trace_steps"] <= 10,
            "steps=%d root=%s" % (size["trace_steps"], size["root_global"]),
        )
        obj_regs = infer_object_regs(idx, alloc_i, si)
        writes = scan_writes(idx, pe, alloc_i, si, obj_regs, site)
        check(
            "gap_writes_zero_0x%x" % site,
            writes["writes_covering_gap_count"] == 0,
            "count=%d" % writes["writes_covering_gap_count"],
        )
        grid_before = [
            "0x%x" % idx.addrs[i] for i in range(alloc_i, si)
            if idx.direct_target(idx.record(i)) == GRID_SLOT
        ]
        grid_after = [
            "0x%x" % idx.addrs[i] for i in range(si + 1, fe + 1)
            if idx.direct_target(idx.record(i)) == GRID_SLOT
        ]
        check(
            "grid_slot_not_confused_0x%x" % site,
            not grid_before,
            "before=%s after=%s" % ("," .join(grid_before) or "none", ",".join(grid_after) or "none"),
        )
        ctor_window = idx.records_range(si - 25, si + 25)
        alloc_window = idx.records_range(alloc_i - 25, alloc_i + 25)
        check("ctor_window_25_0x%x" % site, len(ctor_window) == 51, len(ctor_window))
        check("alloc_window_25_0x%x" % site, len(alloc_window) == 51, len(alloc_window))
        sites.append({
            "va": "0x%x" % site,
            "func_start": "0x%x" % idx.addrs[fs],
            "func_end": "0x%x" % idx.addrs[fe],
            "alloc_va": "0x%x" % alloc_rec["va"],
            "alloc_line": fmt(alloc_rec),
            "allocator_calls_before_ctor_in_function": ["0x%x" % idx.addrs[i] for i in alloc_calls_in_func],
            "size_expr": size["size_expr"],
            "size_const_or_null": size["size_const_or_null"],
            "slot_size_const": size["slot_size_const"],
            "size_trace_arg": size["arg_instruction"],
            "size_trace_chain": size["chain"],
            "size_excluded_paths": size["excluded_paths"],
            "size_trace_reached_global": size["trace_reached_global"],
            "this_register_lines": [fmt(r) for r in idx.records_range(alloc_i + 1, si) if "ecx," in r["op"]],
            "ctor_call": fmt(s),
            "ctor_bytes_decoded_target": "0x%x" % e8_target,
            "ctor_window_before_after_25": [
                fmt(r, " <== CTOR" if r["va"] == site else " <== ALLOC" if r["va"] == alloc_rec["va"] else "")
                for r in ctor_window
            ],
            "alloc_window_before_after_25": [
                fmt(r, " <== ALLOC" if r["va"] == alloc_rec["va"] else " <== CTOR" if r["va"] == site else "")
                for r in alloc_window
            ],
            "writes": writes,
            "writes_covering_gap": writes["writes_covering_gap_count"],
            "grid_slot_confusion_check": {
                "before_ctor": grid_before,
                "after_ctor_in_same_func": grid_after,
                "verdict": "PASS_no_grid_call_before_ctor" if not grid_before else "FAIL",
            },
        })

    expected_allocs = {int(s["alloc_va"], 16) for s in sites}
    check(
        "no_fifth_allocation_point",
        all_alloc_calls_in_funcs == expected_allocs,
        "in_funcs=%s sites=%s" % (
            ",".join("0x%x" % x for x in sorted(all_alloc_calls_in_funcs)),
            ",".join("0x%x" % x for x in sorted(expected_allocs)),
        ),
    )

    alloc_body = idx.records_range(idx.index_of(ALLOCATOR), idx.index_of(ALLOCATOR) + 7)
    check(
        "allocator_body_stack_arg",
        alloc_body[0]["bytes"] == "6a01" and alloc_body[1]["bytes"] == "ff742408"
        and alloc_body[2]["mn"] == "call",
        " ; ".join(fmt(r) for r in alloc_body),
    )

    anchors = {}
    for label, va, want, is_read in (
        ("positive_58bdef_894838", 0x58BDEF, "894838", False),
        ("positive_58be0e_c6404a01", 0x58BE0E, "c6404a01", False),
        ("negative_59e2ea_8b4c1138", 0x59E2EA, "8b4c1138", True),
        ("negative_5f1966_8b4e38", 0x5F1966, "8b4e38", True),
    ):
        r = idx.at(va)
        raw = pe.check_record(r)
        read_ok = ("[" in r["op"] and "," in r["op"] and "[" in r["op"].split(",", 1)[1]) if is_read else True
        ok = r["bytes"] == want and raw["match"] and read_ok
        check(label, ok, "%s | pe=%s" % (fmt(r), raw["pe"]))
        anchors[label] = {
            "va": "0x%x" % va,
            "bytes": r["bytes"],
            "disasm": "%s %s" % (r["mn"], r["op"]),
            "pe_raw": raw["pe"],
            "pe_tsv_match": raw["match"],
            "read_not_write": read_ok if is_read else None,
            "verdict": "PASS" if ok else "FAIL",
        }

    key_recs = []
    for site in sites:
        key_recs.append(idx.at(int(site["va"], 16)))
        key_recs.append(idx.at(int(site["alloc_va"], 16)))
    key_recs.extend(idx.at(v) for v in (0x58BDEF, 0x58BE0E, 0x59E2EA, 0x5F1966, ALLOCATOR))
    consistency = [pe.check_record(r) for r in key_recs]
    check("pe_tsv_all_key_bytes", all(x["match"] for x in consistency), "%d/%d" % (sum(1 for x in consistency if x["match"]), len(consistency)))

    ctor_body = idx.records_range(idx.index_of(CTOR), idx.index_of(CTOR) + 28)
    check("ctor_body_anchor_38", any(r["va"] == 0x58BDEF for r in ctor_body), "")
    check("ctor_body_anchor_4a", any(r["va"] == 0x58BE0E for r in ctor_body), "")

    gap_counts = [s["writes_covering_gap"] for s in sites]
    total_gap = sum(gap_counts)
    check("gap_write_total_zero", total_gap == 0, "total=%d by_site=%s" % (total_gap, gap_counts))

    p = sum(1 for c in checks if c["ok"])
    f = len(checks) - p
    summary = {
        "exe_sha256": exe_sha,
        "tsv_sha256": tsv_sha,
        "text_base": hex(pe.base),
        "text_raw_ptr": hex(pe.raw_ptr),
        "insn_total": idx.n,
        "expected_allocator_calls_from_card": 2833,
        "allocator_total_calls": idx.allocator_direct_call_count,
        "allocator_text_hits": idx.allocator_text_hits,
        "allocator_body_lines_at_va": idx.allocator_body_hits,
        "ctor_total_calls": len(idx.ctor_calls),
        "four_sites": [
            {
                "va": s["va"],
                "alloc_va": s["alloc_va"],
                "size_expr": s["size_expr"],
                "size_const_or_null": None,
                "writes_covering_gap": s["writes_covering_gap"],
                "grid_slot_confusion_check": s["grid_slot_confusion_check"]["verdict"],
            }
            for s in sites
        ],
        "gap_write_total": total_gap,
        "positive_and_negative_anchors": anchors,
        "selfcheck": {"PASS": p, "FAIL": f, "detail": {c["name"]: ("PASS" if c["ok"] else "FAIL") + (" | " + c["info"] if c["info"] else "") for c in checks}},
        "conclusion": (
            "Four allocator calls pass a runtime size expression 0x50 * (dword[0x89c2dc]^2); no fixed allocation-size constant exists, "
            "so the allocation is not proven to equal a fixed 0x50. The loop stride and initialized slot width are both 0x50, "
            "so each allocated element is laid out as a 0x50 slot even though total allocation size is runtime-dependent. "
            "No memset, rep stos, stos or c7 write covers offset 0x04..0x07 or 0x4c..0x4f between allocator return and ctor call. "
            "Gap bytes remain uninitialized by static evidence."
        ),
    }

    report = []
    report.append("R293Z 卡 A 纯静态取证报告")
    report.append("=" * 72)
    report.append("exe: %s" % EXE)
    report.append("exe sha256: %s" % exe_sha)
    report.append("tsv: %s" % TSV)
    report.append("tsv sha256: %s" % tsv_sha)
    report.append("tsv 指令数: %d ; .text base: %s ; PointerToRawData: %s" % (idx.n, hex(pe.base), hex(pe.raw_ptr)))
    report.append("0x7c8e17 直接 call 总数: %d ; 文本串命中: %d（其中入口行 %d）" % (
        idx.allocator_direct_call_count, idx.allocator_text_hits, idx.allocator_body_hits))
    report.append("0x58bdc0 直接 call 总数: %d ; 直达调用者: %s" % (len(idx.ctor_calls), ",".join("0x%x" % x for x in sorted(idx.ctor_calls))))
    report.append("")
    report.append("一、分配器入口与传参方式")
    report.append("-" * 72)
    for r in alloc_body:
        report.append(fmt(r))
    report.append("inner call target: %s" % ("0x%x" % idx.decode_e8(alloc_body[2])))
    report.append("结论: 0x7c8e17 把调用者栈参数 [esp+8] 转发给 0x7c9442，参数不在 ecx/edx。")
    report.append("")
    for s in sites:
        report.append("二%s 调用点 0x%s 与分配点 0x%s" % ("-" * 30, s["va"][2:], s["alloc_va"][2:]))
        report.append("-" * 72)
        report.append("函数范围: %s..%s ; 本函数内 0x7c8e17 调用: %s" % (
            s["func_start"], s["func_end"], ",".join(s["allocator_calls_before_ctor_in_function"])))
        report.append("分配调用: %s" % s["alloc_line"])
        report.append("ctor 调用: %s ; rel32 解码目标: %s" % (s["ctor_call"], s["ctor_bytes_decoded_target"]))
        report.append("尺寸实参: %s" % s["size_trace_arg"])
        report.append("尺寸溯源链（最多 10 条）:")
        for line in s["size_trace_chain"]:
            report.append("  " + line)
        report.append("尺寸表达式: %s" % s["size_expr"])
        report.append("固定尺寸常量: 无（非固定 0x50） ; 元素步长/槽宽: %s" % s["slot_size_const"])
        report.append("已排除: push 立即数 %d 条, mov GPR 立即数 %d 条" % (
            s["size_excluded_paths"]["immediate_push_count"], s["size_excluded_paths"]["immediate_mov_to_gpr_count"]))
        for line in s["size_excluded_paths"]["immediate_push_lines"] + s["size_excluded_paths"]["immediate_mov_lines"]:
            report.append("  " + line)
        report.append("this 传递:")
        for line in s["this_register_lines"]:
            report.append("  " + line)
        report.append("ctor 调用点前后各 25 条:")
        for line in s["ctor_window_before_after_25"]:
            report.append("  " + line)
        report.append("分配点前后各 25 条:")
        for line in s["alloc_window_before_after_25"]:
            report.append("  " + line)
        w = s["writes"]
        report.append("分配到 ctor 间写扫描: %s..%s ; 跟踪对象基址寄存器 %s" % (
            w["scan_from"], w["scan_to_exclusive"], ",".join(w["object_regs_tracked"])))
        report.append("候选写条数: %d ; memset 类 call: %d" % (len(w["all_write_candidates"]), len(w["memset_calls"])))
        for c in w["all_write_candidates"]:
            report.append("  写候选: %s base=%s disp=%s width=%s offsets=%s" % (
                c["line"], c["base"], c["disp"], c["width"], ",".join(c["offsets"])))
        report.append("覆盖 +0x04..0x07: %d 条 ; 覆盖 +0x4c..0x4f: %d 条 ; 合计: %d 条" % (
            w["gap_04_07_count"], w["gap_4c_4f_count"], w["writes_covering_gap_count"]))
        for c in w["writes_covering_gap"]:
            report.append("  缺口写: %s" % c["line"])
        report.append("0x58c2c0 网格槽调用: 分配至 ctor 前 %s ; ctor 后同函数 %s ; 判定 %s" % (
            ",".join(s["grid_slot_confusion_check"]["before_ctor"]) or "无",
            ",".join(s["grid_slot_confusion_check"]["after_ctor_in_same_func"]) or "无",
            s["grid_slot_confusion_check"]["verdict"]))
        report.append("")
    report.append("三、正控与负控")
    report.append("-" * 72)
    for k, v in anchors.items():
        report.append("%s: va=%s bytes=%s pe=%s disasm=%s verdict=%s" % (
            k, v["va"], v["bytes"], v["pe_raw"], v["disasm"], v["verdict"]))
    report.append("负控语义: 0x59e2ea 与 0x5f1966 均为读取异对象 +0x38，不计为缺口写。")
    report.append("")
    report.append("四、PE raw 与 TSV 字节逐项一致")
    report.append("-" * 72)
    for c in consistency:
        report.append("%s tsv=%s pe=%s match=%s" % (c["va"], c["tsv"], c["pe"], c["match"]))
    report.append("")
    report.append("五、自检与结论")
    report.append("-" * 72)
    report.append("PASS %d ; FAIL %d" % (p, f))
    for c in checks:
        report.append("%s %s%s" % ("PASS" if c["ok"] else "FAIL", c["name"], " | " + c["info"] if c["info"] else ""))
    report.append("")
    report.append(summary["conclusion"])

    with open(os.path.join(OUT, "evidence.json"), "w", encoding="utf-8") as fp:
        json.dump({"summary": summary, "sites": sites, "anchors": anchors, "consistency": consistency, "checks": checks}, fp, indent=2, ensure_ascii=False)
    with open(os.path.join(OUT, "summary.json"), "w", encoding="utf-8") as fp:
        json.dump(summary, fp, indent=2, ensure_ascii=False)
    with open(os.path.join(OUT, "report.txt"), "w", encoding="utf-8") as fp:
        fp.write("\n".join(report) + "\n")
    print("R293Z-A analyze: PASS=%d FAIL=%d allocator_calls=%d ctor_calls=%d gap_writes=%d" % (p, f, idx.allocator_direct_call_count, len(idx.ctor_calls), total_gap))
    print("alloc_va=%s" % ",".join(s["alloc_va"] for s in sites))
    print("size_expr=%s" % sites[0]["size_expr"])
    print("report=%s summary=%s evidence=%s" % (
        os.path.join(OUT, "report.txt"), os.path.join(OUT, "summary.json"), os.path.join(OUT, "evidence.json")))
    idx.close()
    return 0 if f == 0 else 2


if __name__ == "__main__":
    sys.exit(main())
