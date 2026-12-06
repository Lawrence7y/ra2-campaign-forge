#!/usr/bin/env python3
"""R296h Card A evidence collector: one streaming TSV pass plus small PE seeks."""

import hashlib
import os
import re

TSV = "/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv"
PE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUTDIR = "/home/t628/projects/ra2-campaign-forge/_r296h/cardA"
RESULT = os.path.join(OUTDIR, "result.txt")
SUMMARY = os.path.join(OUTDIR, "SUMMARY_A.md")

EXPECTED_TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECTED_TSV_ROWS = 1392706
EXPECTED_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
IMAGE_BASE = 0x400000
TEXT_RVA = 0x1000
TEXT_FILE_OFFSET = 0x1000
DISPATCHER = 0x7D06E8
CALLBACK = 0x7D06F5
SITES = [
    ("S1", 0x7C9461, "e882720000"),
    ("S2", 0x7D1063, "e880f6ffff"),
    ("S3", 0x7D33DF, "e804d3ffff"),
]
SITE_ADDRS = {addr for _, addr, _ in SITES}

JCC = {
    "je", "jne", "jz", "jnz", "jg", "jge", "jl", "jle", "ja", "jae",
    "jb", "jbe", "js", "jns", "jo", "jno", "jp", "jnp", "jcxz",
    "jecxz", "jrcxz",
}


def norm_hex(value):
    return re.sub(r"[^0-9a-fA-F]", "", value or "").lower()


def clean_int(value, base=16):
    return int(value.strip(), base)


def make_row(raw_line):
    fields = raw_line.split(b"\t")
    text = raw_line.decode("latin-1")
    addr_s = fields[0].decode("latin-1") if fields else ""
    bytes_s = fields[1].decode("latin-1") if len(fields) > 1 else ""
    mn = fields[2].decode("latin-1").strip().lower() if len(fields) > 2 else ""
    op = fields[3].decode("latin-1").strip() if len(fields) > 3 else ""
    rest = [f.decode("latin-1") for f in fields[4:]]
    addr = clean_int(addr_s) if addr_s.strip() else None
    return {
        "line": text,
        "addr": addr,
        "bytes": bytes_s,
        "bytes_norm": norm_hex(bytes_s),
        "mn": mn,
        "op": op,
        "rest": rest,
    }


def first_operand(op):
    return op.split(",", 1)[0].strip().lower() if op else ""


def is_esi_write(row):
    mn = row["mn"]
    dst = first_operand(row["op"])
    if dst != "esi":
        return False
    if mn in {"test", "cmp", "push"}:
        return False
    if mn in {
        "mov", "movzx", "movsx", "lea", "xor", "or", "and", "add", "sub",
        "inc", "dec", "pop", "xchg", "imul", "shl", "shr", "sar", "rol",
        "ror", "not", "neg", "adc", "sbb",
    }:
        return True
    return False


def is_esi_push(row):
    return row["mn"] == "push" and first_operand(row["op"]) == "esi"


def is_esi_test_or_cmp(row):
    if row["mn"] not in {"test", "cmp"}:
        return False
    return re.search(r"\besi\b", row["op"], re.I) is not None


def is_esi_relevant(row):
    return is_esi_write(row) or is_esi_push(row) or is_esi_test_or_cmp(row)


def is_add_f(row):
    return (
        row["mn"] == "add"
        and first_operand(row["op"]) == "esi"
        and re.search(r"0x0*f\b", row["op"], re.I) is not None
        and re.search(r"0x0*fffffff0\b", row["op"], re.I) is None
    )


def is_and_mask(row):
    return (
        row["mn"] == "and"
        and first_operand(row["op"]) == "esi"
        and re.search(r"0x0*fffffff0\b", row["op"], re.I) is not None
    )


def is_dispatcher_call(row):
    if row["mn"] != "call":
        return False
    compact = re.sub(r"\s+", "", row["op"]).lower()
    return compact in {"0x7d06e8", "7d06e8"}


def is_test_eax(row):
    if row["mn"] != "test":
        return False
    ops = [p.strip().lower() for p in row["op"].split(",")]
    return len(ops) >= 2 and ops[0] == "eax" and ops[1] == "eax"


def is_jcc(row):
    return row["mn"] in JCC


def addr_hex(addr):
    return "0x%x" % addr if addr is not None else "none"


def line_or_none(row):
    return row["line"] if row else "NOT_FOUND"


def bytes16_hex(data):
    return data.hex()


def va_to_file_offset(va):
    return va - IMAGE_BASE - TEXT_RVA + TEXT_FILE_OFFSET


def analyze_site(site, addr, expected_bytes, raw_window, call_row, after_rows):
    filtered = [row for row in raw_window if is_esi_relevant(row)]
    if not any(row["line"] == call_row["line"] for row in filtered):
        filtered.append(call_row)

    push_indices = [i for i, row in enumerate(raw_window) if is_esi_push(row)]
    push_idx = push_indices[-1] if push_indices else None
    push_row = raw_window[push_idx] if push_idx is not None else None
    push_immediate = push_idx == len(raw_window) - 2 if push_idx is not None else False
    push_distance = (len(raw_window) - 1 - push_idx) if push_idx is not None else None

    def_idx = None
    if push_idx is not None:
        for i in range(push_idx - 1, -1, -1):
            if is_esi_write(raw_window[i]) and not is_esi_test_or_cmp(raw_window[i]):
                def_idx = i
                break
    def_row = raw_window[def_idx] if def_idx is not None else None
    def_distance = (push_idx - def_idx) if def_idx is not None and push_idx is not None else None

    path_rows = raw_window[:push_idx] if push_idx is not None else list(raw_window)
    add_rows = [r for r in path_rows if is_add_f(r)]
    and_rows = [r for r in path_rows if is_and_mask(r)]
    ordered = False
    for a_i, add_row in enumerate(add_rows):
        add_pos = path_rows.index(add_row)
        if def_row is not None and add_row is def_row:
            add_pos -= 1
        for and_row in and_rows:
            and_pos = path_rows.index(and_row)
            if and_pos > add_pos:
                ordered = True
                break
        if ordered:
            break

    if ordered:
        pattern = "round16:add esi,0xf then and esi,0xfffffff0"
    elif def_row is not None:
        pattern = "nearest-write:%s" % def_row["mn"]
    else:
        pattern = "no-esi-write-in-window"

    test_idx = None
    for i, row in enumerate(after_rows):
        if is_test_eax(row):
            test_idx = i
            break
    test_row = after_rows[test_idx] if test_idx is not None else None
    jcc_idx = None
    if test_idx is not None:
        for i in range(test_idx + 1, len(after_rows)):
            if is_jcc(after_rows[i]):
                jcc_idx = i
                break
    jcc_row = after_rows[jcc_idx] if jcc_idx is not None else None
    target = jcc_row["op"].strip().lower() if jcc_row else "NOT_FOUND"
    idiom = "NOT_FOUND"
    if test_row and jcc_row:
        idiom = "test eax,eax|%s" % jcc_row["mn"]

    return {
        "site": site,
        "addr": addr,
        "expected_bytes": expected_bytes,
        "call_row": call_row,
        "raw_window": raw_window,
        "filtered": filtered,
        "push_row": push_row,
        "push_immediate": push_immediate,
        "push_distance": push_distance,
        "def_row": def_row,
        "def_distance": def_distance,
        "add_rows": add_rows,
        "and_rows": and_rows,
        "ordered": ordered,
        "pattern": pattern,
        "after_rows": after_rows,
        "test_row": test_row,
        "jcc_row": jcc_row,
        "target": target,
        "idiom": idiom,
    }


def main():
    os.makedirs(OUTDIR, exist_ok=True)

    tsv_hasher = hashlib.sha256()
    row_count = 0
    call_count = 0
    loose_call_count = 0
    call_rows = {}
    callback_row = None
    site_addrs_found = set()
    windows = {addr: [] for addr in SITE_ADDRS}
    after = {addr: [] for addr in SITE_ADDRS}
    remaining = {addr: 0 for addr in SITE_ADDRS}

    recent = []
    window_len = 40

    with open(TSV, "rb") as fh:
        for raw in fh:
            tsv_hasher.update(raw)
            row_count += 1
            raw_stripped = raw.rstrip(b"\r\n")
            if b"call" in raw_stripped and b"0x7d06e8" in raw_stripped.lower():
                loose_call_count += 1
            row = make_row(raw_stripped)

            if is_dispatcher_call(row):
                call_count += 1
                if row["addr"] in SITE_ADDRS:
                    site_addrs_found.add(row["addr"])
                    call_rows[row["addr"]] = row

            if row["addr"] == CALLBACK:
                callback_row = row

            recent.append(row)
            if len(recent) > window_len:
                recent.pop(0)

            if row["addr"] in windows and row["addr"] in call_rows:
                windows[row["addr"]] = list(recent)

            for addr in SITE_ADDRS:
                if remaining[addr] > 0:
                    after[addr].append(row)
                    remaining[addr] -= 1

            if row["addr"] in SITE_ADDRS and is_dispatcher_call(row):
                remaining[row["addr"]] = 8

    tsv_sha = tsv_hasher.hexdigest()

    pe_hasher = hashlib.sha256()
    with open(PE, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            pe_hasher.update(chunk)
    pe_sha = pe_hasher.hexdigest()

    pe_reads = {}
    with open(PE, "rb") as fh:
        for _, addr, _ in SITES:
            for suffix, read_addr in (("aligned", addr), ("plus1", addr + 1)):
                off = va_to_file_offset(read_addr)
                fh.seek(off)
                pe_reads[(addr, suffix)] = {
                    "addr": read_addr,
                    "offset": off,
                    "data": fh.read(16),
                }
        for suffix, read_addr in (("aligned", CALLBACK), ("plus1", CALLBACK + 1)):
            off = va_to_file_offset(read_addr)
            fh.seek(off)
            pe_reads[(CALLBACK, suffix)] = {
                "addr": read_addr,
                "offset": off,
                "data": fh.read(16),
            }

    analyses = []
    for site, addr, expected in SITES:
        call_row = call_rows.get(addr)
        if call_row is None:
            raise SystemExit("missing call row at %s" % addr_hex(addr))
        analyses.append(analyze_site(site, addr, expected, windows[addr], call_row, after[addr]))

    call_encoding_ok = all(
        call_rows[addr]["bytes_norm"] == expected for _, addr, expected in SITES
    )
    tsv_count_ok = row_count == EXPECTED_TSV_ROWS
    tsv_sha_ok = tsv_sha == EXPECTED_TSV_SHA
    pe_sha_ok = pe_sha == EXPECTED_PE_SHA
    call_count_ok = call_count == 3 and site_addrs_found == SITE_ADDRS and call_count == loose_call_count
    callback_tsv_ok = bool(callback_row and callback_row["bytes_norm"].startswith("ffd0")
                          and callback_row["mn"] == "call")
    callback_pe_ok = pe_reads[(CALLBACK, "aligned")]["data"][:2].hex() == "ffd0"
    callback_ok = callback_tsv_ok and callback_pe_ok

    anchor_ok = {}
    for site, addr, expected in SITES:
        tsv_b = call_rows[addr]["bytes_norm"]
        pe_b = pe_reads[(addr, "aligned")]["data"][:len(expected) // 2].hex()
        anchor_ok[addr] = pe_b == tsv_b == expected
    pe_anchor_all_ok = all(anchor_ok.values()) and callback_pe_ok

    neg_ok = {}
    for site, addr, expected in SITES:
        plus1 = pe_reads[(addr, "plus1")]["data"]
        neg_ok[addr] = plus1[:len(expected)].hex() != expected

    provenance_converges = len({a["pattern"] for a in analyses}) == 1
    postcall_converges = len({a["idiom"] for a in analyses}) == 1
    verdict = "H2" if provenance_converges and postcall_converges else "H1"

    lines = []
    add = lines.append
    add("R296H_CARD_A_EVIDENCE")
    add("method=one_streaming_pass_over_insn_tsv_plus_small_pe_seeks")
    add("do_not_infer_runtime_values=true")
    add("")
    add("CORPUS")
    add("tsv_path=" + TSV)
    add("tsv_sha256=" + tsv_sha)
    add("tsv_sha256_expected=" + EXPECTED_TSV_SHA)
    add("tsv_sha256_ok=" + str(tsv_sha_ok).lower())
    add("tsv_rows=" + str(row_count))
    add("tsv_rows_expected=" + str(EXPECTED_TSV_ROWS))
    add("tsv_rows_ok=" + str(tsv_count_ok).lower())
    add("pe_path=" + PE)
    add("pe_sha256=" + pe_sha)
    add("pe_sha256_expected=" + EXPECTED_PE_SHA)
    add("pe_sha256_ok=" + str(pe_sha_ok).lower())
    add("image_base=0x400000")
    add("text_rva=0x1000")
    add("text_file_offset=0x1000")
    add("va_to_file_offset=va-image_base-text_rva+text_file_offset")
    add("")
    add("CALL_COUNT")
    add("dispatcher_addr=0x7d06e8")
    add("dispatcher_call_rows=" + str(call_count))
    add("loose_dispatcher_call_rows=" + str(loose_call_count))
    add("found_addrs=" + ",".join(addr_hex(a) for a in sorted(site_addrs_found)))
    add("expected_addrs=" + ",".join(addr_hex(a) for _, a, _ in SITES))
    add("call_count_assert_ok=" + str(call_count_ok).lower())
    for site, addr, expected in SITES:
        row = call_rows[addr]
        add("call_row_%s=%s" % (site, row["line"]))
        add("call_bytes_%s_observed=%s expected=%s ok=%s" % (
            site, row["bytes_norm"], expected,
            str(row["bytes_norm"] == expected).lower()))
    add("")
    add("DISPATCHER_CALLBACK")
    add("callback_addr=0x7d06f5")
    add("callback_tsv_row=" + line_or_none(callback_row))
    add("callback_tsv_bytes=" + (callback_row["bytes_norm"] if callback_row else "NOT_FOUND"))
    add("callback_tsv_ok=" + str(callback_tsv_ok).lower())
    cb_aligned = pe_reads[(CALLBACK, "aligned")]
    add("callback_pe_offset=0x%x" % cb_aligned["offset"])
    add("callback_pe_16_bytes=" + bytes16_hex(cb_aligned["data"]))
    add("callback_pe_ok=" + str(callback_pe_ok).lower())

    for a in analyses:
        add("")
        add("SITE_%s_CALL_%s" % (a["site"], addr_hex(a["addr"])))
        add("call_row=" + a["call_row"]["line"])
        add("raw_40_row_backward_window_begin")
        for row in a["raw_window"]:
            add(row["line"])
        add("raw_40_row_backward_window_end")
        add("filtered_window_rows_begin")
        for row in a["filtered"]:
            add(row["line"])
        add("filtered_window_rows_end")
        add("push_esi_row=" + line_or_none(a["push_row"]))
        add("push_immediately_before_call=" + str(a["push_immediate"]).lower())
        add("push_distance_rows_before_call=" + str(a["push_distance"]))
        add("nearest_esi_definition=" + line_or_none(a["def_row"]))
        add("nearest_definition_distance_rows_before_push=" + str(a["def_distance"]))
        add("add_esi_0xf_rows=" + str(len(a["add_rows"])))
        for row in a["add_rows"]:
            add("add_esi_0xf_row=" + row["line"])
        add("and_esi_0xfffffff0_rows=" + str(len(a["and_rows"])))
        for row in a["and_rows"]:
            add("and_esi_0xfffffff0_row=" + row["line"])
        add("ordered_add_then_and=" + str(a["ordered"]).lower())
        add("provenance_pattern=" + a["pattern"])
        add("post_call_8_rows_begin")
        for row in a["after_rows"]:
            add(row["line"])
        add("post_call_8_rows_end")
        add("post_call_row_count=" + str(len(a["after_rows"])))
        add("test_eax_row=" + line_or_none(a["test_row"]))
        add("conditional_jump_row=" + line_or_none(a["jcc_row"]))
        add("conditional_jump_target=" + a["target"])
        add("post_call_idiom=" + a["idiom"])

    add("")
    add("PE_ANCHORS")
    for site, addr, expected in SITES:
        row = call_rows[addr]
        aligned = pe_reads[(addr, "aligned")]
        plus1 = pe_reads[(addr, "plus1")]
        add("anchor_%s_va=%s file_offset=0x%x bytes16=%s" % (
            site, addr_hex(addr), aligned["offset"], bytes16_hex(aligned["data"])))
        add("anchor_%s_tsv_bytes=%s pe_prefix=%s match=%s" % (
            site, row["bytes_norm"],
            pe_reads[(addr, "aligned")]["data"][:len(expected) // 2].hex(),
            str(anchor_ok[addr]).lower()))
        add("negative_%s_va=%s file_offset=0x%x bytes16=%s prefix5=%s aligned_encoding=%s differs=%s" % (
            site, addr_hex(addr + 1), plus1["offset"], bytes16_hex(plus1["data"]),
            plus1["data"][:len(expected)].hex(), expected, str(neg_ok[addr]).lower()))
    add("all_pe_anchors_match_tsv_bytes=" + str(pe_anchor_all_ok).lower())

    add("")
    add("CONTROLS")
    add("positive_three_call_rows_present=" + str(call_count_ok).lower())
    add("positive_encodings_e882720000_e880f6ffff_e804d3ffff=" + str(call_encoding_ok).lower())
    add("positive_dispatcher_callback_ffd0_present=" + str(callback_ok).lower())
    add("positive_all_pe_anchors_match_tsv_bytes=" + str(pe_anchor_all_ok).lower())
    add("negative_plus1_not_equal_aligned_encoding=" + str(all(neg_ok.values())).lower())
    for site, addr, expected in SITES:
        add("negative_detail_%s=%s" % (site, str(neg_ok[addr]).lower()))
    all_controls_ok = all([
        tsv_sha_ok, tsv_count_ok, pe_sha_ok, call_count_ok, call_encoding_ok,
        callback_ok, pe_anchor_all_ok, all(neg_ok.values()),
    ])
    add("all_controls_pass=" + str(all_controls_ok).lower())

    add("")
    add("VERDICT")
    add("verdict=" + verdict)
    add("provenance_patterns=" + ",".join(a["pattern"] for a in analyses))
    add("post_call_idioms=" + ",".join(a["idiom"] for a in analyses))
    add("provenance_converges=" + str(provenance_converges).lower())
    add("post_call_converges=" + str(postcall_converges).lower())
    if verdict == "H2":
        add("distinguishing_observation=all_three_windows_share_one_formal_esi_source_pattern_and_all_three_post_call_tests_share_one_control_idiom")
    else:
        add("distinguishing_observation=at_least_one_esi_source_pattern_or_post_call_control_idiom_differs_among_the_three_sites")

    body = "\n".join(lines) + "\n"
    body_hash = hashlib.sha256(body.encode("utf-8")).hexdigest()
    result_text = body + "result_sha256_over_preceding_lines=" + body_hash + "\n"
    with open(RESULT, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(result_text)

    s = []
    sa = s.append
    sa("# R296h Card A Summary")
    sa("")
    sa("Verdict: " + verdict)
    sa("")
    sa("Distinguishing observation: all exact row windows were read from the single streaming pass; the verdict uses only the formal esi source pattern in each 40-row backward window and the test eax / conditional jump idiom in the 8 rows after each call. No runtime values or object identity are inferred.")
    sa("")
    sa("## Site esi provenance")
    sa("")
    sa("| site | call | push esi row | push immediately before call | nearest esi definition | def distance before push | add 0xf rows | and 0xfffffff0 rows | ordered add then and | pattern |")
    sa("|---|---|---|---|---|---|---:|---:|---|---|")
    for a in analyses:
        sa("| %s | %s | %s | %s | %s | %s | %d | %d | %s | %s |" % (
            a["site"], addr_hex(a["addr"]), a["push_row"]["line"] if a["push_row"] else "NOT_FOUND",
            str(a["push_immediate"]).lower(), a["def_row"]["line"] if a["def_row"] else "NOT_FOUND",
            str(a["def_distance"]), len(a["add_rows"]), len(a["and_rows"]),
            str(a["ordered"]).lower(), a["pattern"]))
    sa("")
    sa("## Post-call convergence")
    sa("")
    sa("| site | call | test eax row | conditional jump row | target | idiom |")
    sa("|---|---|---|---|---|---|")
    for a in analyses:
        sa("| %s | %s | %s | %s | %s | %s |" % (
            a["site"], addr_hex(a["addr"]), a["test_row"]["line"] if a["test_row"] else "NOT_FOUND",
            a["jcc_row"]["line"] if a["jcc_row"] else "NOT_FOUND", a["target"], a["idiom"]))
    sa("")
    sa("## PE anchors")
    sa("")
    sa("| site | VA | file offset | 16 bytes at VA | TSV bytes | match | bytes at VA+1 | aligned encoding | differs |")
    sa("|---|---|---|---|---|---|---|---|---|")
    for site, addr, expected in SITES:
        aligned = pe_reads[(addr, "aligned")]
        plus1 = pe_reads[(addr, "plus1")]
        sa("| %s | %s | 0x%x | %s | %s | %s | %s | %s | %s |" % (
            site, addr_hex(addr), aligned["offset"], bytes16_hex(aligned["data"]),
            call_rows[addr]["bytes_norm"], str(anchor_ok[addr]).lower(),
            bytes16_hex(plus1["data"]), expected, str(neg_ok[addr]).lower()))
    sa("")
    sa("Dispatcher callback row: " + line_or_none(callback_row))
    sa("Dispatcher callback PE bytes at 0x7d06f5: " + bytes16_hex(cb_aligned["data"]))
    sa("")
    sa("## Controls")
    sa("")
    sa("- dispatcher call rows: %d; expected addresses: %s; found addresses: %s; assertion: %s" % (
        call_count, ",".join(addr_hex(a) for _, a, _ in SITES),
        ",".join(addr_hex(a) for a in sorted(site_addrs_found)), str(call_count_ok).lower()))
    sa("- positive encodings e882720000 / e880f6ffff / e804d3ffff: %s" % str(call_encoding_ok).lower())
    sa("- positive callback ffd0 present: %s" % str(callback_ok).lower())
    sa("- positive all PE anchors match TSV bytes: %s" % str(pe_anchor_all_ok).lower())
    sa("- negative VA+1 bytes differ from aligned encoding at all three sites: %s" % str(all(neg_ok.values())).lower())
    sa("- all controls pass: %s" % str(all_controls_ok).lower())
    sa("")
    sa("## Hashes and counts")
    sa("")
    sa("- TSV sha256: %s (expected %s, ok=%s)" % (tsv_sha, EXPECTED_TSV_SHA, str(tsv_sha_ok).lower()))
    sa("- TSV rows: %d (expected %d, ok=%s)" % (row_count, EXPECTED_TSV_ROWS, str(tsv_count_ok).lower()))
    sa("- PE sha256: %s (expected %s, ok=%s)" % (pe_sha, EXPECTED_PE_SHA, str(pe_sha_ok).lower()))
    sa("- result sha256 over all result.txt lines preceding the result_sha256 line: " + body_hash)
    sa("")
    sa("## Turns")
    sa("")
    sa("- requested turn budget: 80")
    sa("- actual turn count: not instrumented in evidence.py; all corpus evidence was collected in one scripted streaming pass")
    sa("")
    with open(SUMMARY, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(s) + "\n")

    print("result=%s" % RESULT)
    print("summary=%s" % SUMMARY)
    print("result_sha256_over_preceding_lines=%s" % body_hash)
    print("tsv_sha256=%s rows=%d" % (tsv_sha, row_count))
    print("pe_sha256=%s" % pe_sha)
    print("call_count=%d callback_ok=%s pe_anchor_all_ok=%s all_controls_pass=%s verdict=%s" % (
        call_count, str(callback_ok).lower(), str(pe_anchor_all_ok).lower(),
        str(all_controls_ok).lower(), verdict))


if __name__ == "__main__":
    main()
