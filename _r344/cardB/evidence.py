#!/usr/bin/env python3
"""S344-R344 card B: one bounded TSV streaming pass plus bounded PE reads."""
import hashlib
import io
import re
import struct

TSV = "/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv"
PE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT = "/home/t628/projects/ra2-campaign-forge/_r344/cardB/result.txt"

EXPECT_TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECT_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECT_ROWS = 1392706
IMAGE_BASE = 0x400000
TARGET = 0x7CF7E8
CALLERS = [0x7C9406, 0x7D0FD8, 0x7D101C]
FAKE = [0x7C9407, 0x7D0FD9, 0x7D101D]
WATCH = (0xB78B88, 0xB78B90, 0xB78B98)
FIELD_OFFSETS = (0, 4, 8, 12, 16)
# H1 stride-field evidence must be a 0x14-record write. A bare ebp+0xc stack
# write is an H1 false positive unless the base register is tied to 0xb78b98.
BASE_HINTS = ("b78b98", "esi", "edi", "ebx", "eax", "ecx", "edx")
# Bounded retention window: all three callers, their ret boundaries and bodies
# lie inside this 128 KiB VA range. Rows outside it are aggregated, not stored.
WIN_LO, WIN_HI = 0x7C0000, 0x7E0000
REG_RE = re.compile(r"(?<![A-Za-z0-9_])(?:eax|ebx|ecx|edx|esi|edi|ebp|esp|"
                    r"rax|rbx|rcx|rdx|rsi|rdi|rbp|rsp)(?![A-Za-z0-9_])")


def h(addr):
    return "0x%x" % addr


def sha256_file(path):
    hsh = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            hsh.update(chunk)
    return hsh.hexdigest()


def signed_rel32(raw):
    if len(raw) < 10:
        return None
    try:
        return struct.unpack("<i", bytes.fromhex(raw[2:10]))[0]
    except ValueError:
        return None


def parse_operand(operand):
    op = operand.replace(" ", "")
    if "[" in op and "]" in op:
        return op[op.find("[") + 1:op.rfind("]")]
    return op


def watch_refs(operand):
    found = set()
    for token in parse_operand(operand).replace("+", ",").replace("-", ",").split(","):
        try:
            value = int(token, 0)
        except ValueError:
            continue
        if value in WATCH:
            found.add(value)
    return sorted(found)


def is_ptr_expr(operand):
    low = operand.lower()
    return any(("0x%x" % value) in low or hex(value)[2:].lower() in low
               for value in WATCH)


def actual_write(mnemonic, operands):
    m = mnemonic.lower()
    writing_groups = ("mov", "stos", "lods", "scas", "cmps", "xchg", "xadd", "add", "sub",
                      "adc", "sbb", "inc", "dec", "neg", "not", "and", "or", "xor", "shl",
                      "shr", "sar", "rol", "ror", "rcl", "rcr", "bts", "btr", "btc",
                      "imul", "mul", "idiv", "div")
    if m.startswith(("set", "cmov")):
        return True
    return m.startswith(writing_groups)


def first_operand(operands):
    return operands.split(",", 1)[0].strip()


def is_memory(operand):
    return "[" in operand and "]" in operand


def field_offsets(operand):
    out = set()
    for token in parse_operand(operand).replace("+", ",").replace("-", ",").split(","):
        try:
            value = int(token, 0)
        except ValueError:
            continue
        if value in FIELD_OFFSETS:
            out.add(value)
    return sorted(out)


def is_ret(row):
    return row["mnemonic"].lower() in ("ret", "retn", "retf")


def classify_watch(row):
    op0 = first_operand(row["operands"])
    refs = watch_refs(row["operands"])
    dst_mem = is_memory(op0)
    wr = actual_write(row["mnemonic"], row["operands"])
    write = bool(refs) and dst_mem and wr
    if write:
        kind = "WATCH_WRITE"
    elif refs or is_ptr_expr(row["operands"]):
        kind = "WATCH_READ_OR_PTR"
    else:
        kind = "WATCH_OTHER"
    return kind, refs


def classify_field(row):
    """H1 candidate: memory write to a non-frame base register + field offset."""
    op0 = first_operand(row["operands"])
    if not (is_memory(op0) and actual_write(row["mnemonic"], row["operands"])):
        return []
    regs = REG_RE.findall(op0.lower())
    if not regs or "ebp" in regs:
        return []
    return field_offsets(op0)


def raw_offset_writes(rows):
    """Every base-register memory write at displacement 0/4/8/12/16, including ebp."""
    out = []
    for row in rows:
        op0 = first_operand(row["operands"])
        if (is_memory(op0) and actual_write(row["mnemonic"], row["operands"])
                and REG_RE.search(op0.lower())):
            offsets = field_offsets(op0)
            if offsets:
                out.append((row, offsets))
    return out


def row_format(row):
    return "%s  %s  %s  %s" % (row["addr"], row["bytes"], row["mnemonic"],
                              row["operands"])


def pe_rva_to_offset(pe_data, rva):
    peoff = struct.unpack_from("<I", pe_data, 0x3C)[0]
    nsec = struct.unpack_from("<H", pe_data, peoff + 6)[0]
    optsize = struct.unpack_from("<H", pe_data, peoff + 20)[0]
    sec_base = peoff + 24 + optsize
    for i in range(nsec):
        s = sec_base + 40 * i
        vsize = struct.unpack_from("<I", pe_data, s + 8)[0]
        vaddr = struct.unpack_from("<I", pe_data, s + 12)[0]
        rawsize = struct.unpack_from("<I", pe_data, s + 16)[0]
        rawptr = struct.unpack_from("<I", pe_data, s + 20)[0]
        if vaddr <= rva < vaddr + max(vsize, rawsize):
            return rawptr + (rva - vaddr)
    return None


def main():
    out = io.StringIO()
    p = lambda s="": out.write(s + "\n")

    tsv_sha = sha256_file(TSV)
    pe_sha = sha256_file(PE)
    p("=== S344 R344 CARD B STATIC EVIDENCE ===")
    p("TSV=%s" % TSV)
    p("PE=%s" % PE)
    p("expected_tsv_sha256=%s" % EXPECT_TSV_SHA)
    p("actual_tsv_sha256=%s" % tsv_sha)
    p("tsv_hash_match=%s" % (tsv_sha == EXPECT_TSV_SHA))
    p("expected_pe_sha256=%s" % EXPECT_PE_SHA)
    p("actual_pe_sha256=%s" % pe_sha)
    p("pe_hash_match=%s" % (pe_sha == EXPECT_PE_SHA))
    p("expected_rows=%d" % EXPECT_ROWS)
    p("retention_window=%s-%s" % (h(WIN_LO), h(WIN_HI)))
    p("")

    physical_lines = 0
    parsed_rows = 0
    kept_rows = 0
    parse_failures = []
    window_rows = []
    e8_targets = []
    e9_targets = []
    ret_addrs = []
    fake_hits = {a: [] for a in FAKE}

    with open(TSV, "r", encoding="utf-8", errors="replace") as f:
        for line_no, line in enumerate(f, 1):
            physical_lines += 1
            line = line.rstrip("\n")
            if line.endswith("\r"):
                line = line[:-1]
            parts = line.split("\t")
            if len(parts) != 4:
                parse_failures.append((line_no, len(parts), line[:160]))
                continue
            try:
                addr = int(parts[0], 16)
                bytes_raw = parts[1]
                bytes.fromhex(bytes_raw)
                mnemonic = parts[2]
                operands = parts[3]
            except Exception as exc:
                parse_failures.append((line_no, -1, "%s | %s" % (line[:160], exc)))
                continue
            parsed_rows += 1
            row = {"line": line_no, "addr": addr, "bytes": bytes_raw,
                   "mnemonic": mnemonic, "operands": operands}

            if WIN_LO <= addr < WIN_HI:
                window_rows.append(row)
                kept_rows += 1

            if mnemonic.lower() in ("ret", "retn", "retf"):
                ret_addrs.append(addr)

            rel = signed_rel32(bytes_raw)
            prefix = bytes_raw[:2].lower()
            if mnemonic.lower() in ("call", "jmp") and prefix in ("e8", "e9") \
                    and rel is not None:
                target = (addr + 5 + rel) & 0xFFFFFFFF
                if target == TARGET:
                    hit = {"caller": addr, "bytes": bytes_raw, "rel": rel,
                           "target": target, "kind": prefix, "line": line_no}
                    if prefix == "e8":
                        e8_targets.append(hit)
                    else:
                        e9_targets.append(hit)

            if addr in fake_hits:
                fake_hits[addr].append(row)

    p("physical_line_count=%d" % physical_lines)
    p("parsed_rows=%d" % parsed_rows)
    p("retained_window_rows=%d" % kept_rows)
    p("parse_failure_count=%d" % len(parse_failures))
    for item in parse_failures[:20]:
        p("parse_failure line=%d fields=%d text=%s" % item)
    p("row_count_match=%s" % (parsed_rows == EXPECT_ROWS))
    p("")

    p("=== E8/E9 DIRECT REFERENCES TO 0x7cf7e8 (WHOLE CORPUS) ===")
    p("e8_target_count=%d" % len(e8_targets))
    for hit in e8_targets:
        p("E8 caller=%s bytes=%s rel32=%d target=%s line=%d" % (
            h(hit["caller"]), hit["bytes"], hit["rel"], h(hit["target"]), hit["line"]))
    p("e9_target_count=%d" % len(e9_targets))
    for hit in e9_targets:
        p("E9 caller=%s bytes=%s rel32=%d target=%s line=%d" % (
            h(hit["caller"]), hit["bytes"], hit["rel"], h(hit["target"]), hit["line"]))
    p("expected_e8_callers=%s" % ",".join(h(a) for a in CALLERS))
    p("expected_e8_callers_present=%s" % (sorted(x["caller"] for x in e8_targets) == CALLERS))
    p("exactly_three_e8_callers=%s" % (len(e8_targets) == 3))
    p("")

    by_addr = {row["addr"]: row for row in window_rows}
    ret_addrs.sort()

    p("=== CALLER BODIES: NEAREST RET BOUNDARIES ===")
    bodies = {}
    for caller in CALLERS:
        before = [a for a in ret_addrs if a < caller]
        after = [a for a in ret_addrs if a > caller]
        prev_ret = before[-1] if before else None
        next_ret = after[0] if after else None
        body = [row for row in window_rows
                if prev_ret < row["addr"] <= (next_ret if next_ret is not None else 0xFFFFFFFF)]
        bodies[caller] = {"prev": prev_ret, "next": next_ret, "rows": body}
        within = bool(body) and WIN_LO <= body[0]["addr"] and body[-1]["addr"] < WIN_HI
        p("caller=%s prev_ret=%s next_ret=%s body_start=%s body_end=%s body_instruction_count=%d body_within_window=%s ret_rows=%d tail_call_rows=%d" % (
            h(caller), h(prev_ret) if prev_ret is not None else "NONE",
            h(next_ret) if next_ret is not None else "NONE",
            h(body[0]["addr"]) if body else "NONE",
            h(body[-1]["addr"]) if body else "NONE", len(body), within,
            sum(1 for r in body if is_ret(r)),
            sum(1 for r in body if r["mnemonic"].lower().startswith("jmp"))))
    p("")

    for caller in CALLERS:
        body = bodies[caller]["rows"]
        p("=== FULL BODY %s ===" % h(caller))
        for row in body:
            p(row_format(row))
        p("")

    p("=== WATCHED-ADDRESS AND STRIDE-FIELD WRITES BY CALLER ===")
    verdict_rows = {}
    for caller in CALLERS:
        body = bodies[caller]["rows"]
        watch_rows = []
        field_rows = []
        for row in body:
            if watch_refs(row["operands"]) or is_ptr_expr(row["operands"]):
                kind, refs = classify_watch(row)
                watch_rows.append((row, kind, refs))
            offsets = classify_field(row)
            if offsets:
                field_rows.append((row, offsets))
        raw_writes = raw_offset_writes(body)
        p("caller=%s watch_ref_count=%d stride_field_write_count=%d raw_base_offset_write_count=%d" % (
            h(caller), len(watch_rows), len(field_rows), len(raw_writes)))
        for row, kind, refs in watch_rows:
            p("WATCH %s %s  %s  %s  %s  refs=%s class=%s" % (
                h(caller), h(row["addr"]), row["bytes"], row["mnemonic"],
                row["operands"], ",".join(h(a) for a in refs) if refs else "NONE", kind))
        for row, offsets in field_rows:
            p("FIELD_WRITE %s %s  %s  %s  %s  offsets=%s" % (
                h(caller), h(row["addr"]), row["bytes"], row["mnemonic"],
                row["operands"], ",".join(h(o) for o in offsets)))
        for row, offsets in raw_writes:
            p("RAW_OFFSET_WRITE %s %s  %s  %s  %s  offsets=%s" % (
                h(caller), h(row["addr"]), row["bytes"], row["mnemonic"],
                row["operands"], ",".join(h(o) for o in offsets)))
        watch_writes = [x for x in watch_rows if x[1] == "WATCH_WRITE"]
        verdict_rows[caller] = (watch_writes, field_rows)
        p("caller=%s watch_write_count=%d stride_field_write_count=%d" % (
            h(caller), len(watch_writes), len(field_rows)))
    p("")

    p("=== CALL SITE CONTEXT (10 BEFORE + CALL + 10 AFTER, ASCENDING) ===")
    for caller in CALLERS:
        body = bodies[caller]["rows"]
        positions = [i for i, row in enumerate(body) if row["addr"] == caller]
        p("caller=%s body_position_count=%d" % (h(caller), len(positions)))
        for pos in positions:
            lo = max(0, pos - 10)
            hi = min(len(body), pos + 11)
            for row in body[lo:hi]:
                marker = "CALL_TO_TARGET" if row["addr"] == caller else "CONTEXT"
                p("%s %s" % (marker, row_format(row)))
    p("")

    p("=== PE BYTE ANCHORS (12-BYTE WINDOWS) ===")
    with open(PE, "rb") as f:
        pe_data = f.read()
    pe_matches = {}
    for caller in CALLERS:
        rva = caller - IMAGE_BASE
        offset = pe_rva_to_offset(pe_data, rva)
        if offset is None or offset + 12 > len(pe_data):
            p("ANCHOR %s offset=NONE window=OUT_OF_RANGE match=False" % h(caller))
            pe_matches[caller] = False
            continue
        window = pe_data[offset:offset + 12]
        tsv_rows = sorted((by_addr[a] for a in range(caller, caller + 12) if a in by_addr),
                          key=lambda r: r["addr"])
        tsv_bytes = "".join(r["bytes"] for r in tsv_rows)
        match = bool(tsv_rows)
        if match:
            for r in tsv_rows:
                start = r["addr"] - caller
                rb = bytes.fromhex(r["bytes"])
                if pe_data[offset + start:offset + start + len(rb)] != rb:
                    match = False
                    break
        pe_matches[caller] = match
        p("ANCHOR %s rva=%s file_offset=%s pe_12=%s tsv_covered_12=%s tsv_rows=%d match=%s" % (
            h(caller), h(rva), h(offset), window.hex(), tsv_bytes, len(tsv_rows), match))
    p("all_pe_windows_match=%s" % all(pe_matches.values()))
    p("")

    p("=== FAKE-ADDRESS NEGATIVE CONTROLS ===")
    for fake in FAKE:
        p("fake=%s exact_row_count=%d" % (h(fake), len(fake_hits[fake])))
        for row in fake_hits[fake]:
            p("  %s" % row_format(row))
    p("")

    p("=== EXPLICIT CONTROLS ===")
    p("POSITIVE tsv_hash_matches=%s" % (tsv_sha == EXPECT_TSV_SHA))
    p("POSITIVE pe_hash_matches=%s" % (pe_sha == EXPECT_PE_SHA))
    p("POSITIVE row_count_matches=%s" % (parsed_rows == EXPECT_ROWS))
    p("POSITIVE exactly_three_e8_callers=%s" % (len(e8_targets) == 3))
    p("POSITIVE expected_callers_present=%s" % (sorted(x["caller"] for x in e8_targets) == CALLERS))
    nonempty = all(row["mnemonic"] for c in CALLERS for row in bodies[c]["rows"])
    p("POSITIVE all_classified_mnemonics_nonempty=%s" % nonempty)
    p("POSITIVE all_bodies_within_window=%s" % all(
        bool(bodies[c]["rows"]) and WIN_LO <= bodies[c]["rows"][0]["addr"]
        and bodies[c]["rows"][-1]["addr"] < WIN_HI for c in CALLERS))
    p("NEGATIVE fake_0x7c9407_zero_rows=%s" % (len(fake_hits[0x7C9407]) == 0))
    p("NEGATIVE fake_0x7d0fd9_zero_rows=%s" % (len(fake_hits[0x7D0FD9]) == 0))
    p("NEGATIVE fake_0x7d101d_zero_rows=%s" % (len(fake_hits[0x7D101D]) == 0))
    p("NEGATIVE parse_failures_zero=%s" % (len(parse_failures) == 0))
    p("NEGATIVE e9_target_count_zero=%s" % (len(e9_targets) == 0))
    p("")

    writers = [c for c in CALLERS if verdict_rows[c][0] or verdict_rows[c][1]]
    bodies_ok = all(bodies[c]["rows"] for c in CALLERS) and all(pe_matches.values()) \
        and nonempty and len(e8_targets) == 3
    # Two callers inside one bounded ret body are one static body, not two
    # independent writer callers. H1 requires exactly one distinct writing body.
    writing_body_ids = set()
    for c in writers:
        writing_body_ids.add((bodies[c]["prev"], bodies[c]["next"]))
    if bodies_ok and len(writing_body_ids) == 1 and len(writers) == 1:
        verdict = "H1"
    elif bodies_ok and not writers:
        verdict = "H2"
    else:
        verdict = "H3"
    p("=== VERDICT ===")
    p("callers_with_field_or_watch_writes=%s" %
      (",".join(h(c) for c in writers) if writers else "NONE"))
    p("distinct_writing_body_count=%d" % len(writing_body_ids))
    p("shared_body_0x7d0fd8_0x7d101c=%s" % (
        bodies[0x7D0FD8]["prev"] == bodies[0x7D101C]["prev"] and
        bodies[0x7D0FD8]["next"] == bodies[0x7D101C]["next"]))
    p("h1_false_positive_note=ebp+0xc stack writes in a shared body are not 0xb78b98 stride fields")
    p("verdict=%s" % verdict)

    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        f.write(out.getvalue())
    print("WROTE %s bytes=%d lines=%d verdict=%s" % (
        OUT, len(out.getvalue()), out.getvalue().count("\n") + 1, verdict))


if __name__ == "__main__":
    main()
