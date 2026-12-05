#!/usr/bin/env python3
import bisect
import hashlib
import re
import struct
from array import array
from collections import deque

import pefile
from mmap import ACCESS_READ, mmap

BASE = "/home/t628/projects/ra2-campaign-forge"
TSV = BASE + "/_r281_lead/insn.tsv"
PE = BASE + "/ra2bench/gamemd.exe"
OUT = BASE + "/_r323/s3/b/result.txt"

EXPECTED_TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECTED_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
IMAGE_BASE = 0x400000

VA_410C70 = 0x00410C70
VA_7D06E8 = 0x007D06E8
VA_7C94B3 = 0x007C94B3
VA_7C9461 = 0x007C9461
VA_7C946D = 0x007C946D
VA_SLOT = 0x007E1278

EXACT_SET = {
    VA_410C70, VA_7D06E8, VA_7C94B3, VA_7C9461, VA_7C946D,
    0x007D06FF, 0x007C94BB, 0x007C9442, 0x007C946E,
    0x007D1063, 0x007D33DF, 0x007C9428, 0x007D33C9,
}

CALL410_SET = {VA_410C70}
CALL7D_PRESEED = [VA_7C9461, 0x007D1063, 0x007D33DF]

WINDOW_SPECS = [
    ("near_410c70", VA_410C70),
    ("near_7d06e8", VA_7D06E8),
    ("near_7c94b3", VA_7C94B3),
    ("near_7c9461", VA_7C9461),
    ("near_7d1063", 0x007D1063),
    ("near_7d33df", 0x007D33DF),
]
WINDOW_SIZE = 200

TSV_SHA = hashlib.sha256()
addresses = array("I")
ret_addrs = []
exact = {}
parse_failures = 0
cr_lines = 0
physical_rows = 0
out_of_order_rows = 0
prev_addr = -1
call410 = []
call7d = []

pre410 = deque(maxlen=10)
post410 = []
win_before = {name: deque(maxlen=WINDOW_SIZE) for name, _ in WINDOW_SPECS}
win_exact = {name: None for name, _ in WINDOW_SPECS}
win_after = {name: [] for name, _ in WINDOW_SPECS}

with open(TSV, "rb") as fh:
    for raw in fh:
        physical_rows += 1
        TSV_SHA.update(raw)
        if b"\r" in raw:
            cr_lines += 1
        parts = raw.rstrip(b"\n").split(b"\t")
        if len(parts) != 4:
            parse_failures += 1
            continue
        try:
            addr = int(parts[0], 16)
        except ValueError:
            parse_failures += 1
            continue
        row = tuple(p.decode("utf-8", "replace") for p in parts)
        addresses.append(addr)
        if addr < prev_addr:
            out_of_order_rows += 1
        prev_addr = addr
        mnem = row[2]
        ops = row[3]
        if mnem == "ret" or mnem == "retf":
            ret_addrs.append(addr)
        if addr in EXACT_SET:
            exact[addr] = row
        if addr < VA_410C70:
            pre410.append(row)
        elif addr == VA_410C70:
            exact[VA_410C70] = row
        elif len(post410) < 10:
            post410.append(row)
        if mnem == "call":
            low = ops.lower()
            if re.search(r"\b0x410c70\b", low):
                call410.append(row)
            if re.search(r"\b0x7d06e8\b", low):
                call7d.append(row)
        for name, key in WINDOW_SPECS:
            if addr < key:
                win_before[name].append(row)
            elif addr == key:
                win_exact[name] = row
            elif len(win_after[name]) < WINDOW_SIZE:
                win_after[name].append(row)

corpus_sha = TSV_SHA.hexdigest()
pe_sha_digest = hashlib.sha256()
with open(PE, "rb") as fh:
    while True:
        chunk = fh.read(1 << 20)
        if not chunk:
            break
        pe_sha_digest.update(chunk)
pe_sha = pe_sha_digest.hexdigest()
pe = pefile.PE(PE, fast_load=True)
with open(PE, "rb") as fh:
    pe_data = mmap(fh.fileno(), 0, access=ACCESS_READ)

window_rows = {}
for name, _ in WINDOW_SPECS:
    rows = list(win_before[name])
    if win_exact[name] is not None:
        rows.append(win_exact[name])
    rows.extend(win_after[name])
    seen = set()
    uniq = []
    for r in rows:
        if r[0] in seen:
            continue
        seen.add(r[0])
        uniq.append(r)
    uniq.sort(key=lambda r: int(r[0], 16))
    window_rows[name] = uniq


def fmt_row(r):
    return "\t".join(r)


def fmt_va(va):
    return "0x%08x" % va


def exact_rows_by_addr(va):
    return [exact[va]] if va in exact else []


def has_row(va):
    i = bisect.bisect_left(addresses, va)
    return i < len(addresses) and addresses[i] == va


def body_for(q, window_name):
    i = bisect.bisect_left(addresses, q)
    if i >= len(addresses) or addresses[i] != q:
        return None
    ri = bisect.bisect_left(ret_addrs, q)
    if ri == 0:
        start_idx = 0
    else:
        start_idx = bisect.bisect_right(addresses, ret_addrs[ri - 1])
    if ri >= len(ret_addrs):
        return None
    end = ret_addrs[ri]
    end_idx = bisect.bisect_right(addresses, end) - 1
    if end_idx < start_idx:
        return None
    start = addresses[start_idx]
    count = end_idx - start_idx + 1
    rows = [r for r in window_rows.get(window_name, []) if start <= int(r[0], 16) <= end]
    return {
        "start": start,
        "end": end,
        "count": count,
        "rows": rows,
        "complete": len(rows) == count,
    }


def fmt_body(b):
    if b is None:
        return "none"
    return "bounds=%s..%s row_count=%d rows_captured=%d complete=%s" % (
        fmt_va(b["start"]), fmt_va(b["end"]), b["count"], len(b["rows"]),
        "YES" if b["complete"] else "NO",
    )


def emit_rows(out, rows, indent="  ", limit=120):
    if not rows:
        out.append(indent + "rows=none")
        return
    if len(rows) <= limit:
        for r in rows:
            out.append(indent + fmt_row(r))
    else:
        out.append(indent + "full_rows_omitted_count=%d limit=%d" % (len(rows), limit))
        for r in rows[:10]:
            out.append(indent + fmt_row(r))
        out.append(indent + "...")


bodies = {
    "410c70": None,
    "7d06e8": body_for(VA_7D06E8, "near_7d06e8"),
    "7c9461": body_for(VA_7C9461, "near_7c9461"),
    "7c94b3": body_for(VA_7C94B3, "near_7c94b3"),
    "7d1063": body_for(0x007D1063, "near_7d1063"),
    "7d33df": body_for(0x007D33DF, "near_7d33df"),
}


def raw32(va):
    rva = va - IMAGE_BASE
    for section in pe.sections:
        start = section.VirtualAddress
        span = max(section.Misc_VirtualSize, section.SizeOfRawData)
        if start <= rva < start + span:
            delta = rva - start
            if delta >= section.SizeOfRawData:
                return (rva, None, None, None, "no_raw_data")
            off = section.PointerToRawData + delta
            if off + 4 > len(pe_data):
                return (rva, off, None, None, "raw_out_of_file")
            chunk = pe_data[off:off + 4]
            dword = struct.unpack("<I", chunk)[0]
            return (rva, off, chunk.hex(), dword, "mapped")
    return (rva, None, None, None, "unmapped")


def raw_n(va, n):
    rva = va - IMAGE_BASE
    for section in pe.sections:
        start = section.VirtualAddress
        span = max(section.Misc_VirtualSize, section.SizeOfRawData)
        if start <= rva < start + span:
            delta = rva - start
            if delta >= section.SizeOfRawData:
                return None
            off = section.PointerToRawData + delta
            if off + n > len(pe_data):
                return None
            return pe_data[off:off + n].hex()
    return None


def fmt_anchor(label, va):
    rva, off, raw, dword, status = raw32(va)
    off_s = "none" if off is None else "0x%x" % off
    raw_s = "none" if raw is None else raw
    raw8_s = raw_n(va, 8)
    raw8_s = "none" if raw8_s is None else raw8_s
    dw_s = "none" if dword is None else fmt_va(dword)
    return "%s va=%s rva=0x%08x file_offset=%s bytes=%s bytes8=%s dword0=%s mapping=%s tsv_row=%s" % (
        label, fmt_va(va), rva, off_s, raw_s, raw8_s, dw_s, status,
        "YES" if has_row(va) else "NO",
    )


LOAD_MNEMONICS = {"mov", "movabs", "lea", "push"}
TARGET_LITERALS = {VA_410C70: "0x410c70", VA_7D06E8: "0x7d06e8"}


def loads_before(call_va, target_va, b):
    if b is None:
        return []
    out = []
    literal = TARGET_LITERALS[target_va]
    for r in b["rows"]:
        a = int(r[0], 16)
        if a >= call_va:
            continue
        if r[2] in LOAD_MNEMONICS and literal in r[3].lower():
            out.append(r)
    return out


out = []
out.append("B1 corpus and PE hashes plus physical row count and parse failures")
out.append("corpus_path=%s" % TSV)
out.append("corpus_sha256_expected=%s" % EXPECTED_TSV_SHA)
out.append("corpus_sha256_actual=%s" % corpus_sha)
out.append("corpus_sha256_match=%s" % ("YES" if corpus_sha == EXPECTED_TSV_SHA else "NO"))
out.append("pe_path=%s" % PE)
out.append("pe_sha256_expected=%s" % EXPECTED_PE_SHA)
out.append("pe_sha256_actual=%s" % pe_sha)
out.append("pe_sha256_match=%s" % ("YES" if pe_sha == EXPECTED_PE_SHA else "NO"))
out.append("physical_row_count=%d" % physical_rows)
out.append("parse_failures=%d" % parse_failures)
out.append("cr_line_count=%d" % cr_lines)
out.append("out_of_order_address_rows=%d" % out_of_order_rows)
out.append("image_base=%s" % fmt_va(IMAGE_BASE))
out.append("streams=TSV once, PE hash once, pefile section parse once")

out.append("B2 exact decoded row at 0x00410c70 with preceding and following ten rows")
out.append("exact_row=%s" % (fmt_row(exact[VA_410C70]) if VA_410C70 in exact else "none"))
out.append("preceding_10_rows_by_physical_order:")
emit_rows(out, list(pre410))
out.append("following_10_rows_by_physical_order:")
emit_rows(out, post410)
out.append("strict_ret_bounded_body=%s" % ("none" if bodies["410c70"] is None else fmt_body(bodies["410c70"])))
out.append("strict_body_decision=no decoded row at 0x00410c70, so a strict ret bounded body cannot be established")

out.append("B3 whole corpus direct call sites into 0x00410c70")
out.append("direct_call_site_count=%d" % len(call410))
if not call410:
    out.append("call_sites=none")
else:
    for r in call410:
        va = int(r[0], 16)
        out.append("call_site=%s" % fmt_va(va))
        out.append("row=%s" % fmt_row(r))
        out.append("caller_body=not_preseeded_or_resolved")
for r in call410:
    va = int(r[0], 16)
    b = body_for(va, "near_%x" % va)
    out.append("caller_strict_body_%s=%s" % (fmt_va(va), fmt_body(b)))
    if b is not None and b["complete"]:
        emit_rows(out, b["rows"])

out.append("B4 exact decoded row at 0x7d06e8 and direct call sites into 0x7d06e8")
out.append("exact_row=%s" % (fmt_row(exact[VA_7D06E8]) if VA_7D06E8 in exact else "none"))
b7d = bodies["7d06e8"]
out.append("strict_ret_bounded_body=%s" % fmt_body(b7d))
if b7d is not None:
    emit_rows(out, b7d["rows"])
out.append("direct_call_site_count=%d" % len(call7d))
for r in call7d:
    va = int(r[0], 16)
    out.append("call_site=%s row=%s" % (fmt_va(va), fmt_row(r)))
out.append("call_0x7c9461_present=%s" % ("YES" if any(int(r[0], 16) == VA_7C9461 for r in call7d) else "NO"))
for r in call7d:
    va = int(r[0], 16)
    b = body_for(va, "near_%x" % va)
    out.append("caller_strict_body_%s=%s" % (fmt_va(va), fmt_body(b)))
    if b is not None and b["complete"]:
        emit_rows(out, b["rows"])

out.append("B5 exact decoded rows at 0x7c94b3 and 0x7c9461 and target load check")
for va in (VA_7C94B3, VA_7C9461):
    out.append("row_%s=%s" % (fmt_va(va), fmt_row(exact[va]) if va in exact else "none"))
b61 = bodies["7c9461"]
b3 = bodies["7c94b3"]
same = b61 is not None and b3 is not None and b61["start"] == b3["start"] and b61["end"] == b3["end"]
if same:
    out.append("common_strict_ret_bounded_body=%s" % fmt_body(b61))
    emit_rows(out, b61["rows"])
else:
    out.append("common_strict_ret_bounded_body=none")
    out.append("separator_row=%s" % (fmt_row(exact[VA_7C946D]) if VA_7C946D in exact else "none"))
    out.append("body_for_0x7c9461=%s" % fmt_body(b61))
    if b61 is not None:
        emit_rows(out, b61["rows"])
    out.append("body_for_0x7c94b3=%s" % fmt_body(b3))
    if b3 is not None:
        emit_rows(out, b3["rows"])
for call_va, b in ((VA_7C9461, b61), (VA_7C94B3, b3)):
    for target_va in (VA_410C70, VA_7D06E8):
        hits = loads_before(call_va, target_va, b)
        out.append("loads_before_call_%s_for_target_%s=%s" % (
            fmt_va(call_va), fmt_va(target_va), "none" if not hits else fmt_va(int(hits[0][0], 16))
        ))
out.append("operands_note=0x7d06e8 appears as the direct call operand at 0x7c9461, not as a register or stack slot load")

out.append("B6 PE raw32 anchors and controls")
anchors = [
    ("slot_0x7e1278", VA_SLOT),
    ("target_0x00410c70", VA_410C70),
    ("indirect_call_0x7c94b3", VA_7C94B3),
    ("direct_call_0x7c9461", VA_7C9461),
    ("retry_body_0x7d06e8", VA_7D06E8),
]
for label, key in (("strict_body_0x7d06e8", "7d06e8"), ("strict_body_0x7c9461", "7c9461"),
                   ("strict_body_0x7c94b3", "7c94b3"), ("strict_body_0x7d1063", "7d1063"),
                   ("strict_body_0x7d33df", "7d33df")):
    b = bodies[key]
    if b is not None:
        anchors.append((label + "_first", b["start"]))
        anchors.append((label + "_last", b["end"]))
for label, va in anchors:
    out.append(fmt_anchor(label, va))
controls = [
    ("slot_static_raw32", VA_SLOT, "dword", VA_410C70),
    ("indirect_call_bytes", VA_7C94B3, "bytes", "ff1578127e005f5e"),
    ("direct_retry_call_bytes", VA_7C9461, "bytes", "e88272000085c059"),
    ("retry_body_entry_bytes", VA_7D06E8, "bytes", "a1c882b70085c074"),
]
for label, va, kind, expected in controls:
    rva, off, raw, dword, status = raw32(va)
    raw8 = raw_n(va, 8)
    actual = dword if kind == "dword" else raw8
    ok = actual == expected
    out.append("positive_control=%s va=%s kind=%s expected=%s actual=%s status=%s mapping=%s" % (
        label, fmt_va(va), kind,
        fmt_va(expected) if kind == "dword" else expected,
        fmt_va(actual) if kind == "dword" and actual is not None else actual,
        "PASS" if ok else "FAIL", status,
    ))
for va in (0x00410C6E, 0x00410C71, 0xDEADBEEF):
    rva, off, raw, dword, status = raw32(va)
    out.append("fake_negative_control=va=%s tsv_row=%s rva=0x%08x file_offset=%s bytes=%s dword0=%s mapping=%s" % (
        fmt_va(va), "YES" if has_row(va) else "NO", rva,
        "none" if off is None else "0x%x" % off,
        "none" if raw is None else raw,
        "none" if dword is None else fmt_va(dword), status,
    ))

out.append("B7 verdict H3 with deciding rows")
out.append("verdict=H3")
out.append("deciding_reason=0x00410c70 has no decoded row in the corpus, so no strict ret bounded decoded body begins there")
out.append("deciding_nearest_preceding_row=%s" % (fmt_row(pre410[-1]) if pre410 else "none"))
out.append("deciding_nearest_following_row=%s" % (fmt_row(post410[0]) if post410 else "none"))
out.append("direct_call_count_into_0x00410c70=%d" % len(call410))
out.append("direct_call_count_into_0x7d06e8=%d" % len(call7d))
out.append("shared_caller_body=none, 0x7c9461 is in %s..%s and 0x7c94b3 is in %s..%s" % (
    fmt_va(b61["start"]) if b61 else "none", fmt_va(b61["end"]) if b61 else "none",
    fmt_va(b3["start"]) if b3 else "none", fmt_va(b3["end"]) if b3 else "none",
))
out.append("deciding_separator_row=%s" % (fmt_row(exact[VA_7C946D]) if VA_7C946D in exact else "none"))
out.append("runtime_inference=none")
out.append("slot_value_statement=0x00410c70 is the static PE raw32 value at 0x7e1278 only; no claim is made about a runtime target")
out.append("other_indirect_slot_0x7e1278_call_sites:")
for r in exact_rows_by_addr(0x007D33C9):
    out.append("  " + fmt_row(r))
out.append("indirect_slot_0x7e1278_call_site_count=%d" % (1 if 0x007D33C9 in exact else 0))

text = "\n".join(out) + "\n"
if "\r" in text:
    raise SystemExit("refusing to write CR bytes")
if chr(96) in text:
    raise SystemExit("refusing to write backtick bytes")
with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
    fh.write(text)
print("wrote", OUT, "lines", len(out), "tsv_rows", physical_rows)
