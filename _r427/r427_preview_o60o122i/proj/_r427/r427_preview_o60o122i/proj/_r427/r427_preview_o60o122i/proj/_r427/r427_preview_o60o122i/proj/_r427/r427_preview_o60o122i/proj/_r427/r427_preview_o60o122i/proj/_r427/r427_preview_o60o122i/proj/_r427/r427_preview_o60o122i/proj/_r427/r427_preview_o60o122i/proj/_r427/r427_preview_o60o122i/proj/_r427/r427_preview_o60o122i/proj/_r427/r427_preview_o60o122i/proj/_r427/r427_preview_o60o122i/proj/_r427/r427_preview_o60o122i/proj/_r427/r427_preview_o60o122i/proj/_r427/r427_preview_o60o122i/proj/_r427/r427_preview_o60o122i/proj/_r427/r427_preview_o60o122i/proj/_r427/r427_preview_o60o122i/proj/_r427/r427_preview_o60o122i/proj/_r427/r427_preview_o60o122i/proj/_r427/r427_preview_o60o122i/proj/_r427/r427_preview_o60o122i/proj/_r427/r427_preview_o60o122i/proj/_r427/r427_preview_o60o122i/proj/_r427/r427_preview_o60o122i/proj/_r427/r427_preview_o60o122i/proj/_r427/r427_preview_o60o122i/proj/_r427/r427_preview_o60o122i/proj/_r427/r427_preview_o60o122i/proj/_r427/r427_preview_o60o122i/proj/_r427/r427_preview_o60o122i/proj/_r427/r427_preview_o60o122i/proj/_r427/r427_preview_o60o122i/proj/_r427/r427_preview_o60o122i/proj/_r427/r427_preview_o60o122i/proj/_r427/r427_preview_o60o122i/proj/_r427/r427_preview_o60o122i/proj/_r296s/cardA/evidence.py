#!/usr/bin/env python3
import hashlib
import os
import struct
import sys
from collections import Counter, defaultdict

BASE = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(BASE, "_r281_lead", "insn.tsv")
PE = os.path.join(BASE, "ra2bench", "gamemd.exe")
OUTDIR = os.path.join(BASE, "_r296s", "cardA")
RESULT = os.path.join(OUTDIR, "result.txt")

EXPECTED_TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECTED_TSV_ROWS = 1392706
EXPECTED_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECTED_IMAGEBASE = 0x400000

REGION_LO = 0x411500
REGION_HI = 0x4116a0
WINDOW_LO = 0x410000
WINDOW_HI = 0x412000
KNOWN_WRITES = (0x4115a9, 0x4115d9, 0x41165f)
TARGETS = (0x4115d0, 0x4115a0, 0x411650)
REF_TOKENS = ("0x4115d0", "0x4115a0", "0x411650")
WRITE_BYTES = "c70698217e00"


def hx(v):
    return "0x%x" % v


def decode_field(b):
    return b.decode("utf-8", "replace")


def parse_line(raw):
    body = raw.rstrip(b"\n").rstrip(b"\r")
    parts = body.split(b"\t", 3)
    if len(parts) < 4:
        return None
    try:
        addr = int(parts[0], 16)
    except ValueError:
        return None
    return {
        "addr": addr,
        "addr_text": decode_field(parts[0]),
        "bytes": decode_field(parts[1]).lower(),
        "mnemonic": decode_field(parts[2]),
        "operands": decode_field(parts[3]),
    }


def is_ret(row):
    return row["mnemonic"].strip().lower().startswith("ret")


def markers(row):
    out = []
    if is_ret(row):
        out.append("RET")
    if row["mnemonic"].strip().lower() == "mov" and "dword ptr [esi]" in row["operands"]:
        out.append("MOV_DWORD_PTR_ESI")
    if row["addr"] in KNOWN_WRITES:
        out.append("KNOWN_WRITE")
    return ";".join(out) if out else "NONE"


def row_line(row, mark=None):
    m = markers(row) if mark is None else mark
    return "ROW %s %s %s %s MARKERS %s" % (
        row["addr_text"], row["bytes"], row["mnemonic"], row["operands"], m
    )


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    os.makedirs(OUTDIR, exist_ok=True)

    region_rows = []
    window_rows = []
    ret_rows = []
    ref_counts = Counter()
    ref_totals = Counter()
    direct_refs = []
    tsv_h = hashlib.sha256()
    row_count = 0

    with open(TSV, "rb") as f:
        for raw in f:
            tsv_h.update(raw)
            row_count += 1
            row = parse_line(raw)
            if row is None:
                continue
            a = row["addr"]

            if REGION_LO <= a <= REGION_HI:
                region_rows.append(row)
            if WINDOW_LO <= a <= WINDOW_HI:
                window_rows.append(row)
            if is_ret(row):
                ret_rows.append(row)

            ops = row["operands"]
            for tok in REF_TOKENS:
                if tok in ops:
                    ref_totals[tok] += 1
                    ref_counts[(tok, row["mnemonic"].strip())] += 1
                    if row["mnemonic"].strip().lower() in ("call", "jmp"):
                        direct_refs.append((tok, row))

    region_rows.sort(key=lambda r: r["addr"])
    window_rows.sort(key=lambda r: r["addr"])
    ret_rows.sort(key=lambda r: r["addr"])
    ret_addrs = [r["addr"] for r in ret_rows]
    ret_by_addr = {r["addr"]: r for r in ret_rows}
    row_by_addr = {r["addr"]: r for r in window_rows}

    bodies = {}
    for t in TARGETS:
        prev_candidates = [a for a in ret_addrs if a < t]
        next_candidates = [a for a in ret_addrs if a >= t]
        if not prev_candidates or not next_candidates:
            bodies[t] = None
            continue
        prev_a = max(prev_candidates)
        next_a = min(next_candidates)
        body_rows = [r for r in window_rows if prev_a < r["addr"] <= next_a]
        bodies[t] = {
            "prev": ret_by_addr[prev_a],
            "next": ret_by_addr[next_a],
            "rows": body_rows,
        }

    import pefile
    peobj = pefile.PE(PE, fast_load=True)
    imagebase = peobj.OPTIONAL_HEADER.ImageBase
    sections = peobj.sections

    def file_offset(va):
        rva = va - imagebase
        for s in sections:
            span = max(s.Misc_VirtualSize, s.SizeOfRawData)
            if s.VirtualAddress <= rva < s.VirtualAddress + span:
                return s.PointerToRawData + (rva - s.VirtualAddress)
        return None

    def read_va(va, n):
        off = file_offset(va)
        if off is None:
            return None, None
        with open(PE, "rb") as f:
            f.seek(off)
            return off, f.read(n)

    pe_sha = sha256_file(PE)
    pe_anchors = {}
    for va in (0x4115d0, 0x4115a0, 0x411650, 0x7e2198, 0x7e5b88):
        off, data = read_va(va, 16)
        off1, data1 = read_va(va + 1, 16)
        pe_anchors[va] = (off, data, off1, data1)

    off32, d32 = read_va(0x7e2198, 32)
    dwords = list(struct.unpack("<8I", d32)) if d32 and len(d32) == 32 else []
    first_slot = dwords[0] if dwords else None
    slot_7e5b88 = struct.unpack("<I", pe_anchors[0x7e5b88][1][:4])[0] if pe_anchors[0x7e5b88][1] else None

    known_status = {}
    for a in KNOWN_WRITES:
        r = row_by_addr.get(a)
        known_status[a] = bool(
            r
            and r["bytes"] == WRITE_BYTES
            and "0x7e2198" in r["operands"]
            and "dword ptr [esi]" in r["operands"]
        )

    b = bodies.get(0x4115d0)
    d0_write_ok = bool(b and any(r["addr"] == 0x4115d9 for r in b["rows"]))
    d0_next = b["next"] if b else None
    d0_ret4_ok = bool(
        d0_next
        and is_ret(d0_next)
        and d0_next["operands"].strip().lower() in ("0x4", "4", "4h")
    )
    d0_entry_ok = bool(
        b
        and b["rows"]
        and b["rows"][0]["addr"] == 0x4115d0
    )
    d0_entry_nops = [r for r in (b["rows"] if b else []) if r["addr"] < 0x4115d0]
    d0_entry_padding_ok = bool(d0_entry_nops) and all(
        r["mnemonic"].strip().lower() == "nop" and r["bytes"].strip().lower() == "90"
        for r in d0_entry_nops
    )
    disjoint_bodies = all(
        bodies.get(t)
        and b
        and b["prev"]["addr"] != bodies[t]["prev"]["addr"]
        and b["next"]["addr"] != bodies[t]["next"]["addr"]
        for t in (0x4115a0, 0x411650)
    )
    bodies_distinct = bool(disjoint_bodies)
    h1 = bool(
        b
        and b["rows"]
        and (d0_entry_ok or d0_entry_padding_ok)
        and known_status.get(0x4115d9)
        and d0_write_ok
        and d0_ret4_ok
        and first_slot == 0x4115d0
        and bodies_distinct
    )
    verdict = "H1" if h1 else "H2"

    lines = []
    A = lines.append
    A("RA2_CAMPAIGN_FORGE_S296S_CARD_A_EVIDENCE")
    A("SOURCE_TSV " + TSV)
    A("SOURCE_PE " + PE)
    A("IMAGEBASE " + hx(imagebase) + " EXPECTED " + hx(EXPECTED_IMAGEBASE))

    A("")
    A("INPUT_INTEGRITY")
    A("TSV_SHA256 %s EXPECTED %s MATCH %s" % (tsv_h.hexdigest(), EXPECTED_TSV_SHA, "yes" if tsv_h.hexdigest() == EXPECTED_TSV_SHA else "no"))
    A("TSV_ROW_COUNT %d EXPECTED %d MATCH %s" % (row_count, EXPECTED_TSV_ROWS, "yes" if row_count == EXPECTED_TSV_ROWS else "no"))
    A("PE_SHA256 %s EXPECTED %s MATCH %s" % (pe_sha, EXPECTED_PE_SHA, "yes" if pe_sha == EXPECTED_PE_SHA else "no"))

    A("")
    A("CONTROLS")
    for a in KNOWN_WRITES:
        r = row_by_addr.get(a)
        A("POSITIVE_WRITE_%s %s MATCH %s" % (
            hx(a),
            row_line(r) if r else "MISSING",
            "yes" if known_status[a] else "no",
        ))
    A("POSITIVE_FIRST_SLOT_0x7e2198 VALUE %s EXPECTED %s MATCH %s" % (
        hx(first_slot) if first_slot is not None else "MISSING",
        hx(0x4115d0),
        "yes" if first_slot == 0x4115d0 else "no",
    ))
    for va in (0x4115d0, 0x4115a0, 0x411650, 0x7e2198):
        off, data, off1, data1 = pe_anchors[va]
        A("NEGATIVE_ALIGNED_PLUS_ONE_%s ALIGNED %s PLUS1 %s DIFFERENT %s" % (
            hx(va),
            data.hex() if data else "MISSING",
            data1.hex() if data1 else "MISSING",
            "yes" if data and data1 and data != data1 else "no",
        ))
    A("NEGATIVE_FIRST_SLOT_DIFF 0x7e2198=%s 0x7e5b88=%s DIFFERENT %s" % (
        hx(first_slot) if first_slot is not None else "MISSING",
        hx(slot_7e5b88) if slot_7e5b88 is not None else "MISSING",
        "yes" if first_slot is not None and slot_7e5b88 is not None and first_slot != slot_7e5b88 else "no",
    ))

    A("")
    A("REGION_ROWS_0x411500_0x4116a0")
    A("COUNT %d" % len(region_rows))
    for r in region_rows:
        A(row_line(r))

    for t in TARGETS:
        A("")
        bd = bodies[t]
        A("FUNCTION_BODY_TARGET_%s" % hx(t))
        if bd is None:
            A("MISSING_BOUNDARIES")
            continue
        A("PRECEDING_RET_ROW " + row_line(bd["prev"]))
        A("FOLLOWING_RET_ROW " + row_line(bd["next"]))
        A("BODY_ROWS_AFTER_PRECEDING_RET_INCLUDING_FOLLOWING_RET")
        A("COUNT %d" % len(bd["rows"]))
        for r in bd["rows"]:
            A(row_line(r))
        A("BODY_FIRST_ROW %s" % hx(bd["rows"][0]["addr"]) if bd["rows"] else "BODY_FIRST_ROW MISSING")
        A("BODY_LAST_ROW %s" % hx(bd["rows"][-1]["addr"]) if bd["rows"] else "BODY_LAST_ROW MISSING")
        if t == 0x4115d0:
            A("CONTAINS_KNOWN_WRITE_0x4115d9 %s" % ("yes" if d0_write_ok else "no"))
            A("ENDS_RET_4 %s" % ("yes" if d0_ret4_ok else "no"))

    A("")
    A("OPERAND_REFERENCE_COUNTS_EXACT_SUBSTRING")
    for tok in REF_TOKENS:
        A("TOKEN %s TOTAL %d" % (tok, ref_totals[tok]))
        pairs = sorted((k[1], v) for k, v in ref_counts.items() if k[0] == tok)
        if not pairs:
            A("  MNEMONIC NONE COUNT 0")
        for m, c in pairs:
            A("  MNEMONIC %s COUNT %d" % (m, c))
    A("DIRECT_CALL_OR_JMP_REFERENCES")
    if not direct_refs:
        A("NONE")
    for tok, r in sorted(direct_refs, key=lambda x: (x[1]["addr"], x[0])):
        A("TOKEN %s %s" % (tok, row_line(r)))

    A("")
    A("PE_BYTES_16")
    for va in (0x4115d0, 0x4115a0, 0x411650, 0x7e2198, 0x7e5b88):
        off, data, off1, data1 = pe_anchors[va]
        A("VA %s FILE_OFFSET %s BYTES %s" % (hx(va), hx(off) if off is not None else "MISSING", data.hex() if data else "MISSING"))
        A("VA %s FILE_OFFSET %s BYTES %s" % (hx(va + 1), hx(off1) if off1 is not None else "MISSING", data1.hex() if data1 else "MISSING"))
    A("FIRST_EIGHT_DWORDS_0x7e2198 FILE_OFFSET %s" % (hx(off32) if off32 is not None else "MISSING"))
    for i, dw in enumerate(dwords):
        raw = d32[i * 4:(i + 1) * 4]
        A("DW %d VA %s VALUE %s BYTES %s" % (i, hx(0x7e2198 + 4 * i), hx(dw), raw.hex()))

    A("")
    A("VERDICT " + verdict)
    if h1:
        A("DISTINGUISHING_OBSERVATION The ret at %s is followed by %d alignment nop rows (0x4115c3-0x4115cf) and then the instructions starting at %s; within that same ret-delimited run, row %s has bytes %s and operands writing 0x7e2198 into dword ptr [esi], and the run ends at %s with bytes %s (ret 4). Its preceding/following ret pair (%s, %s) is disjoint from the pairs for 0x4115a0 (%s, %s) and 0x411650 (%s, %s), and the PE first slot of 0x7e2198 is %s." % (
            hx(b["prev"]["addr"]),
            len(d0_entry_nops),
            hx(0x4115d0),
            hx(0x4115d9),
            WRITE_BYTES,
            hx(b["next"]["addr"]),
            b["next"]["bytes"],
            hx(b["prev"]["addr"]),
            hx(b["next"]["addr"]),
            hx(bodies[0x4115a0]["prev"]["addr"]),
            hx(bodies[0x4115a0]["next"]["addr"]),
            hx(bodies[0x411650]["prev"]["addr"]),
            hx(bodies[0x411650]["next"]["addr"]),
            hx(first_slot),
        ))
    else:
        A("DISTINGUISHING_OBSERVATION H1 conditions not all met; see CONTROL, FUNCTION_BODY_TARGET_0x4115d0 and PE_BYTES_16 sections.")

    body_text = "\n".join(lines) + "\n"
    result_sha = hashlib.sha256(body_text.encode("utf-8")).hexdigest()
    final_text = body_text + "RESULT_TEXT_SHA256 %s SCOPE all text above this line\n" % result_sha
    final_text += "RESULT_TEXT_LINES %d\n" % (len(lines) + 2)
    with open(RESULT, "w", encoding="utf-8", newline="\n") as f:
        f.write(final_text)

    print("WROTE", RESULT)
    print("VERDICT", verdict)
    print("TSV_SHA256", tsv_h.hexdigest(), "ROWS", row_count)
    print("PE_SHA256", pe_sha)
    print("RESULT_TEXT_SHA256_SCOPE_BODY", result_sha)
    print("REGION_ROWS", len(region_rows))
    for t in TARGETS:
        bd = bodies[t]
        if bd:
            print("BODY", hx(t), hx(bd["rows"][0]["addr"]), "to", hx(bd["rows"][-1]["addr"]), "rows", len(bd["rows"]))
    print("D0_WRITE_OK", d0_write_ok, "D0_RET4_OK", d0_ret4_ok, "BODIES_DISTINCT", bodies_distinct)
    print("D0_PADDING_NOPS", len(d0_entry_nops), "D0_ENTRY_OK", d0_entry_ok, "D0_PADDING_OK", d0_entry_padding_ok)


if __name__ == "__main__":
    main()
