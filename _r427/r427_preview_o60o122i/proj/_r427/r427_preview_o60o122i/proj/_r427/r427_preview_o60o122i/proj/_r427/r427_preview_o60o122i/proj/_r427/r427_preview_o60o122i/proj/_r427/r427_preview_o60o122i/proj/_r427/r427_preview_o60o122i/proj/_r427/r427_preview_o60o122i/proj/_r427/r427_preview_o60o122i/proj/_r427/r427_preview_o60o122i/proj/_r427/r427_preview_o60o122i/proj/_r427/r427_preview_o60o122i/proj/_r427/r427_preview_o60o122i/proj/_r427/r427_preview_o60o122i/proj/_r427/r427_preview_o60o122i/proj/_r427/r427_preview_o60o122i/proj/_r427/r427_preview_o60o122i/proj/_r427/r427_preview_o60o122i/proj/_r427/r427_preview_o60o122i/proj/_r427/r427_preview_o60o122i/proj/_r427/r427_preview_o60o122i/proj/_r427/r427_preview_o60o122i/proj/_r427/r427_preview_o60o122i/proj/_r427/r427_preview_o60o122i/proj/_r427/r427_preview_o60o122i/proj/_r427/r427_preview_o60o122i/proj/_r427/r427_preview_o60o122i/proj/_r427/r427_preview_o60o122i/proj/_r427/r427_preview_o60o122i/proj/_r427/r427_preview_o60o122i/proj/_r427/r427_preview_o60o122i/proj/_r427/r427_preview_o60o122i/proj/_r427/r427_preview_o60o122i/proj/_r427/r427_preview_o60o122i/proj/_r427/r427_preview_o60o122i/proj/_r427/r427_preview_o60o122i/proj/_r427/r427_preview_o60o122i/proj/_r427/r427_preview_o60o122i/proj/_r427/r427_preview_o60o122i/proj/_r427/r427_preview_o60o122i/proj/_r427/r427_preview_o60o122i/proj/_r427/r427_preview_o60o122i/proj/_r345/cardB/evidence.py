#!/usr/bin/env python3
import os
import re
import sys
import hashlib
import struct
import bisect
from collections import deque, defaultdict

import pefile

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = ROOT + "/_r281_lead/insn.tsv"
PEDLL = ROOT + "/ra2bench/gamemd.exe"
OUTDIR = ROOT + "/_r345/cardB"
RESULT = OUTDIR + "/result.txt"

EXPECT_TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECT_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECT_ROWS = 1392706
IMAGE_BASE = 0x400000

ENTRIES = [0x7CF79C, 0x7CF7E8, 0x7CFB13, 0x7D02BE]
BODY = {
    0x7CF79C: (0x7CF79C, 0x7CF7BC),
    0x7CF7E8: (0x7CF7E8, 0x7CFB12),
    0x7CFB13: (0x7CFB13, 0x7CFE1B),
    0x7D02BE: (0x7D02BE, 0x7D038E),
}
WRITE_SITE = {
    0x7CF79C: 0x7CF79C,
    0x7CF7E8: 0x7CFB03,
    0x7CFB13: 0x7CFE08,
    0x7D02BE: 0x7D0387,
}
WATCHED = [0xB78B88, 0xB78B90, 0xB78B98]
FAKES = [0x7CF79D, 0x7CF7E9, 0x7CFB14, 0x7D02BF]
POINTER_TARGETS = ENTRIES + FAKES
ENTRY_SET = set(ENTRIES)

RMW_OPS = {
    "add", "sub", "and", "or", "xor", "adc", "sbb", "inc", "dec",
    "neg", "not", "shl", "shr", "sal", "sar", "rol", "ror", "rcl",
    "rcr", "bts", "btr", "btc", "xadd", "xchg",
}
NONWRITE_DEST_OPS = {"cmp", "test", "push"}


def hx(x):
    return "0x%x" % x


def addr_pat(value):
    s = "%x" % value
    return re.compile(r"(?<![0-9a-fA-F])(?:0x)?" + s + r"(?![0-9a-fA-F])")


WATCH_PATS = {g: addr_pat(g) for g in WATCHED}
ENTRY_PATS = {a: addr_pat(a) for a in ENTRIES}


def split_operands(ops):
    out = []
    depth = 0
    cur = []
    for ch in ops:
        if ch in "[(":
            depth += 1
        elif ch in "])":
            depth = max(0, depth - 1)
        if ch == "," and depth == 0:
            out.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    out.append("".join(cur).strip())
    return out


def classify(mnem, ops):
    lowm = mnem.strip().lower()
    lowo = ops.lower()
    refs = [g for g in WATCHED if WATCH_PATS[g].search(lowo)]
    if not refs:
        return None, []
    if lowm.startswith("lea"):
        return "LEA_ADDRESS", refs
    parts = split_operands(ops)
    dest = parts[0] if parts else ""
    src = ",".join(parts[1:])
    drefs = [g for g in refs if WATCH_PATS[g].search(dest.lower())]
    srefs = [g for g in refs if WATCH_PATS[g].search(src.lower())]
    if lowm in NONWRITE_DEST_OPS:
        return "READ", refs
    if lowm in RMW_OPS and drefs:
        return "READ_WRITE", refs
    if drefs and srefs:
        return "READ_WRITE", refs
    if drefs:
        return "WRITE", refs
    return "READ", refs


def va_to_file(pe, va):
    rva = va - IMAGE_BASE
    for sec in pe.sections:
        va_sz = sec.Misc_VirtualSize
        raw_sz = sec.SizeOfRawData
        span = max(va_sz, raw_sz)
        if sec.VirtualAddress <= rva < sec.VirtualAddress + span:
            off = sec.PointerToRawData + (rva - sec.VirtualAddress)
            name = sec.Name.rstrip(b"\x00").decode("ascii", "replace")
            return off, name
    return None, None


def main():
    os.makedirs(OUTDIR, exist_ok=True)
    L = []
    ap = L.append

    tsv_sha = hashlib.sha256()
    phys = 0
    cr = 0
    parse_fail = 0
    parsed_rows = 0
    recent = deque()
    ret_records = []
    call_records = []
    fake_target = {a: 0 for a in FAKES}
    pending = []
    anchor_rows = {}
    entry_ref_rows = {a: [] for a in ENTRIES}
    entry_lea_rows = {a: [] for a in ENTRIES}
    watch_rows = []
    fake_exact = {a: 0 for a in FAKES}

    with open(TSV, "rb") as f:
        while True:
            raw = f.readline()
            if not raw:
                break
            phys += 1
            cr += raw.count(b"\r")
            tsv_sha.update(raw)
            line = raw[:-1] if raw.endswith(b"\n") else raw
            if line.endswith(b"\r"):
                line = line[:-1]
            parts = line.decode("utf-8", "replace").split("\t")
            if len(parts) < 4:
                parse_fail += 1
                continue
            addr_s, bytes_s, mnem, ops = parts[0], parts[1], parts[2], parts[3]
            try:
                addr = int(addr_s, 16)
                bval = bytes.fromhex(bytes_s.strip())
            except Exception:
                parse_fail += 1
                continue
            idx = parsed_rows
            parsed_rows += 1
            row = (idx, addr, bytes_s, mnem, ops)

            if ret_records and ret_records[-1]["next_addr"] is None:
                ret_records[-1]["next_addr"] = addr

            before_snapshot = list(recent)

            for p in pending:
                if p["remaining"] > 0:
                    p["after"].append(row)
                    p["remaining"] -= 1

            lowm = mnem.strip().lower()
            if lowm == "ret" or lowm.startswith("ret "):
                ret_records.append({"addr": addr, "idx": idx, "next_addr": None})

            if len(bval) >= 5 and bval[0] in (0xE8, 0xE9):
                rel = int.from_bytes(bval[1:5], "little", signed=True)
                tgt = addr + 5 + rel
                if tgt in FAKES:
                    fake_target[tgt] += 1
                if tgt in ENTRY_SET:
                    rec = {
                        "target": tgt,
                        "caller": addr,
                        "bytes": bytes_s,
                        "mnem": mnem,
                        "ops": ops,
                        "rel": rel,
                        "idx": idx,
                        "opcode": bval[0],
                    }
                    call_records.append(rec)
                    pending.append({
                        "rec": rec,
                        "before": before_snapshot[-10:],
                        "after": [],
                        "remaining": 10,
                    })

            if addr in FAKES:
                fake_exact[addr] += 1
            if addr in ENTRY_SET or addr in WRITE_SITE.values():
                if addr not in anchor_rows:
                    anchor_rows[addr] = row

            for a in ENTRIES:
                if ENTRY_PATS[a].search(ops.lower()):
                    entry_ref_rows[a].append(row)
                    if lowm.startswith("lea"):
                        entry_lea_rows[a].append(row)

            cls, refs = classify(mnem, ops)
            if cls is not None:
                watch_rows.append({"row": row, "class": cls, "refs": refs})

            recent.append(row)
            if len(recent) > 11:
                recent.popleft()

    for p in pending:
        p["rec"]["before"] = p["before"]
        p["rec"]["after"] = p["after"]

    tsv_sha_hex = tsv_sha.hexdigest()

    with open(PEDLL, "rb") as f:
        pe_data = f.read()
    pe_sha_hex = hashlib.sha256(pe_data).hexdigest()
    pe = pefile.PE(data=pe_data, fast_load=True)

    pointer_hits = {a: [] for a in POINTER_TARGETS}
    for sec in pe.sections:
        start = sec.PointerToRawData
        size = sec.SizeOfRawData
        if size <= 0 or start < 0 or start + size > len(pe_data):
            continue
        blob = pe_data[start:start + size]
        name = sec.Name.rstrip(b"\x00").decode("ascii", "replace")
        for a in POINTER_TARGETS:
            pat = struct.pack("<I", a)
            pos = blob.find(pat)
            while pos >= 0:
                pointer_hits[a].append((start + pos, name))
                pos = blob.find(pat, pos + 1)

    anchors = []
    for a in ENTRIES:
        for kind, va in (("entry", a), ("write_site", WRITE_SITE[a])):
            off, sec = va_to_file(pe, va)
            window = pe_data[off:off + 16] if off is not None else b""
            rrow = anchor_rows.get(va)
            if rrow is None:
                tsv_bytes = b""
                match = False
                tsrc = "MISSING"
            else:
                tsv_bytes = bytes.fromhex(rrow[2].strip())
                match = bool(off is not None and window[:len(tsv_bytes)] == tsv_bytes)
                tsrc = "FOUND"
            anchors.append({
                "body": a, "kind": kind, "va": va, "off": off, "sec": sec,
                "window": window, "tsv_bytes": tsv_bytes, "match": match,
                "tsv_status": tsrc,
            })

    ret_idx = [r["idx"] for r in ret_records]
    callers = []
    seen_callers = set()
    for rec in call_records:
        if rec["caller"] in seen_callers:
            continue
        seen_callers.add(rec["caller"])
        pos = bisect.bisect_left(ret_idx, rec["idx"])
        prev = ret_records[pos - 1] if pos > 0 else None
        nxt = ret_records[pos] if pos < len(ret_records) else None
        body_start = prev["next_addr"] if prev else None
        body_end = nxt["addr"] if nxt else None
        count = (nxt["idx"] - prev["idx"]) if (prev and nxt) else None
        refs = []
        if prev and nxt:
            for wr in watch_rows:
                wi, wa, wb, wm, wo = wr["row"]
                if prev["idx"] < wi <= nxt["idx"]:
                    refs.append(wr)
        item = {
            "rec": rec, "prev": prev, "next": nxt,
            "start": body_start, "end": body_end, "count": count,
            "refs": refs,
        }
        callers.append(item)

    # Emit once.
    ap("=== CARD B RESULT: static callers of b78b90 writer bodies ===")
    ap("CORPUS_TSV " + TSV)
    ap("CORPUS_PE " + PEDLL)
    ap("HASH TSV actual=%s expected=%s match=%s" % (
        tsv_sha_hex, EXPECT_TSV_SHA, tsv_sha_hex == EXPECT_TSV_SHA))
    ap("HASH PE actual=%s expected=%s match=%s" % (
        pe_sha_hex, EXPECT_PE_SHA, pe_sha_hex == EXPECT_PE_SHA))
    ap("ROWCOUNT physical_lines=%d parsed_rows=%d expected=%d parse_failures=%d cr_count=%d" % (
        phys, parsed_rows, EXPECT_ROWS, parse_fail, cr))

    ap("")
    ap("=== SECTION 2: whole-corpus E8/E9 direct callers ===")
    by_target = defaultdict(list)
    for rec in call_records:
        by_target[rec["target"]].append(rec)
    for a in ENTRIES:
        body_lo, body_hi = BODY[a]
        ap("TARGET %s body=%s..%s caller_count=%d pointer_count=%d" % (
            hx(a), hx(body_lo), hx(body_hi), len(by_target.get(a, [])), len(pointer_hits[a])))
        if not by_target.get(a):
            ap("  NO_STATIC_CALLERS target=%s" % hx(a))
        for rec in sorted(by_target.get(a, []), key=lambda r: (r["caller"], r["idx"])):
            ap("  CALL caller=%s target=%s opcode=%02x mnem=%s operands=%s bytes=%s signed_rel32=%d" % (
                hx(rec["caller"]), hx(rec["target"]), rec["opcode"], rec["mnem"],
                rec["ops"], rec["bytes"], rec["rel"]))

    for a in ENTRIES:
        ne9 = sum(1 for r in call_records if r["target"] == a and r["opcode"] == 0xE9)
        ap("  E9_COUNT target=%s count=%d" % (hx(a), ne9))
    ap("")
    ap("=== SECTION 3: PE dword pointers, TSV operand refs, TSV lea loads ===")
    for a in ENTRIES:
        ap("POINTERS target=%s count=%d offsets=%s" % (
            hx(a), len(pointer_hits[a]),
            ",".join("%s@%s" % (hx(o), s) for o, s in sorted(pointer_hits[a])) if pointer_hits[a] else "NONE"))
    for a in FAKES:
        ap("POINTERS fake=%s count=%d offsets=%s" % (
            hx(a), len(pointer_hits[a]),
            ",".join("%s@%s" % (hx(o), s) for o, s in sorted(pointer_hits[a])) if pointer_hits[a] else "NONE"))
    for a in ENTRIES:
        ap("ENTRY_OPERAND_REFS target=%s count=%d" % (hx(a), len(entry_ref_rows[a])))
        for idx, addr, bs, mnem, ops in sorted(entry_ref_rows[a], key=lambda r: (r[1], r[0])):
            ap("  REF idx=%d addr=%s bytes=%s mnem=%s operands=%s" % (idx, hx(addr), bs, mnem, ops))
        if not entry_ref_rows[a]:
            ap("  NO_OPERAND_REFS target=%s" % hx(a))
        ap("ENTRY_LEA_LOADS target=%s count=%d" % (hx(a), len(entry_lea_rows[a])))
        for idx, addr, bs, mnem, ops in sorted(entry_lea_rows[a], key=lambda r: (r[1], r[0])):
            ap("  LEA idx=%d addr=%s bytes=%s mnem=%s operands=%s" % (idx, hx(addr), bs, mnem, ops))
        if not entry_lea_rows[a]:
            ap("  NO_LEA_LOADS target=%s" % hx(a))

    ap("")
    ap("=== SECTION 4: per-caller bounded bodies and watched globals ===")
    if not callers:
        ap("NO_DISTINCT_STATIC_CALLERS")
    for ci, item in enumerate(callers, 1):
        rec = item["rec"]
        prev = item["prev"]
        nxt = item["next"]
        ap("CALLER %d addr=%s target=%s call_opcode=%02x call_bytes=%s call_mnem=%s call_operands=%s" % (
            ci, hx(rec["caller"]), hx(rec["target"]), rec["opcode"],
            rec["bytes"], rec["mnem"], rec["ops"]))
        ap("  NEAREST_PRECEDING_RET %s" % (hx(prev["addr"]) if prev else "NONE"))
        ap("  FOLLOWING_RET %s" % (hx(nxt["addr"]) if nxt else "NONE"))
        ap("  CONTAINING_BODY start=%s end=%s instruction_count=%s" % (
            hx(item["start"]) if item["start"] is not None else "NONE",
            hx(item["end"]) if item["end"] is not None else "NONE",
            str(item["count"]) if item["count"] is not None else "NONE"))
        before_rows = rec["before"]
        after_rows = rec["after"]
        ctx = sorted(before_rows + [rec] + after_rows, key=lambda r: (r[0] if isinstance(r, tuple) else r["idx"]))
        rec_key = rec["idx"]
        ap("  EXACT_CALL_CONTEXT before=%d after=%d total=%d" % (
            len(before_rows), len(after_rows), len(ctx)))
        for rr in ctx:
            if rr is rec:
                tag = "CALL_ROW"
                idx, addr, bs, mnem, ops = (rr["idx"], rr["caller"], rr["bytes"], rr["mnem"], rr["ops"])
            else:
                tag = "CONTEXT"
                idx, addr, bs, mnem, ops = rr
            ap("    %s idx=%d addr=%s bytes=%s mnem=%s operands=%s" % (
                tag, idx, hx(addr), bs, mnem, ops))
        ap("  WATCHED_REFS_IN_BODY count=%d" % len(item["refs"]))
        write_set = set()
        for wr in item["refs"]:
            idx, addr, bs, mnem, ops = wr["row"]
            cls = wr["class"]
            for g in wr["refs"]:
                ap("    REF idx=%d addr=%s bytes=%s mnem=%s operands=%s global=%s class=%s" % (
                    idx, hx(addr), bs, mnem, ops, hx(g), cls))
                if "WRITE" in cls:
                    write_set.add(g)
        ap("  WATCHED_WRITES globals=%s" % (
            ",".join(hx(g) for g in sorted(write_set)) if write_set else "NONE"))

    ap("")
    ap("=== SECTION 5: PE 16-byte anchors and TSV byte verification ===")
    for an in anchors:
        ap("PE_ANCHOR body=%s kind=%s va=%s file_off=%s section=%s pe16=%s tsv_bytes=%s tsv_status=%s match=%s" % (
            hx(an["body"]), an["kind"], hx(an["va"]),
            hx(an["off"]) if an["off"] is not None else "NONE",
            an["sec"] if an["sec"] else "NONE",
            an["window"].hex(), an["tsv_bytes"].hex(), an["tsv_status"], an["match"]))

    ap("")
    ap("=== SECTION 6: controls ===")
    hash_ok = (tsv_sha_hex == EXPECT_TSV_SHA and pe_sha_hex == EXPECT_PE_SHA)
    row_ok = (parsed_rows == EXPECT_ROWS and phys == EXPECT_ROWS and parse_fail == 0 and cr == 0)
    anchor_ok = all(an["match"] for an in anchors)
    fake_rows_ok = all(v == 0 for v in fake_target.values())
    fake_ptr_ok = all(len(pointer_hits[a]) == 0 for a in FAKES)
    class_ok = all(wr["class"] for wr in watch_rows)
    boundaries_ok = bool(callers) and all(
        it["prev"] is not None and it["next"] is not None and it["count"] is not None
        for it in callers)
    targets_fields_ok = all(
        ("caller_count=%d" % len(by_target.get(a, []))) in "\n".join(L) and
        ("pointer_count=%d" % len(pointer_hits[a])) in "\n".join(L)
        for a in ENTRIES)

    ap("CONTROL POSITIVE hash_match=%s" % hash_ok)
    ap("CONTROL POSITIVE rowcount_match=%s physical=%d parsed=%d expected=%d" % (
        row_ok, phys, parsed_rows, EXPECT_ROWS))
    ap("CONTROL POSITIVE all_pe_windows_match_tsv=%s matched=%d/%d" % (
        anchor_ok, sum(1 for an in anchors if an["match"]), len(anchors)))
    ap("CONTROL POSITIVE every_target_has_caller_count_and_pointer_count=%s" % targets_fields_ok)
    ap("CONTROL POSITIVE every_watched_reference_classification_nonempty=%s classified=%d" % (
        class_ok, len(watch_rows)))
    ap("CONTROL NEGATIVE fake_e8e9_targets_all_zero=%s counts=%s" % (
        fake_rows_ok, ",".join("%s:%d" % (hx(a), fake_target[a]) for a in FAKES)))
    ap("CONTROL NEGATIVE fake_raw_dword_pointers_all_zero=%s counts=%s" % (
        fake_ptr_ok, ",".join("%s:%d" % (hx(a), len(pointer_hits[a])) for a in FAKES)))
    ap("CONTROL BOUNDARIES recoverable=%s caller_count=%d" % (boundaries_ok, len(callers)))

    writers_with_callers = [a for a in ENTRIES if by_target.get(a)]
    writers_with_caller_writes = set()
    global_writer_caller_counts = defaultdict(set)
    for it in callers:
        ws = set()
        for wr in it["refs"]:
            if "WRITE" in wr["class"]:
                for g in wr["refs"]:
                    ws.add(g)
                    global_writer_caller_counts[g].add(it["rec"]["caller"])
        if ws:
            writers_with_caller_writes.add(it["rec"]["target"])
    any_caller_write = any(global_writer_caller_counts.values())

    ap("")
    ap("=== SECTION 7: verdict ===")
    ap("SUMMARY writers_with_callers=%s" % (
        ",".join(hx(a) for a in writers_with_callers) if writers_with_callers else "NONE"))
    ap("SUMMARY caller_bodies_with_watched_write=%s" % (
        ",".join(hx(a) for a in sorted(writers_with_caller_writes)) if writers_with_caller_writes else "NONE"))
    for g in WATCHED:
        ap("SUMMARY global=%s writer_caller_count=%d callers=%s" % (
            hx(g), len(global_writer_caller_counts[g]),
            ",".join(hx(a) for a in sorted(global_writer_caller_counts[g])) if global_writer_caller_counts[g] else "NONE"))

    if not hash_ok or not row_ok or not anchor_ok or not boundaries_ok or not class_ok:
        verdict = "H3"
        reason = "controls_or_boundaries_unrecoverable"
    elif not callers:
        verdict = "H3"
        reason = "no_recoverable_static_caller"
    elif any_caller_write:
        verdict = "H1"
        reason = "static_caller_body_writes_watched_global"
    else:
        verdict = "H2"
        reason = "static_callers_exist_but_no_caller_body_writes_watched_global"
    ap("VERDICT %s reason=%s" % (verdict, reason))
    ap("VERDICT_RULE precedence: controls/no-callers => H3; any watched write in a caller body => H1; callers but no watched write => H2")
    ap("VERDICT_SCOPE static_only_no_runtime_order_no_dynamic_inference_no_object_identity")

    with open(RESULT, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(L) + "\n")
    print("WROTE", RESULT, "lines", len(L), "verdict", verdict,
          "callers", len(callers), "writers_with_callers", len(writers_with_callers))


if __name__ == "__main__":
    main()
