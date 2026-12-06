#!/usr/bin/env python3
# R311 Card A evidence: 18 direct callers of 0x7d140b, strict-body lifecycle family analysis.
# Static only. Streams insn.tsv once; bounded PE reads via pefile; no md.detail whole-list.
import hashlib, os, sys
import pefile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TSV = os.path.join(ROOT, "_r281_lead", "insn.tsv")
EXE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
SYM = os.path.join(ROOT, "out", "reverse", "symbols.json")
OUTDIR = os.path.dirname(os.path.abspath(__file__))
RESULT = os.path.join(OUTDIR, "result.txt")
SUMMARY = os.path.join(OUTDIR, "SUMMARY_A.md")

EXPECT = {
    "insn.tsv": "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e",
    "gamemd.exe": "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",
    "symbols.json": "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688",
}
TARGET = "0x7d140b"
FAKE = "0x7d140c"
DISPUTED = [0x7c9cce, 0x7cb49d, 0x7cb4aa, 0x7cb915]


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    lines = []
    def emit(s=""):
        lines.append(s)

    # ---- hash checks ----
    hashes = {}
    for key, path, label in (
        ("insn.tsv", TSV, "_r281_lead/insn.tsv"),
        ("gamemd.exe", EXE, "ra2bench/gamemd.exe"),
        ("symbols.json", SYM, "out/reverse/symbols.json"),
    ):
        actual = sha256(path)
        ok = actual == EXPECT[key]
        hashes[key] = (label, actual, EXPECT[key], ok)

    # ---- PE section map (bounded reads) ----
    pe = pefile.PE(EXE, fast_load=True)
    ib = pe.OPTIONAL_HEADER.ImageBase
    secs = []
    for s in pe.sections:
        name = s.Name.rstrip(b"\x00").decode("ascii", "replace")
        va = ib + s.VirtualAddress
        secs.append((name, va, s.VirtualAddress, s.PointerToRawData, s.SizeOfRawData, s.Misc_VirtualSize))

    def va_to_off(va):
        rva = va - ib
        for name, secva, secrva, praw, sizraw, vsize in secs:
            if secrva <= rva < secrva + max(vsize, sizraw):
                off = praw + (rva - secrva)
                if off < os.path.getsize(EXE):
                    return off, name
        return None, None

    # ---- stream TSV once ----
    # Collect: all rows (addr, bytes, mnemonic, operand) -- 1.39M tuples is memory-heavy but
    # acceptable? Instead we keep only what's needed:
    #   - rows whose operand references target/fake/lifecycle/sentinel/second-table or +0x50 writes
    #   - function boundaries: for enclosing starts we need nearest earlier ret+1, which requires
    #     knowing ret positions and section starts. We compute enclosing starts by tracking a
    #     running "current function start" updated whenever we pass a ret.
    #   - strict body statistics per enclosing function start: accumulate counters while inside.
    # We do TWO passes conceptually but must stream once; solution: single pass, maintain
    # state machine keyed by current function start, and finalize each body at the first ret.
    # For xrefs we need the enclosing function start at that row, captured live.

    xrefs = []          # (row_addr_int, row_addr_str, bytes, enclosing_start_int, line_no)
    fake_xrefs = []     # same for fake target
    # per-function accumulators for strict bodies
    # key = enclosing_start_int ; value = dict of counters and metadata
    bodies = {}

    cur_start = None    # current enclosing function start
    cur_counts = None
    sec_start = ib + 0x1000  # .text start; generic: first row addr if none earlier
    last_addr = None
    nrows = 0
    with open(TSV, "r", encoding="utf-8", errors="replace") as f:
        for line_no, line in enumerate(f, 1):
            nrows = line_no
            line = line.rstrip("\n")
            parts = line.split("\t")
            if len(parts) < 3:
                continue
            addr_s = parts[0]
            try:
                addr = int(addr_s, 16)
            except ValueError:
                continue
            raw = parts[1] if len(parts) > 1 else ""
            mn = parts[2] if len(parts) > 2 else ""
            op = parts[3] if len(parts) > 3 else ""

            # Detect section transition: address jumps backward / far forward -> new section.
            if last_addr is not None and addr < last_addr:
                # new section encountered; treat this addr as start
                cur_start = addr
                cur_counts = None
            if cur_start is None:
                cur_start = addr  # first row of file
            last_addr = addr

            # Start a strict body accumulator for current function if not yet present.
            if addr == cur_start and cur_counts is None:
                cur_counts = bodies.setdefault(cur_start, {
                    "sentinel": 0, "call_7d1386": 0, "call_7d13da": 0,
                    "write_50": 0, "write_87cb20": 0, "start_s": addr_s,
                    "end_s": None, "nrows": 0, "xref_rows": [],
                })

            is_call = (mn == "call")
            # direct call detection: operand exactly target with no brackets
            if is_call and op == TARGET:
                xrefs.append((addr, addr_s, raw, cur_start, line_no))
                if cur_counts is not None:
                    cur_counts["xref_rows"].append(addr_s)
            if is_call and op == FAKE:
                fake_xrefs.append((addr, addr_s, raw, cur_start, line_no))

            if cur_counts is not None:
                cur_counts["nrows"] += 1
                # row referencing sentinel 0x87c7a8
                if "0x87c7a8" in op:
                    cur_counts["sentinel"] += 1
                # direct calls to lifecycle helpers
                if is_call and op == "0x7d1386":
                    cur_counts["call_7d1386"] += 1
                if is_call and op == "0x7d13da":
                    cur_counts["call_7d13da"] += 1
                # writes to field +0x50: mnemonic is a write op with [reg + 0x50] destination
                write_mn = mn.startswith("mov") or mn.startswith("or") or mn.startswith("and") or mn.startswith("add") or mn.startswith("sub") or mn.startswith("xor")
                if write_mn and "[0x50]" not in op and ("+ 0x50]" in op) and op.split(",")[0].find("+ 0x50]") != -1:
                    cur_counts["write_50"] += 1
                # write of 0x87cb20: destination operand is a memory write and source is 0x87cb20
                if write_mn and "," in op and op.split(",", 1)[1].strip() == "0x87cb20":
                    cur_counts["write_87cb20"] += 1

            # strict body ends at first ret (ret or retf? spec says mnemonic ret: use exact 'ret')
            if mn == "ret" and cur_counts is not None:
                cur_counts["end_s"] = addr_s
                cur_counts = None
                cur_start = None  # next row starts new function

    # ---- finalize classification ----
    xref_starts = sorted({x[3] for x in xrefs})
    fam_rows = []
    for st in xref_starts:
        b = bodies.get(st, {"sentinel":0,"call_7d1386":0,"call_7d13da":0,"write_50":0,
                            "write_87cb20":0,"start_s":format(st,"x"),"end_s":None,
                            "nrows":0,"xref_rows":[]})
        linked = (b["sentinel"] > 0 or b["call_7d1386"] > 0 or b["call_7d13da"] > 0
                  or b["write_50"] > 0 or b["write_87cb20"] > 0)
        fam_rows.append((st, b, linked))

    n_linked = sum(1 for _, _, l in fam_rows if l)
    n_other = len(fam_rows) - n_linked
    # H1: one static family with strict-body lifecycle evidence => all callers linked
    # H2: multiple static families or no such evidence
    if n_other == 0 and n_linked > 0:
        verdict = "H1"
    else:
        verdict = "H2"
    # Also note: multiple distinct enclosing function starts = multiple call sites; "family" here
    # is defined by strict-body lifecycle evidence, not by call-site count.

    # ---- PE byte anchors ----
    pe_anchors = []
    for a in DISPUTED:
        off, sec = va_to_off(a)
        if off is None:
            pe_anchors.append((a, None, None, None, False))
            continue
        with open(EXE, "rb") as f:
            f.seek(off)
            b = f.read(5)
        tsv_bytes = next((x[2] for x in xrefs if x[0] == a), None)
        pe_anchors.append((a, off, b.hex(), tsv_bytes, (tsv_bytes is not None and b.hex() == tsv_bytes)))

    # ---- controls ----
    pos_count_ok = (len(xrefs) == 18)
    disputed_set = {x[0] for x in xrefs}
    pos_disputed_ok = all(a in disputed_set for a in DISPUTED)
    pos_pe_ok = all(p[4] for p in pe_anchors)
    pos_control = pos_count_ok and pos_disputed_ok and pos_pe_ok
    neg_control = (len(fake_xrefs) == 0)
    all_hashes_ok = all(v[3] for v in hashes.values())

    # ---- emit result.txt ----
    emit("R311 CARD A EVIDENCE RESULT")
    emit("="*60)
    emit("Q1: Do 18 direct callers of 0x7d140b form one lifecycle-linked static family?")
    emit("")
    emit("HASH CHECKS")
    for key, (label, actual, exp, ok) in hashes.items():
        emit("  %s: %s" % (label, "PASS" if ok else "FAIL"))
        emit("    actual   : %s" % actual)
        emit("    expected : %s" % exp)
    emit("  ALL_HASHES: %s" % ("PASS" if all_hashes_ok else "FAIL"))
    emit("")
    emit("TSV ROW COUNT: %d" % nrows)
    emit("")
    emit("DIRECT CALL XREFS TO 0x7d140b: %d" % len(xrefs))
    emit("FAKE TARGET 0x7d140c DIRECT CALL XREFS: %d" % len(fake_xrefs))
    emit("")
    emit("COMPLETE XREF TABLE (row_addr | bytes | enclosing_function_start | line)")
    for addr, addr_s, raw, st, ln in xrefs:
        emit("  0x%s | %s | 0x%x | %d" % (addr_s, raw, st, ln))
    emit("")
    emit("FOUR DISPUTED XREFS (explicit)")
    for a in DISPUTED:
        matches = [x for x in xrefs if x[0] == a]
        if matches:
            addr, addr_s, raw, st, ln = matches[0]
            emit("  0x%x | bytes=%s | enclosing_start=0x%x | line=%d" % (a, raw, st, ln))
        else:
            emit("  0x%x | NOT FOUND" % a)
    emit("")
    emit("PER-FAMILY STRICT BODY STATISTICS")
    emit("  (enclosing_start | row_addr(s) | sentinel | call_7d1386 | call_7d13da | write_+0x50 | write_0x87cb20 | class | body_rows | body_end)")
    for st, b, linked in fam_rows:
        rows = ",".join("0x"+r for r in b["xref_rows"])
        emit("  0x%x | %s | %d | %d | %d | %d | %d | %s | %d | %s" % (
            st, rows, b["sentinel"], b["call_7d1386"], b["call_7d13da"],
            b["write_50"], b["write_87cb20"], "lifecycle-linked" if linked else "other",
            b["nrows"], ("0x"+b["end_s"]) if b["end_s"] else "none"))
    emit("")
    emit("SUMMARY COUNTS")
    emit("  distinct enclosing function starts: %d" % len(fam_rows))
    emit("  lifecycle-linked families: %d" % n_linked)
    emit("  other families: %d" % n_other)
    emit("")
    emit("PE BYTE ANCHORS (disputed xrefs)")
    for a, off, peb, tsvb, ok in pe_anchors:
        emit("  0x%x | file_off=%s | pe_bytes=%s | tsv_bytes=%s | %s" % (
            a, ("0x%x"%off) if off is not None else "none", peb or "none",
            tsvb or "none", "MATCH" if ok else "MISMATCH"))
    emit("")
    emit("CONTROLS")
    emit("  POSITIVE: 18 xrefs=%s ; four disputed present=%s ; PE anchors match=%s => %s" % (
        "PASS" if pos_count_ok else "FAIL", "PASS" if pos_disputed_ok else "FAIL",
        "PASS" if pos_pe_ok else "FAIL", "PASS" if pos_control else "FAIL"))
    emit("  NEGATIVE: fake 0x7d140c zero xrefs => %s" % ("PASS" if neg_control else "FAIL"))
    emit("")
    emit("VERDICT: %s" % verdict)
    emit("  H1 = one static family with strict-body lifecycle evidence")
    emit("  H2 = multiple static families or no such evidence")
    emit("  Basis: %d lifecycle-linked, %d other among %d enclosing function bodies" % (
        n_linked, n_other, len(fam_rows)))

    result_text = "\n".join(lines) + "\n"
    with open(RESULT, "w", encoding="utf-8", newline="\n") as f:
        f.write(result_text)

    # ---- SUMMARY_A.md (markdown but no backticks, LF only) ----
    s = []
    s.append("# R311 Card A Summary")
    s.append("")
    s.append("## VERDICT: %s" % verdict)
    s.append("")
    s.append("H1 = one static family with strict-body lifecycle evidence; H2 = multiple static families or none.")
    s.append("Basis: %d lifecycle-linked, %d other across %d distinct enclosing function starts." % (n_linked, n_other, len(fam_rows)))
    s.append("")
    s.append("## Counts")
    s.append("")
    s.append("- TSV rows: %d" % nrows)
    s.append("- Direct call xrefs to 0x7d140b: %d" % len(xrefs))
    s.append("- Direct call xrefs to fake 0x7d140c: %d" % len(fake_xrefs))
    s.append("- Distinct enclosing function starts: %d" % len(fam_rows))
    s.append("- Lifecycle-linked: %d ; Other: %d" % (n_linked, n_other))
    s.append("")
    s.append("## Hash checks")
    s.append("")
    for key, (label, actual, exp, ok) in hashes.items():
        s.append("- %s: %s (actual %s)" % (label, "PASS" if ok else "FAIL", actual))
    s.append("- ALL_HASHES: %s" % ("PASS" if all_hashes_ok else "FAIL"))
    s.append("")
    s.append("## Complete xref table")
    s.append("")
    s.append("| row_addr | bytes | enclosing_start | line |")
    s.append("| --- | --- | --- | --- |")
    for addr, addr_s, raw, st, ln in xrefs:
        s.append("| 0x%s | %s | 0x%x | %d |" % (addr_s, raw, st, ln))
    s.append("")
    s.append("## Disputed xrefs")
    s.append("")
    for a in DISPUTED:
        m = [x for x in xrefs if x[0] == a]
        if m:
            s.append("- 0x%x bytes=%s enclosing_start=0x%x" % (a, m[0][2], m[0][3]))
        else:
            s.append("- 0x%x NOT FOUND" % a)
    s.append("")
    s.append("## Per-family strict body statistics")
    s.append("")
    s.append("| enclosing_start | xref_rows | sentinel | call_7d1386 | call_7d13da | write_+0x50 | write_0x87cb20 | class | body_rows |")
    s.append("| --- | --- | --- | --- | --- | --- | --- | --- | --- |")
    for st, b, linked in fam_rows:
        s.append("| 0x%x | %s | %d | %d | %d | %d | %d | %s | %d |" % (
            st, ",".join("0x"+r for r in b["xref_rows"]), b["sentinel"], b["call_7d1386"],
            b["call_7d13da"], b["write_50"], b["write_87cb20"],
            "lifecycle-linked" if linked else "other", b["nrows"]))
    s.append("")
    s.append("## PE byte anchors")
    s.append("")
    for a, off, peb, tsvb, ok in pe_anchors:
        s.append("- 0x%x file_off=%s pe=%s tsv=%s %s" % (
            a, ("0x%x"%off) if off is not None else "none", peb or "none",
            tsvb or "none", "MATCH" if ok else "MISMATCH"))
    s.append("")
    s.append("## Controls")
    s.append("")
    s.append("- POSITIVE: %s" % ("PASS" if pos_control else "FAIL"))
    s.append("- NEGATIVE: %s" % ("PASS" if neg_control else "FAIL"))
    s.append("")
    summary_text = "\n".join(s) + "\n"
    with open(SUMMARY, "w", encoding="utf-8", newline="\n") as f:
        f.write(summary_text)

    # stdout compact summary
    print("VERDICT=%s" % verdict)
    print("TSV_ROWS=%d XREFS=%d FAKE=%d STARTS=%d LINKED=%d OTHER=%d" % (
        nrows, len(xrefs), len(fake_xrefs), len(fam_rows), n_linked, n_other))
    print("HASHES=%s POS=%s NEG=%s" % ("PASS" if all_hashes_ok else "FAIL",
        "PASS" if pos_control else "FAIL", "PASS" if neg_control else "FAIL"))
    print("DISPUTED=%s" % ",".join("%x"%a for a in DISPUTED))
    print("WROTE %s (%d bytes) and %s (%d bytes)" % (
        RESULT, len(result_text.encode()), SUMMARY, len(summary_text.encode())))


if __name__ == "__main__":
    main()
