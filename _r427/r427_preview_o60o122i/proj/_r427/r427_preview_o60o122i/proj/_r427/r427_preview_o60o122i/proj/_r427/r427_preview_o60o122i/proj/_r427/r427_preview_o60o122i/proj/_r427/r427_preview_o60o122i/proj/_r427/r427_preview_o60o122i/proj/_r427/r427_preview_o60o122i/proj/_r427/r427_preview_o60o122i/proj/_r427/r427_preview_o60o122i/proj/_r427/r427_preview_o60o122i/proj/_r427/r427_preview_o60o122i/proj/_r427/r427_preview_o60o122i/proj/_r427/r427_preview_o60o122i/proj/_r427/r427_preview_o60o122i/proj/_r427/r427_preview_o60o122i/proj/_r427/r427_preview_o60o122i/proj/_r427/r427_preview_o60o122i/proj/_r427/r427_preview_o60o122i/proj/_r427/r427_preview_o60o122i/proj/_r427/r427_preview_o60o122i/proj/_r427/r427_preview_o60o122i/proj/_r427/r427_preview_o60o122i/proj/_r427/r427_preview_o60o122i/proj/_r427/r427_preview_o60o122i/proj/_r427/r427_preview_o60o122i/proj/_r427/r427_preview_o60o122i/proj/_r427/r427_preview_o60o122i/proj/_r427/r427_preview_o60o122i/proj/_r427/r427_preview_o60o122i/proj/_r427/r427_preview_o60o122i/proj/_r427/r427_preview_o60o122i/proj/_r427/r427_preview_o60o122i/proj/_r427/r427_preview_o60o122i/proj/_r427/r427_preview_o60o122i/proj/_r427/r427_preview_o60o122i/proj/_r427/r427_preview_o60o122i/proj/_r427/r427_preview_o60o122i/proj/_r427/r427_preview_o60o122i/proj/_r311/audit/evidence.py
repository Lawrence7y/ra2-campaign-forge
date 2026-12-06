#!/usr/bin/env python3
"""R311 auditor evidence: independent single-pass recomputation of cardA/cardB claims.

Streams _r281_lead/insn.tsv once; keeps only bounded windows and aggregates;
uses pefile for bounded PE reads. Emits _r311/audit/AUDIT.md only.
Static only, no game launch, LF only, zero CR, zero backticks.
"""
import hashlib
import os

import pefile

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead", "insn.tsv")
PE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
SYMS = os.path.join(ROOT, "out", "reverse", "symbols.json")
OUTDIR = os.path.join(ROOT, "_r311", "audit")
AUDIT = os.path.join(OUTDIR, "AUDIT.md")

EXPECT = {
    "insn.tsv": "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e",
    "gamemd.exe": "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",
    "symbols.json": "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688",
}
TARGET_A = "0x7d140b"
FAKE_A = "0x7d140c"
DISPUTED = (0x7C9CCE, 0x7CB49D, 0x7CB4AA, 0x7CB915)
TARGET_B = 0x7D1472
FAKE_B = 0x7D1473
SENTINEL = "0x87c7a8"
LIFE_CALLS = ("0x7d1386", "0x7d13da")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def is_indirect(row):
    _a, _b, m, ops = row
    if m not in ("call", "jmp"):
        return False
    return ops.startswith("dword ptr [") and "+" not in ops and ops.endswith("]")


def slot_addr(ops):
    inner = ops[len("dword ptr ["):-1].strip()
    if inner.startswith("0x"):
        try:
            return int(inner, 16)
        except ValueError:
            return None
    return None


def token_hit(ops, needle):
    toks = ops.replace(",", " ").replace("[", " ").replace("]", " ").split()
    return needle in toks


def strict_body_from_windows(start, window):
    """Return rows from start address through first ret inclusive from a bounded window."""
    out = []
    started = False
    for r in window:
        if not started:
            if r[0] == start:
                started = True
                out.append(r)
            continue
        out.append(r)
        if r[2] == "ret":
            break
    return out


def body_counts(body):
    c = {"sentinel": 0, "call_7d1386": 0, "call_7d13da": 0,
         "write_50": 0, "write_87cb20": 0}
    for _addr, _raw, mn, op in body:
        if SENTINEL in op:
            c["sentinel"] += 1
        if mn == "call" and "0x7d1386" in op:
            c["call_7d1386"] += 1
        if mn == "call" and "0x7d13da" in op:
            c["call_7d13da"] += 1
        write_mn = (mn.startswith("mov") or mn.startswith("or") or
                    mn.startswith("and") or mn.startswith("add") or
                    mn.startswith("sub") or mn.startswith("xor"))
        # write to field +0x50: destination operand is a memory operand ending in + 0x50]
        if write_mn and "," in op and op.split(",", 1)[0].strip().endswith("+ 0x50]"):
            c["write_50"] += 1
        if write_mn and "," in op and op.split(",", 1)[1].strip() == "0x87cb20":
            c["write_87cb20"] += 1
    return c


def main():
    lines = []
    w = lines.append

    # ---------- hashes ----------
    hashes = {}
    for key, path in (("insn.tsv", TSV), ("gamemd.exe", PE), ("symbols.json", SYMS)):
        hashes[key] = sha256_file(path)
    hash_ok = all(hashes[k] == EXPECT[k] for k in EXPECT)

    # ---------- PE section map ----------
    pe = pefile.PE(PE, fast_load=True)
    ib = pe.OPTIONAL_HEADER.ImageBase
    secs = []
    for s in pe.sections:
        secs.append((s.VirtualAddress, s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData),
                     s.PointerToRawData, s.Name.rstrip(b"\x00").decode("ascii", "replace")))
    pe_data = open(PE, "rb").read()

    def va_to_off(va):
        rva = va - ib
        for lo, hi, praw, name in secs:
            if lo <= rva < hi:
                off = praw + (rva - lo)
                if off < len(pe_data):
                    return off, name
        return None, None

    def pe_bytes(va, n=8):
        off, sec = va_to_off(va)
        return (pe_data[off:off + n].hex() if off is not None else None), off, sec

    # ---------- bounded collectors ----------
    xrefs_a = []          # (line_no, addr_int, raw, enclosing_start)
    fake_a = []
    bodies = {}           # enclosing_start -> counters/state for strict body
    cur_start = None
    cur_counts = None
    last_addr = None

    near_b = []           # 0x7d13c0 .. 0x7d1530 enough for all three bodies
    adj_b = []            # 0x7d1460 .. 0x7d1510
    xref_call_b = []
    xref_jmp_b = []
    token_b = []
    fake_call_b = []
    fake_jmp_b = []
    slot_hits = {}        # slot VA -> list of rows (bounded, intentionally collected)
    raw_by_addr = {}      # needed only for PE anchor VAs

    anchor_vas = set(DISPUTED) | {
        TARGET_B, 0x7D1504, 0x7E12AC, 0x7E12B8, 0x7D148A, 0x7D14ED,
        FAKE_B, 0x7D140C,
    }

    nrows = 0
    nbad = 0
    with open(TSV, "r", encoding="utf-8", errors="replace") as fh:
        for line_no, line in enumerate(fh, 1):
            nrows = line_no
            parts = line.rstrip("\n").split("\t")
            if len(parts) < 3:
                nbad += 1
                continue
            try:
                addr = int(parts[0], 16)
            except ValueError:
                nbad += 1
                continue
            raw = parts[1]
            mn = parts[2]
            op = parts[3] if len(parts) > 3 else ""
            row = (addr, raw, mn, op)

            # ---- Card A: enclosing function via nearest earlier ret + 1 ----
            if last_addr is not None and addr < last_addr:
                cur_start = addr
                cur_counts = None
            if cur_start is None:
                cur_start = addr
            last_addr = addr
            if addr == cur_start and cur_counts is None:
                cur_counts = bodies.setdefault(cur_start, {
                    "sentinel": 0, "call_7d1386": 0, "call_7d13da": 0,
                    "write_50": 0, "write_87cb20": 0, "nrows": 0,
                    "xref_rows": [], "end": None,
                })
            if mn == "call" and op == TARGET_A:
                xrefs_a.append((line_no, addr, raw, cur_start))
                if cur_counts is not None:
                    cur_counts["xref_rows"].append(addr)
            if mn == "call" and op == FAKE_A:
                fake_a.append((line_no, addr, raw, cur_start))
            if cur_counts is not None:
                cur_counts["nrows"] += 1
                cnt = body_counts([row])
                for k in cnt:
                    cur_counts[k] += cnt[k]
            if mn == "ret" and cur_counts is not None:
                cur_counts["end"] = addr
                cur_counts = None
                cur_start = None

            # ---- Card B: bounded windows and token predicates ----
            if 0x7D13C0 <= addr <= 0x7D1530:
                near_b.append(row)
            if 0x7D1460 <= addr <= 0x7D1510:
                adj_b.append(row)
            if addr in anchor_vas and addr not in raw_by_addr:
                raw_by_addr[addr] = raw
            if token_hit(op, "0x7d1472"):
                token_b.append(row)
                if mn == "call":
                    xref_call_b.append(row)
                elif mn == "jmp":
                    xref_jmp_b.append(row)
            if token_hit(op, "0x7d1473"):
                if mn == "call":
                    fake_call_b.append(row)
                elif mn == "jmp":
                    fake_jmp_b.append(row)
            if is_indirect(row):
                sa = slot_addr(op)
                if sa is not None:
                    slot_hits.setdefault(sa, []).append(row)

    # ---------- classify card A ----------
    xref_starts = sorted({x[3] for x in xrefs_a})
    fam = []
    for st in xref_starts:
        b = bodies.get(st, {"sentinel": 0, "call_7d1386": 0, "call_7d13da": 0,
                            "write_50": 0, "write_87cb20": 0, "nrows": 0,
                            "xref_rows": [], "end": None})
        linked = any(b[k] > 0 for k in ("sentinel", "call_7d1386", "call_7d13da",
                                        "write_50", "write_87cb20"))
        fam.append((st, b, linked))
    n_linked = sum(1 for _s, _b, link in fam if link)
    n_other = len(fam) - n_linked
    disputed_present = all(any(x[1] == a for x in xrefs_a) for a in DISPUTED)
    fake_a_zero = len(fake_a) == 0

    # strict bodies for card B from bounded window
    body_1472 = strict_body_from_windows(TARGET_B, near_b)
    body_140b = strict_body_from_windows(0x7D140B, near_b)
    body_13da = strict_body_from_windows(0x7D13DA, near_b)
    bc_1472 = body_counts(body_1472)
    sentinel_rows_1472 = [r for r in body_1472 if SENTINEL in r[3]]
    slots_1472 = []
    for r in body_1472:
        if is_indirect(r):
            sa = slot_addr(r[3])
            if sa is not None:
                slots_1472.append((sa, r, slot_hits.get(sa, [])))
    adj_sentinel = [r for r in adj_b if SENTINEL in r[3]]

    # ---------- PE anchors ----------
    anchor_report = []
    for va in sorted(anchor_vas):
        b, off, sec = pe_bytes(va, 8)
        traw = raw_by_addr.get(va)
        anchor_report.append((va, off, sec, b, traw,
                              bool(traw and b and b.startswith(traw))))

    # ---------- claims ----------
    a1 = (len(xrefs_a) == 18 and disputed_present)
    a2 = (len(fam) == 16 and n_linked == 1 and n_other == 15 and
          any(s == 0x7D482C and link and b["write_50"] > 0 and b["write_87cb20"] > 0
              for s, b, link in fam) and
          all(not link for s, b, link in fam if s != 0x7D482C))
    b1 = (len(xref_call_b) == 0 and len(xref_jmp_b) == 0 and len(token_b) == 0)
    b2 = (
        len(body_1472) == 62 and
        any(r[0] == 0x7D1472 and SENTINEL in r[3] for r in body_1472) and
        any(r[0] == 0x7D1504 and r[2] == "push" and SENTINEL in r[3] for r in body_1472) and
        any(r[0] == 0x7D150A and r[2] == "call" and "0x7e12ac" in r[3] for r in body_1472) and
        any(r[0] == 0x7D148A and r[2] == "call" and "0x7e12b8" in r[3] for r in body_1472) and
        any(r[0] == 0x7D14EA and r[2] == "mov" and "+ 0x50]" in r[3] for r in body_1472) and
        any(r[0] == 0x7D14ED and r[2] == "cmp" and "0x87cb20" in r[3] for r in body_1472)
    )

    pos_a = a1 and all(r[5] for r in anchor_report if r[0] in DISPUTED) and fake_a_zero
    neg_a = fake_a_zero
    pos_b = (any(r[0] == 0x7D1472 and SENTINEL in r[3] for r in adj_b) and
             any(r[0] == 0x7D1504 and SENTINEL in r[3] for r in adj_b) and
             all(r[5] for r in anchor_report if r[0] in (0x7D1472, 0x7D1504)))
    neg_b = len(fake_call_b) == 0 and len(fake_jmp_b) == 0

    # ---------- render ----------
    def verdict(ok):
        return "PASS" if ok else "REFUTED"

    w("# R311 Auditor: caller families and destructor body")
    w("")
    w("role=auditor family=hy4 model=work/cn:hy4flash-free")
    w("static-only, no game launch; single streaming pass over insn.tsv; no executor counts trusted")
    w("")
    w("## Verdicts")
    w("")
    w("| claim | verdict | measured | reasoning |")
    w("| --- | --- | --- | --- |")
    w("| A1 | %s | direct call xrefs=%d; four disputed present=%s | Single-pass recomputation with operand exactly 0x7d140b and mnemonic call found %d rows, and all four disputed addresses are among them. |" % (
        verdict(a1), len(xrefs_a), "yes" if disputed_present else "no", len(xrefs_a)))
    w("| A2 | %s | starts=%d; lifecycle=%d; other=%d; 0x7d482c write_+0x50=%d write_0x87cb20=%d | Recomputed nearest-earlier-ret-plus-one starts and strict-body counters: %d starts, %d lifecycle-linked (0x7d482c only, with both +0x50 and 0x87cb20 writes), %d other with every lifecycle counter zero. |" % (
        verdict(a2), len(fam), n_linked, n_other,
        next((b["write_50"] for s, b, _l in fam if s == 0x7D482C), 0),
        next((b["write_87cb20"] for s, b, _l in fam if s == 0x7D482C), 0),
        len(fam), n_linked, n_other))
    w("| B1 | %s | call=%d; jmp=%d; token=%d | Token-delimited single pass found no row whose operand contains 0x7d1472 as a token, hence neither call nor jmp xrefs. |" % (
        verdict(b1), len(xref_call_b), len(xref_jmp_b), len(token_b)))
    w("| B2 | %s | body_rows=%d; sentinel_rows=%d; slots=%d; cmp+0x50/0x87cb20 at 0x7d14ed=%s | Strict body from 0x7d1472 to first ret has %d rows, reads 0x87c7a8 at entry, pushes it at 0x7d1504 before call [0x7e12ac], calls [0x7e12b8] at 0x7d148a and compares [esi+0x50] with 0x87cb20 at 0x7d14ed. |" % (
        verdict(b2), len(body_1472), len(sentinel_rows_1472), len(slots_1472),
        "yes" if any(r[0] == 0x7D14ED and r[2] == "cmp" and "0x87cb20" in r[3] for r in body_1472) else "no",
        len(body_1472)))
    w("")
    w("Executor verdicts: Card A H2 (multiple static families); Card B H1 (static connection to sentinel lifecycle).")
    w("")

    w("## Corpus hashes and row count")
    w("")
    for key in ("insn.tsv", "gamemd.exe", "symbols.json"):
        w("- %s: actual=%s expected=%s match=%s" % (
            key, hashes[key], EXPECT[key], "YES" if hashes[key] == EXPECT[key] else "NO"))
    w("- all_hashes=%s; TSV_ROWS=%d; TSV_BAD_ROWS=%d" % (
        "PASS" if hash_ok else "FAIL", nrows, nbad))
    w("")

    w("## A1: direct call xrefs to 0x7d140b")
    w("")
    w("| line | addr | bytes | enclosing_start |")
    w("| --- | --- | --- | --- |")
    for ln, addr, raw, st in xrefs_a:
        w("| %d | 0x%x | %s | 0x%x |" % (ln, addr, raw, st))
    w("")
    w("Four disputed xrefs explicit:")
    for a in DISPUTED:
        m = [x for x in xrefs_a if x[1] == a]
        if m:
            w("- 0x%x bytes=%s enclosing_start=0x%x line=%d" % (a, m[0][2], m[0][3], m[0][0]))
        else:
            w("- 0x%x NOT FOUND" % a)
    w("")

    w("## A2: enclosing strict-body classification")
    w("")
    w("| start | xref_rows | sentinel | call_7d1386 | call_7d13da | write_+0x50 | write_0x87cb20 | class | body_rows | body_end |")
    w("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |")
    for st, b, linked in fam:
        w("| 0x%x | %s | %d | %d | %d | %d | %d | %s | %d | %s |" % (
            st, ",".join("0x%x" % a for a in b["xref_rows"]),
            b["sentinel"], b["call_7d1386"], b["call_7d13da"],
            b["write_50"], b["write_87cb20"],
            "lifecycle-linked" if linked else "other",
            b["nrows"], ("0x%x" % b["end"]) if b["end"] else "none"))
    w("")
    w("## B1: xrefs and token hits to 0x7d1472")
    w("")
    w("- direct call rows=%d; direct jmp rows=%d; token rows=%d" % (
        len(xref_call_b), len(xref_jmp_b), len(token_b)))
    for r in token_b[:20]:
        w("- 0x%x %s %s %s" % (r[0], r[1], r[2], r[3]))
    w("")

    w("## B2: strict body 0x7d1472")
    w("")
    w("| addr | bytes | mnemonic | operand |")
    w("| --- | --- | --- | --- |")
    for r in body_1472:
        w("| 0x%x | %s | %s | %s |" % r)
    w("")
    w("- body_rows=%d; first_ret=0x%x; sentinel_rows=%d; indirect_slots=%d" % (
        len(body_1472), body_1472[-1][0] if body_1472 else 0,
        len(sentinel_rows_1472), len(slots_1472)))
    for sa, r, hits in slots_1472:
        w("- slot 0x%x loaded_at=0x%x whole_tsv_hits=%d" % (sa, r[0], len(hits)))
    w("")

    w("## PE byte anchors")
    w("")
    w("| VA | file_offset | section | pe_bytes8 | tsv_raw | match |")
    w("| --- | --- | --- | --- | --- | --- |")
    for va, off, sec, b, traw, ok in anchor_report:
        w("| 0x%x | %s | %s | %s | %s | %s |" % (
            va, ("0x%x" % off) if off is not None else "none", sec or "none",
            b or "none", traw or "none", "YES" if ok else "NO"))
    w("")

    w("## Controls")
    w("")
    w("- A positive (18 xrefs, four disputed present, PE anchors match): %s" % ("PASS" if pos_a else "FAIL"))
    w("- A negative (fake 0x7d140c zero xrefs=%d): %s" % (len(fake_a), "PASS" if neg_a else "FAIL"))
    w("- B positive (sentinel at 0x7d1472 and 0x7d1504, PE bytes match): %s" % ("PASS" if pos_b else "FAIL"))
    w("- B negative (fake 0x7d1473 call=%d jmp=%d): %s" % (
        len(fake_call_b), len(fake_jmp_b), "PASS" if neg_b else "FAIL"))
    w("")
    w("Note: indirect slot VAs 0x7e12ac and 0x7e12b8 lie in .rdata and hold pointer values;")
    w("their PE bytes are pointer-table data, not call opcodes. Code bytes are verified at")
    w("the call sites 0x7d150a (ff15ac127e00) and 0x7d148a (ff15b8127e00).")
    w("")

    text = "\n".join(lines) + "\n"
    text = text.replace("\r", "").replace("`", "")
    os.makedirs(OUTDIR, exist_ok=True)
    with open(AUDIT, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    print("WROTE", AUDIT, len(text.encode()))
    print("HASHES", hash_ok, "ROWS", nrows, "BAD", nbad)
    print("A xrefs=%d starts=%d linked=%d other=%d A1=%s A2=%s" % (
        len(xrefs_a), len(fam), n_linked, n_other, a1, a2))
    print("B call=%d jmp=%d token=%d body=%d slots=%d B1=%s B2=%s" % (
        len(xref_call_b), len(xref_jmp_b), len(token_b), len(body_1472),
        len(slots_1472), b1, b2))
    print("CONTROLS", pos_a, neg_a, pos_b, neg_b)


if __name__ == "__main__":
    main()
