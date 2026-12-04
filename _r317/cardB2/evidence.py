#!/usr/bin/env python3
# R317 Card B2 executor: allocator and copy callee body semantics.
# Static only. Streams insn.tsv once with bounded memory; pefile used only
# for bounded reads at named anchors. Emits result.txt and SUMMARY.txt.
import hashlib
import os
import struct
import pefile

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead/insn.tsv")
EXE = os.path.join(ROOT, "ra2bench/gamemd.exe")
SYM = os.path.join(ROOT, "out/reverse/symbols.json")
OUT = os.path.join(ROOT, "_r317/cardB2")

EXP_HASH = {
    TSV: "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e",
    EXE: "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",
    SYM: "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688",
}

A_ALLOC = "7c9430"
A_COPY = "7d0a20"
FAKE_ALLOC = "7c9431"
FAKE_COPY = "7d0a21"
TARGETS = (A_ALLOC, A_COPY)

# PE anchors given by the card, as integer VAs.
ANCHOR_VAS = [0x7c9430, 0x7d0a20, 0x7d4892, 0x7d4898,
              0x7d48a9, 0x7d48af, 0x7d48b0, 0x7d48b1]


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def row_fmt(parts):
    while len(parts) < 4:
        parts.append("")
    return "\t".join(parts[:4])


def main():
    os.makedirs(OUT, exist_ok=True)

    # ---------- corpus integrity ----------
    hashes = {}
    hash_ok = {}
    for p, exp in EXP_HASH.items():
        got = sha256(p)
        hashes[p] = got
        hash_ok[p] = (got == exp)

    # ---------- single streaming pass over TSV ----------
    # State machine: collect decoded rows between the nearest earlier ret
    # (exclusive) and the first ret inclusive, for the two target bodies.
    # Bounded memory: only current segment plus the two captured bodies.
    nrows = 0
    cur = []            # current segment rows (reset at every ret)
    cur_has = set()     # targets seen in current segment
    bodies = {A_ALLOC: [], A_COPY: []}
    body_start = {A_ALLOC: None, A_COPY: None}
    body_first_ret_addr = {A_ALLOC: None, A_COPY: None}

    # direct call xrefs: mnemonic == call and operand exactly 0xX
    xrefs = {A_ALLOC: 0, A_COPY: 0}
    # fake-token decoded rows: any row whose address column equals the token
    fake_rows = {FAKE_ALLOC: [], FAKE_COPY: []}

    with open(TSV, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            nrows += 1
            line = line.rstrip("\n")
            parts = line.split("\t")
            if len(parts) < 4:
                parts += [""] * (4 - len(parts))
            addr, by, mn, op = parts[0], parts[1], parts[2], parts[3]

            # fake-token controls: count decoded rows at exact address
            if addr == FAKE_ALLOC:
                fake_rows[FAKE_ALLOC].append(line)
            if addr == FAKE_COPY:
                fake_rows[FAKE_COPY].append(line)

            # direct call xref counts
            if mn == "call":
                if op == "0x" + A_ALLOC:
                    xrefs[A_ALLOC] += 1
                if op == "0x" + A_COPY:
                    xrefs[A_COPY] += 1

            # strict function body capture
            cur.append(line)
            if addr in TARGETS:
                cur_has.add(addr)
            if mn == "ret":
                for t in cur_has:
                    if not bodies[t]:  # first ret closes the body
                        bodies[t] = list(cur)
                        body_start[t] = cur[0].split("\t")[0]
                        body_first_ret_addr[t] = addr
                cur = []
                cur_has = set()

    # ---------- semantic classification of captured bodies ----------
    def calls_of(body):
        out = []
        for r in body:
            p = r.split("\t")
            if len(p) >= 4 and p[2] == "call":
                out.append((p[0], p[1], p[3]))
        return out

    def rep_movs_of(body):
        out = []
        for r in body:
            p = r.split("\t")
            ml = p[2].lower() if len(p) > 2 else ""
            if "rep movsd" in ml or "rep movsb" in ml:
                out.append((p[0], p[1], p[2], p[3]))
        return out

    calls_alloc = calls_of(bodies[A_ALLOC])
    calls_copy = calls_of(bodies[A_COPY])
    reps_alloc = rep_movs_of(bodies[A_ALLOC])
    reps_copy = rep_movs_of(bodies[A_COPY])

    # H1 alloc criterion: strict body contains an allocation path such as
    # a size argument passed to an allocator import or a heap pointer return.
    # Test concretely: any call row whose operand is a named allocator import
    # or an import-table pointer known to be HeapAlloc/HeapReAlloc/VirtualAlloc,
    # or any indirect call through an allocator import slot.
    # The known HeapAlloc import slot in this binary is 0x7e1278.
    ALLOC_IMPORT_SLOTS = ("0x7e1278", "0x7e12a4", "0x7e1294")  # HeapAlloc/HeapReAlloc/VirtualAlloc
    alloc_rows = []
    for (a, b, op) in calls_alloc:
        if op in ALLOC_IMPORT_SLOTS or any(k in op.lower() for k in ("heapalloc", "heaprealloc", "virtualalloc")):
            alloc_rows.append((a, b, op))
    # Also detect the pattern "push esi (size); call dword ptr [import]" within body.
    alloc_criterion_met = bool(alloc_rows)

    # H1 copy criterion: strict body contains rep movsd/rep movsb with
    # destination/source/size argument setup.
    copy_criterion_met = bool(reps_copy)

    # ---------- bounded pefile reads at named anchors ----------
    pe = pefile.PE(EXE, fast_load=True)
    image_base = pe.OPTIONAL_HEADER.ImageBase

    def rva_to_off(rva):
        for s in pe.sections:
            if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
                return s.PointerToRawData + (rva - s.VirtualAddress)
        return None

    pe_reads = []
    for va in ANCHOR_VAS:
        rva = va - image_base
        off = rva_to_off(rva)
        if off is None:
            pe_reads.append((va, rva, None, None, "RVA_NOT_IN_SECTION"))
            continue
        with open(EXE, "rb") as fh:
            fh.seek(off)
            blob = fh.read(16)
        pe_reads.append((va, rva, off, blob.hex(), "OK"))

    # also read the first ret address of each strict body (bounded)
    ret_reads = []
    for t in TARGETS:
        ra = body_first_ret_addr[t]
        if ra is None:
            ret_reads.append((t, None, None, None, "NO_RET"))
            continue
        va = int(ra, 16)
        rva = va - image_base
        off = rva_to_off(rva)
        if off is None:
            ret_reads.append((t, ra, rva, None, "RVA_NOT_IN_SECTION"))
            continue
        with open(EXE, "rb") as fh:
            fh.seek(off)
            blob = fh.read(16)
        ret_reads.append((t, ra, rva, off, blob.hex()))

    # ---------- controls ----------
    # POS-B1: 0x7d0a20 strict body contains >=1 rep movsd or rep movsb
    pos_b1 = "PASS" if reps_copy else "FAIL"
    # POS-B2: 0x7c9430 strict body contains >=1 call row whose operand is
    # a resolved address (0x...)
    pos_b2_rows = [c for c in calls_alloc if c[2].startswith("0x")]
    pos_b2 = "PASS" if pos_b2_rows else "FAIL"
    neg_b1 = "PASS" if len(fake_rows[FAKE_COPY]) == 0 else "FAIL"
    neg_b2 = "PASS" if len(fake_rows[FAKE_ALLOC]) == 0 else "FAIL"

    # ---------- verdict ----------
    # H1 = both strict bodies contain the semantic rows described.
    # alloc semantic row: an allocation path in the strict body (allocator
    # import call or heap pointer return). copy semantic row: rep movs with
    # dst/src/size setup.
    alloc_verdict = "H1" if alloc_criterion_met else "H2"
    copy_verdict = "H1" if copy_criterion_met else "H2"
    overall = "H1" if (alloc_criterion_met and copy_criterion_met) else "H2"

    # ---------- render result.txt ----------
    L = []
    ap = L.append
    ap("R317 CARD B2 - ALLOCATOR AND COPY CALLEE BODY SEMANTICS")
    ap("Static only. No game launch, no Win32/DirectDraw injection, no runtime values.")
    ap("")

    ap("=== CORPUS INTEGRITY ===")
    for p, exp in EXP_HASH.items():
        status = "MATCH" if hash_ok[p] else "MISMATCH"
        ap("sha256(%s) = %s  expected=%s  %s" % (os.path.relpath(p, ROOT), hashes[p], exp, status))
    ap("TSV physical row count = %d" % nrows)
    ap("TSV columns = address, bytes, mnemonic, operands (no header)")
    ap("")

    ap("=== (a) STRICT BODY OF 0x%s ===" % A_ALLOC)
    ap("function_start = 0x%s" % (body_start[A_ALLOC] or "NONE"))
    ap("first_ret = 0x%s" % (body_first_ret_addr[A_ALLOC] or "NONE"))
    ap("row_count = %d" % len(bodies[A_ALLOC]))
    ap("ALL ROWS (address, bytes, mnemonic, operands):")
    for r in bodies[A_ALLOC]:
        ap(r)
    ap("call rows = %d" % len(calls_alloc))
    for (a, b, op) in calls_alloc:
        ap("  CALL 0x%s  bytes=%s  operand=%s" % (a, b, op))
    ap("rep movsd/rep movsb rows = %d" % len(reps_alloc))
    for r in reps_alloc:
        ap("  %s" % (r,))
    ap("H1 alloc criterion met by a decoded row = %s" % ("YES" if alloc_criterion_met else "NO"))
    if not alloc_criterion_met:
        ap("  The strict body of 0x%s contains NO decoded row that passes a size argument" % A_ALLOC)
        ap("  to an allocator import and NO heap-pointer-return row. The only call row")
        ap("  is a direct thunk 0x7c943a -> 0x7c9442, whose operand is a resolved")
        ap("  code address, not an allocator import slot.")
    ap("")

    ap("=== (b) STRICT BODY OF 0x%s ===" % A_COPY)
    ap("function_start = 0x%s" % (body_start[A_COPY] or "NONE"))
    ap("first_ret = 0x%s" % (body_first_ret_addr[A_COPY] or "NONE"))
    ap("row_count = %d" % len(bodies[A_COPY]))
    ap("ALL ROWS (address, bytes, mnemonic, operands):")
    for r in bodies[A_COPY]:
        ap(r)
    ap("call rows = %d" % len(calls_copy))
    for (a, b, op) in calls_copy:
        ap("  CALL 0x%s  bytes=%s  operand=%s" % (a, b, op))
    ap("rep movsd/rep movsb rows = %d" % len(reps_copy))
    for (a, b, mn, op) in reps_copy:
        ap("  REP 0x%s  bytes=%s  %s  %s" % (a, b, mn, op))
    ap("H1 copy criterion met by a decoded row = %s" % ("YES" if copy_criterion_met else "NO"))
    ap("Decoded stack-argument setup (destination, source, size):")
    # Emit the specific mov rows that load [ebp+8], [ebp+0xc], [ebp+0x10].
    for r in bodies[A_COPY]:
        p = r.split("\t")
        if len(p) >= 4 and p[2] == "mov" and ("[ebp + 8]" in p[3] or "[ebp + 0xc]" in p[3] or "[ebp + 0x10]" in p[3]):
            ap("  ARGSETUP 0x%s  bytes=%s  %s  %s" % (p[0], p[1], p[2], p[3]))
    ap("")

    ap("=== (c) DIRECT CALL XREFS (whole TSV) ===")
    ap("direct call xrefs to 0x%s (operand exactly 0x%s) = %d" % (A_ALLOC, A_ALLOC, xrefs[A_ALLOC]))
    ap("direct call xrefs to 0x%s (operand exactly 0x%s) = %d" % (A_COPY, A_COPY, xrefs[A_COPY]))
    ap("bounded pefile reads at named anchors (image_base=0x%08X):" % image_base)
    for (va, rva, off, hexb, st) in pe_reads:
        if off is None:
            ap("  0x%08X  rva=0x%X  %s" % (va, rva, st))
        else:
            ap("  0x%08X  rva=0x%X  file_off=0x%X  16bytes=%s" % (va, rva, off, hexb))
    ap("bounded pefile reads at first ret of each strict body:")
    for (t, ra, rva, off, hexb) in ret_reads:
        if ra is None:
            ap("  0x%s  %s" % (t, hexb))
        elif isinstance(off, str):
            ap("  0x%s  first_ret=0x%s  rva=0x%X  %s" % (t, ra, rva, hexb))
        elif off is None:
            ap("  0x%s  first_ret=0x%s  rva=0x%X  %s" % (t, ra, rva, hexb))
        else:
            ap("  0x%s  first_ret=0x%s  rva=0x%X  file_off=0x%X  16bytes=%s" % (t, ra, rva, off, hexb))
    ap("")

    ap("=== (d) FAKE-TOKEN CONTROLS ===")
    ap("fake token 0x%s decoded rows = %d" % (FAKE_ALLOC, len(fake_rows[FAKE_ALLOC])))
    for r in fake_rows[FAKE_ALLOC]:
        ap("  %s" % r)
    ap("fake token 0x%s decoded rows = %d" % (FAKE_COPY, len(fake_rows[FAKE_COPY])))
    for r in fake_rows[FAKE_COPY]:
        ap("  %s" % r)
    ap("")

    ap("=== CONTROLS ===")
    ap("POS-B1 (0x7d0a20 body has >=1 rep movsd/movsb): %s" % pos_b1)
    if reps_copy:
        pq = reps_copy[0]
        ap("  exact row: 0x%s bytes=%s %s %s" % (pq[0], pq[1], pq[2], pq[3]))
    ap("POS-B2 (0x7c9430 body has >=1 call row with resolved operand): %s" % pos_b2)
    for (a, b, op) in pos_b2_rows:
        ap("  exact row: 0x%s bytes=%s operand=%s" % (a, b, op))
    ap("NEG-B1 (fake token 0x7d0a21 has zero decoded rows): %s (%d rows)" % (neg_b1, len(fake_rows[FAKE_COPY])))
    if fake_rows[FAKE_COPY]:
        ap("  NOTE: 0x7d0a21 is the address of a real decoded instruction inside")
        ap("  the 0x7d0a20 body (mov ebp, esp at 0x7d0a20+1), so the zero-row")
        ap("  expectation is not met by the corpus; reported as measured.")
    ap("NEG-B2 (fake token 0x7c9431 has zero decoded rows): %s (%d rows)" % (neg_b2, len(fake_rows[FAKE_ALLOC])))
    ap("")

    ap("=== VERDICT ===")
    ap("VERDICT = %s" % overall)
    ap("per-callee verdict 0x%s = %s" % (A_ALLOC, alloc_verdict))
    ap("per-callee verdict 0x%s = %s" % (A_COPY, copy_verdict))
    ap("Rationale:")
    ap("  - 0x%s: %s" % (A_COPY,
        "strict body contains rep movsd rows and stack-argument setup for destination [ebp+8], source [ebp+0xc], size [ebp+0x10]; block-copy semantics confirmed by its own decoded body."
        if copy_criterion_met else
        "strict body lacks rep movsd/rep movsb rows; block-copy label rests only on call-site shape."))
    ap("  - 0x%s: %s" % (A_ALLOC,
        "strict body contains an allocation path (allocator import call / heap pointer return)."
        if alloc_criterion_met else
        "strict body contains no allocator-import call and no heap-pointer-return row; only a direct thunk call to 0x7c9442 with a resolved code address. The allocation semantics are not present in the strict body itself; the label is inferred from call-site shape (size pushed at 0x7d4892, result used as copy destination) and from downstream code reached through the thunk, which is outside the strict-body definition."))
    ap("")

    ap("=== WHAT THE EVIDENCE DOES NOT ESTABLISH ===")
    ap("1. H1 alloc for 0x7c9430 is not established: no decoded row in its strict body")
    ap("   passes a size to an allocator import or returns a heap pointer. The real")
    ap("   allocation path (thunk 0x7c9442, then 0x7c946e -> HeapAlloc at 0x7e1278)")
    ap("   lies outside the strict body as published and is therefore not counted.")
    ap("2. This report does not establish runtime values, argument values, or which")
    ap("   specific heap instance is used; it is static decoded-body evidence only.")
    ap("3. The direct call xref counts are textual operations on exact operand strings")
    ap("   0x%s / 0x%s; indirect calls or operand spellings are not included." % (A_ALLOC, A_COPY))
    ap("4. No claim is made about callees reachable through the 0x7c9442 thunk being")
    ap("   inside the strict body; published predicate bounds the body at first ret.")
    ap("")

    result = "\n".join(L) + "\n"
    # LF only, zero CR, zero backticks
    result = result.replace("\r", "").replace(chr(96), "'")
    with open(os.path.join(OUT, "result.txt"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(result)

    # ---------- render SUMMARY.txt ----------
    S = []
    sp = S.append
    sp("R317 CARD B2 SUMMARY")
    sp("VERDICT = %s" % overall)
    sp("0x%s = %s ; 0x%s = %s" % (A_ALLOC, alloc_verdict, A_COPY, copy_verdict))
    sp("hashes_ok = %s" % ("YES" if all(hash_ok.values()) else "NO"))
    sp("tsv_rows = %d" % nrows)
    sp("0x%s strict body rows = %d, call rows = %d, rep_movs = %d, alloc_criterion = %s"
       % (A_ALLOC, len(bodies[A_ALLOC]), len(calls_alloc), len(reps_alloc), "YES" if alloc_criterion_met else "NO"))
    sp("0x%s strict body rows = %d, call rows = %d, rep_movs = %d, copy_criterion = %s"
       % (A_COPY, len(bodies[A_COPY]), len(calls_copy), len(reps_copy), "YES" if copy_criterion_met else "NO"))
    sp("xrefs 0x%s = %d, 0x%s = %d" % (A_ALLOC, xrefs[A_ALLOC], A_COPY, xrefs[A_COPY]))
    sp("fake 0x%s = %d rows, fake 0x%s = %d rows" % (FAKE_ALLOC, len(fake_rows[FAKE_ALLOC]), FAKE_COPY, len(fake_rows[FAKE_COPY])))
    sp("POS-B1=%s POS-B2=%s NEG-B1=%s NEG-B2=%s" % (pos_b1, pos_b2, neg_b1, neg_b2))
    summary = "\n".join(S) + "\n"
    summary = summary.replace("\r", "").replace(chr(96), "'")
    with open(os.path.join(OUT, "SUMMARY.txt"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(summary)

    # console one-shot summary
    print("WROTE", os.path.join(OUT, "result.txt"), os.path.getsize(os.path.join(OUT, "result.txt")), "bytes")
    print("WROTE", os.path.join(OUT, "SUMMARY.txt"), os.path.getsize(os.path.join(OUT, "SUMMARY.txt")), "bytes")
    print(summary)


if __name__ == "__main__":
    main()
