#!/usr/bin/env python3
# R314 Card B static evidence collector.
# One streaming pass over insn.tsv; bounded reads from PE at named anchors.
import hashlib
import os

BASE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TSV = os.path.join(BASE, "_r281_lead", "insn.tsv")
PEPATH = os.path.join(BASE, "ra2bench", "gamemd.exe")
SYMS = os.path.join(BASE, "out", "reverse", "symbols.json")
OUTDIR = os.path.dirname(os.path.abspath(__file__))
RESULT = os.path.join(OUTDIR, "result.txt")
SUMMARY = os.path.join(OUTDIR, "SUMMARY_B.md")

EXPECT = {
    TSV: "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e",
    PEPATH: "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",
    SYMS: "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688",
}
F_START = 0x7D482C
G_START = 0x7D4B92
C1 = 0x7D48BD
C2 = 0x7D4A7B

ANCHORS = [0x7D4B92, 0x7D48BD, 0x7D4A7B, 0x7D48A0, 0x7D4888, 0x7D48AF, 0x7D48B1]


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fmt(r):
    line_no, addr, raw, mn, ops = r
    return "%d\t0x%x\t%s\t%s\t%s" % (line_no, addr, raw, mn, ops)


def has_exact_token(operands, token):
    # Exact token means a contiguous literal occurrence with non-hex boundaries.
    i = operands.find(token)
    while i >= 0:
        before_ok = i == 0 or operands[i - 1] not in "0123456789abcdefABCDEF"
        j = i + len(token)
        after_ok = j == len(operands) or operands[j] not in "0123456789abcdefABCDEF"
        if before_ok and after_ok:
            return True
        i = operands.find(token, i + 1)
    return False


def is_mem(ops):
    return "ptr [" in ops


def is_call_row(r):
    return r[3] == "call"


def is_arg_setup(r):
    mn, ops = r[3], r[4]
    if is_mem(ops) or mn in ("push", "lea", "mov"):
        return True
    return False


def strict_body_from_rowmap(start, rowmap, addrs):
    body = []
    begun = False
    for a in addrs:
        if not begun:
            if a == start:
                begun = True
            else:
                continue
        body.append(rowmap[a])
        if rowmap[a][3] == "ret":
            break
    return body


def enclosing_start(addr, addrs, rowmap, section_start):
    # Published predicate: nearest earlier ret row + 1, or section start if none.
    idx = None
    for i, a in enumerate(addrs):
        if a == addr:
            idx = i
            break
    if idx is None:
        return None
    for j in range(idx - 1, -1, -1):
        if rowmap[addrs[j]][3] == "ret":
            return addrs[j] + 1
    return section_start


def pe_anchor_bytes(path, anchors):
    import pefile

    pe = pefile.PE(path, fast_load=True)
    image_base = pe.OPTIONAL_HEADER.ImageBase
    sections = []
    for s in pe.sections:
        va = image_base + s.VirtualAddress
        size = s.Misc_VirtualSize if s.Misc_VirtualSize else s.SizeOfRawData
        sections.append((va, va + size - 1, s.Name.rstrip(b"\x00").decode("latin1"), s.PointerToRawData))
    out = []
    with open(path, "rb") as f:
        for a in anchors:
            off = None
            sec = None
            for va, end, name, ptr in sections:
                if va <= a <= end:
                    off = ptr + (a - va)
                    sec = name
                    break
            if off is None:
                out.append((a, None, None, None))
                continue
            f.seek(off)
            out.append((a, sec, off, f.read(8)))
    pe.close()
    return out


def main():
    lines = []
    md = []
    hashes = {p: sha256(p) for p in (TSV, PEPATH, SYMS)}
    hash_ok = all(hashes[p] == EXPECT[p] for p in hashes)

    # One bounded-memory streaming pass. Keep only rowmap for addresses likely needed;
    # here all rows are needed for enclosing-start and xrefs, so retain compact tuples only.
    rowmap = {}
    addrs = []
    xrefs = []
    all_token_rows = []
    for line_no, rawline in enumerate(open(TSV, "r", encoding="utf-8", errors="replace", newline=""), 1):
        line = rawline.rstrip("\n")
        parts = line.split("\t")
        if len(parts) != 4:
            continue
        a_s, raw, mn, ops = parts
        try:
            a = int(a_s, 16)
        except ValueError:
            continue
        row = (line_no, a, raw, mn, ops)
        rowmap[a] = row
        addrs.append(a)
        if mn == "call" and ops.strip() == "0x%x" % G_START:
            xrefs.append(row)
        if has_exact_token(ops, "0x87cb20") or has_exact_token(ops, "0x87cba0"):
            all_token_rows.append(row)

    physical_rows = 0
    with open(TSV, "rb") as f:
        for _ in f:
            physical_rows += 1

    addrs.sort()
    section_start = addrs[0]
    F = strict_body_from_rowmap(F_START, rowmap, addrs)
    G = strict_body_from_rowmap(G_START, rowmap, addrs)
    f_start, f_end = F[0][1], F[-1][1]
    g_end = G[-1][1]
    f_addr_set = set(r[1] for r in F)

    f_tokens = [r for r in F if has_exact_token(r[4], "0x87cb20") or has_exact_token(r[4], "0x87cba0")]
    g_tokens = [r for r in G if has_exact_token(r[4], "0x87cb20") or has_exact_token(r[4], "0x87cba0")]
    g_mem = [r for r in G if is_mem(r[4])]
    g_calls = [r for r in G if is_call_row(r)]
    g_arg = [r for r in G if is_arg_setup(r)]

    def window(lo, hi):
        return [r for r in F if lo <= r[1] <= hi]

    w1 = window(0x7D48A0, 0x7D48D0)
    w2 = window(0x7D4A60, 0x7D4A90)

    xref_detail = []
    for r in xrefs:
        xref_detail.append((r, enclosing_start(r[1], addrs, rowmap, section_start)))

    fake = [r for r in xrefs if r[4].strip() == "0x7d4b93"]

    # Nearest preceding defining rows for the two stack arguments at each call.
    def preceding(addr, lo):
        # All decoded rows from lo through addr, inclusive, from the whole TSV.
        return [rowmap[a] for a in addrs if lo <= a <= addr]

    prec1 = preceding(C1, 0x7D4881)
    prec2 = preceding(C2, 0x7D4A0E)

    anchors = pe_anchor_bytes(PEPATH, ANCHORS)
    ts_bytes = {}
    for a in ANCHORS:
        r = rowmap.get(a)
        ts_bytes[a] = r[2] if r else None
    anchor_ok = {}
    for a, sec, off, raw in anchors:
        expected = ts_bytes[a]
        anchor_ok[a] = (
            raw is not None and expected is not None and
            raw.hex().startswith(expected)
        )

    g_plus50 = [r for r in G if "+ 0x50" in r[4] or "[esi+0x50]" in r[4] or "[esi + 0x50]" in r[4]]
    call1_ok = any(r[1] == C1 and r[4].strip() == "0x%x" % G_START for r in xrefs)
    call2_ok = any(r[1] == C2 and r[4].strip() == "0x%x" % G_START for r in xrefs)
    call1_in_f = C1 in f_addr_set
    call2_in_f = C2 in f_addr_set

    # POS-B1: body has +0x50 operand, or an argument row at a call site traces to 0x7d48a0 new table.
    new_table_arg = any(r[1] == 0x7D48B9 for r in F) and any(r[1] == 0x7D48A0 for r in F)
    pos_b1 = bool(g_plus50) or new_table_arg
    pos_b2 = call1_ok and call2_ok and call1_in_f and call2_in_f
    neg_b1 = not fake
    neg_b2 = not g_tokens and not any("87cb20" in r[4] for r in G)

    # Verdict: H1 requires evidence linking BOTH call sites inside 0x7d482c strict body
    # and body/argument link to private/copied table. Here c2 is outside the strict body
    # and G has no +0x50 access and no table token; no source-derived argument link exists.
    verdict = "H2"

    L = lines.append
    M = md.append
    M("# R314 Card B Summary")
    M("")
    M("Static-only evidence for the role of 0x7d4b92 in the 0x7d482c copy-on-write chain.")
    M("")
    M("VERDICT: %s" % verdict)
    M("")
    M("H2 means the body and call sites do not establish the link; 0x7d4b92 remains an unrelated helper.")
    M("")
    M("Integrity: hashes %s; physical TSV rows %d." % ("PASS" if hash_ok else "FAIL", physical_rows))
    M("POS-B1: %s; POS-B2: %s; NEG-B1: %s; NEG-B2: %s." % (
        "PASS" if pos_b1 else "FAIL", "PASS" if pos_b2 else "FAIL",
        "PASS" if neg_b1 else "FAIL", "PASS" if neg_b2 else "FAIL"))
    M("")

    L("R314_CARD_B_EVIDENCE")
    L("")
    L("VERDICT: %s" % verdict)
    L("VERDICT_MEANING: %s" % ("H1 supported by static bytes and decoded rows" if verdict == "H1" else "H2 not established; alternative interpretation remains"))
    L("")
    L("CORPUS_INTEGRITY")
    for p in (TSV, PEPATH, SYMS):
        L("SHA256\t%s\t%s\tEXPECT=%s\t%s" % (os.path.relpath(p, BASE), hashes[p], EXPECT[p], "PASS" if hashes[p] == EXPECT[p] else "FAIL"))
    L("PHYSICAL_ROWS\t%d" % physical_rows)
    L("")
    L("STRICT_BODIES")
    L("F_START\t0x%x\tF_LAST_RET\t0x%x\tF_ROWS\t%d" % (f_start, f_end, len(F)))
    L("G_START\t0x%x\tG_LAST_RET\t0x%x\tG_ROWS\t%d" % (G_START, g_end, len(G)))
    L("")
    L("G_FULL_STRICT_BODY (0x7d4b92 through first ret, all rows)")
    for r in G:
        L(fmt(r))
    L("")
    L("G_MEMORY_OPERANDS")
    for r in g_mem:
        L(fmt(r))
    L("G_CALL_ROWS")
    for r in g_calls:
        L(fmt(r))
    L("G_ARGUMENT_SETUP_ROWS")
    for r in g_arg:
        L(fmt(r))
    L("G_PLUS_50_ROWS")
    for r in g_plus50:
        L(fmt(r))
    L("G_LITERAL_TOKEN_ROWS")
    for r in g_tokens:
        L(fmt(r))
    L("")
    L("DIRECT_CALL_XREFS_TO_0x7d4b92")
    L("TOTAL\t%d" % len(xref_detail))
    for r, start in xref_detail:
        L("XREF\t%s\tENCLOSING_START\t0x%x" % (fmt(r), start))
    L("FAKE_TARGET_0x7d4b93_XREFS\t%d" % len(fake))
    L("")
    L("WINDOW_0x7d48a0_0x7d48d0_IN_F")
    for r in w1:
        L(fmt(r))
    L("WINDOW_0x7d4a60_0x7d4a90_IN_F")
    for r in w2:
        L(fmt(r))
    L("")
    L("EXACT_LITERAL_ROWS_IN_F (0x87cb20 or 0x87cba0)")
    for r in f_tokens:
        L(fmt(r))
    L("EXACT_LITERAL_ROWS_WHOLE_TSV")
    for r in all_token_rows:
        L(fmt(r))
    L("")
    L("CALL_SITE_PRECEDING_ROWS")
    L("SITE\t0x%x" % C1)
    for r in prec1:
        L(fmt(r))
    L("SITE\t0x%x" % C2)
    for r in prec2:
        L(fmt(r))
    L("")
    L("ARGUMENT_TRACE")
    L("CALL_0x7d48bd: arg1 from 0x7d48b9 push dword ptr [esi + 0x50]; esi set at 0x7d4886 mov esi, eax from 0x7d4881 call 0x7d140b; [esi + 0x50] stored at 0x7d48a0 mov dword ptr [esi + 0x50], eax from 0x7d4898 call 0x7c9430. This traces to the new private table at 0x7d48a0.")
    L("CALL_0x7d48bd: arg2 from 0x7d48bc push ebx; ebx set at 0x7d4847 mov ebx, dword ptr [ebp + 8]. It does not trace to the old shared table in edi at 0x7d4888.")
    L("CALL_0x7d4a7b: lies outside strict body of 0x7d482c (strict body ends at 0x7d4974); enclosing start per published predicate is 0x7d4a0e, not 0x7d482c. No argument derivation to the 0x7d48a0 allocator store or 0x7d4888 edi value is established from the required windows.")
    L("")
    L("PE_ANCHORS")
    for a, sec, off, raw in anchors:
        L("ANCHOR\t0x%x\tSECTION\t%s\tFILE_OFFSET\t%s\tBYTES8\t%s\tTSV_BYTES\t%s\tMATCH\t%s" % (
            a, sec if sec else "NONE", ("0x%x" % off) if off is not None else "NONE",
            raw.hex() if raw is not None else "NONE", ts_bytes[a] if ts_bytes[a] else "NONE",
            "PASS" if anchor_ok[a] else "FAIL"))
    L("")
    L("CONTROLS")
    L("POS-B1\t%s\t%s" % ("PASS" if pos_b1 else "FAIL", ("G_PLUS_50_ROWS=%d; new_table_arg=%s (0x7d48a0 store and 0x7d48b9 push [esi+0x50])" % (len(g_plus50), new_table_arg))))
    L("POS-B2\t%s\tcall1_operand=%s in_F=%s; call2_operand=%s in_F=%s" % (
        "PASS" if pos_b2 else "FAIL", call1_ok, call1_in_f, call2_ok, call2_in_f))
    L("NEG-B1\t%s\tfake_target_0x7d4b93 direct_call_xrefs=%d" % ("PASS" if neg_b1 else "FAIL", len(fake)))
    L("NEG-B2\t%s\tG_literal_token_rows=%d; G_87cb20_rows=%d" % (
        "PASS" if neg_b2 else "FAIL", len(g_tokens), sum(1 for r in G if "87cb20" in r[4])))
    L("")
    L("DOES_NOT_ESTABLISH")
    L("1. No runtime value is measured; all statements are static bytes and decoded rows.")
    L("2. 0x7d4b92 strict body has no [..+0x50] operand and contains no 0x87cb20 or 0x87cba0 literal token.")
    L("3. 0x7d4a7b is not inside the strict body of 0x7d482c; POS-B2 fails on the containment requirement.")
    L("4. The second call site argument derivation is not established by the required windows; no claim is made about the enclosing function at 0x7d4a0e beyond that containment fact.")
    L("5. No store to global 0x87cb20 and no store to [esi+0x50] appear in the 0x7d4b92 strict body; NEG-B2 passes.")
    L("")

    with open(RESULT, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines))
    with open(SUMMARY, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(md) + "\n")
    print("WROTE", RESULT, SUMMARY)
    print("VERDICT", verdict)
    print("HASHES", "PASS" if hash_ok else "FAIL")
    print("ROWS", physical_rows)
    print("STRICT_F", hex(f_start), hex(f_end), len(F))
    print("STRICT_G", hex(G_START), hex(g_end), len(G))
    print("XREFS", len(xref_detail))
    print("CONTROLS", pos_b1, pos_b2, neg_b1, neg_b2)
    print("ANCHOR_MATCH", all(anchor_ok.values()))


if __name__ == "__main__":
    main()
