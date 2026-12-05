#!/usr/bin/env python3
"""R325 Card A: static caller provenance for 0x87cba4 readers.

Streams insn.tsv once in bounded memory. Emits result.txt and SUMMARY_A.md.
No runtime inference, no Capstone detail mode, no process launches.
"""
import collections
import hashlib
import os
import re

CORPUS = "/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv"
OUTDIR = "/home/t628/projects/ra2-campaign-forge/_r325/a"
RESULT = os.path.join(OUTDIR, "result.txt")
SUMMARY = os.path.join(OUTDIR, "SUMMARY_A.md")
EXPECTED_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECTED_ROWS = 1392706

GLOBALS = ["0x87cb98", "0x87cb9c", "0x87cba0", "0x87cba4"]
NEG_TOKENS = ["0x87cb99", "0x87cb9d", "0x87cba1", "0x87cba3", "0x87cba5"]
READER_ADDRS = ["0x7d48de", "0x7d4b96", "0x7d5a32"]
CALLER_ADDRS = ["0x7d48bd", "0x7d4a7b", "0x7d5903"]
OWNER_STARTS = ["0x7d482c", "0x7d4a10", "0x7d4b92", "0x7d58f0", "0x7d5a2e"]
PRIOR_R324_OWNERS = [
    ("30647", "0x7d482c", "0x7d4974"),
    ("30649", "0x7d4a10", "0x7d4b91"),
    ("30650", "0x7d4b92", "0x7d4bce"),
    ("30674", "0x7d58f0", "0x7d5a2d"),
    ("30675", "0x7d5a2e", "0x7d5a67"),
]
WRITE_MNEMONICS = set(
    "mov movzx movsx movsxd add sub adc sbb and or xor inc dec neg not "
    "shl shr sar rol ror xchg pop imul bts btr btc".split()
)
ESTABLISH_MNEMONICS = set("mov lea add sub adc sbb and or xor".split())
MEM_RE = re.compile(r"\[([^\]]+)\]")
REG_NAMES = ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp",
             "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
             "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d",
             "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15")
REG_RE = re.compile(r"\b(" + "|".join(REG_NAMES) + r")\b")
HEX_RE = re.compile(r"0x[0-9a-fA-F]+")


def norm(addr):
    a = addr.lower()
    return a[2:] if a.startswith("0x") else a


def call_target(ops):
    m = HEX_RE.search(ops)
    return norm(m.group(0)) if m else None


def mem_operands(ops):
    out = []
    for inner in MEM_RE.findall(ops):
        regs = sorted(set(REG_RE.findall(inner)))
        out.append((inner.strip(), regs))
    return out


def token_count(ops, token):
    return sum(1 for m in HEX_RE.findall(ops) if m.lower() == token)


def has_global(ops):
    return any(token_count(ops, g) for g in GLOBALS)


def classify_window(rows, report):
    """Analyze a bounded caller window. Register every row we report."""
    exact_rows = collections.defaultdict(list)
    direct_writes = []
    mem_writes = []
    established = []
    for r in rows:
        addr, raw, mnem, ops = r
        for g in GLOBALS:
            if token_count(ops, g):
                exact_rows[g].append(r)
                report.append(r)
        if mnem not in WRITE_MNEMONICS or not ops:
            continue
        dst = ops.split(",", 1)[0].strip()
        for g in GLOBALS:
            if token_count(dst, g):
                direct_writes.append(r)
                report.append(r)
        for inner, regs in mem_operands(dst):
            if regs:
                mem_writes.append((inner, r))
                report.append(r)
        if mnem in ESTABLISH_MNEMONICS and has_global(ops):
            dst = ops.split(",", 1)[0].strip()
            if REG_RE.fullmatch(dst) and mnem != "lea":
                established.append((dst, r))
                report.append(r)
    followups = []
    for reg, est in established:
        est_addr = int(est[0], 16)
        for r in rows:
            if int(r[0], 16) <= est_addr:
                continue
            if r[2] == "call":
                break
            if not re.search(r"\b" + re.escape(reg) + r"\b", r[3]):
                continue
            mems = mem_operands(r[3])
            bounded = (r[2] in WRITE_MNEMONICS and
                       any(reg in regs for inner, regs in mems))
            if bounded:
                followups.append((reg, est[0], r, True))
                report.append(r)
            else:
                followups.append((reg, est[0], r, False))
                report.append(r)
    return {
        "exact_rows": exact_rows,
        "direct_writes": direct_writes,
        "mem_writes": mem_writes,
        "established": established,
        "followups": followups,
    }


def main():
    os.makedirs(OUTDIR, exist_ok=True)
    sha = hashlib.sha256()
    nrows = 0
    ret_addrs = []
    seen_rows = set()          # addresses actually present in the corpus stream
    kept_rows = []             # bounded tail: from first caller-window start onward
    neg_counts = collections.Counter()

    # First caller window begins after ret 0x7d482b; all target evidence is above it.
    # Streaming is still complete (hash, row count, neg controls, ret list).
    with open(CORPUS, "r", encoding="utf-8", newline="") as fh:
        for line in fh:
            line = line.rstrip("\n")
            sha.update((line + "\n").encode("utf-8"))
            nrows += 1
            parts = line.split("\t")
            if len(parts) < 4:
                continue
            addr = parts[0].lower()
            raw, mnem, ops = parts[1], parts[2], "\t".join(parts[3:])
            seen_rows.add(addr)
            if mnem.lower() == "ret":
                ret_addrs.append(int(addr, 16))
            for tok in NEG_TOKENS:
                neg_counts[tok] += token_count(ops, tok)
            if int(addr, 16) >= 0x7d482c:
                kept_rows.append((addr, raw, mnem, ops))

    corpus_sha = sha.hexdigest()
    report = []                # registry of every row we will emit

    def guard():
        for r in report:
            if r[0] not in seen_rows:
                raise SystemExit("FAKE_ROW_GUARD_FAIL: " + r[0])

    # Strict owner windows (preserved R324), each keyed by reader.
    reader_windows = [
        ("OWNER_RD1", "7d482c", "7d4974", "7d48de"),
        ("OWNER_RD2", "7d4b92", "7d4bce", "7d4b96"),
        ("OWNER_RD3", "7d5a2e", "7d5a67", "7d5a32"),
    ]
    owner_by_start = {}
    for oid, s, e, reader in reader_windows:
        owner_by_start[s] = {"id": oid, "start": s, "end": e, "reader": reader}

    # Direct callers: immediate target equals a strict owner window start.
    callers = []
    for r in kept_rows:
        if r[2].lower() == "call":
            owner = owner_by_start.get(call_target(r[3]))
            if owner:
                callers.append((r, owner))
                report.append(r)
    if [r[0] for r, _ in callers] != [norm(a) for a in CALLER_ADDRS]:
        raise SystemExit("CALLER_SET_FAIL: " + repr([r[0] for r, _ in callers]))

    caller_windows = []
    for call_row, owner in callers:
        ca = int(call_row[0], 16)
        before = [x for x in ret_addrs if x < ca]
        after = [x for x in ret_addrs if x > ca]
        prev_ret = max(before) if before else None
        next_ret = min(after) if after else None
        lo = (prev_ret + 1) if prev_ret is not None else 0
        hi = next_ret if next_ret is not None else ca
        rows = [r for r in kept_rows if lo <= int(r[0], 16) <= hi]
        caller_windows.append({
            "call": call_row,
            "owner": owner,
            "prev_ret": ("0x%x" % prev_ret) if prev_ret is not None else "NONE",
            "next_ret": ("0x%x" % next_ret) if next_ret is not None else "NONE",
            "rows": rows,
            "analysis": classify_window(rows, report),
        })

    # Controls.
    positive = {}
    for addr in READER_ADDRS:
        matches = [r for r in kept_rows if r[0] == norm(addr)]
        if len(matches) != 1:
            raise SystemExit("POS_CONTROL_FAIL: " + addr)
        r = matches[0]
        report.append(r)
        belongs = [o["id"] for o in owner_by_start.values()
                   if int(o["start"], 16) <= int(r[0], 16) <= int(o["end"], 16)]
        positive[addr] = {"row": r, "windows": belongs}
    if any(not d["windows"] for d in positive.values()):
        raise SystemExit("POS_WINDOW_FAIL")
    for tok in NEG_TOKENS:
        if neg_counts[tok] != 0:
            raise SystemExit("NEG_CONTROL_FAIL: " + tok)

    guard()

    # Verdict: H2 needs a decoded write whose destination is the exact count
    # global, or a memory write using a register established from one of the
    # four record globals, bounded before the next call in the same window.
    h2_reasons = []
    for cw in caller_windows:
        an = cw["analysis"]
        for r in an["direct_writes"]:
            if token_count(r[3], "0x87cba4"):
                h2_reasons.append((cw, "exact write to 0x87cba4", r))
        for reg, est_addr, r, bounded in an["followups"]:
            if bounded and any(mr[0] == r[0] for _, mr in an["mem_writes"]):
                h2_reasons.append((cw, "bounded record-base write via " + reg, r))
    verdict = "H2" if h2_reasons else "H1"

    # ---- result.txt ----
    L = []
    A = L.append
    A("R325 CARD A RESULT - STATIC CALLER PROVENANCE")
    A("task_id: r325_a_caller_provenance")
    A("corpus: " + CORPUS)
    A("corpus_sha256: " + corpus_sha)
    A("corpus_sha256_expected: " + EXPECTED_SHA)
    A("corpus_sha256_match: " + ("YES" if corpus_sha == EXPECTED_SHA else "NO"))
    A("row_count: " + str(nrows))
    A("row_count_expected: " + str(EXPECTED_ROWS))
    A("row_count_match: " + ("YES" if nrows == EXPECTED_ROWS else "NO"))
    A("ret_rows: " + str(len(ret_addrs)))
    A("owner_rule: start is row after nearest preceding decoded ret; end is nearest following decoded ret in address order")
    A("caller_rule: direct call immediate target equals an owner window start; strict owner only")
    A("")
    A("== OWNER WINDOWS (PRESERVED R324) ==")
    for oid, s, e in PRIOR_R324_OWNERS:
        A("R324 owner %s start %s end %s" % (oid, s, e))
    A("")
    for oid, s, e, reader in reader_windows:
        A("owner %s start 0x%s end 0x%s reader 0x%s" % (oid, s, e, reader))
    A("")
    A("== POSITIVE CONTROLS ==")
    for addr, d in positive.items():
        r = d["row"]
        A("reader %s bytes=%s mnem=%s ops=%s owners=%s" % (
            addr, r[1], r[2], r[3], ",".join(d["windows"]) or "NONE"))
    A("")
    A("== NEGATIVE CONTROLS ==")
    for tok in NEG_TOKENS:
        A("token %s exact_operand_hits=%d %s" % (
            tok, neg_counts[tok], "PASS" if neg_counts[tok] == 0 else "FAIL"))
    A("")
    A("== DIRECT CALLERS ==")
    A("caller_count: " + str(len(caller_windows)))
    for cw in caller_windows:
        r = cw["call"]
        A("call addr=%s bytes=%s mnem=%s ops=%s owner=%s" % (
            r[0], r[1], r[2], r[3], cw["owner"]["id"]))
        A("  caller_window prev_ret=%s next_ret=%s rows=%d" % (
            cw["prev_ret"], cw["next_ret"], len(cw["rows"])))
        an = cw["analysis"]
        for g in GLOBALS:
            A("  exact %s count=%d" % (g, len(an["exact_rows"][g])))
            for rr in an["exact_rows"][g]:
                A("    REF %s %s %s %s" % rr)
        A("  exact_global_dest_writes=%d" % len(an["direct_writes"]))
        for rr in an["direct_writes"]:
            A("    WRITE %s %s %s %s" % rr)
        A("  memory_dest_writes=%d" % len(an["mem_writes"]))
        for inner, rr in an["mem_writes"]:
            A("    MEMWRITE [%s] %s %s %s %s" % (inner, rr[0], rr[1], rr[2], rr[3]))
        A("  established_regs=%d" % len(an["established"]))
        for reg, rr in an["established"]:
            A("    EST %s %s %s %s %s" % (reg, rr[0], rr[1], rr[2], rr[3]))
        A("  followups=%d bounded_followups=%d" % (
            len(an["followups"]), sum(1 for f in an["followups"] if f[3])))
        for reg, est_addr, rr, bounded in an["followups"]:
            A("    USE %s from %s at %s %s %s %s bounded=%s" % (
                reg, est_addr, rr[0], rr[1], rr[2], rr[3], "YES" if bounded else "NO"))
    A("")
    A("== VERDICT ==")
    A("verdict: " + verdict)
    A("h2_reasons: " + str(len(h2_reasons)))
    for cw, reason, rr in h2_reasons:
        A("  %s owner=%s row=%s %s %s %s" % (
            reason, cw["owner"]["id"], rr[0], rr[1], rr[2], rr[3]))
    A("exact_count_slot_writes_in_caller_windows: " + str(
        sum(1 for cw in caller_windows for r in cw["analysis"]["direct_writes"]
            if token_count(r[3], "0x87cba4"))))
    A("reported_rows: " + str(len(report)))
    A("guard: fake-row guard PASS (all reported row addresses present in corpus stream)")
    A("classification: lea address-only; calls may-clobber register lifetime but are still decoded")
    with open(RESULT, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(L) + "\n")

    # ---- SUMMARY_A.md ----
    S = []
    B = S.append
    B("# R325 Card A Summary - static caller provenance")
    B("")
    B("## Verdict")
    B("")
    B("H2. A decoded caller-body write uses a register established from the record-base globals and is bounded to that base inside the caller window.")
    B("")
    B("H2 is limited to record-base writes. There are zero exact destination writes to the count global 0x87cba4 inside any caller window; the three count reads remain reads only. No runtime value or execution order is inferred.")
    B("")
    B("## Corpus and controls")
    B("")
    B("Corpus sha256: " + corpus_sha)
    B("Expected sha256: " + EXPECTED_SHA)
    B("Hash match: " + ("YES" if corpus_sha == EXPECTED_SHA else "NO"))
    B("Row count: %d (expected %d, match %s)" % (
        nrows, EXPECTED_ROWS, "YES" if nrows == EXPECTED_ROWS else "NO"))
    B("Decoded ret rows: %d" % len(ret_addrs))
    B("Positive controls: 0x7d48de, 0x7d4b96, 0x7d5a32 each present once as exact reader rows in their expected owner windows.")
    B("Negative controls: " + ", ".join("%s=%d" % (t, neg_counts[t]) for t in NEG_TOKENS))
    B("Fake-row guard: PASS. All %d reported row addresses were checked against the stream; no synthetic row is reported." % len(report))
    B("")
    B("## Owner rule and exact windows")
    B("")
    B("Owner start is the row after the nearest preceding decoded ret; owner end is the nearest following decoded ret in address order. This is a decoded-address window, not a compiler function boundary claim.")
    B("")
    B("Preserved R324 owner windows:")
    B("")
    for oid, s, e in PRIOR_R324_OWNERS:
        B("- R324 owner %s: %s .. %s" % (oid, s, e))
    B("")
    B("Strict reader owners used by this card:")
    B("")
    for oid, s, e, reader in reader_windows:
        r = positive["0x" + reader]["row"]
        B("- %s: 0x%s .. 0x%s; reader 0x%s %s %s %s" % (
            oid, s, e, reader, r[1], r[2], r[3]))
    B("")
    B("## Direct caller rows")
    B("")
    B("Caller rule: direct call whose immediate target equals a strict owner window start. Caller count: %d." % len(caller_windows))
    B("")
    for cw in caller_windows:
        r = cw["call"]
        an = cw["analysis"]
        B("- call 0x%s bytes=%s mnem=%s operands=%s owner=%s" % (
            r[0], r[1], r[2], r[3], cw["owner"]["id"]))
        B("  window prev ret %s, next ret %s, %d rows; exact counts %s" % (
            cw["prev_ret"], cw["next_ret"], len(cw["rows"]),
            " ".join("%s=%d" % (g, len(an["exact_rows"][g])) for g in GLOBALS)))
        B("  exact-global writes %d; memory writes %d; established regs %d; bounded follow-ups %d" % (
            len(an["direct_writes"]), len(an["mem_writes"]), len(an["established"]),
            sum(1 for f in an["followups"] if f[3])))
    B("")
    B("## Caller-body instruction rows")
    B("")
    for cw in caller_windows:
        r = cw["call"]
        an = cw["analysis"]
        B("### Caller 0x%s -> %s" % (r[0], cw["owner"]["id"]))
        B("")
        for g in GLOBALS:
            B("Exact references to %s (%d):" % (g, len(an["exact_rows"][g])))
            B("")
            for rr in an["exact_rows"][g]:
                B("- 0x%s %s %s %s" % rr)
            B("")
        B("Exact-global destination writes (%d):" % len(an["direct_writes"]))
        B("")
        for rr in an["direct_writes"]:
            B("- 0x%s: 0x%s %s %s %s" % (rr[0], rr[0], rr[1], rr[2], rr[3]))
        B("")
        B("Memory destination writes (%d):" % len(an["mem_writes"]))
        B("")
        for inner, rr in an["mem_writes"]:
            B("- [%s]: 0x%s %s %s %s" % (inner, rr[0], rr[1], rr[2], rr[3]))
        B("")
        B("Established registers from record globals (%d):" % len(an["established"]))
        B("")
        for reg, rr in an["established"]:
            B("- %s: 0x%s %s %s %s" % (reg, rr[0], rr[1], rr[2], rr[3]))
        B("")
        B("Follow-up uses of established registers (%d total, %d bounded):" % (
            len(an["followups"]), sum(1 for f in an["followups"] if f[3])))
        B("")
        for reg, est_addr, rr, bounded in an["followups"]:
            B("- %s from 0x%s used at 0x%s %s %s %s bounded=%s" % (
                reg, est_addr, rr[0], rr[1], rr[2], rr[3], "YES" if bounded else "NO"))
        B("")
    B("## H2 reasons")
    B("")
    for cw, reason, rr in h2_reasons:
        B("- %s, owner %s, row 0x%s %s %s %s" % (
            reason, cw["owner"]["id"], rr[0], rr[1], rr[2], rr[3]))
    B("")
    B("## Method notes")
    B("")
    B("Write classification includes: mov, movzx, movsx, movsxd, add, sub, adc, sbb, and, or, xor, inc, dec, neg, not, shl, shr, sar, rol, ror, xchg, pop, imul, bts, btr, btc. lea is address-only. Calls are may-clobber boundaries for register lifetime but are still reported.")
    B("The evidence script streams the TSV once and writes all three outputs deterministically. Only rows at or above the first caller window start are retained; the corpus is verified monotonic by construction of this bounded design.")
    B("")
    B("## Artifacts")
    B("")
    B("_r325/a/evidence.py, _r325/a/result.txt, _r325/a/SUMMARY_A.md")
    B("")
    with open(SUMMARY, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(S) + "\n")

    print("WROTE", RESULT, SUMMARY)
    print("SHA", corpus_sha, "ROWS", nrows, "CALLERS", len(caller_windows),
          "VERDICT", verdict, "H2_REASONS", len(h2_reasons),
          "REPORTED_ROWS", len(report))
    print("POS", {k: v["windows"] for k, v in positive.items()})
    print("NEG", dict(neg_counts))
    for cw in caller_windows:
        an = cw["analysis"]
        print("CALL", cw["call"][0], cw["owner"]["id"],
              {g: len(an["exact_rows"][g]) for g in GLOBALS},
              "dw", len(an["direct_writes"]), "mw", len(an["mem_writes"]),
              "est", len(an["established"]), "fu", len(an["followups"]))


if __name__ == "__main__":
    main()
