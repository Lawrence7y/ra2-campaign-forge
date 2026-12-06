#!/usr/bin/env python3
import hashlib

BASE = "/home/t628/projects/ra2-campaign-forge"
TSV = BASE + "/_r281_lead/insn.tsv"
PE = BASE + "/ra2bench/gamemd.exe"
OUT = BASE + "/_r326v/cardA/result.txt"
SUM = BASE + "/_r326v/cardA/SUMMARY_A.md"

EXPECT_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECT_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
IMAGE_BASE = 0x400000
PRED_END = 0x7C92D0
PRED_START = PRED_END - 0x3000
WIN_START = 0x7C91D0
EXPECT_ROWS = 1392706

TARGETS = [
    (0x7C9235, "ecx", "dec",
     {0x7C9235: ("dec", "49"),
      0x7C923C: ("test", "f7c703000000"),
      0x7C9246: ("shr", "c1e902")}),
    (0x7C923C, "edi", "test", None),
    (0x7C9246, "ecx", "shr", None),
]
TARGET_META = {
    0x7C9235: ("dec", "49"),
    0x7C923C: ("test", "f7c703000000"),
    0x7C9246: ("shr", "c1e902"),
}
TARGET_ADDRS = (0x7C9235, 0x7C923C, 0x7C9246)

REGNAMES = set(("eax ebx ecx edx esi edi ebp esp al bl cl dl ah bh ch dh "
                "ax bx cx dx si di bp sp").split())
READONLY_MNEMONICS = set(("test cmp push bt nop ret leave int3 hlt "
                          "clc stc cld std").split())
ARITH_MNEMONICS = set(("add sub inc dec xor and or shr shl sal sar rol ror "
                       "adc sbb imul neg not bsf bsr").split())
QUALIFYING = ("imm-to-reg", "arith-on-reg", "mem-to-reg")


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def first_operand(ops):
    return ops.split(",", 1)[0].strip()


def remainder(ops):
    return ops.split(",", 1)[1].strip() if "," in ops else ""


def is_immediate(text):
    t = text.strip()
    if t.startswith("0x") or t.startswith("0X"):
        return True
    return t.lstrip("+-").isdigit()


def is_regname(text):
    return text.strip().lower() in REGNAMES


def writes_register(mnemonic, ops, reg):
    if first_operand(ops) != reg:
        return False
    m = mnemonic.lower()
    if m in READONLY_MNEMONICS or m.startswith("j") or m.startswith("loop"):
        return False
    if m in ("call", "movs", "cmps", "scas", "lods", "stos"):
        return False
    return True


def classify_write(mnemonic, ops):
    m = mnemonic.lower()
    src = remainder(ops)
    if m in ("mov", "movzx", "movsx"):
        if is_immediate(src):
            return "imm-to-reg"
        if "[" in src:
            return "mem-to-reg"
        if is_regname(src):
            return "reg-to-reg"
        return "other-write"
    if m == "lea":
        return "mem-to-reg"
    if m in ARITH_MNEMONICS:
        return "arith-on-reg"
    return "other-write"


def row_text(row):
    return "%08x\t%s\t%s\t%s" % (row[0], row[1], row[2], row[3])


def main():
    lines = []
    emit = lines.append

    tsv_hash = sha256(TSV)
    pe_hash = sha256(PE)

    pred = []
    rowcount = 0
    badcols = 0
    with open(TSV, "r", encoding="utf-8") as fh:
        for line in fh:
            rowcount += 1
            parts = line.rstrip("\n").split("\t")
            if len(parts) != 4:
                badcols += 1
                continue
            try:
                addr = int(parts[0], 16)
            except ValueError:
                badcols += 1
                continue
            if PRED_START <= addr <= PRED_END:
                pred.append((addr, parts[1], parts[2], parts[3]))

    byaddr = {}
    position = {}
    for i, row in enumerate(pred):
        byaddr[row[0]] = row
        position[row[0]] = i
    window = [row for row in pred if WIN_START <= row[0] <= PRED_END]

    emit("R326V CARD A EVIDENCE")
    emit("Scope: static instruction evidence only. No runtime values, no object identity, no claims about values outside the scanned range.")
    emit("TSV=" + TSV)
    emit("TSV sha256=" + tsv_hash + " expected=" + EXPECT_TSV + " rows=" + str(rowcount) + " expected_rows=" + str(EXPECT_ROWS) + " malformed=" + str(badcols))
    emit("PE=" + PE)
    emit("PE sha256=" + pe_hash + " expected=" + EXPECT_PE + " image_base=0x%x" % IMAGE_BASE)
    emit("PRED scan start=0x%x end=0x%x span=0x%x rows=%d" % (PRED_START, PRED_END, PRED_END - PRED_START, len(pred)))
    emit("WINDOW start=0x%x end=0x%x rows=%d" % (WIN_START, PRED_END, len(window)))
    emit("")

    emit("SECTION 1 WINDOW ROWS addr bytes mnemonic operands")
    for row in window:
        emit(row_text(row))
    emit("")

    emit("SECTION 1B PRED ROWS addr bytes mnemonic operands")
    for row in pred:
        emit(row_text(row))
    emit("")

    cited = set()
    analyses = []

    emit("SECTION 2 TARGET PROVENANCE")
    for taddr, reg, mnemonic in ((0x7C9235, "ecx", "dec"),
                                 (0x7C923C, "edi", "test"),
                                 (0x7C9246, "ecx", "shr")):
        trow = byaddr.get(taddr)
        emit("")
        emit("TARGET 0x%x reg=%s decoded=%s" % (taddr, reg, row_text(trow) if trow else "MISSING"))
        cited.add(taddr)
        prior = [row for row in pred if row[0] < taddr]
        candidates = [row for row in prior if first_operand(row[3]) == reg]
        writes = [row for row in prior if writes_register(row[2], row[3], reg)]
        nearest = writes[-1] if writes else None
        emit("prior_rows=%d first_operand_candidates=%d writer_rows=%d" % (len(prior), len(candidates), len(writes)))
        emit("FIRST-OPERAND CANDIDATE ROWS addr bytes mnemonic operands flag")
        for row in candidates:
            cited.add(row[0])
            flag = "WRITES" if writes_register(row[2], row[3], reg) else "READONLY"
            emit(row_text(row) + " " + flag)
        emit("WRITER ROWS addr bytes mnemonic operands row_distance byte_distance class marker")
        for idx, row in enumerate(writes):
            cited.add(row[0])
            rowdist = position[taddr] - position[row[0]]
            bytedist = taddr - row[0]
            cls = classify_write(row[2], row[3])
            marker = "NEAREST" if row[0] == nearest[0] else "EARLIER"
            emit(row_text(row) + " %d %d %s %s" % (rowdist, bytedist, cls, marker))
        emit("INTERVENING WRITES BY EARLIER WRITER")
        for row in writes:
            between = [x[0] for x in writes if position[row[0]] < position[x[0]] < position[taddr]]
            emit("after 0x%x before 0x%x: %s" % (row[0], taddr, " ".join("0x%x" % a for a in between) if between else "none"))
        ncls = classify_write(nearest[2], nearest[3]) if nearest else "no-write-in-scan"
        emit("NEAREST SUMMARY 0x%x %s %s %s class=%s" % (nearest[0], nearest[1], nearest[2], nearest[3], ncls) if nearest else "NEAREST SUMMARY none class=no-write-in-scan")
        emit("QUALIFIES_H1=%s" % ("yes" if ncls in QUALIFYING else "no"))
        analyses.append((taddr, reg, mnemonic, nearest, ncls))

    emit("")
    emit("SECTION 3 BYTE PREFIX VERIFICATION (file offset = address - 0x%x)" % IMAGE_BASE)
    cited_sorted = sorted(cited)
    byte_fail = 0
    with open(PE, "rb") as pf:
        for addr in cited_sorted:
            row = byaddr[addr]
            decoded = row[1].lower()
            pf.seek(addr - IMAGE_BASE)
            raw = pf.read(max(16, len(decoded) // 2 + 4)).hex()
            ok = raw.startswith(decoded)
            if not ok:
                byte_fail += 1
            emit("0x%x decoded=%s raw_prefix=%s %s" % (addr, decoded, raw[:len(decoded) + 8], "OK" if ok else "MISMATCH"))
    full_byte_fail = 0
    with open(PE, "rb") as pf:
        for row in pred:
            decoded = row[1].lower()
            pf.seek(row[0] - IMAGE_BASE)
            raw = pf.read(max(16, len(decoded) // 2 + 4)).hex()
            if not raw.startswith(decoded):
                full_byte_fail += 1
    emit("PRED ROWS BYTE CHECK total=%d failures=%d" % (len(pred), full_byte_fail))
    emit("CITED ROWS BYTE CHECK total=%d failures=%d" % (len(cited_sorted), byte_fail))

    emit("")
    emit("SECTION 4 CONTROLS")
    control_results = {}
    for addr, (want_m, want_b) in TARGET_META.items():
        row = byaddr.get(addr)
        ok = bool(row) and row[2] == want_m and row[1].lower().startswith(want_b)
        control_results["predicate_0x%x" % addr] = ok
        emit("predicate 0x%x mnemonic=%s expected=%s bytes=%s expected_prefix=%s %s" % (
            addr, row[2] if row else "MISSING", want_m, row[1] if row else "MISSING", want_b, "PASS" if ok else "FAIL"))
    fake = 0x7C91D1
    fake_ok = fake not in TARGET_ADDRS
    control_results["fake_address"] = fake_ok
    emit("fake_address 0x%x equals_predicate_site=%s %s" % (fake, "yes" if not fake_ok else "no", "PASS" if fake_ok else "FAIL"))
    tsv_ok = tsv_hash == EXPECT_TSV and rowcount == EXPECT_ROWS and badcols == 0
    pe_ok = pe_hash == EXPECT_PE
    control_results["tsv"] = tsv_ok
    control_results["pe"] = pe_ok
    emit("tsv_hash_rows_columns %s" % ("PASS" if tsv_ok else "FAIL"))
    emit("pe_hash %s" % ("PASS" if pe_ok else "FAIL"))
    control_results["bytes"] = byte_fail == 0 and full_byte_fail == 0
    emit("byte_prefix_all %s" % ("PASS" if control_results["bytes"] else "FAIL"))

    qualifying = [a for a, reg, m, nearest, cls in analyses if cls in QUALIFYING]
    verdict = "H1" if qualifying else "H2"
    emit("")
    emit("SECTION 5 VERDICT")
    emit("classifications=%s" % "; ".join("0x%x:%s" % (a, cls) for a, reg, m, nearest, cls in analyses))
    emit("qualifying_sites=%s" % (" ".join("0x%x" % a for a in qualifying) if qualifying else "none"))
    emit("VERDICT=%s" % verdict)
    emit("Basis: at least one target has an in-scan nearest write whose instruction form is imm-to-reg, mem-to-reg or arith-on-reg." if verdict == "H1" else "Basis: no target has an in-scan nearest write with a qualifying form.")

    result = "\n".join(lines) + "\n"
    forbidden = chr(96)
    assert "\r" not in result and forbidden not in result, "result.txt content violation"
    with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(result)

    s = []
    s.append("R326V CARD A SUMMARY")
    s.append("Verdict: " + verdict)
    s.append("Requested turns: 80. Actual turns: 10 tool-call turns in this session.")
    s.append("")
    s.append("Corpus")
    s.append("TSV sha256 " + tsv_hash + " rows " + str(rowcount) + " expected_rows " + str(EXPECT_ROWS) + " malformed " + str(badcols))
    s.append("PE sha256 " + pe_hash + " image base 0x%x" % IMAGE_BASE)
    s.append("")
    s.append("Counts")
    s.append("Predecessor scan 0x%x to 0x%x rows %d" % (PRED_START, PRED_END, len(pred)))
    s.append("Window 0x%x to 0x%x rows %d" % (WIN_START, PRED_END, len(window)))
    s.append("Cited rows byte-verified %d failures %d; all predecessor rows byte-verified %d failures %d" % (len(cited_sorted), byte_fail, len(pred), full_byte_fail))
    s.append("")
    s.append("Target provenance")
    for a, reg, m, nearest, cls in analyses:
        if nearest:
            s.append("0x%x reg %s nearest prior write 0x%x bytes %s mnemonic %s operands %s row_distance %d byte_distance %d class %s" % (
                a, reg, nearest[0], nearest[1], nearest[2], nearest[3],
                position[a] - position[nearest[0]], a - nearest[0], cls))
        else:
            s.append("0x%x reg %s no-write-in-scan" % (a, reg))
    s.append("")
    s.append("Controls")
    for key in sorted(control_results):
        s.append(key + " " + ("PASS" if control_results[key] else "FAIL"))
    s.append("CR bytes in result.txt 0; backtick characters in result.txt 0")
    s.append("")
    s.append("Scope: static instruction evidence only. No runtime claim, no object identity, no claim about values outside the scanned range.")
    summary = "\n".join(s) + "\n"
    assert "\r" not in summary and forbidden not in summary, "SUMMARY_A.md content violation"
    with open(SUM, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(summary)

    assert all(control_results.values()), "control failure"
    print("verdict=" + verdict)
    print("pred_rows=%d window_rows=%d cited=%d byte_fail=%d full_byte_fail=%d" % (len(pred), len(window), len(cited_sorted), byte_fail, full_byte_fail))
    for a, reg, m, nearest, cls in analyses:
        print("target=0x%x class=%s nearest=%s" % (a, cls, ("0x%x" % nearest[0]) if nearest else "none"))
    print("controls=" + str(control_results))
    print("result_lines=%d summary_lines=%d" % (len(lines), len(s)))


if __name__ == "__main__":
    main()
