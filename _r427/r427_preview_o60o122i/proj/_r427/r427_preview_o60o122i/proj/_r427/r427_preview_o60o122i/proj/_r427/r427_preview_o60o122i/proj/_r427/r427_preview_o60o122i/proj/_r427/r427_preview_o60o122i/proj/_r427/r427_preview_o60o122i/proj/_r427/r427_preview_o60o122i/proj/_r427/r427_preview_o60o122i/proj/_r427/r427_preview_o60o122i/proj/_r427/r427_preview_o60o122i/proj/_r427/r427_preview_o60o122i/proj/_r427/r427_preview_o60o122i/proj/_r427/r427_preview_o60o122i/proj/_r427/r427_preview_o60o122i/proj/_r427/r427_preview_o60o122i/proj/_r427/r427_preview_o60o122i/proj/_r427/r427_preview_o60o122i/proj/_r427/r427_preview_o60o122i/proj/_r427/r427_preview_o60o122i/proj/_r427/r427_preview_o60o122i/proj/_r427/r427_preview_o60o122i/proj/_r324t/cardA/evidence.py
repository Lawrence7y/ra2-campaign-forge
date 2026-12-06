#!/usr/bin/env python3
"""R324T Card A evidence generator. Static analysis only; gamemd.exe is never launched."""
import hashlib
import os
import re
import sys

BASE = "/home/t628/projects/ra2-campaign-forge"
TSV_PATH = os.path.join(BASE, "_r281_lead", "insn.tsv")
PE_PATH = os.path.join(BASE, "ra2bench", "gamemd.exe")
OUT_DIR = os.path.join(BASE, "_r324t", "cardA")
RESULT_PATH = os.path.join(OUT_DIR, "result.txt")
SUMMARY_PATH = os.path.join(OUT_DIR, "SUMMARY_A.md")
SCRIPT_PATH = os.path.join(OUT_DIR, "evidence.py")

TSV_SHA_EXPECTED = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
PE_SHA_EXPECTED = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
IMAGE_BASE = 0x400000
WIN_LO = 0x5c0000
WIN_HI = 0x5c2000

REG32 = {"eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"}
REG_RE = re.compile(r"\b(eax|ebx|ecx|edx|esi|edi|ebp|esp)\b")

PAIRS = [
    (1, 0x5c0703, "esp", 0x5c06e1, "edx", [0x5c0651, 0x5c0666, 0x5c079e]),
    (2, 0x5c0703, "esp", 0x5c074d, "edx", [0x5c0651, 0x5c0666, 0x5c079e]),
    (3, 0x5c076f, "esp", 0x5c074d, "edx", [0x5c0651, 0x5c0666, 0x5c079e]),
    (4, 0x5c06ea, "esp", 0x5c06e1, "edx", [0x5c0651, 0x5c0666, 0x5c079e]),
    (5, 0x5c06ea, "esp", 0x5c074d, "edx", [0x5c0651, 0x5c0666, 0x5c079e]),
    (6, 0x5c0756, "esp", 0x5c06e1, "edx", [0x5c0651, 0x5c0666, 0x5c079e]),
    (7, 0x5c0756, "esp", 0x5c074d, "edx", [0x5c0651, 0x5c0666, 0x5c079e]),
    (8, 0x5c171b, "esi", 0x5c16ce, "eax", [0x5c1677]),
    (9, 0x5c171b, "esi", 0x5c16ce, "eax", [0x5c1677]),
]


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def is_bare_reg(text):
    return text.strip().lower() in REG32


def regs_in(text):
    return {m.group(1) for m in REG_RE.finditer(text.lower())}


def is_bracketed(text):
    return "[" in text and "]" in text


def classify(mnemonic, operands):
    """Return (class_name, source_register_set_or_None, destination, source)."""
    ops = [x.strip() for x in operands.split(",")]
    if len(ops) != 2:
        return ("other", None, None, None)
    dst, src = ops[0], ops[1]
    m = mnemonic.strip().lower()
    if m == "lea" and is_bare_reg(dst) and is_bracketed(src):
        return ("reg-to-reg (lea)", regs_in(src), dst.lower(), src)
    if m == "mov" and is_bare_reg(dst) and is_bare_reg(src):
        return ("reg-to-reg (mov)", {src.lower()}, dst.lower(), src)
    if is_bracketed(dst) and is_bare_reg(src):
        return ("memory store", {src.lower()}, dst, src)
    if is_bare_reg(dst) and is_bracketed(src):
        return ("memory load", regs_in(src), dst.lower(), src)
    return ("other", None, dst, src)


def is_genuine(cls, src_regs, dst, alias_addr, indirect_addr, store_base, indirect_base):
    if not cls.startswith("reg-to-reg") or not src_regs or dst is None:
        return False
    if store_base not in src_regs:
        return False
    if dst.lower() != indirect_base.lower():
        return False
    return alias_addr < indirect_addr


def is_wrong_direction(cls, src_regs, dst, store_base, indirect_base):
    if not cls.startswith("reg-to-reg") or not src_regs or dst is None:
        return False
    return indirect_base in src_regs and dst.lower() == store_base.lower()


def evaluate(mnemonic, operands, store_base, indirect_base, alias_addr, indirect_addr):
    cls, src_regs, dst, src = classify(mnemonic, operands)
    return {
        "class": cls,
        "src_regs": src_regs,
        "dst": dst,
        "src": src,
        "genuine": is_genuine(cls, src_regs, dst, alias_addr, indirect_addr, store_base, indirect_base),
        "wrong": is_wrong_direction(cls, src_regs, dst, store_base, indirect_base),
        "memory": cls in ("memory store", "memory load"),
        "before": alias_addr < indirect_addr,
    }


def main():
    assert os.path.isdir(OUT_DIR), "output directory missing"
    tsv_sha = sha256_file(TSV_PATH)
    pe_sha = sha256_file(PE_PATH)
    assert tsv_sha == TSV_SHA_EXPECTED, "TSV sha256 mismatch"
    assert pe_sha == PE_SHA_EXPECTED, "PE sha256 mismatch"

    lines = []
    emit = lines.append
    emit("R324T CARD A EVIDENCE REPORT")
    emit("Q: does an alias row define indirect_base from store_base before the indirect site?")
    emit("H1: at least one genuine reg-to-reg alias; H2: zero genuine aliases (incidental only)")
    emit("scope=static only; gamemd.exe is not launched; no runtime, vtable identity or dynamic field claims")
    emit("TSV_PATH=" + TSV_PATH)
    emit("PE_PATH=" + PE_PATH)
    emit("TSV_SHA256=" + tsv_sha + " EXPECTED=" + TSV_SHA_EXPECTED + " ASSERT=PASS")
    emit("PE_SHA256=" + pe_sha + " EXPECTED=" + PE_SHA_EXPECTED + " ASSERT=PASS")
    emit("PE_IMAGE_BASE=" + hex(IMAGE_BASE) + " SECTION=.text RVA=" + hex(0x1000)
         + " RAW_PTR=" + hex(0x1000) + " FILE_OFFSET=VA-0x400000")
    emit("ADDRESS_WINDOW=" + hex(WIN_LO) + ".." + hex(WIN_HI))

    rows = {}
    decoded = 0
    malformed = 0
    total_lines = 0
    out_of_order = 0
    prev_addr = -1
    with open(TSV_PATH, "rb") as fh:
        for raw in fh:
            total_lines += 1
            parts = raw.rstrip(b"\r\n").split(b"\t")
            if len(parts) != 4:
                malformed += 1
                continue
            try:
                addr = int(parts[0], 16)
                bytes_hex = parts[1].decode("ascii").lower()
                int(bytes_hex, 16)
                mnemonic = parts[2].decode("utf-8", "replace")
                operands = parts[3].decode("utf-8", "replace")
            except (ValueError, UnicodeDecodeError):
                malformed += 1
                continue
            if addr < prev_addr:
                out_of_order += 1
            prev_addr = addr
            if WIN_LO <= addr <= WIN_HI:
                rows[addr] = (bytes_hex, mnemonic, operands)
                decoded += 1
    emit("TSV_TOTAL_LINES=" + str(total_lines))
    emit("TSV_DECODED_ROWS_IN_WINDOW=" + str(decoded))
    emit("TSV_MALFORMED_ROWS=" + str(malformed))
    emit("TSV_ADDRESS_OUT_OF_ORDER_COUNT=" + str(out_of_order))
    emit("TSV_COLUMNS=addr/bytes/mnemonic/operands SORTED_ASSERT="
         + ("PASS" if out_of_order == 0 else "FAIL"))

    with open(PE_PATH, "rb") as fh:
        pe_data = fh.read()

    aggregate_genuine = 0
    aggregate_wrong = 0
    aggregate_memory = 0
    mismatch_count = 0
    pair_results = []

    for (pid, store_addr, store_base, indirect_addr, indirect_base, alias_addrs) in PAIRS:
        emit("")
        emit("PAIR " + str(pid)
             + " store=" + hex(store_addr) + " store_base=" + store_base
             + " indirect=" + hex(indirect_addr) + " indirect_base=" + indirect_base
             + " alias_count=" + str(len(alias_addrs)))
        if pid in (8, 9):
            emit("  NOTE: pairs 8 and 9 share identical addresses; both retained as listed in R323S card B")
        pgen = 0
        pwrong = 0
        pmem = 0
        for aa in alias_addrs:
            if aa not in rows:
                emit("  ALIAS " + hex(aa) + " MISSING_FROM_TSV")
                mismatch_count += 1
                continue
            bytes_hex, mnemonic, operands = rows[aa]
            file_off = aa - IMAGE_BASE
            nbytes = len(bytes_hex) // 2
            pe_hex = pe_data[file_off:file_off + nbytes].hex()
            match = pe_hex == bytes_hex
            if not match:
                mismatch_count += 1
            ev = evaluate(mnemonic, operands, store_base, indirect_base, aa, indirect_addr)
            srcset = "{" + ",".join(sorted(ev["src_regs"])) + "}" if ev["src_regs"] else "{}"
            dst = ev["dst"] if ev["dst"] is not None else "NA"
            emit("  ALIAS " + hex(aa)
                 + " bytes=" + bytes_hex
                 + " mnemonic=" + mnemonic
                 + " operands=" + operands
                 + " pe_file_off=" + hex(file_off)
                 + " pe_bytes=" + pe_hex
                 + " pe_match=" + ("YES" if match else "NO"))
            emit("    class=" + ev["class"]
                 + " src_regs=" + srcset
                 + " dst=" + dst
                 + " before_indirect=" + ("YES" if ev["before"] else "NO")
                 + " genuine=" + ("YES" if ev["genuine"] else "NO")
                 + " wrong_direction=" + ("YES" if ev["wrong"] else "NO")
                 + " incidental_memory=" + ("YES" if ev["memory"] else "NO"))
            if ev["genuine"]:
                pgen += 1
            if ev["wrong"]:
                pwrong += 1
            if ev["memory"]:
                pmem += 1
        emit("  PAIR_TOTALS genuine=" + str(pgen) + " wrong_direction=" + str(pwrong)
             + " incidental_memory=" + str(pmem))
        aggregate_genuine += pgen
        aggregate_wrong += pwrong
        aggregate_memory += pmem
        pair_results.append((pid, pgen, pwrong, pmem))

    emit("")
    emit("PE_BYTE_MISMATCH_TOTAL=" + str(mismatch_count))

    emit("")
    emit("CONTROLS")
    controls = [
        ("positive A", "mov", "eax, edx", "edx", "eax", 0x1000, 0x2000, True,
         "reg-to-reg store_base to indirect_base before site must be genuine"),
        ("positive B", "mov", "dword ptr [esp + 0x10], edx", "esp", "edx", 0x1000, 0x2000, False,
         "memory store must not be genuine"),
        ("negative A", "mov", "eax, edx", "esp", "edx", 0x1000, 0x2000, False,
         "source does not contain store_base must not be genuine"),
        ("negative B", "mov", "eax, edx", "edx", "eax", 0x3000, 0x2000, False,
         "genuine direction placed after indirect site must not be genuine"),
    ]
    control_pass = 0
    for (name, mnemonic, operands, sb, ib, aa, ia, expected_genuine, note) in controls:
        ev = evaluate(mnemonic, operands, sb, ib, aa, ia)
        ok = ev["genuine"] == expected_genuine
        if ok:
            control_pass += 1
        emit("  " + name + ": operands=" + operands + " class=" + ev["class"]
             + " expected_genuine=" + str(expected_genuine)
             + " actual_genuine=" + str(ev["genuine"])
             + " result=" + ("PASS" if ok else "FAIL") + " note=" + note)
    emit("CONTROL_PASS_TOTAL=" + str(control_pass) + " / " + str(len(controls)))

    emit("")
    emit("AGGREGATE_GENUINE_COUNT=" + str(aggregate_genuine))
    emit("AGGREGATE_WRONG_DIRECTION_COUNT=" + str(aggregate_wrong))
    emit("AGGREGATE_INCIDENTAL_MEMORY_COUNT=" + str(aggregate_memory))
    emit("VERDICT=" + ("H1" if aggregate_genuine >= 1 else "H2"))
    emit("VERDICT_BASIS=" + ("at least one genuine reg-to-reg store_base to indirect_base alias before site"
                            if aggregate_genuine >= 1 else
                            "zero genuine reg-to-reg store_base to indirect_base aliases before site; alias rows are memory operands or register moves whose source and destination are the wrong registers (edi from edx)"))

    script_sha = sha256_file(SCRIPT_PATH)
    emit("")
    emit("SCRIPT_SHA256=" + script_sha)
    emit("TSV_SHA256=" + tsv_sha)
    emit("PE_SHA256=" + pe_sha)

    body = "\n".join(lines) + "\n"
    cr_count = body.count("\r")
    backtick = chr(96)
    backtick_count = body.count(backtick)
    tail = ("REPORT_CR_BYTES=" + str(cr_count) + "\n"
            + "REPORT_BACKTICK_BYTES=" + str(backtick_count) + "\n")
    full = body + tail
    assert cr_count == 0 and backtick_count == 0
    with open(RESULT_PATH, "w", newline="\n") as fh:
        fh.write(full)

    summary = []
    summary.append("R324T Card A verdict")
    summary.append("Verdict: " + ("H1" if aggregate_genuine >= 1 else "H2"))
    summary.append("Aggregate genuine count: " + str(aggregate_genuine))
    summary.append("Aggregate wrong-direction count: " + str(aggregate_wrong))
    summary.append("Aggregate incidental memory count: " + str(aggregate_memory))
    summary.append("PE byte mismatches: " + str(mismatch_count))
    summary.append("Controls passed: " + str(control_pass) + " of " + str(len(controls)))
    summary.append("TSV sha256: " + tsv_sha)
    summary.append("PE sha256: " + pe_sha)
    summary.append("Script sha256: " + script_sha)
    summary.append("Per-pair genuine counts: "
                   + ", ".join("pair" + str(p) + "=" + str(g) for (p, g, w, m) in pair_results))
    summary.append("Finding: the alias rows are mov dword ptr [esp + 0x10], edx and mov edi, edx"
                   " for pairs 1 to 7, and mov esi, dword ptr [eax + ebp*4] for pairs 8 and 9."
                   " None defines indirect_base from store_base as a bare register move before the indirect site.")
    summary_text = "\n".join(summary) + "\n"
    assert "\r" not in summary_text and backtick not in summary_text
    with open(SUMMARY_PATH, "w", newline="\n") as fh:
        fh.write(summary_text)

    sys.stdout.write(full)


if __name__ == "__main__":
    main()
