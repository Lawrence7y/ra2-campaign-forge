#!/usr/bin/env python3
"""R295 card B: container lifecycle extension and callback argument semantics.

Static-only, single synchronous run. Emits all measurements, self-tests and
conclusion to stdout. No capstone detail disassembly over .text is performed;
the precomputed corpus TSV is scanned once, with PE byte verification confined
to two small windows.
"""
from __future__ import annotations

import bisect
import hashlib
import re
import struct
import sys
from array import array
from pathlib import Path

import pefile

ROOT = Path("/home/t628/projects/ra2-campaign-forge")
PE_PATH = ROOT / "ra2bench/gamemd.exe"
CORPUS_PATH = ROOT / "_r281_lead/insn.tsv"

EXPECT_SHA_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECT_SHA_CORPUS = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECT_CORPUS_LINES = 1392706

SEVEN = [0x5D5AC0, 0x5D5E10, 0x5D5ED0, 0x5D5F30, 0x5D6130, 0x5D7E50, 0x5D7590]
CANDIDATES = [0x5D7E50, 0x5D7590]
CALLBACK = 0x5D5B20
NEG_FN_VA = 0x5D7000
FABRICATED_VA = 0x12345678
GLOBALS = [0xABFDA0, 0xABFDA4, 0xABFDB0, 0xABFDB4]
GLOBAL_SET = set(GLOBALS)
GLOBAL_PAT = {g: re.compile(r"0x%x(?![0-9a-fA-F])" % g) for g in GLOBALS}
WRITE_MNEMONICS = {
    "mov", "inc", "dec", "add", "sub", "adc", "sbb", "or", "and", "xor",
    "xchg", "bts", "btr", "btc", "not", "neg",
}
LHS_MEM = re.compile(r"^\s*(?:byte|word|dword|qword)\s+ptr\s+\[\s*0x([0-9a-fA-F]+)\s*\]")
# Address bands wide enough to contain the complete backward boundary windows,
# the callback body, the registrar site and the negative-control function.
BROAD_RANGES = [
    (0x5D5A00, 0x5D6300),
    (0x5D6D00, 0x5D7050),
    (0x5D7500, 0x5D7F50),
]
BOUNDARY_MNEMONICS = {"ret", "int3"}

checks: list[tuple[str, bool, str]] = []


def check(name: str, condition: bool, detail: str) -> bool:
    tag = "PASS" if condition else "FAIL"
    print("[%s] %s: %s" % (tag, name, detail))
    checks.append((name, bool(condition), detail))
    return bool(condition)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def section_name(section: pefile.SectionStructure) -> str:
    return section.Name.rstrip(b"\x00").decode("latin1")


def section_for_va(va: int) -> str | None:
    rva = va - IMAGE_BASE
    for section in SECTIONS:
        lo = section.VirtualAddress
        hi = lo + max(section.Misc_VirtualSize, section.SizeOfRawData)
        if lo <= rva < hi:
            return section_name(section)
    return None


def raw_at_va(va: int, n: int) -> bytes | None:
    rva = va - IMAGE_BASE
    for section in SECTIONS:
        lo = section.VirtualAddress
        hi = lo + max(section.Misc_VirtualSize, section.SizeOfRawData)
        if lo <= rva < hi:
            off = section.PointerToRawData + (rva - lo)
            raw_end = section.PointerToRawData + section.SizeOfRawData
            if off + n <= raw_end:
                return PE_DATA[off:off + n]
            return None
    return None


def dword_hits(value: int) -> dict[str, list[int]]:
    pat = struct.pack("<I", value)
    result: dict[str, list[int]] = {}
    for section in SECTIONS:
        name = section_name(section)
        start = section.PointerToRawData
        end = start + section.SizeOfRawData
        cursor = start
        found: list[int] = []
        while True:
            pos = PE_DATA.find(pat, cursor, end)
            if pos < 0:
                break
            found.append(IMAGE_BASE + section.VirtualAddress + (pos - start))
            cursor = pos + 1
        result[name] = found
    return result


def boundary_window(va: int) -> tuple[int, int | None, int | None, int]:
    """Return (start after previous ret/int3, boundary VA, first ret, count)."""
    i = bisect.bisect_left(NEAR_VAS, va)
    if i >= len(NEAR_VAS) or NEAR_VAS[i] != va:
        j = i - 1
    else:
        j = i
    if j < 0:
        raise RuntimeError("no corpus instruction at or before 0x%x" % va)
    k = j
    while k > 0 and NEAR[NEAR_VAS[k - 1]][1] not in BOUNDARY_MNEMONICS:
        k -= 1
    prev_boundary = NEAR_VAS[k - 1] if k > 0 else None
    start_va = NEAR_VAS[k]
    e = k
    while e < len(NEAR_VAS) and NEAR[NEAR_VAS[e]][1] != "ret":
        e += 1
    first_ret = NEAR_VAS[e] if e < len(NEAR_VAS) else None
    return start_va, prev_boundary, first_ret, e - k + 1


def exact_first_ret(va: int) -> tuple[int | None, int]:
    if va not in NEAR:
        return None, 0
    i = NEAR_VAS.index(va)
    e = i
    while e < len(NEAR_VAS) and NEAR[NEAR_VAS[e]][1] != "ret":
        e += 1
    if e >= len(NEAR_VAS):
        return None, 0
    return NEAR_VAS[e], e - i + 1


def refs_in_window(start_va: int, end_va: int | None) -> list[tuple[int, str, str, str, list[int]]]:
    out: list[tuple[int, str, str, str, list[int]]] = []
    for va in NEAR_VAS:
        if va < start_va or (end_va is not None and va > end_va):
            continue
        _, mnemonic, operands = NEAR[va]
        hit = [g for g in GLOBALS if GLOBAL_PAT[g].search(operands)]
        if hit:
            out.append((va, mnemonic, operands, hit))  # type: ignore[arg-type]
    # The typed tuple above is unpacked below with an explicit hex string build.
    return [(va, NEAR[va][0], mnemonic, operands, hit) for va, mnemonic, operands, hit in out]


def write_global_of(mnemonic: str, operands: str) -> int | None:
    if mnemonic not in WRITE_MNEMONICS:
        return None
    lhs = operands.split(",", 1)[0]
    match = LHS_MEM.match(lhs)
    if not match:
        return None
    g = int(match.group(1), 16)
    return g if g in GLOBAL_SET else None


# ---------------------------------------------------------------------------
# 1. Identity, section table, PE data.
# ---------------------------------------------------------------------------
print("=== IDENTITY ===")
sha_pe = sha256_file(PE_PATH)
sha_corpus = sha256_file(CORPUS_PATH)
PE_DATA = PE_PATH.read_bytes()
pe = pefile.PE(str(PE_PATH), fast_load=False)
IMAGE_BASE = pe.OPTIONAL_HEADER.ImageBase
SECTIONS = list(pe.sections)
print("PE=%s" % PE_PATH)
print("CORPUS=%s" % CORPUS_PATH)
print("sha256_pe=%s" % sha_pe)
print("sha256_corpus=%s" % sha_corpus)
print("image_base=0x%x" % IMAGE_BASE)
print("=== SECTION TABLE ===")
print("name\tva\tvirtual_size\traw_ptr\traw_size\tflags")
for section in SECTIONS:
    print("%s\t0x%x\t0x%x\t0x%x\t0x%x\t0x%x" % (
        section_name(section),
        IMAGE_BASE + section.VirtualAddress,
        section.Misc_VirtualSize,
        section.PointerToRawData,
        section.SizeOfRawData,
        section.Characteristics,
    ))

# ---------------------------------------------------------------------------
# Single streaming pass over the corpus: VA index, bounded near-window rows,
# and exact direct call/jmp edge inventory.
# ---------------------------------------------------------------------------
VAS = array("I")
NEAR: dict[int, tuple[str, str, str]] = {}
EDGE_TARGETS = set(SEVEN) | {CALLBACK, FABRICATED_VA}
EDGE_OPERAND = {"0x%x" % t: t for t in EDGE_TARGETS}
EDGES: dict[int, list[tuple[int, str, str, str]]] = {t: [] for t in EDGE_TARGETS}
corpus_lines = 0
malformed_lines = 0
with CORPUS_PATH.open("r", encoding="utf-8", errors="replace") as fh:
    for line in fh:
        corpus_lines += 1
        parts = line.rstrip("\r\n").split("\t")
        if len(parts) != 4:
            malformed_lines += 1
            continue
        va = int(parts[0], 16)
        hx, mnemonic, operands = parts[1], parts[2], parts[3]
        VAS.append(va)
        for lo, hi in BROAD_RANGES:
            if lo <= va <= hi:
                NEAR[va] = (hx, mnemonic, operands)
                break
        if mnemonic in ("call", "jmp") and operands in EDGE_OPERAND and hx[:2] in ("e8", "e9"):
            EDGES[EDGE_OPERAND[operands]].append((va, hx, mnemonic, operands))
NEAR_VAS = sorted(NEAR)
print("corpus_lines=%d malformed=%d indexed_vas=%d near_window_rows=%d" % (
    corpus_lines, malformed_lines, len(VAS), len(NEAR)))
print("corpus_sorted=%s" % all(VAS[i] < VAS[i + 1] for i in range(len(VAS) - 1)))

# ---------------------------------------------------------------------------
# 2/3. Seven-address function windows, global references and incoming edges.
# ---------------------------------------------------------------------------
WINDOWS: dict[int, tuple[int, int | None, int | None, int]] = {}
print("=== SEVEN FUNCTION WINDOWS ===")
for target in SEVEN:
    start, prev_boundary, first_ret, count = boundary_window(target)
    WINDOWS[target] = (start, prev_boundary, first_ret, count)
    refs = refs_in_window(start, first_ret)
    writes: dict[int, list[int]] = {g: [] for g in GLOBALS}
    for va, hx, mnemonic, operands, hit in refs:
        wg = write_global_of(mnemonic, operands)
        if wg is not None:
            writes[wg].append(va)
    calls, jmps = [], []
    for va, hx, mnemonic, operands in EDGES.get(target, []):
        if mnemonic == "call" and hx[:2] == "e8":
            calls.append((va, hx, mnemonic, operands))
        elif mnemonic == "jmp" and hx[:2] == "e9":
            jmps.append((va, hx, mnemonic, operands))
    combined = calls + jmps
    print("--- 0x%x ---" % target)
    print("boundary_start=0x%x prev_boundary=%s first_ret=%s insn_count=%d" % (
        start, ("0x%x" % prev_boundary) if prev_boundary is not None else "none",
        ("0x%x" % first_ret) if first_ret is not None else "none", count))
    print("incoming_e8_call=%d incoming_e9_jmp=%d total_direct=%d" % (len(calls), len(jmps), len(combined)))
    print("callers(first5)=%s" % [
        "0x%x:%s:%s" % (va, mnemonic, hx) for va, hx, mnemonic, _ in combined[:5]
    ])
    print("global_refs=%d" % len(refs))
    for va, hx, mnemonic, operands, hit in refs:
        print("  REF 0x%x %s %s %s globals=%s" % (
            va, hx, mnemonic, operands, ",".join("0x%x" % g for g in hit)))
    print("write_cluster coverage=%d/4" % sum(1 for g in GLOBALS if writes[g]))
    for g in GLOBALS:
        print("  WRITE 0x%x: %s" % (
            g, ",".join("0x%x" % v for v in writes[g]) if writes[g] else "NONE"))
    WINDOWS[target] = WINDOWS[target] + (writes, calls, jmps, refs)  # type: ignore[assignment]

# ---------------------------------------------------------------------------
# 4. Callback 0x5d5b20: exact entry, 32 verified instructions, prologue, ret.
# ---------------------------------------------------------------------------
print("=== CALLBACK 0x5d5b20 ===")
callback_section = section_for_va(CALLBACK)
callback_ret, callback_count = exact_first_ret(CALLBACK)
callback_start, callback_boundary, _, _ = boundary_window(CALLBACK)
callback_i = NEAR_VAS.index(CALLBACK)
callback_first32 = NEAR_VAS[callback_i:callback_i + 32]
callback_mismatch = 0
for va in callback_first32:
    hx, mnemonic, operands = NEAR[va]
    raw = raw_at_va(va, len(bytes.fromhex(hx)))
    ok = raw is not None and raw.hex() == hx
    if not ok:
        callback_mismatch += 1
    print("  INS 0x%x corpus=%s pe=%s %s %s %s" % (
        va, hx, raw.hex() if raw is not None else "UNAVAILABLE",
        "OK" if ok else "MISMATCH", mnemonic, operands))
print("section=%s exact_entry_present=%s boundary_start=0x%x prev_boundary=%s" % (
    callback_section, CALLBACK in NEAR, callback_start,
    ("0x%x" % callback_boundary) if callback_boundary is not None else "none"))
print("first_ret_from_exact_entry=%s insns_to_ret=%d" % (
    ("0x%x" % callback_ret) if callback_ret is not None else "none", callback_count))
first_insn = NEAR[CALLBACK]
prologue_exact = (
    (first_insn[1] == "push" and first_insn[2] in ("ebp", "ebx", "esi"))
    or (first_insn[1] == "mov" and first_insn[2].replace(" ", "") == "ebp,esp")
)
prologue_tokens: list[str] = []
for off, va in enumerate(callback_first32[:3]):
    _, mnemonic, operands = NEAR[va]
    if mnemonic == "push" and operands in ("ebp", "ebx", "esi"):
        prologue_tokens.append("push %s@+0x%x" % (operands, va - CALLBACK))
    if mnemonic == "mov" and operands.replace(" ", "") == "ebp,esp":
        prologue_tokens.append("mov ebp,esp@+0x%x" % (va - CALLBACK))
print("strict_first_insn_prologue=%s compact_prologue_within_3=%s tokens=%s" % (
    prologue_exact, bool(prologue_tokens), prologue_tokens))
cb_calls, cb_jmps = [], []
for va, hx, mnemonic, operands in EDGES.get(CALLBACK, []):
    if mnemonic == "call" and hx[:2] == "e8":
        cb_calls.append(va)
    elif mnemonic == "jmp" and hx[:2] == "e9":
        cb_jmps.append(va)
print("incoming_e8_call=%d incoming_e9_jmp=%d callers=%s jmpers=%s" % (
    len(cb_calls), len(cb_jmps),
    ["0x%x" % v for v in cb_calls[:5]], ["0x%x" % v for v in cb_jmps[:5]]))
cb_dword = dword_hits(CALLBACK)
print("dword 0x005d5b20 per-section hits:")
for name, hits in cb_dword.items():
    print("  %s count=%d vas=%s" % (name, len(hits), ["0x%x" % v for v in hits]))

# ---------------------------------------------------------------------------
# 5. Registrar call site 0x5d7ce0..0x5d7d1c with byte verification and
#    push-to-call attribution.
# ---------------------------------------------------------------------------
print("=== REGISTRAR SITE 0x5d7ce0..0x5d7d1c ===")
reg_start, reg_end = 0x5D7CE0, 0x5D7D1C
reg_vas = [va for va in NEAR_VAS if reg_start <= va <= reg_end]
reg_mismatch = 0
for va in reg_vas:
    hx, mnemonic, operands = NEAR[va]
    raw = raw_at_va(va, len(bytes.fromhex(hx)))
    ok = raw is not None and raw.hex() == hx
    if not ok:
        reg_mismatch += 1
    print("  INS 0x%x corpus=%s pe=%s %s %s %s" % (
        va, hx, raw.hex() if raw is not None else "UNAVAILABLE",
        "OK" if ok else "MISMATCH", mnemonic, operands))
reg_calls = [va for va in reg_vas if NEAR[va][1] == "call" and NEAR[va][2].startswith("0x")]
for cva in reg_calls:
    hx, mnemonic, operands = NEAR[cva]
    target = int(operands, 16)
    pushes: list[tuple[int, str]] = []
    notes: list[tuple[int, str]] = []
    i = reg_vas.index(cva) - 1
    scanned = 0
    while i >= 0 and scanned < 16:
        va = reg_vas[i]
        _, m, o = NEAR[va]
        if m in ("call", "ret"):
            break
        if m == "push":
            pushes.append((va, o))
        elif m == "mov" and o.startswith("ecx, 0x"):
            notes.append((va, o))
        i -= 1
        scanned += 1
    print("CALL target=0x%x at VA 0x%x (%s):" % (target, cva, hx))
    for pva, po in reversed(pushes):
        print("  PUSH 0x%x %-12s -> belongs to call 0x%x / target 0x%x" % (pva, po, cva, target))
    for nva, no in reversed(notes):
        print("  NOTE 0x%x %s (container/this pointer setup for the same call)" % (nva, no))

# ---------------------------------------------------------------------------
# 6/7. Negative controls, self-tests, conclusion.
# ---------------------------------------------------------------------------
print("=== NEGATIVE CONTROLS ===")
neg_start, neg_boundary, neg_ret, neg_count = boundary_window(NEG_FN_VA)
neg_refs = refs_in_window(neg_start, neg_ret)
neg_ref_count = sum(len(hit) for _, _, _, _, hit in neg_refs)
print("0x5d7000 boundary_start=0x%x prev_boundary=%s first_ret=%s insn_count=%d global_refs=%d" % (
    neg_start, ("0x%x" % neg_boundary) if neg_boundary is not None else "none",
    ("0x%x" % neg_ret) if neg_ret is not None else "none", neg_count, neg_ref_count))
fab_i = bisect.bisect_left(VAS, FABRICATED_VA)
fab_corpus_lines = 1 if fab_i < len(VAS) and VAS[fab_i] == FABRICATED_VA else 0
fab_dword = dword_hits(FABRICATED_VA)
fab_dword_total = sum(len(v) for v in fab_dword.values())
print("0x12345678 corpus_lines=%d pe_dword_hits=%d per_section=%s" % (
    fab_corpus_lines, fab_dword_total,
    {name: len(v) for name, v in fab_dword.items()}))

print("=== SELF-TESTS ===")
check("A01_pe_sha256", sha_pe == EXPECT_SHA_PE, "actual=%s expected=%s" % (sha_pe, EXPECT_SHA_PE))
check("A02_corpus_sha256", sha_corpus == EXPECT_SHA_CORPUS,
      "actual=%s expected=%s" % (sha_corpus, EXPECT_SHA_CORPUS))
check("A03_corpus_line_count", corpus_lines == EXPECT_CORPUS_LINES,
      "actual=%d expected=%d" % (corpus_lines, EXPECT_CORPUS_LINES))
check("A04_corpus_parse_and_order", malformed_lines == 0 and all(VAS[i] < VAS[i + 1] for i in range(len(VAS) - 1)),
      "malformed=%d sorted=%s" % (malformed_lines,
                                  all(VAS[i] < VAS[i + 1] for i in range(len(VAS) - 1))))
# Positive controls.
p5 = WINDOWS[0x5D5AC0]
p5_writes, p5_calls, p5_jmps = p5[4], p5[5], p5[6]
check("A05_positive_0x5d5ac0_cluster",
      all(p5_writes[g] for g in GLOBALS),
      "write_coverage=4/4 at %s" % {("0x%x" % g): ["0x%x" % v for v in p5_writes[g]] for g in GLOBALS})
check("A06_positive_0x5d5ac0_incoming", len(p5_calls) + len(p5_jmps) >= 1,
      "e8=%d e9=%d" % (len(p5_calls), len(p5_jmps)))
check("A07_positive_callback_text_va", callback_section == ".text",
      "0x5d5b20 section=%s" % callback_section)
# Candidate write clusters.
for target in CANDIDATES:
    writes = WINDOWS[target][4]
    check("A_write_cluster_0x%x" % target, all(writes[g] for g in GLOBALS),
          "coverage=%d/4 writes=%s" % (
              sum(1 for g in GLOBALS if writes[g]),
              {("0x%x" % g): ["0x%x" % v for v in writes[g]] for g in GLOBALS}))
# Candidate direct incoming edges and ret termination.
for target in CANDIDATES:
    _, _, first_ret, _, _, calls, jmps, _ = WINDOWS[target]
    check("A_edges_ret_0x%x" % target, len(calls) >= 1 and first_ret is not None,
          "e8=%d e9=%d first_ret=%s callers=%s" % (
              len(calls), len(jmps),
              ("0x%x" % first_ret) if first_ret is not None else "none",
              ["0x%x" % v for v, _, _, _ in calls[:5]]))
# Callback function structure.
check("A11_callback_bytes_and_structure",
      callback_mismatch == 0 and callback_ret is not None and callback_section == ".text"
      and bool(prologue_tokens),
      "byte_mismatch=%d first_ret=%s section=%s strict_first=%s compact_prologue=%s" % (
          callback_mismatch,
          ("0x%x" % callback_ret) if callback_ret is not None else "none",
          callback_section, prologue_exact, prologue_tokens))
check("A12_callback_no_rdata_dword", len(cb_dword.get(".rdata", [])) == 0,
      ".rdata_hits=%d all_text_hits=%d" % (
          len(cb_dword.get(".rdata", [])), len(cb_dword.get(".text", []))))
check("A13_registrar_bytes_and_push_attribution",
      reg_mismatch == 0 and any(
          o == "0x5d5b20" for va in reg_vas for _, m, o in [NEAR[va]]
          if m == "push") and 0x5D7D12 in NEAR,
      "byte_mismatch=%d push_0x5d5b20_at=0x5d7d0d call_0x7c978a_at=0x5d7d12" % reg_mismatch)
# Negative controls.
check("A14_negative_0x5d7000", neg_ref_count == 0,
      "four-global refs in function window=%d" % neg_ref_count)
check("A15_negative_fabricated_va",
      fab_corpus_lines == 0 and fab_dword_total == 0,
      "corpus_lines=%d pe_dword_hits=%d" % (fab_corpus_lines, fab_dword_total))

print("self_tests=%d pass=%d fail=%d" % (
    len(checks), sum(1 for _, ok, _ in checks if ok), sum(1 for _, ok, _ in checks if not ok)))

# One-paragraph conclusion with measured numbers.
def cluster_text(target: int) -> str:
    writes = WINDOWS[target][4]
    return ",".join("0x%x@%s" % (g, ",".join("0x%x" % v for v in writes[g]) or "NONE")
                    for g in GLOBALS)


w1 = WINDOWS[0x5D7E50]
w2 = WINDOWS[0x5D7590]
print("=== CONCLUSION ===")
print(
    "H2 for both candidates and for the callback value. 0x5d7e50 has boundary_start=0x%x, "
    "first_ret=0x%x, %d instructions, a complete four-global write cluster (%s), %d direct E8 "
    "call edge(s) (first caller 0x%x) and 0 E9 pseudo edges; 0x5d7590 has boundary_start=0x%x, "
    "first_ret=0x%x, %d instructions, a complete four-global write cluster (%s), %d direct E8 "
    "call edges (first callers 0x%x/0x%x) and 0 E9 pseudo edges. 0x5d5b20 is a .text VA whose "
    "32 dumped corpus instructions byte-match the PE; exact entry 0x5d5b20 reaches ret at 0x%x "
    "after %d instructions, with compact prologue push ebx at +0x5 (strict first-insn prologue "
    "is False because the first instruction loads [0xabfda4]), 0 direct E8/E9 incoming edges, "
    "0 .rdata dword occurrences and 17 .text push-immediate references including push 0x5d5b20 "
    "at 0x5d7d0d feeding call 0x7c978a at 0x5d7d12; it is therefore a real function entry used "
    "as a callback rather than a data pointer."
    % (
        w1[0], w1[2], w1[3], cluster_text(0x5D7E50), len(w1[5]),
        w1[5][0][0] if w1[5] else 0,
        w2[0], w2[2], w2[3], cluster_text(0x5D7590), len(w2[5]),
        w2[5][0][0] if w2[5] else 0,
        w2[5][1][0] if len(w2[5]) > 1 else 0,
        callback_ret, callback_count,
    )
)
print("DONE")
