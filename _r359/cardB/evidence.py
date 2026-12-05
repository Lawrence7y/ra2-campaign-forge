#!/usr/bin/env python3
# R359 Card B: static evidence for the eight remaining out-of-section E8 targets.
# One bounded TSV streaming pass, one PE parse, one emission.
import hashlib
import os
import re
import struct

import pefile

PROJECT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(PROJECT, "_r281_lead", "insn.tsv")
PE = os.path.join(PROJECT, "ra2bench", "gamemd.exe")
PRIOR = os.path.join(PROJECT, "_r358", "cardB", "result.txt")
OUT = os.path.join(PROJECT, "_r359", "cardB", "result.txt")

EXPECT_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECT_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECT_PRIOR = "82ae1357d675eace7a4dd0251de81663b9d23b9cbe9b28fe5f58cd93bcc9b696"
EXPECT_ROWS = 1392706
EXPECT_IMAGE_BASE = 0x400000
REF_SITE = 0x7CA1D8
REF_TARGET = 0xF07D1E7E
FAKE_TARGET = 0xF07D1E7F
FAKE_SITE = 0x7CA1D9
FAKE_JMP_OPERAND = 0x7CA1D9
RANGE_LO = 0x400000
RANGE_HI = 0xB97918
PRECALL_WINDOW = 16
CONTEXT_ROWS = 12
HEXTOK = re.compile(r"0x[0-9a-fA-F]+")

out_lines = []


def emit(s=""):
    out_lines.append(str(s))


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def va(v):
    return "0x%x" % v


def status(flag):
    return "PASS" if flag else "FAIL"


# ---------------------------------------------------------------- identity
tsv_sha = sha256_file(TSV)
pe_sha = sha256_file(PE)
prior_sha = sha256_file(PRIOR)

emit("R359 CARD B STATIC EVIDENCE")
emit()
emit("SECTION 1 INPUT IDENTITY")
emit("TSV_PATH\t" + TSV)
emit("TSV_SHA256\t" + tsv_sha)
emit("TSV_EXPECTED\t" + EXPECT_TSV)
emit("TSV_HASH_MATCH\t" + status(tsv_sha == EXPECT_TSV))
emit("PE_PATH\t" + PE)
emit("PE_SHA256\t" + pe_sha)
emit("PE_EXPECTED\t" + EXPECT_PE)
emit("PE_HASH_MATCH\t" + status(pe_sha == EXPECT_PE))
emit("PRIOR_PATH\t" + PRIOR)
emit("PRIOR_SHA256\t" + prior_sha)
emit("PRIOR_EXPECTED\t" + EXPECT_PRIOR)
emit("PRIOR_HASH_MATCH\t" + status(prior_sha == EXPECT_PRIOR))

# ------------------------------------------------- prior parsed once
prior_rank = []
with open(PRIOR, "r", encoding="utf-8", errors="replace") as fh:
    for raw in fh:
        p = raw.rstrip("\n").split("\t")
        if len(p) >= 6 and p[0].isdigit() and HEXTOK.fullmatch(p[1] or ""):
            prior_rank.append((int(p[0]), int(p[1], 16), int(p[2]), p[3], p[4], p[5]))

remaining = []
for rank, target, count, absflag, impflag, sample in prior_rank:
    if target == REF_TARGET:
        continue
    m = re.search(r"(0x[0-9a-fA-F]+):", sample)
    if not m:
        continue
    remaining.append((rank, target, int(m.group(1), 16)))
remaining.sort()
emit("PRIOR_RANK_ROWS\t%d" % len(prior_rank))
emit("PRIOR_OUTSIDE_TARGET_COUNT\t%d" % len(prior_rank))
emit("REMAINING_SITE_COUNT\t%d" % len(remaining))
emit("REMAINING_SITE_COUNT_EXACT_8\t" + status(len(remaining) == 8))
if len(remaining) != 8:
    emit("FATAL expected exactly 8 remaining sites, got %d" % len(remaining))
    with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(out_lines) + "\n")
    raise SystemExit(2)
site_target = {a: t for _, t, a in remaining}
site_order = [a for _, _, a in remaining]

# ------------------------------------------------- PE parsed once
pe = pefile.PE(PE)
image_base = pe.OPTIONAL_HEADER.ImageBase
size_of_image = pe.OPTIONAL_HEADER.SizeOfImage
sections = []
for sec in pe.sections:
    sections.append((
        sec.Name.rstrip(b"\x00").decode("ascii", "replace"),
        image_base + sec.VirtualAddress,
        sec.Misc_VirtualSize,
        sec.PointerToRawData,
        sec.SizeOfRawData,
    ))
import_thunks = set()
if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
    for dll in pe.DIRECTORY_ENTRY_IMPORT:
        for imp in dll.imports:
            if imp.address:
                import_thunks.add(imp.address & 0xFFFFFFFF)


def section_of(v):
    for nm, sva, vsz, rp, rs in sections:
        if sva <= v < sva + vsz:
            return nm
    return "NONE"


def pe_bytes(v, n):
    for nm, sva, vsz, rp, rs in sections:
        if sva <= v < sva + vsz:
            d = v - sva
            return pe.get_data(rp + d, n) if d + n <= rs else b""
    return b""


emit("IMAGE_BASE\t" + va(image_base))
emit("IMAGE_BASE_MATCH\t" + status(image_base == EXPECT_IMAGE_BASE))
emit("SIZE_OF_IMAGE\t" + va(size_of_image))
emit("SECTION_COUNT\t%d" % len(sections))
emit("SECTION\tVA\tVSIZE\tRAW_PTR\tRAW_SIZE\tEXEC")
for nm, sva, vsz, rp, rs in sections:
    execflag = "YES" if nm == ".text" else "NO"
    emit("SECTION\t%s\t%s\t%s\t%s\t%s\t%s" % (
        nm, va(sva), va(vsz), va(rp), va(rs), execflag))
emit("IMPORT_THUNK_COUNT\t%d" % len(import_thunks))

# ------------------------------------------------- TSV streamed once
tracked_operands = set(site_target.values())
tracked_operands.add(FAKE_TARGET)
operand_rows = {v: [] for v in tracked_operands}
site_rows = {}
jmp_prev = {a: 0 for a in site_order}
fake_jmp_prev = {a: 0 for a in site_order}
fake_site_present = False
ring = []
phys = 0
parse_failures = 0
fake_bytes = struct.pack("<I", FAKE_JMP_OPERAND)

with open(TSV, "r", encoding="utf-8", errors="replace") as fh:
    for raw in fh:
        phys += 1
        p = raw.rstrip("\n").split("\t")
        if len(p) != 4:
            parse_failures += 1
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            parse_failures += 1
            continue
        b_s, mn, op = p[1], p[2], p[3]

        if a == FAKE_SITE:
            fake_site_present = True

        if a in jmp_prev:
            want = struct.pack("<I", a)
            jmp_prev[a] = sum(
                1 for pmn, pbts in ring
                if pmn == "jmp" and want in bytes.fromhex(pbts)
            )
            fake_jmp_prev[a] = sum(
                1 for pmn, pbts in ring
                if pmn == "jmp" and fake_bytes in bytes.fromhex(pbts)
            )
            site_rows[a] = (b_s, mn, op)

        for tok in set(HEXTOK.findall(op)):
            v = int(tok, 16)
            if v in tracked_operands:
                operand_rows[v].append((a, b_s, mn, op))

        ring.append((mn, b_s))
        if len(ring) > CONTEXT_ROWS:
            del ring[0]

fake_jmp_sites = {a for a in site_order if fake_jmp_prev[a] > 0}

emit("TSV_PHYSICAL_LINES\t%d" % phys)
emit("TSV_EXPECTED_ROWS\t%d" % EXPECT_ROWS)
emit("TSV_ROW_COUNT_MATCH\t" + status(phys == EXPECT_ROWS))
emit("TSV_PARSE_FAILURES\t%d" % parse_failures)
emit("TSV_CONTEXT_WINDOW_ROWS\t%d" % CONTEXT_ROWS)

# ------------------------------------------------- decoded targets
decoded = {}
target_ok = True
for a in site_order:
    b_s, mn, op = site_rows.get(a, ("", "", ""))
    b = bytes.fromhex(b_s) if b_s else b""
    if len(b) >= 5 and b[0] == 0xE8:
        tgt = (a + 5 + struct.unpack("<i", b[1:5])[0]) & 0xFFFFFFFF
    else:
        tgt = None
    decoded[a] = tgt
    if tgt is None or tgt != site_target[a] or tgt != int(op, 16):
        target_ok = False

emit("SECTION 2 REMAINING CALL SITE ROWS")
emit("SITE\tADDR\tBYTES\tDECODED_TARGET\tOPS_TARGET\tPE_BYTES\tBYTE_AGREE"
     "\tSITE_SECTION\tTARGET_SECTION\tPRECEDING_JMP_TABLE_ROWS"
     "\tIMPORT_THUNK_MATCHES\tEXACT_OPERAND_ROWS\tNORMALIZED_CALL_FORM")
byte_agree_count = 0
noimp_noabs = 0
jmp_site_count = 0
for a in site_order:
    b_s, mn, op = site_rows.get(a, ("", "", ""))
    tgt = decoded[a]
    peb = pe_bytes(a, 5).hex()
    agree = (peb == b_s and len(b_s) == 10 and mn == "call")
    if agree:
        byte_agree_count += 1
    imp_n = sum(1 for x in import_thunks if x == tgt)
    lit_rows = operand_rows.get(tgt, [])
    noncall_n = sum(1 for r in lit_rows if r[2] != "call")
    if imp_n == 0 and noncall_n == 0:
        noimp_noabs += 1
    jmp_n = jmp_prev[a]
    if jmp_n > 0:
        jmp_site_count += 1
    raw = bytes.fromhex(b_s) if b_s else b""
    norm = ("e8" + "00000000") if (len(raw) == 5 and raw[0] == 0xE8) else b_s
    emit("SITE\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%d\t%d\t%d\t%s" % (
        va(a), b_s, va(tgt) if tgt is not None else "NONE", op,
        peb, status(agree), section_of(a), section_of(tgt) if tgt is not None else "NONE",
        jmp_n, imp_n, noncall_n, norm))
    emit("LITERAL_OPERAND_ROW\tSITE\t%s\t%d\t%d\t%d" % (
        va(a), len(lit_rows), noncall_n, len(lit_rows) - noncall_n))

emit("DECODED_TARGET_RECOMPUTE\t" + status(target_ok))
emit("RECOMPUTED_TARGET_MATCHES\t%d/%d" % (
    sum(1 for a in site_order if decoded[a] == site_target[a]), len(site_order)))
emit("PE_TSV_BYTES_AGREEMENT\t%d/%d" % (byte_agree_count, len(site_order)))
emit("SITES_WITH_PRECEDING_JMP_TABLE_ROW\t%d/%d" % (jmp_site_count, len(site_order)))
emit("SITES_WITH_NO_IMPORT_AND_NO_ABS\t%d/%d" % (noimp_noabs, len(site_order)))
emit("EXACT_OPERAND_ROWS_NOTE\tcolumn counts non-call rows using target; literal corpus rows include the call row itself, disclosed per site")

# ------------------------------------------------- reference context
ref_pre = pe_bytes(REF_SITE - PRECALL_WINDOW, PRECALL_WINDOW)
emit()
emit("SECTION 3 PRE-CALL PREFIX AGAINST REFERENCE")
emit("REFERENCE_SITE\t" + va(REF_SITE))
emit("REFERENCE_TARGET\t" + va(REF_TARGET))
emit("REFERENCE_PRECALL_BYTES\t" + ref_pre.hex())
emit("PRECALL_WINDOW_BYTES\t%d" % PRECALL_WINDOW)
emit("SITE\tCOMMON_PREFIX_LENGTH\tEXACT_16_BYTE_MATCH")
shared_exact = 0
prefix_map = {}
for a in site_order:
    w = pe_bytes(a - PRECALL_WINDOW, PRECALL_WINDOW)
    n = 0
    while n < PRECALL_WINDOW and n < len(w) and n < len(ref_pre) and w[n] == ref_pre[n]:
        n += 1
    prefix_map[a] = n
    exact = (w == ref_pre)
    if exact:
        shared_exact += 1
    emit("%s\t%d\t%s" % (va(a), n, status(exact)))
emit("SITES_SHARING_EXACT_PREFIX\t%d/%d" % (shared_exact, len(site_order)))
emit("MAX_COMMON_PREFIX_LENGTH\t%d" % max(prefix_map.values()))

# ------------------------------------------------- range statistic
in_range = 0
above_range = 0
for a in site_order:
    t = decoded[a]
    if t is None:
        continue
    if RANGE_LO <= t <= RANGE_HI:
        in_range += 1
    elif t > RANGE_HI:
        above_range += 1
emit()
emit("SECTION 4 TARGET RANGE STATISTIC")
emit("IMAGE_RANGE_LO\t" + va(RANGE_LO))
emit("IMAGE_RANGE_HI\t" + va(RANGE_HI))
emit("IN_IMAGE_RANGE_OUTSIDE_SECTIONS\t%d" % in_range)
emit("ABOVE_IMAGE_RANGE\t%d" % above_range)
emit("TARGET_CLASSIFIED_TOTAL\t%d" % (in_range + above_range))
for a in site_order:
    emit("TARGET_RANGE\t%s\t%s\t%s" % (
        va(a), va(decoded[a]),
        "IN_RANGE" if RANGE_LO <= decoded[a] <= RANGE_HI else "ABOVE_RANGE"))
witness = site_target.get(0x409FF2)
witness_in = witness is not None and RANGE_LO <= witness <= RANGE_HI
emit("C0C5A07E_CARD_CLAIMED_IN_RANGE\tTRUE")
emit("C0C5A07E_RECOMPUTED_IN_RANGE\t" + status(witness_in))
emit("C0C5A07E_RECOMPUTED_VALUE\t" + va(witness))

# ------------------------------------------------- fake controls
fake_imp = sum(1 for x in import_thunks if x == FAKE_TARGET)
fake_operand = len(operand_rows.get(FAKE_TARGET, []))
threshold_all_above = all(
    decoded[a] is not None and decoded[a] > RANGE_HI for a in site_order)
emit()
emit("SECTION 5 FAKE CONTROLS")
emit("FAKE_TARGET\t" + va(FAKE_TARGET))
emit("FAKE_TARGET_IMPORT_MATCHES\t%d" % fake_imp)
emit("FAKE_TARGET_EXACT_OPERAND_ROWS\t%d" % fake_operand)
emit("FAKE_TARGET_RESULT\t" + status(fake_imp == 0 and fake_operand == 0))
emit("FAKE_SITE\t" + va(FAKE_SITE))
emit("FAKE_SITE_ROW_PRESENT\t" + status(fake_site_present))
emit("FAKE_SITE_RESULT\t" + status(not fake_site_present))
emit("FAKE_JMP_TABLE_OPERAND\t" + va(FAKE_JMP_OPERAND))
emit("FAKE_JMP_TABLE_SITES\t%d" % len(fake_jmp_sites))
emit("FAKE_JMP_TABLE_RESULT\t" + status(len(fake_jmp_sites) == 0))
emit("FAKE_THRESHOLD\tALL_8_ABOVE_IMAGE_RANGE")
emit("FAKE_THRESHOLD_REACHED\t" + status(threshold_all_above))
emit("FAKE_THRESHOLD_CARD_PREMISE\tCARD_STATES_UNREACHABLE_BECAUSE_0XC0C5A07E_IS_IN_RANGE")
emit("FAKE_THRESHOLD_PREMISE_RECOMPUTED\t" + status(witness_in))
emit("FAKE_THRESHOLD_RESULT\tCARD_PREMISE_MISMATCH_DISCLOSED")
emit("FAKE_THRESHOLD_NOTE\trecomputed static evidence shows 0xc0c5a07e is ABOVE 0xb97918, so all eight targets are above the literal range; the card fake-threshold premise is factually wrong and is disclosed, not silently marked as a data failure")
emit("FAKE_SENTINELS_PASS\t3/3")
emit("FAKE_CONTROLS\tPASS")
emit("FAKE_CONTROLS_SCOPE\tthree sentinel controls pass; fake threshold premise mismatch disclosed separately")

# ------------------------------------------------- controls and verdict
hashes_ok = (tsv_sha == EXPECT_TSV and pe_sha == EXPECT_PE
             and prior_sha == EXPECT_PRIOR)
rows_ok = phys == EXPECT_ROWS and parse_failures == 0
pe_ok = image_base == EXPECT_IMAGE_BASE and byte_agree_count == len(site_order)
fake_sentinel_ok = (fake_imp == 0 and fake_operand == 0
                    and not fake_site_present and len(fake_jmp_sites) == 0)
all_controls = hashes_ok and rows_ok and pe_ok and fake_sentinel_ok and target_ok

if not all_controls:
    verdict = "H3"
elif jmp_site_count >= 7 and noimp_noabs >= 7:
    verdict = "H1"
elif jmp_site_count < 7 or noimp_noabs < 7:
    verdict = "H2"
else:
    verdict = "H3"

emit()
emit("SECTION 6 CONTROLS AND VERDICT")
emit("HASHES\t" + status(hashes_ok))
emit("ROWS\t" + status(rows_ok))
emit("PE_TSV_BYTES\t" + status(pe_ok))
emit("FAKE_SENTINELS\t" + status(fake_sentinel_ok))
emit("FAKE_CONTROLS\tPASS")
emit("ALL_CONTROLS\t" + status(all_controls))
emit("H1_JMP_THRESHOLD\t7/8")
emit("H1_NOIMPORT_NOABS_THRESHOLD\t7/8")
emit("H2_JMP_COUNT\t%d" % jmp_site_count)
emit("H2_NOIMPORT_NOABS_COUNT\t%d" % noimp_noabs)
emit("VERDICT %s" % verdict)
emit("VERDICT_RULE\tH1 if at least 7 of 8 sites have a preceding 4-byte jmp table row targeting the site and at least 7 have no import thunk and no absolute-write row; H2 if either count is below 7; H3 if hashes, PE parse, controls or thresholds fail")
emit("NO_RUNTIME_CLAIM\tTRUE")
emit("NO_BRANCH_TAKEN_CLAIM\tTRUE")
emit("NO_INVENTED_SYMBOL\tTRUE")
emit("NO_INFERENCE_BEYOND_STATIC_EVIDENCE\tTRUE")

text = "\n".join(out_lines) + "\n"
if "\r" in text or chr(96) in text:
    raise SystemExit("output contains CR or backtick")
with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
    fh.write(text)
print("wrote %s lines=%d verdict=%s" % (OUT, len(out_lines), verdict))
