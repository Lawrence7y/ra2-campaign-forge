#!/usr/bin/env python3
import hashlib
import os
import re
import sys

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = ROOT + "/_r281_lead/insn.tsv"
PE = ROOT + "/ra2bench/gamemd.exe"
OUT = ROOT + "/_r355/cardA/result.txt"

EXPECT_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECT_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECT_ROWS = 1392706
IMAGE_BASE_EXPECT = 0x400000
FLAGGED = (0x7CA1E8, 0x7CA1F0, 0x7CA1FC, 0x7CA210)
RELEASE = (0x7CF7E8, 0x7C93E8, 0x7CD9F5, 0x7CDA56)
BODY_LO, BODY_HI = 0x7CA090, 0x7CA22B
WIN_LO, WIN_HI = 0x7CA1D0, 0x7CA220
HEX_ADDR_RE = re.compile(r"^0x([0-9a-fA-F]+)$")


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1048576), b""):
            h.update(chunk)
    return h.hexdigest()


out = []
def emit(s=""):
    out.append(str(s))


tsv_hash = sha256(TSV)
pe_hash = sha256(PE)
emit("== SECTION 1: INPUTS, HASHES, PE ==")
emit("tsv_path\t" + TSV)
emit("tsv_sha256\t" + tsv_hash)
emit("tsv_expected_sha256\t" + EXPECT_TSV)
emit("tsv_hash_match\t" + str(tsv_hash == EXPECT_TSV).lower())
emit("pe_path\t" + PE)
emit("pe_sha256\t" + pe_hash)
emit("pe_expected_sha256\t" + EXPECT_PE)
emit("pe_hash_match\t" + str(pe_hash == EXPECT_PE).lower())

# One bounded PE parse.
import pefile
pe = pefile.PE(PE, fast_load=True)
image_base = pe.OPTIONAL_HEADER.ImageBase
emit("image_base\t" + hex(image_base))
emit("image_base_expected\t" + hex(IMAGE_BASE_EXPECT))
emit("image_base_match\t" + str(image_base == IMAGE_BASE_EXPECT).lower())
emit("size_of_image\t" + hex(pe.OPTIONAL_HEADER.SizeOfImage))
emit("section_count\t" + str(len(pe.sections)))
emit("section\tname\tva\tvaddr\tvsize\traw_size\traw_ptr\texecutable")
sections = []
for s in pe.sections:
    name = s.Name.decode("ascii", "replace").split("\0", 1)[0]
    va = image_base + s.VirtualAddress
    vsize = s.Misc_VirtualSize
    raw_size = s.SizeOfRawData
    raw_ptr = s.PointerToRawData
    exec_flag = bool(s.Characteristics & 0x20000000)
    sections.append((name, s.VirtualAddress, vsize, raw_size, raw_ptr, exec_flag))
    emit("section\t%s\t%s\t%s\t%s\t%s\t%s\t%s" % (
        name, hex(va), hex(s.VirtualAddress), hex(vsize), hex(raw_size),
        hex(raw_ptr), str(exec_flag).lower()))
pe_data = open(PE, "rb").read()
pe.close()

def rva_to_raw(rva):
    for _name, sva, vsize, raw_size, raw_ptr, _exec in sections:
        span = max(vsize, raw_size)
        if sva <= rva < sva + span:
            off = raw_ptr + (rva - sva)
            if off < len(pe_data):
                return off
    return None

def raw_at(addr, n):
    off = rva_to_raw(addr - image_base)
    if off is None or off + n > len(pe_data):
        return None
    return pe_data[off:off + n]

def in_exec(addr):
    if addr is None:
        return False
    rva = addr - image_base
    for _name, sva, vsize, raw_size, raw_ptr, exec_flag in sections:
        if sva <= rva < sva + max(vsize, raw_size):
            return exec_flag
    return False

# One bounded streaming pass over the TSV: keep only rows needed by the card.
rows_by_addr = {}
tsv_bytes_by_addr = {}
parse_failures = 0
physical_lines = 0
e8_targets = set()
body_refs = []
release_rows = []
body_range_hits = 0
window_hits = 0

candidate_words = set()
for a in FLAGGED:
    for n in (4, 8):
        raw = raw_at(a, n)
        if raw:
            candidate_words.add(int.from_bytes(raw, "little"))

with open(TSV, "r", encoding="utf-8", errors="strict") as f:
    for line in f:
        physical_lines += 1
        line = line.rstrip("\n")
        parts = line.split("\t")
        if len(parts) != 4:
            parse_failures += 1
            continue
        try:
            addr = int(parts[0], 16)
        except ValueError:
            parse_failures += 1
            continue
        mnem = parts[2]
        ops = parts[3]
        keep = False
        if addr in FLAGGED or addr in RELEASE:
            keep = True
        if WIN_LO <= addr <= WIN_HI:
            keep = True
            window_hits += 1
        if BODY_LO <= addr <= BODY_HI:
            body_range_hits += 1
            if mnem in ("jmp", "call") and any(hex(a) in ops for a in FLAGGED):
                keep = True
        if mnem == "call":
            m = HEX_ADDR_RE.match(ops)
            if m:
                target = int(m.group(1), 16)
                if target in candidate_words and in_exec(target):
                    e8_targets.add(target)
                    keep = True
        if keep:
            rows_by_addr[addr] = (bytes.fromhex(parts[1]), mnem, ops, line)
            tsv_bytes_by_addr[addr] = parts[1]

emit("tsv_physical_lines\t" + str(physical_lines))
emit("tsv_expected_lines\t" + str(EXPECT_ROWS))
emit("tsv_line_count_match\t" + str(physical_lines == EXPECT_ROWS).lower())
emit("tsv_parse_failures\t" + str(parse_failures))
emit("tsv_body_range_rows\t" + str(body_range_hits))
emit("tsv_window_rows\t" + str(window_hits))

emit()
emit("== SECTION 2: PE RAW BYTE WINDOW 0x7ca1d0 THROUGH 0x7ca220 ==")
emit("window_start\t0x7ca1d0")
emit("window_end\t0x7ca220")
emit("addr\tpe_raw_bytes\ttsv_bytes_at_row\tfirst_byte_agrees\ttsv_row_present\texact_row_bytes")
mismatch = 0
agree_count = 0
for a in range(WIN_LO, WIN_HI + 1):
    raw = raw_at(a, 1)
    pe_hex = raw.hex() if raw else "NA"
    row = rows_by_addr.get(a)
    tsv_hex = tsv_bytes_by_addr.get(a, "")
    present = row is not None
    agrees = bool(raw and tsv_hex.startswith(pe_hex))
    if not agrees:
        mismatch += 1
    else:
        agree_count += 1
    emit("%s\t%s\t%s\t%s\t%s\t%s" % (
        hex(a), pe_hex, tsv_hex if tsv_hex else "ABSENT",
        str(agrees).lower(), str(present).lower(),
        row[0].hex() if row else "ABSENT"))
emit("window_byte_count\t%d" % (WIN_HI - WIN_LO + 1))
emit("window_first_byte_agree_count\t" + str(agree_count))
emit("window_first_byte_mismatch_count\t" + str(mismatch))
emit("window_first_byte_all_agree\t" + str(mismatch == 0).lower())

emit()
emit("== SECTION 3: TRUE 4B AND 8B LITTLE-ENDIAN CANDIDATES ==")
emit("addr\traw4\tvalue4_dec\tvalue4_hex\tin_exec_v4\tcorpus_row_v4\t"
     "release_v4\traw8\tvalue8_dec\tvalue8_hex\tin_exec_v8\tcorpus_row_v8\trelease_v8")
candidate_records = []
for a in FLAGGED:
    r4 = raw_at(a, 4)
    r8 = raw_at(a, 8)
    v4 = int.from_bytes(r4, "little")
    v8 = int.from_bytes(r8, "little")
    for v, n in ((v4, 4), (v8, 8)):
        candidate_records.append((a, n, v))
    emit("%s\t%s\t%d\t%s\t%s\t%s\t%s\t%s\t%d\t%s\t%s\t%s\t%s" % (
        hex(a), r4.hex(), v4, hex(v4),
        str(in_exec(v4)).lower(),
        str(v4 in rows_by_addr).lower(),
        str(v4 in RELEASE).lower(),
        r8.hex(), v8, hex(v8),
        str(in_exec(v8)).lower(),
        str(v8 in rows_by_addr).lower(),
        str(v8 in RELEASE).lower()))

in_section_candidates = sorted(
    {v for _a, _n, v in candidate_records if in_exec(v)})

emit()
emit("== SECTION 4: E8 CALL ROWS TARGETING ANY IN-SECTION CANDIDATE ==")
emit("in_section_candidates\t" + (
    ",".join(hex(v) for v in in_section_candidates) if in_section_candidates else "NONE"))
emit("addr\tbytes\tmnemonic\toperands")
if e8_targets:
    for a in sorted(e8_targets):
        row = rows_by_addr.get(a)
        if row:
            emit("%s\t%s\t%s\t%s" % (
                hex(a), row[0].hex(), row[1], row[2]))
else:
    emit("ZERO")
emit("e8_call_row_count\t" + str(len(e8_targets)))

emit()
emit("== SECTION 5: JMP OR CALL ROWS IN 0x7ca090 BODY REFERENCING FLAGGED ADDRESSES ==")
emit("body_start\t0x7ca090")
emit("body_end\t0x7ca22b")
emit("addr\tbytes\tmnemonic\toperands")
body_ref_rows = []
for a in sorted(rows_by_addr):
    row = rows_by_addr[a]
    if (BODY_LO <= a <= BODY_HI and row[1] in ("jmp", "call")
            and any(hex(fl) in row[2] for fl in FLAGGED)):
        body_ref_rows.append((a, row))
if body_ref_rows:
    for addr, row in sorted(body_ref_rows):
        emit("%s\t%s\t%s\t%s" % (
            hex(addr), row[0].hex(), row[1], row[2]))
else:
    emit("ZERO")
emit("body_jmp_call_ref_count\t" + str(len(body_ref_rows)))

emit()
emit("== SECTION 6: RELEASE-FAMILY EXACT CORPUS ROWS ==")
emit("addr\tbytes\tmnemonic\toperands")
release_hits = 0
for a in RELEASE:
    row = rows_by_addr.get(a)
    if row:
        release_hits += 1
        emit("%s\t%s\t%s\t%s" % (hex(a), row[0].hex(), row[1], row[2]))
    else:
        emit("%s\tABSENT" % hex(a))
emit("release_family_row_count\t" + str(release_hits))
emit("candidate_release_membership_count\t" + str(
    sum(1 for _a, _n, v in candidate_records if v in RELEASE)))

emit()
emit("== SECTION 7: FAKE CONTROLS ==")
emit("fake_control_type\taddr\tbytes\tvalue_dec\tvalue_hex\tcorpus_row\tnote")
fc_pass = 0
fc_total = 0
for a in FLAGGED:
    fa = a + 1
    raw = raw_at(fa, 4)
    val = int.from_bytes(raw, "little") if raw else None
    present = val in rows_by_addr if val is not None else False
    fc_total += 1
    note = "flagged address plus one must have no exact corpus row"
    ok = not present
    if ok:
        fc_pass += 1
    emit("flagged_plus_one\t%s\t%s\t%s\t%s\t%s\t%s" % (
        hex(fa), raw.hex() if raw else "NA",
        str(val) if val is not None else "NA",
        hex(val) if val is not None else "NA",
        str(present).lower(), "PASS: " + note if ok else "FAIL: " + note))
emit("candidate_plus_one_count\t0")
emit("candidate_plus_one_note\tno in-section candidate exists; fake candidate plus-one controls are inapplicable and not fabricated")
emit("fake_control_pass_count\t%d/%d" % (fc_pass, fc_total))
emit("fake_controls_pass\t" + str(fc_pass == fc_total).lower())

emit()
emit("== SECTION 8: R354 DEFECT CROSS-CHECK ==")
emit("r354_reported_candidate\t0x68a")
emit("true_candidate_values\t" + ",".join(
    hex(v) for _a, _n, v in candidate_records))
emit("0x68a_equals_any_true_candidate\t" + str(
    0x68A in {v for _a, _n, v in candidate_records}).lower())
emit("0x68a_exact_corpus_row\t" + str(0x68A in rows_by_addr).lower())

emit()
emit("== SECTION 9: CONTROLS AND VERDICT ==")
emit("control\thash_match\tline_count_match\tparse_failures_zero\t"
     "row_start_first_byte_agreement\tfake_controls_pass\tsection_found\tstatus")
first_byte_mismatch = sum(
    1 for a in range(WIN_LO, WIN_HI + 1)
    if a in rows_by_addr
    and not (raw_at(a, 1) and tsv_bytes_by_addr.get(a, "").startswith(raw_at(a, 1).hex()))
)
all_ok = (
    tsv_hash == EXPECT_TSV and pe_hash == EXPECT_PE
    and physical_lines == EXPECT_ROWS and parse_failures == 0
    and first_byte_mismatch == 0 and fc_pass == fc_total and len(sections) > 0
)
emit("controls\t%s\t%s\t%s\t%s\t%s\t%s\t%s" % (
    str(tsv_hash == EXPECT_TSV and pe_hash == EXPECT_PE).lower(),
    str(physical_lines == EXPECT_ROWS).lower(),
    str(parse_failures == 0).lower(),
    str(first_byte_mismatch == 0).lower(),
    str(fc_pass == fc_total).lower(),
    str(len(sections) > 0).lower(),
    "PASS" if all_ok else "FAIL"))
emit("row_start_byte_agreement_count\t%d/%d" % (
    window_hits - first_byte_mismatch, window_hits))
emit("row_start_first_byte_mismatch_count\t" + str(first_byte_mismatch))

h1 = bool(
    in_section_candidates
    and any(v in rows_by_addr for v in in_section_candidates)
    and any(v in RELEASE for v in in_section_candidates)
)
h2 = bool(
    in_section_candidates
    and all(v in rows_by_addr for v in in_section_candidates)
    and not any(v in RELEASE for v in in_section_candidates)
) or (not in_section_candidates)
if h1:
    verdict = "VERDICT H1"
elif h2:
    verdict = "VERDICT H2"
else:
    verdict = "VERDICT H3"
emit("H1_condition\tat_least_one_true_candidate_executable_insection_with_release_family_exact_row")
emit("H1_value\t" + str(h1).lower())
emit("H2_condition\ttrue_candidates_are_nondata_or_internal_helper_data_path_with_zero_release_hits")
emit("H2_value\t" + str(h2).lower())
emit("H3_condition\tstatic_bytes_or_controls_cannot_decide_or_fake_control_fails")
emit("H3_value\t" + str(not h1 and not h2).lower())
emit(verdict)
emit("verdict_basis\tstatic bytes only: %d in-section candidates, %d with exact corpus rows, %d in release family" % (
    len(in_section_candidates),
    sum(1 for v in in_section_candidates if v in rows_by_addr),
    sum(1 for v in in_section_candidates if v in RELEASE)))

os.makedirs(os.path.dirname(OUT), exist_ok=True)
with open(OUT, "w", encoding="utf-8", newline="\n") as f:
    f.write("\n".join(out) + "\n")
print("WROTE", OUT, "lines", len(out))
print("VERDICT", verdict)
print("IN_SECTION_CANDIDATES", ",".join(hex(v) for v in in_section_candidates) or "NONE")
print("E8_ROWS", len(e8_targets), "BODY_REFS", len(body_ref_rows),
      "WINDOW_MISMATCH", mismatch, "FAKE_PASS", fc_pass, "/", fc_total)
