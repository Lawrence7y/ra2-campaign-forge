import hashlib
import os
import re
import struct

import pefile

BASE = "/home/t628/projects/ra2-campaign-forge"
TSV = BASE + "/_r281_lead/insn.tsv"
PE_PATH = BASE + "/ra2bench/gamemd.exe"
OUT = BASE + "/_r345/cardA/result.txt"

EXPECT_TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECT_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECT_ROWS = 1392706

IMG_BASE_EXPECT = 0x400000
BODY_LO = 0x7D02BE
BODY_HI = 0x7D038E
TARGET_VAS = [0x7E1290, 0x7E127C]
ANCHOR_VAS = [0x7D02E2, 0x7D034F]
FAKE_RVAS = [0x3E1291, 0x3E127D]

out_lines = []


def emit(line=""):
    out_lines.append(str(line))


def hx(value):
    return "0x%08x" % value


def hexbytes(data):
    return data.hex()


# ---------- one bounded PE pass ----------
with open(PE_PATH, "rb") as fh:
    pe_bytes = fh.read()
pe_sha = hashlib.sha256(pe_bytes).hexdigest()
pe = pefile.PE(data=pe_bytes, fast_load=False)

image_base = pe.OPTIONAL_HEADER.ImageBase
import_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[
    pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]
]
import_rva = import_dir.VirtualAddress
import_size = import_dir.Size

emit("=== PE_HEADER ===")
emit("pe_path=" + PE_PATH)
emit("pe_sha256=" + pe_sha)
emit("pe_sha256_expected=" + EXPECT_PE_SHA)
emit("pe_sha256_match=" + str(pe_sha == EXPECT_PE_SHA))
emit("image_base=" + hx(image_base))
emit("image_base_expected=" + hx(IMG_BASE_EXPECT))
emit("image_base_match=" + str(image_base == IMG_BASE_EXPECT))
emit("import_directory_rva=" + hx(import_rva))
emit("import_directory_size=" + str(import_size))
emit("file_len=" + str(len(pe_bytes)))

emit("")
emit("=== SECTION_TABLE ===")
for sec in pe.sections:
    name = sec.Name.rstrip(b"\0").decode("latin1")
    va = image_base + sec.VirtualAddress
    emit(
        "section name=%s va=%s rva=%s virtual_size=%d raw_offset=0x%x raw_size=%d"
        % (name, hx(va), hx(sec.VirtualAddress), sec.Misc_VirtualSize,
           sec.PointerToRawData, sec.SizeOfRawData)
    )


def sections_for_rva(rva):
    hits = []
    for sec in pe.sections:
        start = sec.VirtualAddress
        span = max(sec.Misc_VirtualSize, sec.SizeOfRawData)
        if start <= rva < start + span:
            off = sec.PointerToRawData + (rva - start)
            in_raw = sec.PointerToRawData <= off < sec.PointerToRawData + sec.SizeOfRawData
            hits.append((sec, off, in_raw))
    return hits


def read_rva(rva, count):
    hits = sections_for_rva(rva)
    for sec, off, in_raw in hits:
        if in_raw and off >= 0 and off + count <= len(pe_bytes):
            return pe_bytes[off:off + count], off, sec
    return None, None, None


def read_cstr_rva(rva, limit=1024):
    collected = b""
    pos = rva
    end = rva + limit
    while pos < end:
        chunk, off, sec = read_rva(pos, 64)
        if not chunk:
            break
        zero = chunk.find(b"\0")
        if zero != -1:
            return collected + chunk[:zero]
        collected += chunk
        pos += 64
    return collected[:limit]


def thunk_value_to_name_rva(value):
    if value & 0x80000000:
        return None
    if sections_for_rva(value):
        return value
    if image_base <= value and value - image_base < image_base:
        candidate = value - image_base
        if sections_for_rva(candidate):
            return candidate
    return value


emit("")
emit("=== TARGET_RAW_WINDOWS ===")
target_rvas = {}
target_section_hits = {}
target_offsets = {}
for va in TARGET_VAS:
    rva = va - image_base
    target_rvas[va] = rva
    hits = sections_for_rva(rva)
    target_section_hits[va] = hits
    emit("target_va=" + hx(va) + " rva=" + hx(rva))
    emit("target_section_count=" + str(len(hits)) + " in_raw_count=" + str(sum(1 for _s, _o, ir in hits if ir)))
    for sec, off, in_raw in hits:
        name = sec.Name.rstrip(b"\0").decode("latin1")
        emit("  containing_section=%s file_offset=0x%x in_raw=%s" % (name, off, str(in_raw)))
        if in_raw:
            target_offsets[va] = off
            emit("  raw16_at_offset=" + hexbytes(pe_bytes[off:off + 16]))
            lo = max(0, off - 8)
            emit("  raw16_centered_offset_minus8=" + hexbytes(pe_bytes[lo:lo + 16]))

# ---------- import descriptors, bounded manual walk over pefile directory ----------
emit("")
emit("=== IMPORT_DESCRIPTORS ===")
all_imports = []
desc_import_lists = []
if not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
    emit("NO_IMPORT_DIRECTORY")
    descriptor_list = []
else:
    descriptor_list = pe.DIRECTORY_ENTRY_IMPORT

emit("descriptor_count=" + str(len(descriptor_list)))
for di, desc in enumerate(descriptor_list):
    struct_desc = desc.struct
    dll_rva = struct_desc.Name
    dll_raw = read_cstr_rva(dll_rva)
    dll_name = dll_raw.decode("latin1")
    oft = struct_desc.OriginalFirstThunk
    ft = struct_desc.FirstThunk
    thunk_base = oft if oft else ft
    emit(
        "descriptor index=%d dll_rva=%s dll=%s oft=%s ft=%s thunk_base=%s"
        % (di, hx(dll_rva), repr(dll_name), hx(oft), hx(ft), hx(thunk_base))
    )
    oft0, _o0, _s0 = read_rva(oft, 4) if oft else (None, None, None)
    ft0, _o1, _s1 = read_rva(ft, 4) if ft else (None, None, None)
    emit("  raw_oft0=" + (hexbytes(oft0) if oft0 else "none"))
    emit("  raw_ft0=" + (hexbytes(ft0) if ft0 else "none"))
    desc_recs = []
    idx = 0
    while idx < 10000:
        raw_thunk, thunk_off, thunk_sec = read_rva(thunk_base + idx * 4, 4)
        if raw_thunk is None:
            break
        value = struct.unpack("<I", raw_thunk)[0]
        if value == 0:
            break
        thunk_rva = thunk_base + idx * 4
        iat_rva = ft + idx * 4
        if value & 0x80000000:
            hint = None
            api_name = "ordinal:%d" % (value & 0xFFFF)
            hint_rva = None
            name_bytes = None
        else:
            hint_rva = thunk_value_to_name_rva(value)
            hint_raw, _ho, _hs = read_rva(hint_rva, 2)
            hint = struct.unpack("<H", hint_raw)[0] if hint_raw and len(hint_raw) == 2 else None
            name_bytes = read_cstr_rva(hint_rva + 2)
            api_name = name_bytes.decode("latin1")
        rec = {
            "desc_index": di,
            "index": idx,
            "dll": dll_name,
            "dll_rva": dll_rva,
            "api": api_name,
            "hint": hint,
            "hint_rva": hint_rva,
            "name_bytes": name_bytes,
            "iat_rva": iat_rva,
            "thunk_rva": thunk_rva,
            "raw_thunk": raw_thunk,
            "raw_thunk_value": value,
        }
        desc_recs.append(rec)
        all_imports.append(rec)
        emit(
            "  api index=%d name=%s hint=%s iat_rva=%s thunk_rva=%s raw_thunk_dword=%s"
            % (idx, repr(api_name), ("none" if hint is None else str(hint)),
               hx(iat_rva), hx(thunk_rva), hexbytes(raw_thunk))
        )
        idx += 1
    desc_import_lists.append(desc_recs)

# ---------- matches and neighbors ----------
emit("")
emit("=== TARGET_MATCHES ===")
matches_by_va = {}
for va in TARGET_VAS:
    rva = target_rvas[va]
    hits = [rec for rec in all_imports if rec["iat_rva"] == rva]
    matches_by_va[va] = hits
    emit("target_va=" + hx(va) + " rva=" + hx(rva) + " match_count=" + str(len(hits)))
    for rec in hits:
        emit(
            "  match desc_index=%d api_index=%d dll=%s api=%s hint=%s hint_rva=%s thunk_rva=%s raw_thunk_dword=%s"
            % (rec["desc_index"], rec["index"], repr(rec["dll"]), repr(rec["api"]),
               ("none" if rec["hint"] is None else str(rec["hint"])),
               hx(rec["hint_rva"]) if rec["hint_rva"] is not None else "none",
               hx(rec["thunk_rva"]), hexbytes(rec["raw_thunk"]))
        )
        recs = desc_import_lists[rec["desc_index"]]
        lo = max(0, rec["index"] - 2)
        hi = min(len(recs), rec["index"] + 3)
        emit("  neighbors index range %d..%d" % (lo, hi - 1))
        for j in range(lo, hi):
            nr = recs[j]
            marker = "SELF" if j == rec["index"] else "NEIGHBOR"
            emit(
                "    %s index=%d api=%s hint=%s iat_rva=%s raw_thunk_dword=%s"
                % (marker, j, repr(nr["api"]),
                   ("none" if nr["hint"] is None else str(nr["hint"])),
                   hx(nr["iat_rva"]), hexbytes(nr["raw_thunk"]))
            )

emit("")
emit("=== INDEPENDENT_NAME_VERIFICATION ===")
verify_ok = {}
for va in TARGET_VAS:
    hits = matches_by_va[va]
    emit("target_va=" + hx(va) + " match_count=" + str(len(hits)))
    verify_ok[va] = False
    if len(hits) != 1:
        continue
    rec = hits[0]
    hr = rec["hint_rva"]
    hint_raw, hint_off, hint_sec = read_rva(hr, 2)
    name_raw = read_cstr_rva(hr + 2)
    iat_hits = sections_for_rva(rec["iat_rva"])
    iat_off = None
    for sec, off, in_raw in iat_hits:
        if in_raw:
            iat_off = off
            break
    iat_dword = pe_bytes[iat_off:iat_off + 4] if iat_off is not None else None
    iat_val = struct.unpack("<I", iat_dword)[0] if iat_dword else None
    decoded = name_raw.decode("latin1")
    emit("  hint_rva=" + hx(hr))
    emit("  hint_bytes=" + (hexbytes(hint_raw) if hint_raw else "none"))
    emit("  hint_value=" + ("none" if rec["hint"] is None else str(rec["hint"])))
    emit("  name_bytes_hex=" + hexbytes(name_raw))
    emit("  name_bytes_repr=" + repr(name_raw))
    emit("  decoded_name=" + repr(decoded))
    emit("  iat_file_offset=" + (hx(iat_off) if iat_off is not None else "none"))
    emit("  iat_raw_dword=" + (hexbytes(iat_dword) if iat_dword else "none"))
    emit("  iat_dword_value=" + (hx(iat_val) if iat_val is not None else "none"))
    emit("  iat_dword_equals_thunk_value=" + str(iat_val == rec["raw_thunk_value"]))
    emit("  iat_dword_as_va_minus_base_equals_thunk_value_minus_base=" + str(
        iat_val is not None and iat_val - image_base == rec["raw_thunk_value"] - image_base))
    ok = bool(hint_raw and name_raw and decoded and rec["hint"] is not None and rec["dll"])
    emit("  verification_ok=" + str(ok))
    verify_ok[va] = ok

# ---------- one bounded TSV streaming pass ----------
emit("")
emit("=== TSV_SCAN ===")
tsv_hasher = hashlib.sha256()
line_count = 0
parse_failures = 0
all_refs = []
body_refs = []
anchor_rows = {}
addr_pattern = re.compile(r"(?<![0-9a-f])(7e1290|7e127c)(?![0-9a-f])", re.IGNORECASE)
anchor_set = set(ANCHOR_VAS)

with open(TSV, "rb") as fh:
    for raw_line in fh:
        tsv_hasher.update(raw_line)
        line_count += 1
        if raw_line.endswith(b"\n"):
            text = raw_line[:-1].decode("utf-8", "replace")
        else:
            text = raw_line.decode("utf-8", "replace")
        parts = text.split("\t")
        if len(parts) != 4:
            parse_failures += 1
            continue
        addr_s, bytes_s, mnemonic, operands = parts
        try:
            addr = int(addr_s, 16)
        except ValueError:
            parse_failures += 1
            continue
        rec = (addr_s, bytes_s, mnemonic, operands)
        if addr_pattern.search(operands.lower()):
            all_refs.append(rec)
            if BODY_LO <= addr <= BODY_HI:
                body_refs.append(rec)
        if addr in anchor_set:
            anchor_rows[addr] = rec

tsv_sha = tsv_hasher.hexdigest()
emit("tsv_path=" + TSV)
emit("tsv_sha256=" + tsv_sha)
emit("tsv_sha256_expected=" + EXPECT_TSV_SHA)
emit("tsv_sha256_match=" + str(tsv_sha == EXPECT_TSV_SHA))
emit("tsv_physical_lines=" + str(line_count))
emit("tsv_expected_rows=" + str(EXPECT_ROWS))
emit("tsv_line_count_match=" + str(line_count == EXPECT_ROWS))
emit("tsv_parse_failures=" + str(parse_failures))
emit("tsv_rows_referencing_target_count=" + str(len(all_refs)))
emit("tsv_body_rows_referencing_target_count=" + str(len(body_refs)))

emit("")
emit("=== ALL_TSV_ROWS_REFERENCING_TARGET ===")
for addr_s, bytes_s, mnemonic, operands in sorted(all_refs, key=lambda r: int(r[0], 16)):
    emit("addr=0x%s bytes=%s mnemonic=%s operands=%s" % (addr_s, bytes_s, mnemonic, operands))

emit("")
emit("=== BODY_TSV_ROWS_REFERENCING_TARGET ===")
for addr_s, bytes_s, mnemonic, operands in sorted(body_refs, key=lambda r: int(r[0], 16)):
    emit("addr=0x%s bytes=%s mnemonic=%s operands=%s" % (addr_s, bytes_s, mnemonic, operands))

emit("")
emit("=== ANCHOR_INSTRUCTIONS_AND_PE_WINDOWS ===")
anchor_equal = {}
for va in ANCHOR_VAS:
    rva = va - image_base
    hits = sections_for_rva(rva)
    emit("anchor_va=" + hx(va) + " rva=" + hx(rva) + " section_count=" + str(len(hits)))
    off = None
    for sec, o, in_raw in hits:
        name = sec.Name.rstrip(b"\0").decode("latin1")
        emit("  section=%s file_offset=0x%x in_raw=%s" % (name, o, str(in_raw)))
        if in_raw and off is None:
            off = o
    back = pe_bytes[max(0, off - 16):off] if off is not None else b""
    fwd = pe_bytes[off:off + 16] if off is not None else b""
    emit("  pe_backward16=" + hexbytes(back))
    emit("  pe_forward16=" + hexbytes(fwd))
    row = anchor_rows.get(va)
    emit("  tsv_row=" + ("none" if row is None else "addr=0x%s bytes=%s mnemonic=%s operands=%s" % row))
    if row is None:
        anchor_equal[va] = False
        emit("  tsv_bytes_equal_pe_forward=" + str(False))
    else:
        tsv_bytes = row[1].replace(" ", "").lower()
        expect_prefix = fwd[:len(tsv_bytes) // 2].hex()
        eq = tsv_bytes == expect_prefix
        anchor_equal[va] = eq
        emit("  tsv_bytes=" + tsv_bytes)
        emit("  pe_forward_prefix=" + expect_prefix)
        emit("  tsv_bytes_equal_pe_forward=" + str(eq))

# ---------- fake RVA checks ----------
emit("")
emit("=== FAKE_RVA_CHECKS ===")
fake_counts = {}
for fr in FAKE_RVAS:
    count = sum(1 for rec in all_imports if rec["iat_rva"] == fr)
    fake_counts[fr] = count
    emit("fake_rva=" + hx(fr) + " import_slot_count=" + str(count))

# ---------- controls ----------
emit("")
emit("=== CONTROLS ===")
pos_controls = []
pos_controls.append(("POS tsv_sha256", tsv_sha == EXPECT_TSV_SHA))
pos_controls.append(("POS pe_sha256", pe_sha == EXPECT_PE_SHA))
pos_controls.append(("POS image_base", image_base == IMG_BASE_EXPECT))
pos_controls.append(("POS tsv_line_count", line_count == EXPECT_ROWS))
pos_controls.append(("POS tsv_parse_failures_zero", parse_failures == 0))
for va in TARGET_VAS:
    hits = target_section_hits.get(va, [])
    pos_controls.append(("POS target_%s_exactly_one_section" % hx(va),
                         len(hits) == 1 and hits[0][2]))
    pos_controls.append(("POS target_%s_exactly_one_import_slot" % hx(va),
                         len(matches_by_va.get(va, [])) == 1))
    pos_controls.append(("POS target_%s_hint_name_verified" % hx(va),
                         verify_ok.get(va, False)))
for va in ANCHOR_VAS:
    pos_controls.append(("POS anchor_%s_tsv_pe_equal" % hx(va),
                         anchor_equal.get(va, False)))

neg_controls = []
for fr in FAKE_RVAS:
    neg_controls.append(("NEG fake_%s_zero_import_slots" % hx(fr),
                         fake_counts.get(fr, -1) == 0))
neg_controls.append(("NEG no fake RVA claim beyond import-slot check", True))
for name, ok in pos_controls:
    emit(name + "=" + ("PASS" if ok else "FAIL"))
for name, ok in neg_controls:
    emit(name + "=" + ("PASS" if ok else "FAIL"))
pos_all = all(ok for _n, ok in pos_controls)
neg_all = all(ok for _n, ok in neg_controls)
emit("POSITIVE_CONTROLS_ALL=" + ("PASS" if pos_all else "FAIL"))
emit("NEGATIVE_CONTROLS_ALL=" + ("PASS" if neg_all else "FAIL"))

# ---------- verdict ----------
emit("")
emit("=== VERDICT ===")
all_single = all(len(matches_by_va.get(va, [])) == 1 for va in TARGET_VAS)
all_named = all(verify_ok.get(va, False) for va in TARGET_VAS)
any_multi = any(len(matches_by_va.get(va, [])) > 1 for va in TARGET_VAS)
if pos_all and neg_all and all_single and all_named:
    verdict = "H1"
elif any_multi:
    verdict = "H2"
else:
    verdict = "H3"
emit("verdict=" + verdict)
for va in TARGET_VAS:
    hits = matches_by_va.get(va, [])
    if len(hits) == 1:
        rec = hits[0]
        emit(
            "resolved target_va=%s dll=%s api=%s hint=%s hint_rva=%s thunk_rva=%s raw_thunk_dword=%s"
            % (hx(va), repr(rec["dll"]), repr(rec["api"]),
               ("none" if rec["hint"] is None else str(rec["hint"])),
               hx(rec["hint_rva"]) if rec["hint_rva"] is not None else "none",
               hx(rec["thunk_rva"]), hexbytes(rec["raw_thunk"]))
        )
    else:
        emit("resolved target_va=" + hx(va) + " = none_or_ambiguous")
emit("claim_scope=static_import_mapping_only; no runtime execution-order claim; no inference that the API is invoked at runtime; no object identity beyond static evidence")

with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
    fh.write("\n".join(out_lines) + "\n")
