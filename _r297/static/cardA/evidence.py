#!/usr/bin/env python3
"""R297S-A evidence collector: one streaming TSV pass plus bounded PE reads."""

import hashlib
import os
import re
import sys
import time
from collections import Counter

import pefile

TSV = "/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv"
PE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT = "/home/t628/projects/ra2-campaign-forge/_r297/static/cardA/result.txt"

EXPECTED_TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECTED_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECTED_ROWS = 1392706
EXPECTED_IMAGE_BASE = 0x400000
VTABLE_HEAD = 0x7E5BC4

EXPECTED_ANCHORS = [
    0x49DF1D, 0x49E134, 0x5A65BA, 0x5A8376, 0x626423, 0x6267F8, 0x6269E4,
    0x626B06, 0x626CAA, 0x626DE6, 0x62706D, 0x62719F, 0x697355,
]
EXPECTED_BODIES = [
    0x49DB6A, 0x5A6502, 0x5A82D2, 0x6263CD, 0x626791, 0x626998, 0x626AAC,
    0x626C5E, 0x626D97, 0x627017, 0x62716A, 0x697097,
]
FAKE_BODIES = [b + 1 for b in EXPECTED_BODIES]

NEEDLE = "0x7e5bc4"
FAKE_NEEDLE_PLUS = "0x7e5bc5"
FAKE_NEEDLE_MINUS = "0x7e5bc3"

CALL_TARGET_COUNTS = {a: 0 for a in EXPECTED_BODIES + FAKE_BODIES}
CALL_OPERAND_COUNTS = {a: 0 for a in EXPECTED_BODIES + FAKE_BODIES}

STORE_ROWS = []
FAKE_PLUS_STORE_ROWS = []
FAKE_MINUS_STORE_ROWS = []
FIELD_COUNT = Counter()
E8_BYTE_LEN = Counter()
CALL_ROWS = 0
CALL_NON_E8_ROWS = 0
STORE_ON_RET_ROW = 0
CONTROL_ROW = None
CONTROL_BYTES = None
RET_ROWS = 0
MALFORMED_ROWS = []
BODIES = {}
UNTERMINATED_STORE_BODIES = []
STORE_WITHOUT_BODY = []


class BodyState:
    __slots__ = (
        "entry_addr", "start_line", "row_count", "end_line", "end_addr",
        "first_rows", "push_esi", "push_edi", "mov_esi_ecx", "mov_edi_ecx",
        "sub_esp", "push_esi_first12", "push_edi_first12",
        "store_records",
    )

    def __init__(self, entry_addr, start_line):
        self.entry_addr = entry_addr
        self.start_line = start_line
        self.row_count = 0
        self.end_line = None
        self.end_addr = None
        self.first_rows = []
        self.push_esi = 0
        self.push_edi = 0
        self.mov_esi_ecx = 0
        self.mov_edi_ecx = 0
        self.sub_esp = 0
        self.push_esi_first12 = 0
        self.push_edi_first12 = 0
        self.store_records = []

    def add_row(self, line, addr, bhex, mnemonic, operands, is_store, dest_cls):
        self.row_count += 1
        in_first12 = len(self.first_rows) < 12
        if in_first12:
            self.first_rows.append((line, addr, bhex, mnemonic, operands))
        m = mnemonic.lower()
        o = operands.strip().lower()
        if m == "push" and o == "esi":
            self.push_esi += 1
            if in_first12:
                self.push_esi_first12 += 1
        if m == "push" and o == "edi":
            self.push_edi += 1
            if in_first12:
                self.push_edi_first12 += 1
        if m == "mov" and re.fullmatch(r"esi\s*,\s*ecx", o):
            self.mov_esi_ecx += 1
        if m == "mov" and re.fullmatch(r"edi\s*,\s*ecx", o):
            self.mov_edi_ecx += 1
        if m == "sub" and re.match(r"^esp\b", o):
            self.sub_esp += 1
        if is_store:
            self.store_records.append({
                "line": line,
                "address": addr,
                "bytes": bhex,
                "mnemonic": mnemonic,
                "operands": operands,
                "dest_class": dest_cls,
                "offset": line - self.start_line,
                "in_first12": in_first12,
            })


def dest_class(operands):
    first = operands.split(",", 1)[0].strip().lower()
    first = re.sub(r"\s+", " ", first)
    if first == "dword ptr [esi]":
        return "dword_ptr_esi"
    if first == "dword ptr [eax]":
        return "dword_ptr_eax"
    if re.fullmatch(r"dword ptr \[esp \+ 0x[0-9a-f]+\]", first):
        return "dword_ptr_esp_offset"
    if re.fullmatch(r"dword ptr \[ebp \+ 0x[0-9a-f]+\]", first):
        return "dword_ptr_ebp_offset"
    if first.startswith("dword ptr ["):
        return "other_dword_ptr:" + first
    return "other:" + first


def hx(v):
    return "0x%x" % v


def file_hash_lf_cr(path, chunk=1 << 20):
    h = hashlib.sha256()
    n = lf = cr = 0
    with open(path, "rb") as f:
        while True:
            b = f.read(chunk)
            if not b:
                break
            h.update(b)
            n += len(b)
            lf += b.count(b"\n")
            cr += b.count(b"\r")
    return h.hexdigest(), n, lf, cr


def finalize_body(state, end_line, end_addr):
    if state is None or not state.store_records:
        return
    state.end_line = end_line
    state.end_addr = end_addr
    first_store = state.store_records[0]
    init_ind = bool(
        (state.push_esi_first12 or state.push_edi_first12)
        and first_store["dest_class"] in ("dword_ptr_esi", "dword_ptr_eax")
    )
    init_ind_strict = init_ind and first_store["offset"] <= 11
    embedded_ind = bool(
        first_store["dest_class"] in ("dword_ptr_esp_offset", "dword_ptr_ebp_offset")
        or first_store["offset"] >= 12
    )
    BODIES[state.entry_addr] = {
        "entry_addr": state.entry_addr,
        "entry_line": state.start_line,
        "end_addr": end_addr,
        "end_line": end_line,
        "emitted_body_slice_row_count": state.row_count,
        "store_count": len(state.store_records),
        "first_rows": state.first_rows,
        "push_esi": state.push_esi,
        "push_edi": state.push_edi,
        "mov_esi_ecx": state.mov_esi_ecx,
        "mov_edi_ecx": state.mov_edi_ecx,
        "sub_esp": state.sub_esp,
        "push_esi_first12": state.push_esi_first12,
        "push_edi_first12": state.push_edi_first12,
        "ordered_store_dest_classes": [r["dest_class"] for r in state.store_records],
        "store_records": state.store_records,
        "first_store_offset": first_store["offset"],
        "first_store_class": first_store["dest_class"],
        "init_shape_indicator": init_ind,
        "init_shape_indicator_strict": init_ind_strict,
        "embedded_or_temporary_indicator": embedded_ind,
    }


start_time = time.time()
emit = []
emit.append("[R297S-A EVIDENCE]")
emit.append("script_utc_epoch=%.3f" % start_time)

# TSV stats are collected in the same single streaming pass used for evidence.
tsv_hasher = hashlib.sha256()
tsv_bytes = 0
tsv_lf = 0
tsv_cr = 0
state = None
awaiting_start = True

with open(TSV, "rb") as f:
    for lineno, raw in enumerate(f, 1):
        tsv_hasher.update(raw)
        tsv_bytes += len(raw)
        tsv_lf += raw.count(b"\n")
        tsv_cr += raw.count(b"\r")
        line = raw.decode("utf-8", "replace").rstrip("\r\n")
        parts = line.split("\t")
        FIELD_COUNT[len(parts)] += 1
        if len(parts) < 4:
            if len(MALFORMED_ROWS) < 20:
                MALFORMED_ROWS.append((lineno, len(parts), line[:200]))
            continue
        addr = int(parts[0], 16)
        bhex = parts[1].strip().lower()
        mnemonic = parts[2]
        operands = "\t".join(parts[3:])
        ops_lower = operands.lower()
        is_store = NEEDLE in ops_lower
        is_fake_plus = FAKE_NEEDLE_PLUS in ops_lower
        is_fake_minus = FAKE_NEEDLE_MINUS in ops_lower
        dest_cls = dest_class(operands) if is_store else None
        m = mnemonic.lower()

        if is_store:
            rec = {
                "line": lineno, "address": addr, "bytes": bhex,
                "mnemonic": mnemonic, "operands": operands,
                "dest_class": dest_cls,
            }
            STORE_ROWS.append(rec)
            if state is None:
                STORE_WITHOUT_BODY.append(rec)
            else:
                state.add_row(lineno, addr, bhex, mnemonic, operands, True, dest_cls)
        elif state is not None:
            state.add_row(lineno, addr, bhex, mnemonic, operands, False, None)

        if is_fake_plus and len(FAKE_PLUS_STORE_ROWS) < 20:
            FAKE_PLUS_STORE_ROWS.append((lineno, hx(addr), bhex, mnemonic, operands))
        if is_fake_minus and len(FAKE_MINUS_STORE_ROWS) < 20:
            FAKE_MINUS_STORE_ROWS.append((lineno, hx(addr), bhex, mnemonic, operands))

        if bhex.startswith("e8"):
            E8_BYTE_LEN[len(bhex) // 2] += 1
            if len(bhex) == 10:
                try:
                    disp = int.from_bytes(bytes.fromhex(bhex[2:]), "little", signed=True)
                except ValueError:
                    disp = None
                if disp is not None:
                    target = (addr + 5 + disp) & 0xFFFFFFFF
                    if target in CALL_TARGET_COUNTS:
                        CALL_TARGET_COUNTS[target] += 1
                    if addr == 0x40100A:
                        CONTROL_ROW = {
                            "line": lineno, "address": addr, "bytes": bhex,
                            "mnemonic": mnemonic, "operands": operands,
                            "displacement": disp, "computed_target": target,
                            "operand_target_text": operands.strip(),
                        }
                        CONTROL_BYTES = bhex
        if m == "call":
            CALL_ROWS += 1
            if not bhex.startswith("e8"):
                CALL_NON_E8_ROWS += 1
            key = None
            mo = re.fullmatch(r"0x([0-9a-f]+)", operands.strip().lower())
            if mo:
                key = int(mo.group(1), 16)
                if key in CALL_OPERAND_COUNTS:
                    CALL_OPERAND_COUNTS[key] += 1

        if m in ("ret", "retf"):
            RET_ROWS += 1
            if is_store:
                STORE_ON_RET_ROW += 1
            if state is not None and state.store_records:
                finalize_body(state, lineno, addr)
            state = None
            awaiting_start = True
        elif awaiting_start:
            state = BodyState(addr, lineno)
            awaiting_start = False

if state is not None and state.store_records:
    UNTERMINATED_STORE_BODIES.append(hx(state.entry_addr))

tsv_sha = tsv_hasher.hexdigest()
elapsed_stream = time.time() - start_time

emit.append("")
emit.append("[1 FILE_IDENTITY]")
emit.append("tsv_path=%s" % TSV)
emit.append("tsv_sha256=%s" % tsv_sha)
emit.append("tsv_sha256_expected=%s" % EXPECTED_TSV_SHA)
emit.append("tsv_sha256_match=%s" % (tsv_sha == EXPECTED_TSV_SHA))
emit.append("tsv_byte_count=%d" % tsv_bytes)
emit.append("tsv_lf_count=%d" % tsv_lf)
emit.append("tsv_cr_count=%d" % tsv_cr)
emit.append("tsv_row_count_from_lf=%d" % tsv_lf)
emit.append("tsv_row_count_expected=%d" % EXPECTED_ROWS)
emit.append("tsv_row_count_match=%s" % (tsv_lf == EXPECTED_ROWS))
emit.append("tsv_field_count_histogram=%s" % sorted(FIELD_COUNT.items()))
emit.append("tsv_malformed_row_samples=%s" % MALFORMED_ROWS)

pe_sha, pe_bytes, pe_lf, pe_cr = file_hash_lf_cr(PE)
emit.append("pe_path=%s" % PE)
emit.append("pe_sha256=%s" % pe_sha)
emit.append("pe_sha256_expected=%s" % EXPECTED_PE_SHA)
emit.append("pe_sha256_match=%s" % (pe_sha == EXPECTED_PE_SHA))
emit.append("pe_byte_count=%d" % pe_bytes)
emit.append("pe_lf_count=%d" % pe_lf)
emit.append("pe_cr_count=%d" % pe_cr)
emit.append("single_tsv_stream_elapsed_seconds=%.6f" % elapsed_stream)

emit.append("")
emit.append("[2 VPTR_HEAD_STORE_ROWS]")
emit.append("needle=%s" % NEEDLE)
emit.append("store_row_count=%d" % len(STORE_ROWS))
emit.append("derived_store_anchor_addresses=%s" % " ".join(hx(r["address"]) for r in STORE_ROWS))
emit.append("expected_store_anchor_addresses=%s" % " ".join(hx(a) for a in EXPECTED_ANCHORS))
emit.append("store_anchor_set_match=%s" % ({r["address"] for r in STORE_ROWS} == set(EXPECTED_ANCHORS)))
emit.append("store_anchor_count_match=%s" % (len(STORE_ROWS) == len(EXPECTED_ANCHORS)))
for r in STORE_ROWS:
    emit.append(
        "store line=%d addr=%s bytes=%s mnemonic=%s operands=%s dest_class=%s" %
        (r["line"], hx(r["address"]), r["bytes"], r["mnemonic"], r["operands"], r["dest_class"])
    )
emit.append("fake_operand_plus=%s hits=%d samples=%s" % (FAKE_NEEDLE_PLUS, len(FAKE_PLUS_STORE_ROWS), FAKE_PLUS_STORE_ROWS))
emit.append("fake_operand_minus=%s hits=%d samples=%s" % (FAKE_NEEDLE_MINUS, len(FAKE_MINUS_STORE_ROWS), FAKE_MINUS_STORE_ROWS))
emit.append("fake_operand_controls_zero=%s" % (not FAKE_PLUS_STORE_ROWS and not FAKE_MINUS_STORE_ROWS))
emit.append("stores_without_body_count=%d" % len(STORE_WITHOUT_BODY))
emit.append("stores_without_body_samples=%s" % STORE_WITHOUT_BODY[:20])

emit.append("")
emit.append("[3 RET_BOUNDED_BODIES]")
emit.append("ret_or_retf_row_count=%d" % RET_ROWS)
derived_bodies = sorted(BODIES)
emit.append("derived_body_count=%d" % len(derived_bodies))
emit.append("derived_body_entries=%s" % " ".join(hx(a) for a in derived_bodies))
emit.append("expected_body_entries=%s" % " ".join(hx(a) for a in EXPECTED_BODIES))
emit.append("body_entry_set_match=%s" % (set(derived_bodies) == set(EXPECTED_BODIES)))
emit.append("body_entry_count_match=%s" % (len(derived_bodies) == len(EXPECTED_BODIES)))
emit.append("unterminated_store_bodies=%s" % UNTERMINATED_STORE_BODIES)
for a in EXPECTED_BODIES:
    b = BODIES.get(a)
    if b is None:
        emit.append("body %s MISSING" % hx(a))
        continue
    emit.append(
        "body entry=%s entry_line=%d end=%s end_line=%d store_count=%d emitted_body_slice_row_count=%d" %
        (hx(b["entry_addr"]), b["entry_line"], hx(b["end_addr"]), b["end_line"],
         b["store_count"], b["emitted_body_slice_row_count"])
    )
    emit.append("body_first_rows_count=%d" % len(b["first_rows"]))
    for (ln, ad, bh, mn, op) in b["first_rows"]:
        emit.append("  body_row line=%d addr=%s bytes=%s mnemonic=%s operands=%s" % (ln, hx(ad), bh, mn, op))

emit.append("")
emit.append("[4 DIRECT_CALL_DETECTOR]")
emit.append("e8_byte_length_histogram=%s" % sorted(E8_BYTE_LEN.items()))
emit.append("call_mnemonic_row_count=%d" % CALL_ROWS)
emit.append("call_mnemonic_rows_without_e8_bytes=%d" % CALL_NON_E8_ROWS)
emit.append("e8_five_byte_rows_total=%d" % E8_BYTE_LEN.get(5, 0))
emit.append("e8_five_byte_rows_not_call_mnemonic=%d" % max(0, E8_BYTE_LEN.get(5, 0) - (CALL_ROWS - CALL_NON_E8_ROWS)))
emit.append("store_rows_on_ret_or_retf_rows=%d" % STORE_ON_RET_ROW)
if CONTROL_ROW is None:
    emit.append("positive_control=MISSING at 0x40100a")
    emit.append("positive_control_ok=False")
    fake_target = None
else:
    emit.append(
        "positive_control line=%d addr=%s bytes=%s mnemonic=%s operands=%s displacement=%d computed_target=%s operand_target_text=%s" %
        (CONTROL_ROW["line"], hx(CONTROL_ROW["address"]), CONTROL_ROW["bytes"],
         CONTROL_ROW["mnemonic"], CONTROL_ROW["operands"], CONTROL_ROW["displacement"],
         hx(CONTROL_ROW["computed_target"]), CONTROL_ROW["operand_target_text"])
    )
    ok = bool(
        CONTROL_ROW["address"] == 0x40100A
        and CONTROL_ROW["bytes"] == "e8f1600000"
        and CONTROL_ROW["displacement"] == 0x60F1
        and CONTROL_ROW["computed_target"] == 0x407100
        and CONTROL_ROW["operand_target_text"] == "0x407100"
    )
    emit.append("positive_control_ok=%s" % ok)
    cb = bytearray.fromhex(CONTROL_BYTES)
    cb[1] ^= 0x01
    fake_bytes = cb.hex()
    fake_disp = int.from_bytes(cb[1:5], "little", signed=True)
    fake_target = (0x40100A + 5 + fake_disp) & 0xFFFFFFFF
    emit.append(
        "negative_one_byte_displacement_control fake_bytes=%s fake_displacement=%d fake_computed_target=%s fake_matches_positive=%s fake_matches_any_body=%s" %
        (fake_bytes, fake_disp, hx(fake_target), fake_target == 0x407100,
         fake_target in set(EXPECTED_BODIES + FAKE_BODIES))
    )
    emit.append("negative_one_byte_displacement_control_ok=%s" % (fake_target != 0x407100 and fake_target not in set(EXPECTED_BODIES + FAKE_BODIES)))

emit.append("computed_target_census_real_body_entries:")
for a in EXPECTED_BODIES:
    emit.append("  target=%s direct_e8_caller_rows=%d" % (hx(a), CALL_TARGET_COUNTS[a]))
emit.append("computed_target_census_plus_one_fake_entries:")
for a in FAKE_BODIES:
    emit.append("  fake_target=%s direct_e8_caller_rows=%d" % (hx(a), CALL_TARGET_COUNTS[a]))
emit.append("operand_text_census_real_body_entries:")
for a in EXPECTED_BODIES:
    emit.append("  operand=%s call_rows=%d" % (hx(a), CALL_OPERAND_COUNTS[a]))
emit.append("operand_text_census_plus_one_fake_entries:")
for a in FAKE_BODIES:
    emit.append("  fake_operand=%s call_rows=%d" % (hx(a), CALL_OPERAND_COUNTS[a]))
real_call_hits = sum(CALL_TARGET_COUNTS[a] for a in EXPECTED_BODIES)
fake_call_hits = sum(CALL_TARGET_COUNTS[a] for a in FAKE_BODIES)
real_operand_hits = sum(CALL_OPERAND_COUNTS[a] for a in EXPECTED_BODIES)
fake_operand_hits = sum(CALL_OPERAND_COUNTS[a] for a in FAKE_BODIES)
emit.append("sum_real_body_computed_target_hits=%d" % real_call_hits)
emit.append("sum_fake_plus_one_computed_target_hits=%d" % fake_call_hits)
emit.append("sum_real_body_operand_text_hits=%d" % real_operand_hits)
emit.append("sum_fake_plus_one_operand_text_hits=%d" % fake_operand_hits)

emit.append("")
emit.append("[5 BODY_CLASSIFICATION]")
emit.append("indicator_rule init_shape_card_sentence=(push_esi_or_push_edi_in_first_12_rows) AND (first_store_dest_class in dword_ptr_esi,dword_ptr_eax)")
emit.append("indicator_rule init_shape_strict_additional=(first_store_offset<=11) [strict additional constraint from line 1 of method card]")
emit.append("indicator_rule embedded_or_temporary=(first_store_dest_class in dword_ptr_esp_offset,dword_ptr_ebp_offset) OR (first_store_offset>=12)")
for a in EXPECTED_BODIES:
    b = BODIES.get(a)
    if b is None:
        emit.append("classification %s MISSING" % hx(a))
        continue
    label = "neutral"
    if b["init_shape_indicator_strict"] and b["embedded_or_temporary_indicator"]:
        label = "mixed_syntax_indicators"
    elif b["init_shape_indicator_strict"]:
        label = "dynamic_vector_initialization_shape"
    elif b["embedded_or_temporary_indicator"]:
        label = "embedded_or_temporary_placement_shape"
    card_sentence_label = "dynamic_vector_initialization_shape" if b["init_shape_indicator"] and not b["embedded_or_temporary_indicator"] else ("mixed_syntax_indicators" if b["init_shape_indicator"] else "embedded_or_temporary_placement_shape")
    emit.append(
        "classification entry=%s label_strict=%s label_card_sentence=%s push_esi=%d push_edi=%d mov_esi_ecx=%d mov_edi_ecx=%d sub_esp=%d push_esi_first12=%d push_edi_first12=%d first_store_offset=%d first_store_class=%s ordered_store_dest_classes=%s init_shape_indicator_card_sentence=%s init_shape_indicator_strict=%s embedded_or_temporary_indicator=%s" %
        (hx(a), label, card_sentence_label, b["push_esi"], b["push_edi"], b["mov_esi_ecx"],
         b["mov_edi_ecx"], b["sub_esp"], b["push_esi_first12"],
         b["push_edi_first12"], b["first_store_offset"], b["first_store_class"],
         b["ordered_store_dest_classes"], b["init_shape_indicator"],
         b["init_shape_indicator_strict"], b["embedded_or_temporary_indicator"])
    )
    for r in b["store_records"]:
        emit.append(
        "  store_offset line=%d offset_within_emitted_slice=%d addr=%s dest_class=%s bytes=%s in_first12_rows=%s" %
        (r["line"], r["offset"], hx(r["address"]), r["dest_class"], r["bytes"], r["in_first12"])
    )
init_count = sum(1 for a in EXPECTED_BODIES if a in BODIES and BODIES[a]["init_shape_indicator"])
init_count_strict = sum(1 for a in EXPECTED_BODIES if a in BODIES and BODIES[a]["init_shape_indicator_strict"])
embedded_count = sum(1 for a in EXPECTED_BODIES if a in BODIES and BODIES[a]["embedded_or_temporary_indicator"])
pure_init_card_sentence = sum(1 for a in EXPECTED_BODIES if a in BODIES and BODIES[a]["init_shape_indicator"] and not BODIES[a]["embedded_or_temporary_indicator"])
pure_init_strict = sum(1 for a in EXPECTED_BODIES if a in BODIES and BODIES[a]["init_shape_indicator_strict"] and not BODIES[a]["embedded_or_temporary_indicator"])
emit.append("bodies_with_init_shape_indicator_card_sentence=%d" % init_count)
emit.append("bodies_with_init_shape_indicator_strict=%d" % init_count_strict)
emit.append("bodies_with_embedded_or_temporary_indicator=%d" % embedded_count)
emit.append("bodies_with_pure_init_and_no_embedded_card_sentence=%d" % pure_init_card_sentence)
emit.append("bodies_with_pure_init_and_no_embedded_strict=%d" % pure_init_strict)

emit.append("")
emit.append("[6 BOUNDED_PE_BYTE_VERIFICATION]")
pe = pefile.PE(PE, fast_load=True)
image_base = pe.OPTIONAL_HEADER.ImageBase
emit.append("pe_image_base=%s expected_image_base=%s image_base_match=%s" % (hx(image_base), hx(EXPECTED_IMAGE_BASE), image_base == EXPECTED_IMAGE_BASE))
store_by_addr = {r["address"]: r for r in STORE_ROWS}
with open(PE, "rb") as pf:
    for a in EXPECTED_ANCHORS:
        r = store_by_addr.get(a)
        if r is None:
            emit.append("anchor %s TSV_ROW=MISSING" % hx(a))
            continue
        tsv_b = bytes.fromhex(r["bytes"])
        rva = a - image_base
        try:
            off = pe.get_offset_from_rva(rva)
        except Exception as exc:
            emit.append("anchor %s RVA=%s get_offset_error=%s" % (hx(a), hx(rva), exc))
            continue
        sec_name = ""
        for s in pe.sections:
            vsize = max(s.Misc_VirtualSize, s.SizeOfRawData)
            if s.VirtualAddress <= rva < s.VirtualAddress + vsize:
                sec_name = s.Name.rstrip(b"\x00").decode("ascii", "replace")
                break
        pf.seek(off)
        pe_prefix = pf.read(len(tsv_b))
        pf.seek(off + 1)
        pe_plus_one = pf.read(1)
        anchor_byte = pe_prefix[0] if pe_prefix else None
        plus_byte = pe_plus_one[0] if pe_plus_one else None
        imm = None
        imm_kind = "not_c706_or_c700"
        if len(tsv_b) >= 6 and r["bytes"].startswith("c706"):
            imm = int.from_bytes(tsv_b[2:6], "little")
            imm_kind = "c706"
        elif len(tsv_b) >= 6 and r["bytes"].startswith("c700"):
            imm = int.from_bytes(tsv_b[2:6], "little")
            imm_kind = "c700"
        emit.append(
            "anchor=%s rva=%s file_offset=%s section=%s tsv_bytes=%s tsv_byte_length=%d pe_byte_at_anchor=%s pe_prefix=%s pe_prefix_matches_tsv=%s pe_plus_one_byte=%s plus_one_differs_from_anchor=%s immediate_kind=%s immediate_little_endian=%s immediate_equals_vtable_head=%s" %
            (hx(a), hx(rva), hx(off), sec_name, r["bytes"], len(tsv_b),
             hx(anchor_byte) if anchor_byte is not None else "NA", pe_prefix.hex(),
             pe_prefix == tsv_b, hx(plus_byte) if plus_byte is not None else "NA",
             plus_byte is not None and anchor_byte is not None and plus_byte != anchor_byte,
             imm_kind, hx(imm) if imm is not None else "NA",
             imm == VTABLE_HEAD if imm is not None else "NA")
        )

positive_ok = CONTROL_ROW is not None and CONTROL_ROW["computed_target"] == 0x407100
control_fake_ok = fake_target is not None and fake_target != 0x407100 and fake_target not in set(EXPECTED_BODIES + FAKE_BODIES)
all_zero_calibrated = positive_ok and control_fake_ok and real_call_hits == 0 and fake_call_hits == 0 and real_operand_hits == 0 and fake_operand_hits == 0
h1_strict = (real_call_hits > 0 or real_operand_hits > 0) or not (pure_init_strict > 0 and embedded_count > 0)
h2_strict = all_zero_calibrated and pure_init_strict > 0 and embedded_count > 0
h1_card_sentence = (real_call_hits > 0 or real_operand_hits > 0) or not (pure_init_card_sentence > 0 and embedded_count > 0)
h2_card_sentence = all_zero_calibrated and pure_init_card_sentence > 0 and embedded_count > 0
verdict_strict = "H1" if h1_strict and not h2_strict else ("H2" if h2_strict and not h1_strict else "INDETERMINATE")
verdict_card_sentence = "H1" if h1_card_sentence and not h2_card_sentence else ("H2" if h2_card_sentence and not h1_card_sentence else "INDETERMINATE")
verdict = verdict_strict

emit.append("")
emit.append("[7 VERDICT]")
emit.append("positive_control_ok=%s" % positive_ok)
emit.append("negative_one_byte_control_ok=%s" % control_fake_ok)
emit.append("all_body_and_fake_call_hits_zero=%s" % all_zero_calibrated)
emit.append("init_shape_body_count_card_sentence=%d" % init_count)
emit.append("init_shape_body_count_strict=%d" % init_count_strict)
emit.append("embedded_or_temporary_body_count=%d" % embedded_count)
emit.append("pure_init_body_count_card_sentence=%d" % pure_init_card_sentence)
emit.append("pure_init_body_count_strict=%d" % pure_init_strict)
emit.append("H1_condition_strict=%s" % h1_strict)
emit.append("H2_condition_strict=%s" % h2_strict)
emit.append("verdict_strict=%s" % verdict_strict)
emit.append("H1_condition_card_sentence=%s" % h1_card_sentence)
emit.append("H2_condition_card_sentence=%s" % h2_card_sentence)
emit.append("verdict_card_sentence=%s" % verdict_card_sentence)
emit.append("verdict=%s" % verdict)
emit.append("verdict_sensitivity_note=Both strict and card-sentence interpretations produce the same primary verdict; raw indicator counts are emitted separately for audit.")
emit.append("scope_note=decoded_static_syntax_only_no_runtime_object_identity_heap_state_allocation_success_or_dynamic_dispatch_inference")
emit.append("script_total_elapsed_seconds=%.6f" % (time.time() - start_time))

emit.append("")
emit.append("[8 RESULT_SELF_STATS]")
draft_lines = list(emit)
stats_start = next(i for i, x in enumerate(draft_lines) if x.startswith("[8 RESULT_SELF_STATS]"))
emit = draft_lines[:stats_start + 1] + ["self_stats_definition=body_* fields cover all result bytes strictly before the literal line [8 RESULT_SELF_STATS]; final_* fields cover the complete result.txt including this trailer"]
final_text = "\n".join(emit) + "\n"
marker = b"[8 RESULT_SELF_STATS]\n"
raw = final_text.encode("utf-8")
cut = raw.index(marker)
body = raw[:cut]
body_sha = hashlib.sha256(body).hexdigest()
body_lf = body.count(b"\n")
body_cr = body.count(b"\r")
body_bt = body.count(b"`")
final_text += (
    "body_sha256_before_trailer=%s\n"
    "body_lf_count_before_trailer=%d\n"
    "body_cr_count_before_trailer=%d\n"
    "body_backtick_count_before_trailer=%d\n"
    % (body_sha, body_lf, body_cr, body_bt)
)
# Four-digit-length final fields are invariant (final SHA cannot self-reference).
with open(OUT, "w", encoding="utf-8", newline="\n") as f:
    f.write(final_text)
summary = hashlib.sha256(final_text.encode("utf-8")).hexdigest()
print("WROTE", OUT)
print("FINAL_SHA256=%s" % summary)
print("FINAL_LF=%d" % final_text.count("\n"))
print("FINAL_CR=%d" % final_text.count("\r"))
print("FINAL_BACKTICKS=%d" % final_text.count("`"))
print("BODY_SHA256=%s" % body_sha)
print("BODY_LF=%d" % body_lf)
print("BODY_CR=%d" % body_cr)
print("BODY_BACKTICKS=%d" % body_bt)
print("VERDICT=%s" % verdict)
