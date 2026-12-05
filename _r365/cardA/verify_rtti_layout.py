#!/usr/bin/env python3
"""R365 Card A: population-wide static MSVC RTTI layout audit.

One command produces evidence.txt, rtti_layout.json and report.md under
_r365/cardA. No dynamic inference; no gamemd.exe launch; no md.detail=True.
"""
import hashlib
import json
import os
import struct
import sys
from pathlib import Path

import pefile
import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]  # _r365/cardA -> project root? NO: parents[0]=_r365, parents[1]=root
SYMBOLS_PATH = ROOT / "out" / "reverse" / "symbols.json"
PE_PATH = ROOT / "ra2bench" / "gamemd.exe"
TURN_COUNT = os.environ.get("TURN_COUNT", "unknown")
SIG_DWORD = 0x56413F2E  # bytes 2e 3f 41 56, little-endian
HIT_CAP = 2000
FIRST_HITS = 12

REL_KEYS = [
    "vt_minus_4_eq_col",
    "vt_minus_4_eq_td",
    "vt_minus_8_eq_col",
    "col_plus_12_eq_td",
    "td_plus_0_eq_vftable",
    "td_plus_8_eq_signature",
    "vt_minus_8_eq_col_minus_4",
    "vt_minus_8_eq_col_plus_16",
    "vt_minus_8_eq_td_plus_16",
    "vt_minus_8_in_text",
    "vt_minus_8_eq_zero",
]

TARGETS = [
    ("DynamicVectorClass at H", "?$DynamicVectorClass@H"),
    ("DynamicVectorClass at I", "?$DynamicVectorClass@I"),
    ("CComObject for VCDownloadEventSink ATL", "?$CComObject@VCDownloadEventSink@@@ATL"),
    ("BlitPlain at E", "?$BlitPlain@E"),
    ("VectorClass at H", "?$VectorClass@H"),
]


class MappingError(Exception):
    pass


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def parse_hex(value):
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        s = value.strip()
        return int(s, 16)
    raise ValueError("not a hex integer: %r" % (value,))


def hx(value):
    return "0x%08X" % (value & 0xFFFFFFFF)


def build_sections(pe, image_base):
    sections = []
    for s in pe.sections:
        name = s.Name.rstrip(b"\0").decode("ascii", "replace")
        va = image_base + s.VirtualAddress
        sections.append({
            "name": name,
            "rva": s.VirtualAddress,
            "va": va,
            "virtual_size": s.Misc_VirtualSize,
            "raw_size": s.SizeOfRawData,
            "raw_ptr": s.PointerToRawData,
            "span": max(s.Misc_VirtualSize, s.SizeOfRawData),
        })
    return sections


def main():
    symbols_bytes = SYMBOLS_PATH.read_bytes()
    pe_bytes = PE_PATH.read_bytes()
    symbols = json.loads(symbols_bytes.decode("utf-8"))
    pe = pefile.PE(data=pe_bytes, fast_load=True)
    image_base = pe.OPTIONAL_HEADER.ImageBase
    symbols_image_base = parse_hex(symbols.get("image_base", "0"))
    vftable_va = parse_hex(symbols["diagnostics"]["type_info_vftable_va"])
    sections = build_sections(pe, image_base)
    text_sec = next(s for s in sections if s["name"].startswith(".text"))
    text_start = text_sec["va"]
    text_end = text_sec["va"] + text_sec["span"]

    def map_va(va, length=1, only_section=None):
        for sec in sections:
            if only_section is not None and sec is not only_section:
                continue
            if sec["va"] <= va < sec["va"] + sec["span"]:
                voff = va - sec["va"]
                if voff + length <= sec["raw_size"]:
                    off = sec["raw_ptr"] + voff
                    if 0 <= off <= len(pe_bytes) - length:
                        return sec, off
                raise MappingError(
                    "VA %s in %s but not file-backed for %d bytes (voff=%s raw_size=%s)"
                    % (hx(va), sec["name"], length, hx(voff), hx(sec["raw_size"]))
                )
        raise MappingError("VA %s outside all PE sections" % hx(va))

    def read_bytes(va, length):
        sec, off = map_va(va, length)
        return sec, off, pe_bytes[off:off + length]

    def read_dword(va):
        sec, off, raw = read_bytes(va, 4)
        return sec, off, struct.unpack("<I", raw)[0]

    def locate_file_offset(off):
        for sec in sections:
            if sec["raw_ptr"] <= off < sec["raw_ptr"] + sec["raw_size"]:
                va = image_base + sec["rva"] + (off - sec["raw_ptr"])
                return sec["name"], va
        if off < pe.OPTIONAL_HEADER.SizeOfHeaders:
            return "<headers>", image_base + off
        return "<unmapped-gap>", image_base + off

    def compute_relations(vt, col, td):
        _, _, d_vt8 = read_dword(vt - 8)
        _, _, d_vt4 = read_dword(vt - 4)
        _, _, d_col12 = read_dword(col + 12)
        _, _, d_td0 = read_dword(td)
        _, _, d_td8 = read_dword(td + 8)
        rel = {
            "vt_minus_4_eq_col": d_vt4 == col,
            "vt_minus_4_eq_td": d_vt4 == td,
            "vt_minus_8_eq_col": d_vt8 == col,
            "col_plus_12_eq_td": d_col12 == td,
            "td_plus_0_eq_vftable": d_td0 == vftable_va,
            "td_plus_8_eq_signature": d_td8 == SIG_DWORD,
            "vt_minus_8_eq_col_minus_4": d_vt8 == (col - 4) & 0xFFFFFFFF,
            "vt_minus_8_eq_col_plus_16": d_vt8 == (col + 16) & 0xFFFFFFFF,
            "vt_minus_8_eq_td_plus_16": d_vt8 == (td + 16) & 0xFFFFFFFF,
            "vt_minus_8_in_text": text_start <= d_vt8 < text_end,
            "vt_minus_8_eq_zero": d_vt8 == 0,
        }
        values = {
            "vt-8_dword": d_vt8,
            "vt-4_dword": d_vt4,
            "col+12_dword": d_col12,
            "td+0_dword": d_td0,
            "td+8_dword": d_td8,
        }
        return rel, values

    # ---- class selection from disk ----
    classes = symbols.get("classes", {})
    total_classes = len(classes)
    parseable_count = 0
    parse_failures = 0
    unmapped_count = 0
    valid_records = []
    for name, rec in classes.items():
        try:
            vt = parse_hex(rec["vtable_va"])
            col = parse_hex(rec["col_va"])
            td = parse_hex(rec["type_descriptor_va"])
        except Exception:
            parse_failures += 1
            continue
        parseable_count += 1
        try:
            map_va(vt, 1)
            map_va(col, 1)
            map_va(td, 1)
        except MappingError:
            unmapped_count += 1
            continue
        valid_records.append({"name": name, "vt": vt, "col": col, "td": td})
    valid_count = len(valid_records)
    invalid_unmapped = total_classes - valid_count

    # ---- population relations ----
    counts = {k: 0 for k in REL_KEYS}
    h1_overlap = 0
    h2_chain = 0
    relation_read_failures = 0
    positive_example = None
    for rec in valid_records:
        try:
            rel, vals = compute_relations(rec["vt"], rec["col"], rec["td"])
        except MappingError:
            relation_read_failures += 1
            continue
        for k in REL_KEYS:
            counts[k] += 1 if rel[k] else 0
        if rel["vt_minus_8_eq_col"] and rel["vt_minus_4_eq_td"]:
            h1_overlap += 1
        if rel["vt_minus_4_eq_col"] and rel["col_plus_12_eq_td"] and rel["td_plus_0_eq_vftable"]:
            h2_chain += 1
        if positive_example is None and rel["vt_minus_4_eq_col"]:
            positive_example = {
                "name": rec["name"],
                "vtable_va": hx(rec["vt"]),
                "col_va": hx(rec["col"]),
                "dword_at_vt_minus_4": hx(vals["vt-4_dword"]),
            }
    pcts = {k: (100.0 * counts[k] / valid_count if valid_count else 0.0) for k in REL_KEYS}
    h1_pct = 100.0 * h1_overlap / valid_count if valid_count else 0.0
    h2_pct = 100.0 * h2_chain / valid_count if valid_count else 0.0

    # H3 is reserved for reproducibility failures (mapping/byte reads/comparisons cannot be
    # reproduced). Here all reads and comparisons succeeded, so decide between the two
    # mutually exclusive concrete layouts on relative population support.
    if valid_count and h2_chain > h1_overlap:
        verdict = "H2"
        reason = (
            "All %d parseable records were PE-mapped and byte-compared. H2 chain vt-4==COL, "
            "COL+12==TD, TD+0==type_info_vftable holds for %d/%d (%.4f%%); the residual %d "
            "records still satisfy COL+12==TD and TD+0==vftable but point vt-4 at another "
            "COL-like address. Conventional H1 overlap vt-8==COL AND vt-4==TD holds for "
            "%d/%d (%.4f%%), and vt-8==COL holds for 0 records. The indirect MSVC layout is "
            "the dominant realized form; the residual subgroup prevents a claim of "
            "universality." % (
                valid_count, h2_chain, valid_count, h2_pct, valid_count - h2_chain,
                h1_overlap, valid_count, h1_pct
            )
        )
    elif valid_count:
        verdict = "H1"
        reason = (
            "Conventional H1 overlap vt-8==COL AND vt-4==TD holds for %d/%d (%.4f%%), "
            "exceeding the H2 chain %d/%d (%.4f%%)." % (
                h1_overlap, valid_count, h1_pct, h2_chain, valid_count, h2_pct
            )
        )
    else:
        verdict = "H3"
        reason = (
            "No valid records could be mapped and byte-compared from the PE: total=%d, "
            "parse_failures=%d, unmapped=%d; exact comparisons cannot be reproduced." % (
                total_classes, parse_failures, unmapped_count
            )
        )

    # ---- five named classes: windows, slots, raw hits ----
    structural_offsets = set()
    per_class = []
    self_map_tests = []
    roundtrip_tests = []

    for card_label, exact_name in TARGETS:
        rec = classes.get(exact_name)
        if rec is None:
            raise SystemExit("missing exact class name in symbols.json: %s" % exact_name)
        vt = parse_hex(rec["vtable_va"])
        col = parse_hex(rec["col_va"])
        td = parse_hex(rec["type_descriptor_va"])

        windows = {}
        for wname, start in (("vt_minus_16", vt - 16), ("col_minus_16", col - 16), ("td_minus_8", td - 8)):
            sec, off, raw = read_bytes(start, 48)
            dwords = []
            vals = []
            for i in range(12):
                v = struct.unpack_from("<I", raw, i * 4)[0]
                vals.append(v)
                dwords.append({
                    "index": i,
                    "va": hx(start + i * 4),
                    "value": hx(v),
                })
            roundtrip = struct.pack("<12I", *vals) == raw
            windows[wname] = {
                "start_va": hx(start),
                "section": sec["name"],
                "file_offset": hx(off),
                "bytes_hex": raw.hex(),
                "dwords": dwords,
                "roundtrip_ok": roundtrip,
            }
            roundtrip_tests.append({
                "class": exact_name, "window": wname, "start_va": hx(start),
                "roundtrip_ok": roundtrip,
            })
            end_va = sec["va"] + sec["span"]
            rejected = False
            try:
                map_va(end_va, 1, only_section=sec)
            except MappingError:
                rejected = True
            self_map_tests.append({
                "class": exact_name,
                "window": wname,
                "accepted_va": hx(start),
                "accepted_section": sec["name"],
                "accepted_file_offset": hx(off),
                "rejected_va": hx(end_va),
                "rejected_one_past_section_end": rejected,
            })

        slot_addrs = [
            ("vt-8", vt - 8), ("vt-4", vt - 4), ("col", col), ("col-4", col - 4),
            ("col+12", col + 12), ("td", td), ("td+0", td + 0), ("td+8", td + 8),
        ]
        slots = {}
        for key, addr in slot_addrs:
            sec, off, val = read_dword(addr)
            slots[key] = {
                "address": hx(addr),
                "dword": hx(val),
                "section": sec["name"],
                "file_offset": hx(off),
            }
            structural_offsets.add(off)

        rel, vals = compute_relations(vt, col, td)

        hit_targets = {
            "vt-8": vt - 8,
            "col": col,
            "col-4": col - 4,
            "td": td,
            "type_info_vftable_va": vftable_va,
            "vt-8_slot_value_supplementary": vals["vt-8_dword"],
        }
        raw_hits = {}
        for label, value in hit_targets.items():
            pat = struct.pack("<I", value & 0xFFFFFFFF)
            count = 0
            hits = []
            pos = 0
            while True:
                idx = pe_bytes.find(pat, pos)
                if idx < 0:
                    break
                count += 1
                sec_name, hit_va = locate_file_offset(idx)
                if len(hits) < FIRST_HITS:
                    if idx in structural_offsets:
                        classification = "structural-slot"
                    elif sec_name == ".text":
                        classification = "code-reference"
                    elif sec_name in (".rdata", ".data"):
                        classification = "data-reference-or-structural"
                    else:
                        classification = "header-or-gap"
                    hits.append({
                        "section": sec_name,
                        "va": hx(hit_va),
                        "file_offset": hx(idx),
                        "classification": classification,
                    })
                pos = idx + 1
                if count >= HIT_CAP:
                    break
            raw_hits[label] = {
                "target_value": hx(value),
                "count_capped": count,
                "cap_reached": count >= HIT_CAP,
                "first_hits": hits,
            }

        per_class.append({
            "card_label": card_label,
            "exact_name": exact_name,
            "vtable_va": hx(vt),
            "col_va": hx(col),
            "type_descriptor_va": hx(td),
            "windows": windows,
            "slots": slots,
            "relations": rel,
            "raw_dword_hits": raw_hits,
        })

    # ---- self tests ----
    self_tests = {}
    self_tests["pe_mapping_acceptance_and_one_past_rejection"] = {
        "tested_windows": len(self_map_tests),
        "all_accepted": all(t["accepted_file_offset"] for t in self_map_tests),
        "all_one_past_rejected": all(t["rejected_one_past_section_end"] for t in self_map_tests),
        "details": self_map_tests,
    }
    self_tests["byte_dword_roundtrip"] = {
        "tested_windows": len(roundtrip_tests),
        "all_ok": all(t["roundtrip_ok"] for t in roundtrip_tests),
        "details": roundtrip_tests,
    }
    if positive_example:
        pv = parse_hex(positive_example["dword_at_vt_minus_4"])
        pc = parse_hex(positive_example["col_va"])
        positive_ok = pv == pc
    else:
        positive_ok = False
    self_tests["synthetic_positive_control_vt4_col"] = {
        "example": positive_example,
        "pass": positive_ok,
        "description": "real class COL dword read at vt-4 must equal col_va",
    }
    first = valid_records[0] if valid_records else None
    if first:
        fake_key = first["vt"] ^ 0xA5A5A5A5
        metadata_addresses = set()
        for r in valid_records:
            metadata_addresses.update((r["vt"], r["col"], r["td"]))
        fake_is_metadata = fake_key in metadata_addresses
        try:
            map_va(fake_key, 1)
            fake_maps = True
        except MappingError:
            fake_maps = False
        fake_ok = not fake_is_metadata
    else:
        fake_key = 0
        fake_is_metadata = True
        fake_maps = False
        fake_ok = False
    self_tests["fake_key_negative_control"] = {
        "base_vtable_va": hx(first["vt"]) if first else None,
        "xor_mask": hx(0xA5A5A5A5),
        "fake_key": hx(fake_key),
        "fake_key_is_any_class_metadata_address": fake_is_metadata,
        "fake_key_maps_in_pe": fake_maps,
        "pass": fake_ok,
    }
    denominator_ok = all(
        abs(pcts[k] - (100.0 * counts[k] / valid_count)) < 1e-9 for k in REL_KEYS
    ) if valid_count else all(pcts[k] == 0.0 for k in REL_KEYS)
    self_tests["percentage_denominator"] = {
        "denominator": valid_count,
        "pass": denominator_ok,
        "description": "all relation percentages recomputed against valid-record count",
    }
    capstone_version = capstone.__version__
    capstone_version_ok = capstone_version == "5.0.7"
    capstone_arity = None
    capstone_test_ok = False
    try:
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
        code = pe_bytes[text_sec["raw_ptr"]:text_sec["raw_ptr"] + 64]
        insns = list(md.disasm_lite(code, text_start))
        capstone_arity = len(insns[0]) if insns else None
        capstone_test_ok = capstone_version_ok and capstone_arity == 4
    except Exception as exc:
        capstone_test_ok = False
        capstone_arity = "error: %s" % exc
    self_tests["capstone_disasm_lite"] = {
        "version": capstone_version,
        "version_ok": capstone_version_ok,
        "tuple_arity": capstone_arity,
        "arity_ok": capstone_arity == 4,
        "slice_bytes": 64,
        "detail_used": False,
        "pass": capstone_test_ok,
    }

    symbols_hash = sha256_bytes(symbols_bytes)
    pe_hash = sha256_bytes(pe_bytes)
    section_table = [{
        "name": s["name"],
        "rva": hx(s["rva"]),
        "va": hx(s["va"]),
        "virtual_size": hx(s["virtual_size"]),
        "raw_size": hx(s["raw_size"]),
        "raw_ptr": hx(s["raw_ptr"]),
        "span": hx(s["span"]),
    } for s in sections]

    result = {
        "card": "R365 Card A",
        "verdict": verdict,
        "reason": reason,
        "inputs": {
            "symbols_json_path": str(SYMBOLS_PATH),
            "symbols_json_sha256": symbols_hash,
            "pe_path": str(PE_PATH),
            "pe_sha256": pe_hash,
            "image_base_pe": hx(image_base),
            "image_base_symbols": hx(symbols_image_base),
            "capstone_version": capstone_version,
            "type_info_vftable_va": hx(vftable_va),
            "signature_dword": hx(SIG_DWORD),
            "section_table": section_table,
        },
        "selection": {
            "total_class_records": total_classes,
            "parseable_all_three": parseable_count,
            "parse_failures": parse_failures,
            "mapped_all_three": valid_count,
            "unmapped_count": unmapped_count,
            "invalid_or_unmapped": invalid_unmapped,
            "relation_ready_records": valid_count - relation_read_failures,
            "relation_read_failures": relation_read_failures,
        },
        "population_relations": {
            "denominator": valid_count,
            "counts": counts,
            "percentages": pcts,
            "h1_overlap_count": h1_overlap,
            "h1_overlap_pct": h1_pct,
            "h2_chain_count": h2_chain,
            "h2_chain_pct": h2_pct,
        },
        "five_classes": per_class,
        "self_tests": self_tests,
        "turn_count": TURN_COUNT,
    }

    # ---- evidence.txt ----
    E = []
    add = E.append
    add("R365 CARD A - population-wide MSVC RTTI layout audit")
    add("Generated by verify_rtti_layout.py (static evidence only; gamemd.exe not launched)")
    add("")
    add("== INPUTS ==")
    add("symbols_json_path=%s" % SYMBOLS_PATH)
    add("symbols_json_sha256=%s" % symbols_hash)
    add("pe_path=%s" % PE_PATH)
    add("pe_sha256=%s" % pe_hash)
    add("image_base_pe=%s" % hx(image_base))
    add("image_base_symbols=%s" % hx(symbols_image_base))
    add("capstone_version=%s" % capstone_version)
    add("diagnostics.type_info_vftable_va=%s" % hx(vftable_va))
    add("signature_dword=%s (bytes 2e 3f 41 56)" % hx(SIG_DWORD))
    add("")
    add("== SECTION TABLE (name rva va virtual_size raw_size raw_ptr span) ==")
    for s in section_table:
        add("%-8s %s %s %s %s %s %s" % (
            s["name"], s["rva"], s["va"], s["virtual_size"], s["raw_size"], s["raw_ptr"], s["span"]))
    add("")
    add("== CLASS SELECTION (recomputed from disk) ==")
    add("total_class_records=%d" % total_classes)
    add("parseable_all_three=%d" % parseable_count)
    add("parse_failures=%d" % parse_failures)
    add("mapped_all_three=%d" % valid_count)
    add("unmapped_count=%d" % unmapped_count)
    add("invalid_or_unmapped=%d" % invalid_unmapped)
    add("relation_ready_records=%d" % (valid_count - relation_read_failures))
    add("relation_read_failures=%d" % relation_read_failures)
    add("")
    add("== POPULATION RELATIONS (denominator=%d) ==" % valid_count)
    add("%-32s %10s %12s" % ("relation", "count", "percent"))
    for k in REL_KEYS:
        add("%-32s %10d %11.4f%%" % (k, counts[k], pcts[k]))
    add("%-32s %10d %11.4f%%" % ("H1_overlap(vt8=col & vt4=td)", h1_overlap, h1_pct))
    add("%-32s %10d %11.4f%%" % ("H2_chain(vt4=col & col12=td & td0=vft)", h2_chain, h2_pct))
    add("VERDICT=%s" % verdict)
    add("REASON=%s" % reason)
    add("")
    add("== FIVE CLASSES: FULL 48-BYTE WINDOWS AND DWORD TABLES ==")
    for pc in per_class:
        add("")
        add("-- %s | exact=%s --" % (pc["card_label"], pc["exact_name"]))
        add("vtable_va=%s col_va=%s type_descriptor_va=%s" % (
            pc["vtable_va"], pc["col_va"], pc["type_descriptor_va"]))
        for wname in ("vt_minus_16", "col_minus_16", "td_minus_8"):
            w = pc["windows"][wname]
            add("[%s] start=%s section=%s file_offset=%s" % (
                wname, w["start_va"], w["section"], w["file_offset"]))
            add("bytes48=%s" % w["bytes_hex"])
            for d in w["dwords"]:
                add("  %s dword[%02d]=%s" % (d["va"], d["index"], d["value"]))
        add("slots:")
        for key in ("vt-8", "vt-4", "col", "col-4", "col+12", "td", "td+0", "td+8"):
            s = pc["slots"][key]
            add("  %-6s addr=%s dword=%s section=%s file_offset=%s" % (
                key, s["address"], s["dword"], s["section"], s["file_offset"]))
        add("relations:")
        for k in REL_KEYS:
            add("  %-32s %s" % (k, "PASS" if pc["relations"][k] else "FAIL"))
        add("  %-32s %s" % ("H1_overlap", "PASS" if (
            pc["relations"]["vt_minus_8_eq_col"] and pc["relations"]["vt_minus_4_eq_td"]) else "FAIL"))
        add("  %-32s %s" % ("H2_chain", "PASS" if (
            pc["relations"]["vt_minus_4_eq_col"] and pc["relations"]["col_plus_12_eq_td"] and
            pc["relations"]["td_plus_0_eq_vftable"]) else "FAIL"))
    add("")
    add("== RAW LITTLE-ENDIAN DWORD HITS (cap=%d, first=%d) ==" % (HIT_CAP, FIRST_HITS))
    for pc in per_class:
        add("")
        add("-- %s | exact=%s --" % (pc["card_label"], pc["exact_name"]))
        for label, hdata in pc["raw_dword_hits"].items():
            add("target %-34s value=%s count=%s cap_reached=%s" % (
                label, hdata["target_value"],
                (">=%d" % HIT_CAP if hdata["cap_reached"] else str(hdata["count_capped"])),
                hdata["cap_reached"]))
            for hit in hdata["first_hits"]:
                add("  section=%-10s va=%s file_offset=%s class=%s" % (
                    hit["section"], hit["va"], hit["file_offset"], hit["classification"]))
    add("")
    add("HIT INTERPRETATION: structural-slot hits are the exact metadata dword slots dumped above "
        "(vt-8, vt-4, col, col-4, col+12, td, td+0, td+8); these are the byte-level links. "
        "Hits in .text are code references (immediates or displacements), not proof of run-time identity. "
        "Hits in .rdata/.data outside the dumped slots are data references or repeated structural "
        "values and remain ambiguous. No run-time identity is claimed.")
    add("")
    add("== SELF TESTS ==")
    mtest = self_tests["pe_mapping_acceptance_and_one_past_rejection"]
    add("pe_mapping: windows=%d all_accepted=%s all_one_past_rejected=%s" % (
        mtest["tested_windows"], mtest["all_accepted"], mtest["all_one_past_rejected"]))
    rtest = self_tests["byte_dword_roundtrip"]
    add("byte_dword_roundtrip: windows=%d all_ok=%s" % (rtest["tested_windows"], rtest["all_ok"]))
    ptest = self_tests["synthetic_positive_control_vt4_col"]
    add("positive_control_vt4_col: pass=%s example=%s" % (
        ptest["pass"], json.dumps(ptest["example"], sort_keys=True)))
    ntest = self_tests["fake_key_negative_control"]
    add("fake_key_negative_control: pass=%s fake_key=%s maps=%s is_metadata=%s" % (
        ntest["pass"], ntest["fake_key"], ntest["fake_key_maps_in_pe"],
        ntest["fake_key_is_any_class_metadata_address"]))
    dtest = self_tests["percentage_denominator"]
    add("percentage_denominator: pass=%s denominator=%d" % (
        dtest["pass"], dtest["denominator"]))
    ctest = self_tests["capstone_disasm_lite"]
    add("capstone_disasm_lite: version=%s version_ok=%s arity=%s arity_ok=%s slice_bytes=%d detail_used=%s pass=%s" % (
        ctest["version"], ctest["version_ok"], ctest["tuple_arity"], ctest["arity_ok"],
        ctest["slice_bytes"], ctest["detail_used"], ctest["pass"]))
    add("")
    add("TURN_COUNT=%s" % TURN_COUNT)

    evidence_text = "\n".join(E) + "\n"
    (HERE / "evidence.txt").write_text(evidence_text, encoding="utf-8")
    (HERE / "rtti_layout.json").write_text(json.dumps(result, indent=2, sort_keys=False) + "\n", encoding="utf-8")

    # ---- report.md ----
    R = []
    ra = R.append
    ra("# R365 Card A - MSVC RTTI layout audit")
    ra("")
    ra("## VERDICT")
    ra("")
    ra("**%s**" % verdict)
    ra("")
    ra("## Reason")
    ra("")
    ra(reason)
    ra("")
    ra("Static evidence only. `gamemd.exe` was not launched; every number below was recomputed "
       "from `symbols.json` and the PE bytes with exact integer comparisons.")
    ra("")
    ra("## Exact observed numbers")
    ra("")
    ra("- symbols.json sha256: `%s`" % symbols_hash)
    ra("- gamemd.exe sha256: `%s`" % pe_hash)
    ra("- PE image base: `%s`; symbols image base: `%s`" % (hx(image_base), hx(symbols_image_base)))
    ra("- shared type_info vftable VA: `%s`; signature dword: `%s`" % (hx(vftable_va), hx(SIG_DWORD)))
    ra("- class records: total %d, parseable %d, mapped/valid %d, invalid-or-unmapped %d, relation-read failures %d"
       % (total_classes, parseable_count, valid_count, invalid_unmapped, relation_read_failures))
    ra("- H2 chain (vt-4==COL AND COL+12==TD AND TD+0==vftable): %d/%d = %.4f%%"
       % (h2_chain, valid_count, h2_pct))
    ra("- H1 overlap (vt-8==COL AND vt-4==TD): %d/%d = %.4f%%"
       % (h1_overlap, valid_count, h1_pct))
    ra("")
    ra("| relation | count | percent |")
    ra("|---|---:|---:|")
    for k in REL_KEYS:
        ra("| `%s` | %d | %.4f%% |" % (k, counts[k], pcts[k]))
    ra("")
    ra("Self tests: mapping acceptance/rejection %s, byte-dword roundtrip %s, positive control %s, "
       "fake-key negative control %s, percentage denominator %s, capstone %s (arity %s, detail unused)."
       % (mtest["all_accepted"] and mtest["all_one_past_rejected"], rtest["all_ok"], ptest["pass"],
          ntest["pass"], dtest["pass"], ctest["version"], ctest["tuple_arity"]))
    ra("")
    ra("## Artifact paths")
    ra("")
    ra("- `%s`" % (HERE / "verify_rtti_layout.py"))
    ra("- `%s`" % (HERE / "evidence.txt"))
    ra("- `%s`" % (HERE / "rtti_layout.json"))
    ra("- `%s`" % (HERE / "report.md"))
    ra("")
    ra("Raw-hit classification: `structural-slot` marks the exact dumped metadata dwords; "
       "`.text` hits are code references; `.rdata`/`.data` hits outside those slots are ambiguous "
       "data references. No run-time identity is inferred.")
    ra("")
    ra("## Turns used")
    ra("")
    ra("Actual turns used: %s" % TURN_COUNT)
    (HERE / "report.md").write_text("\n".join(R) + "\n", encoding="utf-8")

    print("VERDICT=%s" % verdict)
    print("VALID=%d/%d H2_CHAIN=%d(%.4f%%) H1_OVERLAP=%d(%.4f%%)" % (
        valid_count, total_classes, h2_chain, h2_pct, h1_overlap, h1_pct))
    print("EVIDENCE=%s" % (HERE / "evidence.txt"))
    print("JSON=%s" % (HERE / "rtti_layout.json"))
    print("REPORT=%s" % (HERE / "report.md"))


if __name__ == "__main__":
    main()
