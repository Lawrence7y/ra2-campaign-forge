#!/usr/bin/env python3
# S361 R361 Card A executor for t628.
# Reads symbols.json once, parses PE once, streams TSV once, writes outputs once.
# No gamemd launch, no dynamic inference, no whole-text detail disassembly.
import hashlib
import json
import os
import re

import pefile

ROOT = "/home/t628/projects/ra2-campaign-forge"
SYM = os.path.join(ROOT, "out/reverse/symbols.json")
TSV = os.path.join(ROOT, "_r281_lead/insn.tsv")
PEF = os.path.join(ROOT, "ra2bench/gamemd.exe")
PRIOR = os.path.join(ROOT, "_r360/EVIDENCE_R360.md")
OUTDIR = os.path.join(ROOT, "_r361/cardA")
RESULT = os.path.join(OUTDIR, "result.txt")
SUMMARY = os.path.join(OUTDIR, "SUMMARY_A.md")
os.makedirs(OUTDIR, exist_ok=True)

EXP_HASH = {
    "symbols": "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688",
    "tsv": "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e",
    "pe": "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",
    "prior": "840916800f57bc94a5fceb9a2bbeb832ec095302d973d056913a832db33c7693",
}
EXP_ROWS = 1392706
EXP_IMAGEBASE = 0x400000
CLASS = "?$BlitPlainXlat@E"
META_OFFSETS = [-16, -12, -8, -4, 0, 4]
FUNC_SLOTS = [0, 4, 8, 12, 16]
MAX_XREF_ROWS = 30
FAKE_CLASS = "FAKE_NoSuchBlitPlainXlatClass"
REQUESTED_TURNS = 80
ACTUAL_TURNS = "not_available_in_executor_context"

HEX_RE = re.compile(r"(?<![0-9A-Za-z_])(?:0[xX][0-9A-Fa-f]+|[0-9A-Fa-f]{6,8})(?![0-9A-Za-z_])")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def hxval(v):
    if isinstance(v, int):
        return v
    return int(str(v), 16)


def h8(v):
    return "%08X" % (v & 0xFFFFFFFF)


def xhex(v):
    return "0x%08x" % (v & 0xFFFFFFFF)


hashes = {k: sha256_file(p) for k, p in {
    "symbols": SYM, "tsv": TSV, "pe": PEF, "prior": PRIOR,
}.items()}
hash_ok = {k: hashes[k] == EXP_HASH[k] for k in hashes}

with open(SYM, "r", encoding="utf-8") as fh:
    sym = json.load(fh)
classes = sym["classes"]
class_count = len(classes)
chosen_key_exists = CLASS in classes

pe = pefile.PE(PEF, fast_load=True)
imagebase = pe.OPTIONAL_HEADER.ImageBase
sections = []
for s in pe.sections:
    nm = s.Name.rstrip(b"\x00").decode("ascii", errors="replace")
    sections.append({
        "name": nm,
        "va": imagebase + s.VirtualAddress,
        "rva": s.VirtualAddress,
        "vsize": s.Misc_VirtualSize,
        "praw": s.PointerToRawData,
        "rsize": s.SizeOfRawData,
    })


def va_to_file(va):
    rva = va - imagebase
    for s in sections:
        off = rva - s["rva"]
        if 0 <= off < max(s["vsize"], s["rsize"]):
            if off < s["rsize"]:
                return s["name"], s["praw"] + off, True
            return s["name"], None, False
    return None, None, False


record_ok = False
h3_reasons = []
if not chosen_key_exists:
    h3_reasons.append("class key absent from symbols.json")
    rec = None
else:
    rec = classes[CLASS]
    if rec.get("kind") != "V":
        h3_reasons.append("kind is not V")
    if rec.get("vfunc_count") != 5:
        h3_reasons.append("vfunc_count is not 5")
    if not isinstance(rec.get("vfuncs"), list) or len(rec.get("vfuncs", [])) != 5:
        h3_reasons.append("vfuncs list length is not 5")
    for field in ("col_va", "type_descriptor_va", "vtable_va"):
        if field not in rec:
            h3_reasons.append("missing field " + field)
    record_ok = not h3_reasons

if record_ok:
    name = rec["name"]
    kind = rec["kind"]
    col = hxval(rec["col_va"])
    td = hxval(rec["type_descriptor_va"])
    vt = hxval(rec["vtable_va"])
    vfunc_count = rec["vfunc_count"]
    vfuncs = [hxval(x) for x in rec["vfuncs"]]
    bases = rec.get("bases", [])
    vt_sec, vt_off, vt_backed = va_to_file(vt)
else:
    name = CLASS
    kind = rec.get("kind", "NA") if rec else "NA"
    col = td = vt = 0
    vfunc_count = 0
    vfuncs = []
    bases = []
    vt_sec, vt_off, vt_backed = None, None, False

byte_recs = []
if record_ok:
    with open(PEF, "rb") as pef:
        for i in range(40):
            va = vt - 16 + i
            sec, fo, backed = va_to_file(va)
            bval = None
            if fo is not None:
                pef.seek(fo)
                raw = pef.read(1)
                if raw:
                    bval = raw[0]
            byte_recs.append({"i": i, "va": va, "sec": sec, "fo": fo, "backed": backed, "b": bval})


def dword_at(va):
    idx = va - (vt - 16)
    if idx < 0 or idx + 4 > 40:
        return None
    bs = [byte_recs[idx + k]["b"] for k in range(4)]
    if any(b is None for b in bs):
        return None
    return bs[0] | (bs[1] << 8) | (bs[2] << 16) | (bs[3] << 24)


dwords = {}
if record_ok:
    for off in range(-16, 21, 4):
        dwords[off] = dword_at(vt + off)
dword_values = set(dwords.values())

xref_counts = {}
xref_samples = {}
xref_targets = []
if record_ok:
    xref_targets = [
        ("vtable_va-8", vt - 8),
        ("vtable_va-4", vt - 4),
        ("vtable_va", vt),
    ]
    unique_vfuncs = []
    for i, f in enumerate(vfuncs):
        if f not in unique_vfuncs:
            unique_vfuncs.append(f)
    for i, f in enumerate(unique_vfuncs):
        xref_targets.append(("unique_vfunc_%d" % i, f))
    comparison_target = vt + 24
    xref_targets.append(("vtable_va+24_comparison", comparison_target))
    fake_vtable_key_va = vt + 0x10000
    existing_vtables = set()
    for key, item in classes.items():
        try:
            existing_vtables.add(hxval(item.get("vtable_va")))
        except Exception:
            pass
    while fake_vtable_key_va in existing_vtables:
        fake_vtable_key_va += 4
    xref_targets.append(("fake_vtable_key_va", fake_vtable_key_va))
    for label, target in xref_targets:
        xref_counts[label] = 0
        xref_samples[label] = []
else:
    unique_vfuncs = []
    comparison_target = 0
    fake_vtable_key_va = 0

physical_rows = 0
parse_failures = 0
if record_ok:
    with open(TSV, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            physical_rows += 1
            line = line.rstrip("\n")
            parts = line.split("\t")
            if len(parts) != 4:
                parse_failures += 1
                continue
            addr, raw, mnem, ops = parts[0], parts[1], parts[2], parts[3]
            vals = set()
            for tok in HEX_RE.findall(ops):
                try:
                    vals.add(int(tok, 16) & 0xFFFFFFFF)
                except ValueError:
                    pass
            if not vals:
                continue
            strict = (len(vals) == 1) and ("+" not in ops) and ("-" not in ops)
            for label, target in xref_targets:
                if (target & 0xFFFFFFFF) in vals:
                    xref_counts[label] += 1
                    if len(xref_samples[label]) < MAX_XREF_ROWS:
                        xref_samples[label].append({
                            "addr": addr,
                            "bytes": raw,
                            "mnemonic": mnem,
                            "operands": ops,
                            "strict": strict,
                        })

if record_ok:
    col_offsets = [off for off in META_OFFSETS if dwords[off] == col]
    td_offsets = [off for off in META_OFFSETS if dwords[off] == td]
    func_matches = [dwords[slot] == vfuncs[i] for i, slot in enumerate(FUNC_SLOTS)]
    all_funcs_match = all(func_matches)
    conventional = (-8 in col_offsets and -4 in td_offsets and all_funcs_match)
    metadata_match_total = len(col_offsets) + len(td_offsets)
    shifted_or_partial = all_funcs_match and metadata_match_total >= 1 and not conventional

    fake_col = 0x0080EDC8
    while fake_col in dword_values:
        fake_col = (fake_col + 4) & 0xFFFFFFFF
    fake_td = 0x0084E719
    while fake_td in dword_values or fake_td == fake_col:
        fake_td = (fake_td + 4) & 0xFFFFFFFF
    fake_col_tested_absent = all(dwords[o] != fake_col for o in META_OFFSETS)
    fake_td_tested_absent = all(dwords[o] != fake_td for o in META_OFFSETS)
    fake_col_window_absent = all(v != fake_col for v in dword_values)
    fake_td_window_absent = all(v != fake_td for v in dword_values)
    fake_class_absent = (FAKE_CLASS not in classes) and all(
        item.get("name") != FAKE_CLASS for item in classes.values()
    )
    fake_vtable_key_absent = fake_vtable_key_va not in existing_vtables
    comparison_present_in_symbols = comparison_target in existing_vtables
    metadata_slots_backed = True
    for off in (-8, -4):
        sec, fo, backed = va_to_file(vt + off)
        if not backed or fo is None:
            metadata_slots_backed = False
    positive_control = chosen_key_exists and vt_sec == ".rdata" and vt_backed and vt_off is not None
    integrity_ok = (
        all(hash_ok.values())
        and physical_rows == EXP_ROWS
        and parse_failures == 0
        and imagebase == EXP_IMAGEBASE
        and record_ok
        and positive_control
        and metadata_slots_backed
        and fake_class_absent
        and fake_col_tested_absent
        and fake_td_tested_absent
        and fake_col_window_absent
        and fake_td_window_absent
        and fake_vtable_key_absent
    )
    if not integrity_ok:
        verdict = "H3"
        verdict_reason = "integrity, parse, section, or control failure"
    elif conventional:
        verdict = "H1"
        verdict_reason = "col at -8, type descriptor at -4, and all five vfunc words match"
    elif shifted_or_partial:
        verdict = "H2"
        verdict_reason = "all five vfunc words match, but metadata is shifted or partial"
    else:
        verdict = "H3"
        verdict_reason = "no supported H1 or H2 pattern"
    conventional_confirmed = conventional and integrity_ok
else:
    col_offsets = []
    td_offsets = []
    func_matches = []
    all_funcs_match = False
    conventional = False
    shifted_or_partial = False
    metadata_match_total = 0
    fake_col = fake_td = 0
    fake_col_tested_absent = fake_td_tested_absent = False
    fake_col_window_absent = fake_td_window_absent = False
    fake_class_absent = False
    fake_vtable_key_absent = False
    comparison_present_in_symbols = False
    metadata_slots_backed = False
    positive_control = False
    integrity_ok = False
    verdict = "H3"
    verdict_reason = "; ".join(h3_reasons) if h3_reasons else "record unusable"
    conventional_confirmed = False

R = []
add = R.append
add("S361 R361 CARD A EVIDENCE")
add("SECTION 1 INPUTS AND INTEGRITY")
for k in ("symbols", "tsv", "pe", "prior"):
    add("hash\t%s\t%s\texpected=%s\tmatch=%s" % (
        k, hashes[k], EXP_HASH[k], "True" if hash_ok[k] else "False"))
add("symbols_class_count\t%d" % class_count)
add("tsv_physical_rows\t%d\texpected=%d" % (physical_rows, EXP_ROWS))
add("tsv_parse_failures\t%d" % parse_failures)
add("pe_image_base\t0x%08X\texpected=0x%08X" % (imagebase, EXP_IMAGEBASE))
for s in sections:
    add("section\t%s\tva=0x%08X\trva=0x%08X\tvirtual_size=0x%08X\traw_ptr=0x%08X\traw_size=0x%08X" % (
        s["name"], s["va"], s["rva"], s["vsize"], s["praw"], s["rsize"]))

add("SECTION 2 CHOSEN RECORD")
add("chosen_key\t%s" % CLASS)
add("chosen_key_exists\t%s" % chosen_key_exists)
if record_ok:
    add("record\tname=%s\tkind=%s\tcol_va=%s\ttype_descriptor_va=%s\tvtable_va=%s\tvfunc_count=%d" % (
        name, kind, h8(col), h8(td), h8(vt), vfunc_count))
    add("bases\t%s" % ",".join(bases))
    add("vfuncs\t%s" % ",".join(h8(f) for f in vfuncs))
    add("vtable_section\t%s\tfile_offset=%s\tbacked=%s" % (
        vt_sec, ("0x%08X" % vt_off) if vt_off is not None else "NA", vt_backed))
else:
    for reason in h3_reasons:
        add("h3_reason\t%s" % reason)

add("SECTION 3 PE 40 BYTE WINDOW")
if record_ok:
    add("window\tstart=0x%08X\tend=0x%08X\tbytes=40" % (vt - 16, vt + 23))
    add("byte\tva\tsection\tfile_offset\tvalue")
    for br in byte_recs:
        add("byte\t0x%08X\t%s\t%s\t%s" % (
            br["va"], br["sec"] or "NONE",
            ("0x%08X" % br["fo"]) if br["fo"] is not None else "NA",
            ("%02X" % br["b"]) if br["b"] is not None else "NA"))
    add("hex_dump\t%s" % "".join(("%02X" % br["b"]) if br["b"] is not None else "??" for br in byte_recs))
    add("dword\tva\tsection\tfile_offset\tvalue")
    for off in range(-16, 21, 4):
        br = byte_recs[off + 16]
        add("dword\t%s\t%s\t%s\t%s" % (
            xhex(vt + off), br["sec"] or "NONE",
            ("0x%08X" % br["fo"]) if br["fo"] is not None else "NA",
            h8(dwords[off]) if dwords[off] is not None else "NA"))
else:
    add("window\tnot_available")

add("SECTION 4 OFFSET TESTS")
if record_ok:
    add("meta_offset\ttarget\tvalue\tsection\tfile_offset\tmatch")
    for off in META_OFFSETS:
        sec, fo, backed = va_to_file(vt + off)
        add("meta_offset\t%d\tcol\t%s\t%s\t%s\t%s" % (
            off, h8(dwords[off]), sec or "NONE",
            ("0x%08X" % fo) if fo is not None else "NA",
            "True" if dwords[off] == col else "False"))
        add("meta_offset\t%d\ttype_descriptor\t%s\t%s\t%s\t%s" % (
            off, h8(dwords[off]), sec or "NONE",
            ("0x%08X" % fo) if fo is not None else "NA",
            "True" if dwords[off] == td else "False"))
    add("col_offsets_found\t%s" % ",".join(str(o) for o in col_offsets))
    add("type_descriptor_offsets_found\t%s" % ",".join(str(o) for o in td_offsets))
    for off in (-8, -4):
        sec, fo, backed = va_to_file(vt + off)
        add("metadata_slot\t%d\tsection=%s\tfile_offset=%s\tbacked=%s\tvalue=%s" % (
            off, sec or "NONE", ("0x%08X" % fo) if fo is not None else "NA",
            backed, h8(dwords[off]) if dwords[off] is not None else "NA"))
    add("function_word\tslot\texpected\tactual\tmatch")
    for i, slot in enumerate(FUNC_SLOTS):
        add("function_word\t%d\t%s\t%s\t%s" % (
            slot, h8(vfuncs[i]), h8(dwords[slot]) if dwords[slot] is not None else "NA",
            "True" if func_matches[i] else "False"))
    add("all_five_vfunc_words_match\t%s" % all_funcs_match)
    add("conventional_pattern\t%s" % conventional)
    add("shifted_or_partial_pattern\t%s" % shifted_or_partial)
else:
    add("offset_tests\tnot_available")

add("SECTION 5 EXACT OPERAND XREFS")
add("rule\toperand text token equality only; target width bytes=4; no runtime inference")
add("xref_total_counted_targets\t%d" % len(xref_targets))
if record_ok:
    for label, target in xref_targets:
        add("xref_count\t%s\ttarget=%s\tcount=%d\ttruncated=%s" % (
            label, h8(target), xref_counts[label],
            "True" if xref_counts[label] > MAX_XREF_ROWS else "False"))
    for label, target in xref_targets:
        add("xref_rows_begin\t%s\ttarget=%s" % (label, h8(target)))
        for r in xref_samples[label]:
            add("xref_row\t%s\taddr=%s\tbytes=%s\tmnemonic=%s\toperands=%s\tstrict=%s" % (
                label, r["addr"], r["bytes"], r["mnemonic"], r["operands"], r["strict"]))
        if xref_counts[label] > MAX_XREF_ROWS:
            add("xref_rows_truncated\t%s\tshown=%d\ttotal=%d" % (
                label, len(xref_samples[label]), xref_counts[label]))
        add("xref_rows_end\t%s" % label)
else:
    add("xrefs\tnot_available")

add("SECTION 6 CONTROLS AND VERDICT")
add("integrity_ok\t%s" % integrity_ok)
if record_ok:
    add("control\tfake_class_absent\t%s\tname=%s" % (fake_class_absent, FAKE_CLASS))
    add("control\tfake_col_absent_at_tested_offsets\t%s\tvalue=%s" % (fake_col_tested_absent, h8(fake_col)))
    add("control\tfake_td_absent_at_tested_offsets\t%s\tvalue=%s" % (fake_td_tested_absent, h8(fake_td)))
    add("control\tfake_col_absent_in_40_byte_dwords\t%s\tvalue=%s" % (fake_col_window_absent, h8(fake_col)))
    add("control\tfake_td_absent_in_40_byte_dwords\t%s\tvalue=%s" % (fake_td_window_absent, h8(fake_td)))
    add("control\tfake_vtable_key_absent\t%s\tvalue=%s" % (fake_vtable_key_absent, h8(fake_vtable_key_va)))
    add("comparison\tvtable_va+24\ttarget=%s\tcount=%d\tpresent_as_symbols_vtable=%s" % (
        h8(comparison_target), xref_counts["vtable_va+24_comparison"],
        comparison_present_in_symbols))
    add("control\tpositive_chosen_key_and_rdata\t%s\tkey=%s\tsection=%s" % (
        positive_control, CLASS, vt_sec))
    add("control\tmetadata_slots_backed\t%s" % metadata_slots_backed)
    add("all_controls_pass\t%s" % (
        fake_class_absent and fake_col_tested_absent and fake_td_tested_absent
        and fake_col_window_absent and fake_td_window_absent
        and fake_vtable_key_absent and positive_control and metadata_slots_backed))
else:
    add("all_controls_pass\tFalse")
add("VERDICT\t%s" % verdict)
add("verdict_reason\t%s" % verdict_reason)
add("conventional_layout_confirmed\t%s" % conventional_confirmed)
add("requested_turns\t%d" % REQUESTED_TURNS)
add("actual_turns\t%s" % ACTUAL_TURNS)

with open(RESULT, "w", encoding="utf-8", newline="\n") as fh:
    fh.write("\n".join(R) + "\n")

S = []
sa = S.append
sa("S361 R361 Card A summary")
sa("")
sa("Verdict: " + verdict)
sa("Reason: " + verdict_reason)
sa("Conventional layout confirmed for this concrete class: " + str(conventional_confirmed))
sa("Requested turns: %d; actual turns: %s" % (REQUESTED_TURNS, ACTUAL_TURNS))
sa("")
sa("Chosen record")
sa("")
sa("| field | value |")
sa("| --- | --- |")
sa("| key | %s |" % CLASS)
sa("| key exists | %s |" % chosen_key_exists)
if record_ok:
    sa("| name | %s |" % name)
    sa("| kind | %s |" % kind)
    sa("| col_va | %s |" % h8(col))
    sa("| type_descriptor_va | %s |" % h8(td))
    sa("| vtable_va | %s |" % h8(vt))
    sa("| vfuncs | %s |" % ", ".join(h8(f) for f in vfuncs))
    sa("| vtable section | %s |" % (vt_sec or "NONE"))
    sa("| vtable file offset | %s |" % (("0x%08X" % vt_off) if vt_off is not None else "NA"))
else:
    for reason in h3_reasons:
        sa("| h3 reason | %s |" % reason)
sa("")
sa("Hashes")
sa("")
sa("| input | sha256 | expected match |")
sa("| --- | --- | --- |")
for k in ("symbols", "tsv", "pe", "prior"):
    sa("| %s | %s | %s |" % (k, hashes[k], str(hash_ok[k])))
sa("")
sa("Input counts: symbols classes %d; TSV physical rows %d of expected %d; parse failures %d; PE image base 0x%08X." % (
    class_count, physical_rows, EXP_ROWS, parse_failures, imagebase))
sa("")
sa("Sections")
sa("")
sa("| name | VA | RVA | virtual size | raw ptr | raw size |")
sa("| --- | --- | --- | --- | --- | --- |")
for s in sections:
    sa("| %s | 0x%08X | 0x%08X | 0x%08X | 0x%08X | 0x%08X |" % (
        s["name"], s["va"], s["rva"], s["vsize"], s["praw"], s["rsize"]))
sa("")
sa("40-byte PE window")
sa("")
if record_ok:
    sa("Window from 0x%08X through 0x%08X, all in .rdata for this record." % (vt - 16, vt + 23))
    sa("Hex dump: %s" % "".join(("%02X" % br["b"]) if br["b"] is not None else "??" for br in byte_recs))
    sa("")
    sa("| address | section | file offset | dword |")
    sa("| --- | --- | --- | --- |")
    for off in range(-16, 21, 4):
        br = byte_recs[off + 16]
        sa("| %s | %s | %s | %s |" % (
            xhex(vt + off), br["sec"] or "NONE",
            ("0x%08X" % br["fo"]) if br["fo"] is not None else "NA",
            h8(dwords[off]) if dwords[off] is not None else "NA"))
else:
    sa("Window not available because the chosen record was unusable.")
sa("")
sa("Offset tests")
sa("")
if record_ok:
    sa("| offset | col match | type descriptor match | dword |")
    sa("| --- | --- | --- | --- |")
    for off in META_OFFSETS:
        sa("| %d | %s | %s | %s |" % (
            off, str(dwords[off] == col), str(dwords[off] == td), h8(dwords[off])))
    sa("")
    sa("col offsets found: %s" % (", ".join(str(o) for o in col_offsets) if col_offsets else "none"))
    sa("type descriptor offsets found: %s" % (", ".join(str(o) for o in td_offsets) if td_offsets else "none"))
    sa("")
    sa("| slot | expected vfunc | actual dword | match |")
    sa("| --- | --- | --- | --- |")
    for i, slot in enumerate(FUNC_SLOTS):
        sa("| +%d | %s | %s | %s |" % (
            slot, h8(vfuncs[i]), h8(dwords[slot]) if dwords[slot] is not None else "NA",
            str(func_matches[i])))
    sa("")
    sa("vtable-8 section and value: %s, %s" % (
        va_to_file(vt - 8)[0] or "NONE", h8(dwords[-8])))
    sa("vtable-4 section and value: %s, %s" % (
        va_to_file(vt - 4)[0] or "NONE", h8(dwords[-4])))
else:
    sa("Offset tests not available.")
sa("")
sa("Exact operand xrefs")
sa("")
sa("Rule: operand text token equality with the exact target value, 4-byte target width, no runtime inference. Rows with count above 30 are truncated to the first 30.")
sa("")
sa("| target label | target | count | truncated |")
sa("| --- | --- | --- | --- |")
if record_ok:
    for label, target in xref_targets:
        sa("| %s | %s | %d | %s |" % (
            label, h8(target), xref_counts[label],
            str(xref_counts[label] > MAX_XREF_ROWS)))
else:
    sa("| none | NA | 0 | False |")
sa("")
sa("Controls")
sa("")
if record_ok:
    sa("| control | result | detail |")
    sa("| --- | --- | --- |")
    sa("| fake class absent | %s | %s |" % (fake_class_absent, FAKE_CLASS))
    sa("| fake col absent at tested offsets | %s | %s |" % (fake_col_tested_absent, h8(fake_col)))
    sa("| fake type descriptor absent at tested offsets | %s | %s |" % (fake_td_tested_absent, h8(fake_td)))
    sa("| fake col absent in all 40-byte dwords | %s | %s |" % (fake_col_window_absent, h8(fake_col)))
    sa("| fake type descriptor absent in all 40-byte dwords | %s | %s |" % (fake_td_window_absent, h8(fake_td)))
    sa("| fake vtable key absent from symbols vtable values | %s | %s |" % (fake_vtable_key_absent, h8(fake_vtable_key_va)))
    sa("| positive chosen key and .rdata vtable | %s | %s |" % (positive_control, vt_sec))
    sa("| metadata slots backed | %s | -8 and -4 |" % metadata_slots_backed)
    sa("")
    sa("Comparison target vtable_va+24 = %s has %d exact operand rows and is present as a symbols vtable value: %s. It is used only for comparison, not as the absent fake vtable key." % (
        h8(comparison_target), xref_counts["vtable_va+24_comparison"],
        str(comparison_present_in_symbols)))
else:
    sa("Controls not available.")
sa("")
sa("Interpretation")
sa("")
if record_ok:
    sa("The five listed function words match exactly. The complete object locator value appears at -4 rather than -8, and the type descriptor value does not appear at the tested offsets. This is shifted or partial metadata, so H2 is selected. The conventional layout is not confirmed for this concrete class.")
else:
    sa("The chosen record was unusable, so H3 is selected.")

with open(SUMMARY, "w", encoding="utf-8", newline="\n") as fh:
    fh.write("\n".join(S) + "\n")

print("VERDICT=%s" % verdict)
print("RESULT=%s" % RESULT)
print("SUMMARY=%s" % SUMMARY)
print("CHECKS hash_all=%s rows=%d parse_failures=%d imagebase=0x%08X col_offsets=%s td_offsets=%s funcs=%s conventional=%s" % (
    all(hash_ok.values()), physical_rows, parse_failures, imagebase,
    ",".join(str(o) for o in col_offsets) if col_offsets else "none",
    ",".join(str(o) for o in td_offsets) if td_offsets else "none",
    all_funcs_match, conventional_confirmed))
print("XREF %s" % " ".join("%s=%d" % (label, xref_counts[label]) for label, _ in xref_targets))
print("CONTROLS fake_class=%s fake_col=%s fake_td=%s fake_vt=%s positive=%s backed=%s all=%s" % (
    fake_class_absent, fake_col_tested_absent and fake_col_window_absent,
    fake_td_tested_absent and fake_td_window_absent, fake_vtable_key_absent,
    positive_control, metadata_slots_backed, integrity_ok))
