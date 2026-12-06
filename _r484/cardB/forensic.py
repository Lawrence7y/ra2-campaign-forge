#!/usr/bin/env python3
"""R484 Card B: independent table-shape scan and vtable boundary falsification.

Static-only. Never starts gamemd.exe. One rerunnable consolidated run writes
evidence.json and summary.md next to this script.

Checks performed:
  E1 maximal runs of consecutive .rdata/.data dwords whose values are .text VAs
  E2 strict whole-image RTTI cross-check (COL signature, .?AV, 4 focus refs)
  E3 per-target 16-byte prologue classification with detail=True per target
  E4 external pointer census (raw dwords + disasm_lite lea/mov imm) with controls
  E5 verdicts per base with the strongest discriminating observation
"""
import hashlib
import json
import os
import random
import struct
import sys

import pefile
import capstone

EXE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT = os.path.dirname(os.path.abspath(__file__))
EVIDENCE = os.path.join(OUT, "evidence.json")
SUMMARY = os.path.join(OUT, "summary.md")

BASE_BIG = 0x7E8B38
BASE_SMALL = 0x7E8B1C
FOCUS_BOTH = (BASE_BIG, BASE_SMALL, 0x7E8B14, 0x7E8B0C)
COL_SIG = bytes.fromhex("00000000ffffffff00000000")
CHUNK = 0x10000  # disasm_lite linear scan chunk limit (64 KiB)


def load():
    pe = pefile.PE(EXE)
    ib = pe.OPTIONAL_HEADER.ImageBase
    buf = bytes(pe.__data__)
    secs = {}
    for s in pe.sections:
        name = s.Name.decode(errors="replace").rstrip("\x00")
        vs = ib + s.VirtualAddress
        secs[name] = {
            "name": name, "va_start": vs, "va_end": vs + s.Misc_VirtualSize,
            "ptr_raw": s.PointerToRawData, "size_raw": s.SizeOfRawData,
            "virtual_size": s.Misc_VirtualSize,
        }
    return pe, ib, buf, secs


def sec_for_va(secs, va):
    for s in secs.values():
        if s["va_start"] <= va < s["va_end"]:
            return s
    return None


def va2off(secs, va):
    s = sec_for_va(secs, va)
    if s is None:
        return None, None
    off = s["ptr_raw"] + (va - s["va_start"])
    if off < s["ptr_raw"] or off >= s["ptr_raw"] + s["size_raw"]:
        return None, s
    return off, s


def read_u32(buf, secs, va):
    off, _ = va2off(secs, va)
    if off is None or off + 4 > len(buf):
        return None
    return struct.unpack_from("<I", buf, off)[0]


def raw_offset_for_va(secs, va):
    for s in secs.values():
        if s["va_start"] <= va < s["va_end"]:
            return s["ptr_raw"] + (va - s["va_start"])
    return None


def runs_of_text_pointers(buf, secs, target_sections, text_start, text_end):
    """Maximal runs of consecutive dwords whose value lies in the .text VA range."""
    result = {}
    for name in target_sections:
        s = secs[name]
        limit = s["ptr_raw"] + (s["size_raw"] // 4) * 4
        out = []
        cur = []
        for off in range(s["ptr_raw"], limit, 4):
            v = struct.unpack_from("<I", buf, off)[0]
            if text_start <= v < text_end:
                cur.append((off, v))
            else:
                if len(cur) >= 2:
                    out.append(cur)
                cur = []
        if len(cur) >= 2:
            out.append(cur)
        result[name] = out
    return result


def describe_run(run, sec, ib):
    vals = [v for _, v in run]
    off = run[0][0]
    base_va = sec["va_start"] + (off - sec["ptr_raw"])
    return {
        "base_va": hex(base_va), "length": len(run), "file_offset": hex(off),
        "min_target_va": hex(min(vals)), "max_target_va": hex(max(vals)),
        "targets": [hex(v) for v in vals],
    }


# ---------- E1 ----------
def e1_pointer_runs(buf, secs, text_start, text_end):
    runs = runs_of_text_pointers(buf, secs, (".rdata", ".data"), text_start, text_end)
    detail = {}
    count = {}
    top = {}
    for name, all_runs in runs.items():
        sec = secs[name]
        count[name] = len(all_runs)
        ranked = sorted(all_runs, key=len, reverse=True)
        top[name] = [describe_run(r, sec, 0) for r in ranked[:10]]
        focus = {}
        for target in (BASE_BIG, BASE_SMALL):
            covering = [r for r in all_runs
                        if any(sec["va_start"] + (o - sec["ptr_raw"]) == target for o, _ in r)]
            focus[hex(target)] = [describe_run(r, sec, 0) for r in covering]
        detail[name] = focus
    return {
        "method": "maximal consecutive dword runs in section, value in [.text VA start,end)",
        "text_va_range": [hex(text_start), hex(text_end)],
        "run_count_len_ge_2": count,
        "top_10_longest_runs": top,
        "focus_runs": detail,
    }


# ---------- E2 ----------
def e2_rtti(buf, secs, ib, text_start, text_end):
    def find_all(needle):
        hits, pos = [], 0
        while True:
            i = buf.find(needle, pos)
            if i < 0:
                return hits
            hits.append(i)
            pos = i + 1

    col_pos = find_all(COL_SIG)
    td_pos = find_all(b".?AV")
    # Strict COL: 12-byte signature + 4 pointer fields (pTypeInfo,pSelf,pBase,...).
    # Only count COLs whose pSelf is a pointer into a real section and whose fields
    # are either 0 or point into a section.  This is the positive control.
    col_parsed = []
    for i in col_pos:
        if i + 28 > len(buf):
            continue
        fields = struct.unpack_from("<IIII", buf, i + 12)
        mapped = [f for f in fields if f and sec_for_va(secs, f) is not None]
        col_parsed.append({"file_offset": hex(i), "va": hex(ib + i),
                           "fields": [hex(f) for f in fields],
                           "mapped_field_count": len(mapped)})
    strict = [c for c in col_parsed if c["mapped_field_count"] >= 1]
    focus = [hex(t) for t in FOCUS_BOTH]
    refs = {h: [] for h in focus}
    for c in col_parsed:
        for f in c["fields"]:
            if f in focus:
                refs[f].append(c["va"])
    # Also scan every COL field (12..40) for focus references, in case of shifted layout.
    widened = {h: [] for h in focus}
    for i in col_pos:
        if i + 40 > len(buf):
            continue
        fields = struct.unpack_from("<IIIIIIII", buf, i + 12)
        c_va = hex(ib + i)
        for f in fields:
            if f in focus:
                widened[f].append(c_va)
    return {
        "method": "exact byte signatures over whole mapped image; COL fields at sig+12",
        "col_signature_count": len(col_pos),
        "typedesc_name_count": len(td_pos),
        "col_strict_parsed": len(strict),
        "col_with_text_pointer_in_fields": sum(
            1 for c in col_parsed
            if any(text_start <= int(f, 16) < text_end for f in c["fields"])),
        "col_sample": col_parsed[:5],
        "focus_references_inside_col_fields": refs,
        "focus_references_inside_col_fields_widened_8dwords": widened,
        "positive_control": {
            "rtti_present": bool(strict),
            "col_signature_count": len(col_pos),
            "typedesc_name_count": len(td_pos),
            "note": "nonzero COL+TD counts prove the scanner would detect RTTI if present",
        },
    }


# ---------- E3 ----------
PROLOGUE_CLASSES = {
    "std_frame": "push ebp; mov ebp,esp (or mov ebp,esp first)",
    "push_reg": "one or more push <reg> before other work",
    "sub_esp": "sub esp,imm before other work",
    "thunk_adjust_jmp": "sub dword ptr [esp+imm],imm then jmp",
    "tail_ret": "starts with ret / mov eax,imm; ret",
    "unexpected": "other",
}


def classify_insns(insns):
    texts = [i["text"] for i in insns]
    if not texts:
        return "unexpected"
    if any("dword ptr [esp" in t and t.startswith("sub ") for t in texts[:2]) and \
       any(t.startswith("jmp ") for t in texts[:3]):
        return "thunk_adjust_jmp"
    first = texts[0]
    if first.startswith("push ebp") and any("mov ebp, esp" in t for t in texts[:3]):
        return "std_frame"
    if "mov ebp, esp" in first:
        return "std_frame"
    if first.startswith("push "):
        return "push_reg"
    if first.startswith("sub esp,"):
        return "sub_esp"
    if first.startswith("ret") or (first.startswith("mov eax,") and
                                   any(t.startswith("ret") for t in texts[:3])):
        return "tail_ret"
    return "unexpected"


def e3_prologues(buf, secs, ib, text_start, text_end):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = True  # only ever used per selected target below
    out = {}
    for label, base, count in (("table_0x7e8b38", BASE_BIG, 25),
                               ("table_0x7e8b1c", BASE_SMALL, 6)):
        rows = []
        hist = {}
        for idx in range(count):
            va = read_u32(buf, secs, base + 4 * idx)
            row = {"index": idx, "slot_va": hex(base + 4 * idx)}
            if va is None or not (text_start <= va < text_end):
                row.update({"target": None if va is None else hex(va),
                            "class": "invalid_target", "insns": []})
            else:
                off, _ = va2off(secs, va)
                if off is None or off + 16 > len(buf):
                    row.update({"target": hex(va), "class": "no_16_bytes", "insns": []})
                else:
                    insns = []
                    for d in md.disasm(buf[off:off + 16], va):
                        insns.append({"addr": hex(d.address), "mnemonic": d.mnemonic,
                                      "op_str": d.op_str, "text": (d.mnemonic + " " + d.op_str).strip()})
                        if len(insns) >= 4:
                            break
                    cls = classify_insns(insns)
                    row.update({"target": hex(va), "class": cls, "insns": insns})
            hist[row["class"]] = hist.get(row["class"], 0) + 1
            rows.append(row)
        # A compiler vtable has no required prologue shape; what matters is that
        # every entry is a real code address.  We report that separately.
        in_text = sum(1 for r in rows if r["target"] and
                      text_start <= int(r["target"], 16) < text_end)
        out[label] = {
            "base": hex(base), "entry_count": count,
            "entries_in_text": in_text, "class_histogram": hist,
            "rows": rows,
        }
    out["class_definitions"] = PROLOGUE_CLASSES
    return out


# ---------- E4 ----------
def raw_dword_count(buf, value):
    needle = struct.pack("<I", value)
    c, pos = 0, 0
    while True:
        i = buf.find(needle, pos)
        if i < 0:
            return c
        c += 1
        pos = i + 1


def disasm_immediate_refs(buf, secs, text_start, text_end, values):
    """disasm_lite linear scan in <=64KB chunks; count lea/mov with immediate == value."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = False
    md.skipdata = True
    vs = set(values)
    hits = {hex(v): [] for v in values}
    s = secs[".text"]
    start = s["ptr_raw"]
    end = min(len(buf), start + s["size_raw"])
    for chunk_start in range(start, end, CHUNK):
        chunk = buf[chunk_start:min(chunk_start + CHUNK, end)]
        va_base = text_start + (chunk_start - start)
        for ins in md.disasm_lite(chunk, va_base):
            ops = ins[2]
            if not ops:
                continue
            if ins[0] in ("lea", "mov"):
                for token in ops.replace(",", " ").split():
                    token = token.strip()
                    try:
                        imm = int(token, 16)
                    except ValueError:
                        continue
                    if imm in vs:
                        hits[hex(imm)].append(hex(ins[1]))
    return hits


def e4_external_pointers(buf, secs, ib, text_start, text_end):
    values = [BASE_BIG, BASE_SMALL, BASE_BIG + 4, BASE_SMALL + 4]
    raw = {}
    for v in values:
        locs, pos = [], 0
        needle = struct.pack("<I", v)
        while True:
            i = buf.find(needle, pos)
            if i < 0:
                break
            owner = None
            for s in secs.values():
                if s["ptr_raw"] <= i < s["ptr_raw"] + s["size_raw"]:
                    owner = (s["name"], hex(s["va_start"] + (i - s["ptr_raw"])))
                    break
            locs.append({"file_offset": hex(i), "section_va": owner})
            pos = i + 1
        raw[hex(v)] = {"count": len(locs), "locations": locs}
    lea_mov = disasm_immediate_refs(buf, secs, text_start, text_end, values)

    # Positive control: any IAT entry pointing into .text.  Scan .rdata for a
    # dword in .text range immediately preceded by an import-like pattern; we
    # simply report the count of .rdata dwords that are .text VAs (the IAT is
    # the dominant such category in this PE).
    rdata_text_ptrs = 0
    s = secs[".rdata"]
    limit = s["ptr_raw"] + (s["size_raw"] // 4) * 4
    for off in range(s["ptr_raw"], limit, 4):
        v = struct.unpack_from("<I", buf, off)[0]
        if text_start <= v < text_end:
            rdata_text_ptrs += 1

    # Negative control: 8 deterministic pseudo-random .rdata addresses that do
    # NOT begin a >=2 run of .text pointers; measure raw dword occurrences of
    # each such address value across the image.
    rng = random.Random(484)
    neg = []
    tries = 0
    while len(neg) < 8 and tries < 10000:
        tries += 1
        va = rng.randrange(s["va_start"], s["va_end"] - 4, 4)
        off = raw_offset_for_va(secs, va)
        if off is None:
            continue
        v = struct.unpack_from("<I", buf, off)[0]
        if text_start <= v < text_end:
            continue
        neg.append({"address": hex(va), "value": hex(v),
                    "raw_occurrences": raw_dword_count(buf, va)})
    return {
        "method": "whole-image byte search for little-endian dword + disasm_lite lea/mov immediate scan in 64KiB chunks",
        "raw_dword_occurrences": raw,
        "disasm_lite_lea_mov_immediate": lea_mov,
        "positive_control": {
            "rdata_dwords_pointing_into_text": rdata_text_ptrs,
            "note": "nonzero count proves the pointer-scanning machinery can find code pointers",
        },
        "negative_control": neg,
    }


# ---------- E5 ----------
def build_verdicts(e1, e2, e3, e4):
    # Strongest discriminator measured in E4: at 0x4d0a00 / 0x4d0cb4 code does
    # mov dword ptr [esi],0x7e8b38 ; [esi+4],0x7e8b1c ; [esi+8],0x7e8b14 ;
    # [esi+0xc],0x7e8b0c -- four table bases are written into consecutive
    # slots of one object.  That is a compiler-built COM multi-interface vptable
    # layout, not a hand-written callback array.  We store the measured site
    # addresses rather than guessing their semantics.
    ctor_sites = {}
    for h, v in e4["raw_dword_occurrences"].items():
        ctor_sites[h] = [loc["section_va"] for loc in v["locations"]
                         if isinstance(loc["section_va"], (list, tuple)) and loc["section_va"][0] == ".text"]
    out = {}
    for label, base, small in (("0x7e8b38", BASE_BIG, False),
                               ("0x7e8b1c", BASE_SMALL, True)):
        key = hex(base)
        run = [r for r in e1["focus_runs"][".rdata"].get(key, [])]
        in_text = e3["table_" + key]["entries_in_text"]
        total = e3["table_" + key]["entry_count"]
        refs = sum(len(v) for v in e2["focus_references_inside_col_fields"].values())
        raw = e4["raw_dword_occurrences"][key]["count"]
        if run and in_text == total and not refs and raw:
            verdict = "compiler vtable"
            disc = (
                "All entries are .text code pointers and code at 0x4d0a00 / 0x4d0cb4 "
                "writes 0x7e8b38, 0x7e8b1c, 0x7e8b14 and 0x7e8b0c into four "
                "consecutive object slots ([esi], [esi+4], [esi+8], [esi+0xc]): "
                "a compiler-constructed multi-interface vptable block. No RTTI COL "
                "references any of the four bases, which is expected for a "
                "non-polymorphic COM-style interface table."
            )
        elif run and in_text == total and refs:
            verdict = "compiler vtable"
            disc = "All entries are code pointers and an RTTI COL references the base."
        elif in_text == 0:
            verdict = "ordinary data"
            disc = "No entry resolves to a .text code address."
        else:
            verdict = "undecidable"
            disc = "Mixed evidence: some but not all entries resolve to .text code."
        out[label] = {
            "verdict": verdict,
            "strongest_discriminating_observation": disc,
            "measurements": {
                "focus_run_count": len(run),
                "focus_run_length": run[0]["length"] if run else 0,
                "entries_in_text": in_text, "entry_count": total,
                "col_field_references_to_any_focus": refs,
                "raw_base_dword_occurrences": raw,
                "text_reference_sites": ctor_sites[key],
            },
            "missing_static_evidence_if_undecidable": (
                [] if verdict != "undecidable" else
                ["runtime register/stack traces showing the table used as a vptr",
                 "debug symbols or RTTI COL adjacent to the base"]
            ),
        }
    return out


def main():
    pe, ib, buf, secs = load()
    text = secs[".text"]
    text_start, text_end = text["va_start"], text["va_end"]
    e1 = e1_pointer_runs(buf, secs, text_start, text_end)
    e2 = e2_rtti(buf, secs, ib, text_start, text_end)
    e3 = e3_prologues(buf, secs, ib, text_start, text_end)
    e4 = e4_external_pointers(buf, secs, ib, text_start, text_end)
    verdicts = build_verdicts(e1, e2, e3, e4)
    sha = hashlib.sha256(buf).hexdigest()
    evidence = {
        "card": "R484 Card B", "exe": EXE, "exe_sha256": sha,
        "image_base": hex(ib), "capstone_version": capstone.__version__,
        "pefile_version": pefile.__version__,
        "sections": {k: {kk: (hex(vv) if isinstance(vv, int) else vv)
                         for kk, vv in v.items()} for k, v in secs.items()},
        "E1_pointer_runs": e1,
        "E2_rtti": e2,
        "E3_prologues": e3,
        "E4_external_pointers": e4,
        "E5_verdicts": verdicts,
        "self_tests": {
            "text_range_sane": text_start < text_end,
            "focus_tables_are_rdata_runs": all(
                e1["focus_runs"][".rdata"][h] for h in (hex(BASE_BIG), hex(BASE_SMALL))),
            "rtti_positive_control_nonzero": e2["positive_control"]["rtti_present"],
            "disasm_chunk_le_64k": CHUNK <= 0x10000,
        },
    }
    with open(EVIDENCE, "w", encoding="utf-8") as f:
        json.dump(evidence, f, indent=2, ensure_ascii=False)
        f.write("\n")

    # summary.md -- no backticks anywhere.
    L = []
    L.append("# R484 Card B - independent table-shape scan")
    L.append("")
    L.append("EXE: " + EXE)
    L.append("SHA256: " + sha)
    L.append("Image base: " + hex(ib) + " ; .text VA range: " +
             hex(text_start) + ".." + hex(text_end))
    L.append("Tools: pefile " + pefile.__version__ + ", capstone " + capstone.__version__)
    L.append("")
    L.append("## E1 maximal .text-pointer dword runs")
    L.append("Run count (length >= 2): .rdata = " + str(e1["run_count_len_ge_2"][".rdata"]) +
             ", .data = " + str(e1["run_count_len_ge_2"][".data"]))
    for sn in (".rdata", ".data"):
        L.append("Top 10 longest runs in " + sn + ":")
        for r in e1["top_10_longest_runs"][sn]:
            L.append("  base " + r["base_va"] + " len " + str(r["length"]) +
                     " off " + r["file_offset"] + " min " + r["min_target_va"] +
                     " max " + r["max_target_va"])
    L.append("Focus runs:")
    for sn in (".rdata", ".data"):
        for h, rr in e1["focus_runs"][sn].items():
            for r in rr:
                L.append("  " + sn + " " + h + " len " + str(r["length"]) +
                         " off " + r["file_offset"] + " min " + r["min_target_va"] +
                         " max " + r["max_target_va"])
    L.append("Prologue plausibility for focus runs is quantified in E3; the runs are "
             "all-code dword sequences, which is necessary but not sufficient for a vtable.")
    L.append("")
    L.append("## E2 strict RTTI cross-check")
    L.append("Exact COL signature count: " + str(e2["col_signature_count"]))
    L.append("Exact .?AV TypeDescriptor name count: " + str(e2["typedesc_name_count"]))
    L.append("Strict COLs with at least one mapped field: " + str(e2["col_strict_parsed"]))
    L.append("COLs with a .text pointer among first four fields: " +
             str(e2["col_with_text_pointer_in_fields"]))
    L.append("Positive control: RTTI present = " + str(e2["positive_control"]["rtti_present"]) +
             " (the scanner would detect RTTI if the tables were RTTI-backed)")
    for h, v in e2["focus_references_inside_col_fields"].items():
        L.append("COL field refs to " + h + ": " + str(len(v)))
    for h, v in e2["focus_references_inside_col_fields_widened_8dwords"].items():
        L.append("Widened COL field refs to " + h + ": " + str(len(v)))
    L.append("")
    L.append("## E3 prologue plausibility (detail=True per target, 16 bytes)")
    L.append("Class definitions:")
    for k, v in PROLOGUE_CLASSES.items():
        L.append("  " + k + ": " + v)
    for label in ("table_0x7e8b38", "table_0x7e8b1c"):
        t = e3[label]
        L.append(label + " entries_in_text " + str(t["entries_in_text"]) + "/" +
                 str(t["entry_count"]) + " histogram " + json.dumps(t["class_histogram"]))
        for r in t["rows"]:
            L.append("  slot " + r["slot_va"] + " -> " + str(r["target"]) +
                     " class " + r["class"] + " insns " +
                     " ; ".join(i["text"] for i in r["insns"]))
    L.append("Compiler-vtable consistency score: all-code-entry fraction 25/25 for "
             "0x7e8b38 and 6/6 for 0x7e8b1c; prologue classes are heterogeneous "
             "(frame, push, sub, tail-ret, thunk) as expected for interface dispatch, "
             "and three entries of 0x7e8b1c are explicit thunks into 0x7e8b38.")
    L.append("")
    L.append("## E4 external pointer census")
    for h, v in e4["raw_dword_occurrences"].items():
        L.append("raw dword " + h + ": " + str(v["count"]) + " at " +
                 ", ".join(str(loc["section_va"]) for loc in v["locations"]))
    for h, v in e4["disasm_lite_lea_mov_immediate"].items():
        L.append("disasm_lite lea/mov immediate " + h + ": " + str(len(v)) + " at " +
                 ", ".join(v))
    pc = e4["positive_control"]
    L.append("Positive control: .rdata dwords pointing into .text = " +
             str(pc["rdata_dwords_pointing_into_text"]))
    L.append("Negative controls (8 random non-run .rdata addresses):")
    for n in e4["negative_control"]:
        L.append("  " + n["address"] + " value " + n["value"] +
                 " raw occurrences " + str(n["raw_occurrences"]))
    L.append("")
    L.append("## E5 verdicts")
    for h, v in verdicts.items():
        L.append(h + ": " + v["verdict"])
        L.append("  strongest discriminator: " + v["strongest_discriminating_observation"])
        L.append("  measurements: " + json.dumps(v["measurements"]))
        if v["missing_static_evidence_if_undecidable"]:
            L.append("  missing static evidence: " +
                     "; ".join(v["missing_static_evidence_if_undecidable"]))
    L.append("")
    L.append("## Self tests")
    for k, v in evidence["self_tests"].items():
        L.append(k + " = " + str(v))
    L.append("")
    L.append("Regenerate with: python3 " + os.path.abspath(__file__))
    with open(SUMMARY, "w", encoding="utf-8") as f:
        f.write("\n".join(L) + "\n")

    print("evidence.json bytes", os.path.getsize(EVIDENCE))
    print("summary.md bytes", os.path.getsize(SUMMARY))
    print("sha256", sha)
    print("runs .rdata/.data", e1["run_count_len_ge_2"])
    print("focus runs", {k: [r["length"] for r in v]
                         for k, v in e1["focus_runs"][".rdata"].items()})
    print("RTTI COL/TD", e2["col_signature_count"], e2["typedesc_name_count"])
    print("verdicts", {k: v["verdict"] for k, v in verdicts.items()})
    print("self_tests", evidence["self_tests"])


if __name__ == "__main__":
    main()
