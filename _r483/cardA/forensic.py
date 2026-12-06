#!/usr/bin/env python3
"""R483 Card A - single-pass .rdata immediate / function-pointer validation.

Usage: python3 _r483/cardA/forensic.py

Reads ra2bench/gamemd.exe, performs all forensic steps in one run, writes
_r483/cardA/evidence.json and _r483/cardA/summary.md, and prints the compact
JSON evidence plus self-test results to stdout.
"""
import hashlib
import json
import os
import re
import struct
import sys

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))  # _r483/cardA -> project root
BIN = os.path.join(ROOT, "ra2bench", "gamemd.exe")
OUT_JSON = os.path.join(HERE, "evidence.json")
OUT_MD = os.path.join(HERE, "summary.md")

FOUR = [0x7E8B38, 0x7E8B1C, 0x7E8B14, 0x7E8B0C]
PROLOGUES = [
    ("push_ebp_mov_ebp_esp", bytes.fromhex("558bec")),
    ("push_ebx", bytes.fromhex("53")),
    ("sub_esp_imm8", bytes.fromhex("83ec")),
    ("push_imm8", bytes.fromhex("6a")),
    ("mov_edi_edi_hotpatch", bytes.fromhex("8bff")),
    ("push_edi", bytes.fromhex("57")),
    ("push_esi", bytes.fromhex("56")),
    ("sub_esp_imm32", bytes.fromhex("81ec")),
]


def u32(b):
    return struct.unpack("<I", b)[0]


def main():
    data = open(BIN, "rb").read()
    sha = hashlib.sha256(data).hexdigest()
    pe = pefile.PE(BIN, fast_load=True)
    # Need import directory for positive control.
    pe.parse_data_directories(
        directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
    )
    ib = pe.OPTIONAL_HEADER.ImageBase
    image_size = pe.OPTIONAL_HEADER.SizeOfImage

    # ---------- 1. section table ----------
    sections = []
    for s in pe.sections:
        name = s.Name.rstrip(b"\x00").decode("ascii", "replace")
        sections.append(
            {
                "name": name,
                "va": ib + s.VirtualAddress,
                "rva": s.VirtualAddress,
                "raw": s.PointerToRawData,
                "vsize": s.Misc_VirtualSize,
                "rsize": s.SizeOfRawData,
                "flags": s.Characteristics,
            }
        )

    def sec_by_va(va):
        va &= 0xFFFFFFFF
        for x in sections:
            if x["va"] <= va < x["va"] + max(x["vsize"], x["rsize"]):
                return x["name"]
        return "out-of-image"

    def sec_by_file(off):
        for x in sections:
            if x["raw"] <= off < x["raw"] + x["rsize"]:
                return x["name"]
        if off < pe.DOS_HEADER.e_lfanew or off < 0x400:
            return "header"
        return "none"

    def va_to_off(va):
        va &= 0xFFFFFFFF
        rva = va - ib
        for x in sections:
            if x["rva"] <= rva < x["rva"] + max(x["vsize"], x["rsize"]):
                delta = rva - x["rva"]
                if delta < x["rsize"]:
                    return x["raw"] + delta
                return None
        return None

    text = next(x for x in sections if x["name"] == ".text")
    rdata = next(x for x in sections if x["name"] == ".rdata")

    # ---------- disasm engines ----------
    md_detail = Cs(CS_ARCH_X86, CS_MODE_32)
    md_detail.detail = True
    md_lite = Cs(CS_ARCH_X86, CS_MODE_32)  # detail stays False

    def read_at_va(va, n):
        off = va_to_off(va)
        if off is None or off + n > len(data):
            return None
        return data[off : off + n]

    def prologue_test(raw):
        hits = [nm for nm, pat in PROLOGUES if raw.startswith(pat)]
        return {"matched": hits, "is_prologue": bool(hits)}

    def detail_decode(va):
        raw = read_at_va(va, 16)
        if raw is None:
            return {"ok": False, "reason": "unmapped"}
        insns = list(md_detail.disasm(raw, va, count=1))
        if not insns:
            return {"ok": False, "reason": "decode_failed", "bytes": raw.hex()}
        i = insns[0]
        return {
            "ok": True,
            "address": hex(i.address),
            "bytes": i.bytes.hex(),
            "mnemonic": i.mnemonic,
            "op_str": i.op_str,
            "size": i.size,
            "groups": [i.group_name(g) for g in i.groups],
        }

    # ---------- 2+3. four targets ----------
    four_targets = {}
    text_candidates = set()
    for va in FOUR:
        off = va_to_off(va)
        raw = read_at_va(va, 64)
        dwords = []
        if raw is not None:
            for i in range(0, 64, 4):
                cv = u32(raw[i : i + 4])
                csec = sec_by_va(cv)
                entry = {"offset_in_block": i, "va": hex(cv), "section": csec}
                if csec == ".text":
                    text_candidates.add(cv)
                    entry["prologue"] = prologue_test(raw[i : i + 4] + b"\x00" * 8 if False else (read_at_va(cv, 16) or b""))
                    entry["detail"] = detail_decode(cv)
                    # wrong-anchor negative control: decode at target+1 and +2
                    wa = {}
                    for d in (1, 2):
                        wr = read_at_va(cv + d, 16)
                        wa["+" + str(d)] = {
                            "decode": detail_decode(cv + d),
                            "prologue": prologue_test(wr) if wr else {"matched": [], "is_prologue": False},
                        }
                    entry["wrong_anchor"] = wa
                dwords.append(entry)
        four_targets[hex(va)] = {
            "file_offset": hex(off) if off is not None else None,
            "section": sec_by_va(va),
            "hex64": raw.hex() if raw is not None else None,
            "dwords": dwords,
        }

    # ---------- 4a. whole-file 4-byte LE data xrefs ----------
    def find_all_u32(value):
        pat = struct.pack("<I", value & 0xFFFFFFFF)
        out = []
        pos = 0
        while True:
            i = data.find(pat, pos)
            if i < 0:
                break
            out.append({"file_offset": hex(i), "va": hex(ib + i) if sec_by_file(i) != "header" else None, "section": sec_by_file(i)})
            pos = i + 1
        return out

    xrefs = {}
    for va in FOUR:
        xrefs[hex(va)] = find_all_u32(va)

    # ---------- 4b. E8/E9 linear inbound scan over .text (lite, 64KB chunks) ----------
    inbound = {hex(v): 0 for v in text_candidates}
    inbound_sites = {hex(v): [] for v in text_candidates}
    scan_instr = 0
    scan_e8e9 = 0
    start_raw = text["raw"]
    end_raw = start_raw + text["rsize"]
    base_va = text["va"]
    for cstart in range(start_raw, end_raw, 0x10000):
        chunk = data[cstart : min(cstart + 0x10000, end_raw)]
        if len(chunk) < 5:
            continue
        cva = base_va + (cstart - start_raw)
        for insn in md_lite.disasm(chunk, cva):
            scan_instr += 1
            if insn.mnemonic not in ("call", "jmp") or insn.size != 5:
                continue
            idx = insn.address - cva
            if idx + 5 > len(chunk):
                continue
            op = chunk[idx]
            if op not in (0xE8, 0xE9):
                continue
            rel = int.from_bytes(chunk[idx + 1 : idx + 5], "little", signed=True)
            tgt = (insn.address + insn.size + rel) & 0xFFFFFFFF
            scan_e8e9 += 1
            k = hex(tgt)
            if k in inbound:
                inbound[k] += 1
                if len(inbound_sites[k]) < 16:
                    inbound_sites[k].append(hex(insn.address))
    function_inbound = {
        "text_instructions_scanned": scan_instr,
        "e8_e9_instructions": scan_e8e9,
        "per_target": [
            {"target": hex(v), "inbound": inbound[hex(v)], "sites": inbound_sites[hex(v)]}
            for v in sorted(text_candidates)
        ],
    }

    # ---------- 5. .rdata dword arrays pointing into .text, run length >= 2 ----------
    aligned_runs = []
    cur = []
    rstart = rdata["raw"]
    rend = rstart + rdata["rsize"]
    for off in range(rstart, rend - 3, 4):
        cv = u32(data[off : off + 4])
        if sec_by_va(cv) == ".text":
            cur.append((off, cv))
        else:
            if len(cur) >= 2:
                aligned_runs.append(cur)
            cur = []
    if len(cur) >= 2:
        aligned_runs.append(cur)

    four_set = set(FOUR)
    as_entry = []
    as_base = []
    for run in aligned_runs:
        start_off = run[0][0]
        start_va = ib + start_off
        vals = [v for _, v in run]
        hit_entry = [hex(v) for v in vals if v in four_set]
        hit_base = hex(start_va) if start_va in four_set else None
        if hit_entry:
            as_entry.append({"table_va": hex(start_va), "length": len(run), "entries": hit_entry})
        if hit_base:
            as_base.append({"table_va": hex(start_va), "length": len(run), "first_text_targets": [hex(v) for v in vals[:8]]})
    table_scan = {
        "rdata_aligned_dwords": (rend - rstart) // 4,
        "runs_text_len_ge2": len(aligned_runs),
        "max_run_length": max((len(r) for r in aligned_runs), default=0),
        "runs_with_four_va_as_entry": as_entry,
        "runs_with_four_va_as_table_base": as_base,
        "top_runs": [
            {"va": hex(ib + r[0][0]), "length": len(r), "first": [hex(v) for _, v in r[:6]]}
            for r in sorted(aligned_runs, key=len, reverse=True)[:8]
        ],
    }

    # ---------- 6. controls ----------
    iat_va_set = set()
    for dll in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        for imp in dll.imports:
            a = getattr(imp, "iat_address", None)
            if a:
                iat_va_set.add(a & 0xFFFFFFFF)
    # Also collect the import-directory IAT descriptor VAs as slots.
    try:
        iat_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IAT"]]
        if iat_dir.VirtualAddress:
            for off in range(iat_dir.VirtualAddress, iat_dir.VirtualAddress + iat_dir.Size, 4):
                iat_va_set.add((ib + off) & 0xFFFFFFFF)
    except (IndexError, AttributeError, KeyError):
        pass
    pos_hits = 0
    pos_samples = []
    for off in range(rstart, rend - 3, 4):
        cv = u32(data[off : off + 4])
        if cv in iat_va_set:
            pos_hits += 1
            if len(pos_samples) < 8:
                pos_samples.append({"rdata_va": hex(ib + off), "iat_va": hex(cv)})

    neg_values = {}
    for va in FOUR:
        neg_values[hex(va) + "+1"] = (va + 1) & 0xFFFFFFFF
        neg_values[hex(va) + "+2"] = (va + 2) & 0xFFFFFFFF
        neg_values[hex(va) + ".lastbyte01"] = (va & 0xFFFFFF00) | 0x01
    neg_values["deadbeef"] = 0xDEADBEEF
    neg = {}
    for label, value in neg_values.items():
        hits = find_all_u32(value)
        neg[label] = {"value": hex(value), "count": len(hits), "samples": hits[:4]}

    # wrong-anchor byte check at the exact four anchors
    wa_anchor = {}
    for va in FOUR:
        off = va_to_off(va)
        raw4 = data[off : off + 4] if off is not None else b""
        wa_anchor[hex(va)] = {
            "first_dword": hex(u32(raw4)) if len(raw4) == 4 else None,
            "equals_plus1": bool(raw4) and u32(raw4) == ((va + 1) & 0xFFFFFFFF),
            "equals_plus2": bool(raw4) and u32(raw4) == ((va + 2) & 0xFFFFFFFF),
        }

    controls = {
        "positive": {
            "iat_slot_va_count": len(iat_va_set),
            "rdata_dwords_equal_iat_slot_va": pos_hits,
            "samples": pos_samples,
        },
        "negative": neg,
        "wrong_anchor_at_exact_anchors": wa_anchor,
    }

    # ---------- 7. assertions + verdict ----------
    assertions = {}
    assertions["four_in_rdata"] = all(four_targets[hex(v)]["section"] == ".rdata" for v in FOUR)
    assertions["all_negative_controls_zero"] = all(v["count"] == 0 for v in neg.values())
    assertions["wrong_anchor_dword_not_equal_plus1_plus2"] = all(
        (not v["equals_plus1"] and not v["equals_plus2"]) for v in wa_anchor.values()
    )
    assertions["data_xrefs_nonempty"] = all(len(xrefs[hex(v)]) >= 1 for v in FOUR)
    text_ptr_dwords = []
    for va in FOUR:
        for e in four_targets[hex(va)]["dwords"]:
            if e["section"] == ".text":
                text_ptr_dwords.append(e)
    assertions["has_text_pointer_dwords"] = len(text_ptr_dwords) > 0
    assertions["has_prologue_text_pointer"] = any(
        e.get("prologue", {}).get("is_prologue") for e in text_ptr_dwords
    )
    assertions["any_four_va_is_table_base"] = len(as_base) > 0
    assertions["any_four_va_is_table_entry"] = len(as_entry) > 0

    if assertions["any_four_va_is_table_base"] and assertions["has_prologue_text_pointer"]:
        verdict = "function_pointer_table_vtable_like"
    elif assertions["any_four_va_is_table_base"]:
        verdict = "text_pointer_table_base_but_prologue_unconfirmed"
    elif assertions["has_prologue_text_pointer"]:
        verdict = "contains_function_pointers_but_not_table_base"
    else:
        verdict = "no_function_pointer_table_evidence_plain_data"

    evidence = {
        "file": {
            "path": BIN,
            "size": len(data),
            "sha256": sha,
            "image_base": hex(ib),
            "size_of_image": hex(image_size),
        },
        "sections": sections,
        "four_targets": four_targets,
        "xrefs": xrefs,
        "function_inbound": function_inbound,
        "table_scan": table_scan,
        "controls": controls,
        "assertions": assertions,
        "verdict": verdict,
    }

    with open(OUT_JSON, "w") as f:
        json.dump(evidence, f, indent=1)
        f.write("\n")

    # ---------- human summary (measured numbers only) ----------
    lines = []
    lines.append("# R483 Card A - S1 .rdata immediate validation (measured)")
    lines.append("")
    lines.append("- file: `%s`" % BIN)
    lines.append("- size: %d bytes" % len(data))
    lines.append("- sha256: `%s`" % sha)
    lines.append("- image_base: `%s`, size_of_image: `%s`" % (hex(ib), hex(image_size)))
    lines.append("")
    lines.append("## Sections")
    lines.append("")
    lines.append("| name | VA | RVA | raw | vsize | rsize | flags |")
    lines.append("|---|---|---|---|---|---|---|")
    for x in sections:
        lines.append("| %s | %s | %s | %s | %s | %s | %s |" % (
            x["name"], hex(x["va"]), hex(x["rva"]), hex(x["raw"]),
            hex(x["vsize"]), hex(x["rsize"]), hex(x["flags"])))
    lines.append("")
    lines.append("## Four VA anchors")
    lines.append("")
    lines.append("| VA | section | file offset | 64B first dword | .text dwords | prologue hits |")
    lines.append("|---|---|---|---|---|---|")
    for v in FOUR:
        t = four_targets[hex(v)]
        td = [e for e in t["dwords"] if e["section"] == ".text"]
        ph = sum(1 for e in td if e.get("prologue", {}).get("is_prologue"))
        first = t["dwords"][0]["va"] if t["dwords"] else "n/a"
        lines.append("| %s | %s | %s | %s | %d | %d |" % (
            hex(v), t["section"], t["file_offset"], first, len(td), ph))
    lines.append("")
    lines.append("Decoded .text candidates (exact anchor detail):")
    lines.append("")
    for e in text_ptr_dwords:
        lines.append("- %s detail=%s prologue=%s +1=%s +2=%s" % (
            e["va"],
            (e["detail"].get("mnemonic"), e["detail"].get("op_str")) if e["detail"].get("ok") else e["detail"].get("reason"),
            e["prologue"]["matched"],
            e["wrong_anchor"]["+1"]["decode"].get("mnemonic"),
            e["wrong_anchor"]["+2"]["decode"].get("mnemonic"),
        ))
    lines.append("")
    lines.append("## Data xrefs (whole-file 4-byte LE)")
    lines.append("")
    for v in FOUR:
        h = xrefs[hex(v)]
        lines.append("- %s : %d occurrence(s) %s" % (
            hex(v), len(h), [i["file_offset"] for i in h[:8]]))
    lines.append("")
    lines.append("## E8/E9 inbound to candidate targets")
    lines.append("")
    lines.append("- .text instructions scanned: %d" % function_inbound["text_instructions_scanned"])
    lines.append("- E8/E9 rel32 instructions: %d" % function_inbound["e8_e9_instructions"])
    for r in function_inbound["per_target"]:
        lines.append("- %s : inbound=%d sites=%s" % (r["target"], r["inbound"], r["sites"]))
    lines.append("")
    lines.append("## .rdata dword-array scan")
    lines.append("")
    lines.append("- aligned dwords: %d" % table_scan["rdata_aligned_dwords"])
    lines.append("- consecutive .text-pointer runs length>=2: %d" % table_scan["runs_text_len_ge2"])
    lines.append("- max run length: %d" % table_scan["max_run_length"])
    lines.append("- four VA as table ENTRY: %d" % len(as_entry))
    lines.append("- four VA as table BASE: %d" % len(as_base))
    for r in as_base:
        lines.append("- base %s length=%d first_text_targets=%s" % (
            r["table_va"], r["length"], r["first_text_targets"]))
    lines.append("")
    lines.append("## Controls")
    lines.append("")
    lines.append("- IAT slot VA count: %d" % controls["positive"]["iat_slot_va_count"])
    lines.append("- .rdata dwords equal IAT slot VA: %d" % controls["positive"]["rdata_dwords_equal_iat_slot_va"])
    for k, vv in neg.items():
        lines.append("- neg %s value=%s count=%d" % (k, vv["value"], vv["count"]))
    lines.append("")
    lines.append("## Assertions")
    lines.append("")
    for k, vv in assertions.items():
        lines.append("- %s = %s" % (k, vv))
    lines.append("")
    lines.append("## Verdict")
    lines.append("")
    lines.append("- %s" % verdict)
    lines.append("")
    with open(OUT_MD, "w") as f:
        f.write("\n".join(lines))

    # Compact stdout JSON plus self-test result.
    print(json.dumps(evidence, separators=(",", ":")))
    print("\n[SELFTEST] all_negative_controls_zero=%s" % assertions["all_negative_controls_zero"])
    print("[SELFTEST] four_in_rdata=%s" % assertions["four_in_rdata"])
    print("[SELFTEST] verdict=%s" % verdict)
    print("[WROTE] %s" % OUT_JSON)
    print("[WROTE] %s" % OUT_MD)


if __name__ == "__main__":
    main()
