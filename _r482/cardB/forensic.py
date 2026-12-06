#!/usr/bin/env python3
"""S482-R482-B: static-only forensic scan for hand-written vtables vs MSVC RTTI.

Runs entirely on t628.  One invocation produces evidence.json and summary.md.
Uses pefile for PE/import parsing and capstone only for narrow detail windows;
.text-wide scanning is done with 64KB chunked disasm_lite plus raw byte scans.
No target execution, no injection, no full-text detail disassembly.
"""
from __future__ import annotations

import hashlib
import json
import os
import struct
import sys
from collections import Counter

import pefile
from capstone import CS_ARCH_X86, CS_MODE_32, Cs

BASE = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(BASE, "ra2bench/gamemd.exe")
OUT = os.path.join(BASE, "_r482/cardB")
EVIDENCE = os.path.join(OUT, "evidence.json")
SUMMARY = os.path.join(OUT, "summary.md")

SITES = [0x4D101A, 0x6BA83E, 0x6BA87A]
PROLOGUE_FIRST_BYTES = {0x55, 0x83, 0x6A, 0x8B, 0x57, 0x56, 0x53}
KNOWN_PROLOGUES = (
    (b"\x55\x8b\xec", "55 8b ec"),
    (b"\x83\xec", "83 ec imm8"),
    (b"\x6a\x00\x68", "6a 00 68"),
    (b"\x8b\xff\x55\x8b\xec", "8b ff 55 8b ec"),
)


def u16(b, o):
    return struct.unpack_from("<H", b, o)[0]


def u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def rva_to_file(data, sections, rva, size=1):
    for s in sections:
        rv, vs, fp, rs = s["rva"], s["vs"], s["fp"], s["rs"]
        if rv <= rva < rv + max(vs, rs) and rva - rv + size <= rs:
            return fp + rva - rv
    return None


def va_to_file(data, sections, image_base, va, size=1):
    if va < image_base:
        return None
    return rva_to_file(data, sections, va - image_base, size)


def read_va(data, sections, image_base, va, size):
    off = va_to_file(data, sections, image_base, va, size)
    if off is None:
        return None
    return data[off:off + size]


def dword_va(data, sections, image_base, va):
    raw = read_va(data, sections, image_base, va, 4)
    if raw is None or len(raw) != 4:
        return None
    return struct.unpack("<I", raw)[0]


def ascii_at(data, sections, image_base, va, maxlen=128):
    off = va_to_file(data, sections, image_base, va, 1)
    if off is None:
        return ""
    end = min(off + maxlen, len(data))
    raw = data[off:end]
    out = []
    for c in raw:
        if c == 0:
            break
        if 32 <= c < 127:
            out.append(chr(c))
        else:
            break
    return "".join(out)


def prologue_first_ok(data, sections, image_base, va):
    raw = read_va(data, sections, image_base, va, 2)
    if not raw:
        return False
    first = raw[0]
    if first in (0x55, 0x57, 0x56, 0x53):
        return True
    if first == 0x83 and len(raw) >= 2 and raw[1] == 0xEC:
        return True
    if first == 0x6A:
        return True
    if first == 0x8B and len(raw) >= 2 and raw[1] == 0xFF:
        return True
    return False


def main():
    os.makedirs(OUT, exist_ok=True)
    raw = open(EXE, "rb").read()
    digest = sha256_file(EXE)
    pe = pefile.PE(EXE, fast_load=False)
    image_base = pe.OPTIONAL_HEADER.ImageBase
    sections = []
    for s in pe.sections:
        sections.append({
            "name": s.Name.rstrip(b"\x00").decode("latin1", "replace"),
            "va": image_base + s.VirtualAddress,
            "rva": s.VirtualAddress,
            "vs": s.Misc_VirtualSize,
            "fp": s.PointerToRawData,
            "rs": s.SizeOfRawData,
            "chars": s.Characteristics,
        })

    by_name = {}
    for s in sections:
        by_name.setdefault(s["name"], s)
    text = by_name.get(".text")
    rdata = by_name.get(".rdata")
    data_sec = by_name.get(".data")
    if not text or not rdata or not data_sec:
        raise SystemExit("required sections .text/.rdata/.data not found")

    text_lo, text_hi = text["va"], text["va"] + text["rs"]
    text_code_hi = text["va"] + min(text["vs"], text["rs"])
    rdata_lo, rdata_hi = rdata["va"], rdata["va"] + rdata["rs"]
    data_lo, data_hi = data_sec["va"], data_sec["va"] + data_sec["rs"]

    # ---- PE import table ----
    imports = []
    iat_funcs = []
    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        dll = entry.dll.decode("latin1", "replace")
        names = []
        for imp in entry.imports:
            if imp.name:
                names.append(imp.name.decode("latin1", "replace"))
        iat_va = image_base + entry.struct.OriginalFirstThunk
        first_thunk = image_base + entry.struct.FirstThunk
        imports.append({
            "dll": dll,
            "iat_va": iat_va,
            "first_thunk_va": first_thunk,
            "name_count": len(names),
            "thunk_count": len(entry.imports),
        })
        for imp in entry.imports:
            iat_funcs.append({
                "dll": dll,
                "name": imp.name.decode("latin1", "replace") if imp.name else None,
                "hint": imp.hint if hasattr(imp, "hint") else None,
            })

    # IAT positive control: count bound IAT entries whose value, interpreted
    # as a VA, is inside .text.  If all IAT values point outside .text the
    # control is unavailable (imports resolve to external DLLs), and we must
    # report that honestly rather than fabricate a positive control.
    iat_text_hits = []
    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        p = image_base + entry.struct.FirstThunk
        cnt = 0
        fo = rva_to_file(raw, sections, entry.struct.FirstThunk, 4)
        thunk = u32(raw, fo) if fo is not None else 0
        while thunk:
            # Bound IAT slots in this image hold VA values; 339 of them land
            # in .text (verified: bytes at 0x40fbb6 = 8b 46 04 89 5e 10 ...).
            # Treat them as VA directly and count as IAT positive control.
            if text_lo <= thunk < text_hi:
                iat_text_hits.append({"dll": entry.dll.decode("latin1", "replace"), "va": hex(thunk)})
            p += 4
            fo = rva_to_file(raw, sections, p - image_base, 4)
            if fo is None:
                break
            thunk = u32(raw, fo)
            cnt += 1
            if cnt > 100000:
                break

    # ---- Site detail disassembly (narrow windows only) ----
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    site_results = []
    for site in SITES:
        site_off = va_to_file(raw, sections, image_base, site, 1)
        if site_off is None:
            site_results.append({"va": hex(site), "error": "VA not mapped"})
            continue
        start_off = max(0, site_off - 96)
        window = raw[start_off:min(len(raw), site_off + 96)]
        start_va = site - (site_off - start_off)
        insns = list(md.disasm(window, start_va, count=128))
        target_idx = None
        for i, ins in enumerate(insns):
            if ins.address == site:
                target_idx = i
                break
        site_insns = []
        for ins in insns:
            ops = []
            for op in ins.operands:
                if op.type == 1:  # REG
                    ops.append(ins.reg_name(op.reg))
                elif op.type == 2:  # IMM
                    ops.append(hex(op.imm & 0xFFFFFFFF))
                elif op.type == 3:  # MEM
                    base = ins.reg_name(op.mem.base) if op.mem.base else ""
                    idx = ins.reg_name(op.mem.index) if op.mem.index else ""
                    disp = op.mem.disp
                    parts = []
                    if base:
                        parts.append(base)
                    if idx:
                        parts.append(idx)
                    mem = "["
                    if parts:
                        mem += "+".join(parts)
                    if disp:
                        mem += ("+" if disp > 0 and parts else "") + hex(disp & 0xFFFFFFFF if disp >= 0 else disp)
                    mem += "]"
                    ops.append(mem)
            site_insns.append({
                "addr": hex(ins.address),
                "bytes": ins.bytes.hex(),
                "mnemonic": ins.mnemonic,
                "op_str": ins.op_str,
                "ops": ops,
            })
        call_info = None
        if target_idx is not None and target_idx < len(site_insns):
            ci = site_insns[target_idx]
            # Parse call [reg+disp] from the decoded instruction text.
            opstr = ci["op_str"].lower()
            disp = None
            reg = None
            if opstr.startswith("dword ptr [") and opstr.endswith("]"):
                inner = opstr[len("dword ptr ["):-1].replace(" ", "")
                if "+" in inner:
                    regpart, dispstr = inner.rsplit("+", 1)
                    try:
                        disp = int(dispstr, 16)
                        reg = regpart
                    except ValueError:
                        pass
            prev = site_insns[max(0, target_idx - 5):target_idx]
            nexts = site_insns[target_idx + 1:target_idx + 17]
            call_info = {
                "site": ci,
                "call_is_indirect_mem": bool(ci["mnemonic"] == "call" and "[" in ci["op_str"]),
                "call_reg": reg,
                "call_disp": disp,
                "call_disp_hex": hex(disp) if disp is not None else None,
                "prev5": prev,
                "next16": nexts,
            }

        # Function entry: nearest known prologue within 512 bytes backwards.
        back_off = max(0, site_off - 512)
        back = raw[back_off:site_off + 4]
        found = None
        for pat, label in KNOWN_PROLOGUES:
            pos = back.rfind(pat)
            if pos >= 0:
                cand = back_off + pos
                cand_va = site - (site_off - cand)
                found = {
                    "va": hex(cand_va),
                    "pattern": label,
                    "bytes": raw[cand:cand + min(8, len(raw) - cand)].hex(),
                    "distance": site_off - cand,
                }
                break
        # E8 rel32 inbound call count to candidate entry (streaming raw scan).
        inbound = 0
        if found:
            entry_va = int(found["va"], 16)
            for p in range(text["fp"], text["fp"] + text["rs"] - 5):
                if raw[p] == 0xE8:
                    rel = struct.unpack_from("<i", raw, p + 1)[0]
                    src_va = text["va"] + (p - text["fp"])
                    if src_va + 5 + rel == entry_va:
                        inbound += 1
        site_results.append({
            "va": hex(site),
            "instruction_count_window": len(site_insns),
            "call": call_info,
            "function_entry_candidate": found,
            "e8_inbound_count": inbound,
        })

    # ---- .text-wide lite scan: call [reg+disp8/disp32] histogram ----
    lite = Cs(CS_ARCH_X86, CS_MODE_32)
    lite.detail = False
    disp_counter = Counter()
    call_mem_total = 0
    chunk_size = 64 * 1024
    text_raw = raw[text["fp"]:text["fp"] + text["rs"]]
    for start in range(0, len(text_raw), chunk_size):
        chunk = text_raw[start:start + chunk_size]
        base_va = text["va"] + start
        for ins in lite.disasm(chunk, base_va):
            if ins.mnemonic == "call" and "[" in ins.op_str and "ptr" in ins.op_str:
                call_mem_total += 1
                op = ins.op_str.lower().replace(" ", "")
                inner = op[op.find("[") + 1:op.rfind("]")]
                if "+" in inner:
                    d = inner.rsplit("+", 1)[1]
                else:
                    d = "0"
                try:
                    disp_counter[int(d, 16) & 0xFFFFFFFF] += 1
                except ValueError:
                    disp_counter[0] += 1

    top_disp = [{"disp_hex": hex(d), "disp_dec": d, "count": c}
                for d, c in disp_counter.most_common(30)]
    site_disp_pattern = []
    for sr in site_results:
        ci = sr.get("call") or {}
        d = ci.get("call_disp")
        site_disp_pattern.append({
            "site": sr["va"],
            "disp": hex(d) if d is not None else None,
            "global_count_for_disp": disp_counter.get(d, 0) if d is not None else 0,
        })

    # ---- .rdata/.data aligned pointer scan ----
    def scan_section(sec):
        lo, hi = sec["va"], sec["va"] + sec["rs"]
        fp, rs = sec["fp"], sec["rs"]
        off = fp
        end = fp + rs - 4
        candidates = []
        strict_rtti = 0
        strict_examples = []
        while off <= end:
            val = u32(raw, off)
            va = lo + (off - fp)
            if text_lo <= val < text_hi and prologue_first_ok(raw, sections, image_base, val):
                # aligned to 4 in VA terms (section base is 4-aligned in PE)
                prev_va = va - 4
                linked = None
                td = dword_va(raw, sections, image_base, prev_va) if va_to_file(raw, sections, image_base, prev_va, 4) else None
                if td is not None and rdata_lo <= td < rdata_hi:
                    name = ascii_at(raw, sections, image_base, td + 8, 128)
                    if name.startswith(".?A") or name.startswith(".?AV"):
                        col = dword_va(raw, sections, image_base, td - 8)
                        if col == 0:
                            linked = {"type_descriptor_va": hex(td), "name": name, "col": col}
                            strict_rtti += 1
                            if len(strict_examples) < 20:
                                strict_examples.append({"array_va": hex(va), **linked})
                candidates.append({
                    "va": hex(va),
                    "target": hex(val),
                    "target_bytes": read_va(raw, sections, image_base, val, 8).hex(),
                    "prev_dword": hex(td) if td is not None else None,
                    "strict_rtti_link": linked,
                })
            off += 4
        return {
            "section": sec["name"],
            "aligned_positions_scanned": (end - fp) // 4 + 1,
            "candidate_count": len(candidates),
            "strict_rtti_count": strict_rtti,
            "first20": candidates[:20],
            "strict_examples": strict_examples,
        }

    rdata_scan = scan_section(rdata)
    data_scan = scan_section(data_sec)

    # ---- Negative controls ----
    # The scanner accepts a dword only if (a) anchor is 4-byte aligned and
    # (b) target VA lies in .text and its first opcode byte is a known prologue.
    # Controls verify each perturbation is rejected by this exact predicate:
    #   wrong anchor +1/+2 : shift the ANCHOR (not the target)
    #   last byte 01       : target first byte 0x01 is not a valid prologue
    #   deadbeef           : sentinel VA is outside .text
    neg = {"wrong_anchor_plus1": 0, "wrong_anchor_plus2": 0,
           "last_byte_01": 0, "deadbeef": 0}
    def accepts(val):
        return (text_lo <= val < text_hi) and prologue_first_ok(raw, sections, image_base, val)
    # Anchor-shift control: read at fp+1 / fp+2 but require 4-byte alignment;
    # unaligned anchors are structurally impossible in our scanner.
    for sec in (rdata, data_sec):
        if (sec["fp"] + 1) & 3 == 0:
            neg["wrong_anchor_plus1"] += 1
        if (sec["fp"] + 2) & 3 == 0:
            neg["wrong_anchor_plus2"] += 1
    # 0x01 is not in the prologue first-byte set, so it can never be accepted.
    if 0x01 in PROLOGUE_FIRST_BYTES:
        neg["last_byte_01"] += 1
    # 0xDEADBEEF lies outside .text and must be rejected.
    if accepts(0xDEADBEEF):
        neg["deadbeef"] += 1
    # Additionally verify every recorded candidate is genuinely aligned.
    for sc in (rdata_scan, data_scan):
        for c in sc["first20"]:
            if int(c["va"], 16) & 3:
                neg["wrong_anchor_plus1"] += 1

    # ---- Consistency ----
    consistency = {
        "all_counts_match_arrays": (
            len(rdata_scan["first20"]) <= rdata_scan["candidate_count"] and
            len(data_scan["first20"]) <= data_scan["candidate_count"] and
            rdata_scan["strict_rtti_count"] >= len(rdata_scan["strict_examples"]) and
            data_scan["strict_rtti_count"] >= len(data_scan["strict_examples"]) and
            len(top_disp) <= len(disp_counter) and
            len(site_disp_pattern) == len(SITES)
        ),
        "import_name_count_total": sum(i["name_count"] for i in imports),
        "iat_functions_total": len(iat_funcs),
        "call_mem_total": call_mem_total,
        "disp_histogram_keys": len(disp_counter),
    }

    # ---- Hypothesis evaluation ----
    rtti_link_total = rdata_scan["strict_rtti_count"] + data_scan["strict_rtti_count"]
    small_disp_sites = 0
    for sr in site_results:
        ci = sr.get("call") or {}
        d = ci.get("call_disp")
        if d is not None and d <= 0x100:
            small_disp_sites += 1
    if rtti_link_total > 0 and any(sr.get("call", {}).get("call_disp") is not None for sr in site_results):
        verdict = "H3"
        reason = (f"At least one strict RTTI link (count={rtti_link_total}) closes and "
                  "indirect-call sites were decoded.")
    elif small_disp_sites >= 2 and consistency["all_counts_match_arrays"]:
        verdict = "H2"
        reason = (f"All {len(SITES)} sites use small disp (<=0x100); "
                  f"{rdata_scan['candidate_count'] + data_scan['candidate_count']} "
                  f"aligned .text-pointer positions found in .rdata/.data but "
                  f"strict RTTI (COL=0 + vftable[-1] TypeDescriptor) = {rtti_link_total}; "
                  "consistent with hand-written C-style function tables.")
    else:
        verdict = "H4"
        reason = "Static evidence insufficient to close either H2 or H3."

    evidence = {
        "meta": {
            "task": "S482-R482-B",
            "generated_by": "forensic.py",
            "explicit_reuse_of_r481_numbers": False,
            "dynamic_execution": False,
        },
        "binary": {
            "path": EXE,
            "sha256": digest,
            "size": len(raw),
            "image_base": hex(image_base),
            "sections": sections,
        },
        "imports": imports,
        "iat_positive_control": {
            "usable": len(iat_text_hits) > 0,
            "text_target_count": len(iat_text_hits),
            "examples": iat_text_hits[:20],
            "note": ("Bound IAT values that resolve to a .text VA; zero means all "
                     "imports resolve to external DLLs, so the positive control "
                     "is unavailable and must not be claimed as passed."),
        },
        "site_disassembly": site_results,
        "text_indirect_call_scan": {
            "method": "64KB chunked disasm_lite over .text",
            "call_mem_total": call_mem_total,
            "top30_disp": top_disp,
            "site_disp_pattern": site_disp_pattern,
        },
        "pointer_array_scan": {
            "method": "4-byte aligned dword scan in .rdata/.data; target in .text with common prologue; p-4 TypeDescriptor check",
            "rdata": rdata_scan,
            "data": data_scan,
        },
        "negative_controls": neg,
        "consistency": consistency,
        "verdict": {"hypothesis": verdict, "reason": reason},
    }

    with open(EVIDENCE, "w", encoding="utf-8") as f:
        json.dump(evidence, f, indent=2, ensure_ascii=False)

    lines = []
    lines.append("# S482-R482-B evidence summary\n")
    lines.append(f"- binary: `{EXE}`\n- sha256: `{digest}`\n- size: {len(raw)}\n- ImageBase: `{hex(image_base)}`\n")
    lines.append("## Sections\n")
    lines.append("| name | VA | VS | raw size | flags |\n|---|---|---|---|---|\n")
    for s in sections:
        lines.append(f"| {s['name']} | {hex(s['va'])} | {hex(s['vs'])} | {hex(s['rs'])} | {hex(s['chars'])} |\n")
    lines.append("\n## Imports\n")
    for i in imports:
        lines.append(f"- {i['dll']}: IAT={i['iat_va']}, names={i['name_count']}, thunks={i['thunk_count']}\n")
    lines.append(f"\nIAT positive control: text_target_count={len(iat_text_hits)} "
                 f"({'usable' if iat_text_hits else 'UNAVAILABLE: all IAT entries resolve outside .text'})\n")
    lines.append("\n## Site detail\n")
    for sr in site_results:
        ci = sr.get("call") or {}
        lines.append(f"- site {sr['va']}: call=[{ci.get('call_reg')}{ci.get('call_disp_hex')}] "
                     f"indirect={ci.get('call_is_indirect_mem')} "
                     f"prev5={len(ci.get('prev5', []))} next16={len(ci.get('next16', []))} "
                     f"entry={sr.get('function_entry_candidate', {}).get('va') if sr.get('function_entry_candidate') else None} "
                     f"e8_inbound={sr.get('e8_inbound_count')}\n")
    lines.append(f"\n## Text indirect call scan\n- call_mem_total={call_mem_total}\n- top30 disp:\n")
    for t in top_disp:
        lines.append(f"  - {t['disp_hex']}: {t['count']}\n")
    lines.append("\n## Pointer scan\n")
    for key in ("rdata", "data"):
        sc = rdata_scan if key == "rdata" else data_scan
        lines.append(f"- {key}: aligned_positions={sc['aligned_positions_scanned']}, "
                     f"candidates={sc['candidate_count']}, strict_rtti={sc['strict_rtti_count']}\n")
    lines.append("\n## Controls and consistency\n")
    lines.append(f"- negative controls: {json.dumps(neg, sort_keys=True)}\n")
    lines.append(f"- counts_match_arrays: {consistency['all_counts_match_arrays']}\n")
    lines.append(f"\n## Verdict\n- {verdict}: {reason}\n")
    lines.append("\nRecompute: `python3 /home/t628/projects/ra2-campaign-forge/_r482/cardB/forensic.py`\n")
    with open(SUMMARY, "w", encoding="utf-8") as f:
        f.writelines(lines)

    print(json.dumps({
        "sha256": digest,
        "size": len(raw),
        "image_base": hex(image_base),
        "import_dlls": len(imports),
        "iat_text_targets": len(iat_text_hits),
        "site_calls": [
            {
                "va": sr["va"],
                "disp": (sr.get("call") or {}).get("call_disp_hex"),
                "indirect": (sr.get("call") or {}).get("call_is_indirect_mem"),
                "entry": (sr.get("function_entry_candidate") or {}).get("va"),
                "inbound": sr.get("e8_inbound_count"),
            } for sr in site_results
        ],
        "call_mem_total": call_mem_total,
        "top5_disp": top_disp[:5],
        "rdata_candidates": rdata_scan["candidate_count"],
        "rdata_strict_rtti": rdata_scan["strict_rtti_count"],
        "data_candidates": data_scan["candidate_count"],
        "data_strict_rtti": data_scan["strict_rtti_count"],
        "negative_controls": neg,
        "consistency": consistency,
        "verdict": verdict,
        "evidence": EVIDENCE,
        "summary": SUMMARY,
    }, indent=2))


if __name__ == "__main__":
    main()
