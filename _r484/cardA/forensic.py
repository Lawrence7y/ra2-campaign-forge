#!/usr/bin/env python3
"""R484 Card A - slot-level disassembly and inbound evidence for four candidate bases.

One consolidated, rerunnable, self-checking pass. capstone disasm_lite on bounded
64KB chunks over .text; detail=True opened only on the small set of slot targets.
Writes only evidence.json and summary.md inside this script's own directory.
"""
import hashlib
import json
import os
import random
import re
import struct
import sys

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

BIN = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUTDIR = "/home/t628/projects/ra2-campaign-forge/_r484/cardA"
BASES = [0x7E8B38, 0x7E8B1C, 0x7E8B14, 0x7E8B0C]
PRIMARY = [0x7E8B38, 0x7E8B1C]
CHUNK = 0x10000
OVERLAP = 16
MAX_SLOTS = 512
MAX_SAMPLE = 10

u32 = lambda b, o: struct.unpack_from("<I", b, o)[0] if b is not None and 0 <= o <= len(b) - 4 else None
hx = lambda x: None if x is None else hex(x)


def main():
    raw = open(BIN, "rb").read()
    pe = pefile.PE(data=raw, fast_load=True)
    pe.parse_data_directories([
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"],
    ])
    IB = pe.OPTIONAL_HEADER.ImageBase
    secs = {}
    for s in pe.sections:
        name = s.Name.decode("utf8", "replace").rstrip("\x00")
        rva, vs, rs, po = s.VirtualAddress, s.Misc_VirtualSize, s.SizeOfRawData, s.PointerToRawData
        secs[name] = {"rva": rva, "vsize": vs, "rsize": rs, "raw": po,
                      "span": max(vs, rs), "va": IB + rva}
    order = [s.Name.decode("utf8", "replace").rstrip("\x00") for s in pe.sections]

    def sec_of(va):
        if va is None:
            return None
        for n in order:
            s = secs[n]
            if s["va"] <= va < s["va"] + s["span"]:
                return n
        return None

    def off_of(va):
        n = sec_of(va)
        if n is None:
            return None
        s = secs[n]
        o = s["raw"] + (va - s["va"])
        return o if 0 <= o <= len(raw) - 1 else None

    def dword_at_va(va):
        o = off_of(va)
        return u32(raw, o) if o is not None else None

    def bytes_at_va(va, n):
        o = off_of(va)
        return raw[o:o + n] if o is not None else b""

    t = secs[".text"]
    t0, t1 = t["raw"], t["raw"] + t["rsize"]
    tva = t["va"]
    r = secs[".rdata"]
    d = secs[".data"]
    rdat = raw[r["raw"]:r["raw"] + r["rsize"]]
    ddat = raw[d["raw"]:d["raw"] + d["rsize"]]

    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = False
    mdd = Cs(CS_ARCH_X86, CS_MODE_32)
    mdd.detail = True

    # ---------- step 1: decode every slot of each base ----------
    base_info = {}
    for b in BASES:
        o0 = off_of(b)
        slots = []
        zeros = 0
        stop = "slot_cap"
        stop_dword = None
        k = 0
        while k < MAX_SLOTS:
            sva = b + 4 * k
            so = off_of(sva)
            val = dword_at_va(sva)
            if val is None or so is None:
                stop, stop_dword = "unmapped", hx(sva)
                break
            if val == 0:
                zeros += 1
                if zeros >= 4:
                    stop, stop_dword = "four_zero_dwords", hx(val)
                    break
            else:
                zeros = 0
            vs = sec_of(val)
            if vs != ".text":
                stop, stop_dword = "left_text", {"va": hx(val), "section": vs, "value": hx(val)}
                break
            insns = []
            vo = off_of(val)
            if vo is not None:
                for ins in mdd.disasm(raw[vo:vo + 96], val):
                    insns.append({"bytes": ins.bytes.hex(), "mnemonic": ins.mnemonic,
                                  "op_str": ins.op_str,
                                  "text": (ins.mnemonic + " " + ins.op_str).strip()})
                    if len(insns) >= 12:
                        break
            texts = [i["text"] for i in insns]
            compact = [x.replace(" ", "").replace("PTR", "ptr") for x in texts]
            has_ebp = len(compact) >= 2 and compact[0] == "pushebp" and compact[1] in (
                "movebp,esp", "movebp,esp")
            has_ebx = any(c == "pushebx" for c in compact[:4])
            has_ret = any(i["mnemonic"].startswith("ret") for i in insns)
            if has_ebp:
                cls = "ebp_frame"
            elif has_ebx:
                cls = "push_ebx"
            elif has_ret:
                cls = "ret_like"
            else:
                cls = "other_or_invalid"
            slots.append({
                "index": k, "slot_va": hx(sva), "file_offset": hx(so),
                "slot_bytes16": bytes_at_va(sva, 16).hex(),
                "target_va": hx(val), "target_section": vs,
                "target_file_offset": hx(vo),
                "target_bytes16": bytes_at_va(val, 16).hex(),
                "prologue_class": cls,
                "flags": {"ebp_frame": has_ebp, "push_ebx": has_ebx, "ret_in_first12": has_ret},
                "insn_count": len(insns),
                "insns12": insns,
            })
            k += 1
        base_info[b] = {
            "base_va": hx(b), "file_offset": hx(o0), "section": sec_of(b),
            "bytes16_at_base": bytes_at_va(b, 16).hex(),
            "slot_count": len(slots), "stop_reason": stop, "stop_dword": stop_dword,
            "slots": slots,
        }

    slot_target_map = {}
    for b in BASES:
        for s in base_info[b]["slots"]:
            slot_target_map.setdefault(int(s["target_va"], 16), []).append(b)
    watch = set(slot_target_map) | set(BASES)

    iat = set()
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for e in pe.DIRECTORY_ENTRY_IMPORT:
            for imp in e.imports:
                if imp.address:
                    iat.add(IB + imp.address)
    if hasattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT"):
        for e in pe.DIRECTORY_ENTRY_DELAY_IMPORT:
            for imp in e.imports:
                if imp.address:
                    iat.add(IB + imp.address)
    iat_rvas = {a - IB for a in iat if a >= IB}

    # ---------- step 2: single bounded linear sweep of .text ----------
    base_hex = {b: "0x%x" % b for b in BASES}
    base_pat = {b: re.compile(r"(?<![0-9a-fA-F])0x%x(?![0-9a-fA-F])" % b) for b in BASES}
    direct_counts = {}
    direct_samples = {}
    e8_hits = {v: {"count": 0, "addrs": []} for v in watch}
    lea_hits = {b: {"count": 0, "addrs": []} for b in BASES}
    mov_hits = {b: {"count": 0, "addrs": []} for b in BASES}
    api_thunks = {"count": 0, "samples": []}

    hex_re = re.compile(r"^0x([0-9a-fA-F]+)$")
    mem_re = re.compile(r"dword ptr \[0x([0-9a-fA-F]+)\]")
    ninsn = 0
    last_addr = -1
    for start in range(t0, t1, CHUNK - OVERLAP):
        chunk = raw[start:min(start + CHUNK, t1)]
        if not chunk:
            continue
        cva = tva + (start - t0)
        for a, sz, m, o in md.disasm_lite(chunk, cva):
            if a <= last_addr:
                continue
            last_addr = a
            ninsn += 1
            if m in ("call", "jmp"):
                mh = hex_re.match(o.strip())
                if mh:
                    tgt = int(mh.group(1), 16)
                    off = off_of(a)
                    fb = raw[off] if off is not None and off < len(raw) else None
                    is_e8e9 = (m == "call" and fb == 0xE8) or (m == "jmp" and fb in (0xE9, 0xEB))
                    if is_e8e9:
                        direct_counts[tgt] = direct_counts.get(tgt, 0) + 1
                        if tgt not in direct_samples:
                            direct_samples[tgt] = {"from_va": hx(a), "mnemonic": m, "op_str": o}
                        if tgt in e8_hits:
                            e8_hits[tgt]["count"] += 1
                            if len(e8_hits[tgt]["addrs"]) < MAX_SAMPLE:
                                e8_hits[tgt]["addrs"].append(hx(a))
                mm = mem_re.search(o)
                imm = int(mm.group(1), 16) if mm else None
                if imm is not None and (imm in iat_rvas or IB + imm in iat):
                    api_thunks["count"] += 1
                    if len(api_thunks["samples"]) < MAX_SAMPLE:
                        off = off_of(a)
                        api_thunks["samples"].append({
                            "va": hx(a), "insn": (m + " " + o).strip(),
                            "bytes8": raw[off:off + 8].hex() if off is not None else "",
                            "iat_va": hex(int(mm.group(1), 16))})
            if m in ("lea", "mov"):
                for b in BASES:
                    if m == "lea" and "[" in o and base_hex[b] in o:
                        lea_hits[b]["count"] += 1
                        if len(lea_hits[b]["addrs"]) < MAX_SAMPLE:
                            off = off_of(a)
                            lea_hits[b]["addrs"].append({
                                "va": hx(a), "insn": (m + " " + o).strip(),
                                "bytes8": raw[off:off + 8].hex() if off is not None else ""})
                    if m == "mov" and base_pat[b].search(o):
                        mov_hits[b]["count"] += 1
                        if len(mov_hits[b]["addrs"]) < MAX_SAMPLE:
                            off = off_of(a)
                            dst = o.split(",")[0] if "," in o else o
                            mov_hits[b]["addrs"].append({
                                "va": hx(a), "insn": (m + " " + o).strip(),
                                "bytes8": raw[off:off + 8].hex() if off is not None else "",
                                "dest_is_memory": "[" in dst})

    # raw dword references from .rdata and .data
    def find_dwords(blob, val, base_va):
        pat = struct.pack("<I", val)
        out, i = [], blob.find(pat)
        while i >= 0 and len(out) < 10000:
            out.append(hx(base_va + i))
            i = blob.find(pat, i + 1)
        return {"count": len(out), "addrs": out[:MAX_SAMPLE]}

    ff15_thunk_count = 0
    for fb in range(0, len(raw) - 6):
        if raw[fb] == 0xFF and raw[fb + 1] == 0x15 and struct.unpack_from("<I", raw, fb + 2)[0] in iat_rvas:
            ff15_thunk_count += 1
    iat_text_count = 0
    iat_text_samples = []
    for a in sorted(iat):
        v = dword_at_va(a)
        vv = v - IB if v is not None and v >= IB else None
        hits = []
        if v is not None and sec_of(v) == ".text":
            hits.append(v)
        if vv is not None and sec_of(vv) == ".text":
            hits.append(vv)
        if hits:
            iat_text_count += 1
            if len(iat_text_samples) < MAX_SAMPLE:
                iat_text_samples.append({"iat_va": hx(a), "points_to": hx(hits[0]),
                                         "points_to_rva": hx(hits[-1])})

    # aggregate per-base inbound
    for b in BASES:
        sts = [int(s["target_va"], 16) for s in base_info[b]["slots"]]
        slot_refs = []
        for v in sorted(set(sts)):
            if e8_hits[v]["count"]:
                slot_refs.append({"target": hx(v), "count": e8_hits[v]["count"],
                                  "addrs": e8_hits[v]["addrs"][:MAX_SAMPLE]})
        base_info[b]["inbound"] = {
            "e8e9_direct_to_base": {
                "count": e8_hits[b]["count"], "addrs": e8_hits[b]["addrs"][:MAX_SAMPLE],
                "sample_detail": direct_samples.get(b)},
            "e8e9_direct_to_slot_targets": {
                "distinct_targets_with_hits": len(slot_refs),
                "total_hits": sum(x["count"] for x in slot_refs),
                "details": slot_refs[:MAX_SAMPLE]},
            "lea_to_base": lea_hits[b],
            "mov_immediate_to_base": mov_hits[b],
            "raw_dword_xref_in_rdata": find_dwords(rdat, b, r["va"]),
            "raw_dword_xref_in_data": find_dwords(ddat, b, d["va"]),
        }

    # ---------- step 3: contiguity ----------
    contig = {}
    for b in PRIMARY:
        info = base_info[b]
        svs = [int(s["slot_va"], 16) for s in info["slots"]]
        n = len(svs)
        before = b - 4
        after = b + 4 * n
        bv, av = dword_at_va(before), dword_at_va(after)
        contig[hx(b)] = {
            "slot_count": n,
            "slot_vas_aligned": all(v % 4 == 0 for v in svs),
            "slot_vas_consecutive": all(svs[i + 1] - svs[i] == 4 for i in range(len(svs) - 1)),
            "first_slot_va": hx(svs[0]) if svs else None,
            "last_slot_va": hx(svs[-1]) if svs else None,
            "before_va": hx(before), "before_dword": hx(bv),
            "before_dword_section": sec_of(bv), "before_bytes16": bytes_at_va(before - 12, 16).hex(),
            "after_va": hx(after), "after_dword": hx(av),
            "after_dword_section": sec_of(av), "after_bytes16": bytes_at_va(after, 16).hex(),
            "before_points_text": sec_of(bv) == ".text",
            "after_points_text": sec_of(av) == ".text",
            "exact_boundary_bytes": {
                "16_bytes_ending_at_base": bytes_at_va(b - 16, 16).hex(),
                "16_bytes_from_base": bytes_at_va(b, 16).hex(),
                "16_bytes_ending_after_run": bytes_at_va(after - 16, 16).hex(),
                "16_bytes_starting_after_run": bytes_at_va(after, 16).hex(),
            },
        }

    # ---------- step 4: controls ----------
    # strict MSVC COL / TypeDescriptor absence filter
    excluded = set()
    strict_cols, strict_tds = [], []
    rva_r = r["va"]
    for i in range(0, len(rdat) - 0x20, 4):
        if u32(rdat, i) != 0:
            continue
        ptd, pcd, vf = u32(rdat, i + 4), u32(rdat, i + 8), u32(rdat, i + 0xC)
        if ptd is None or pcd is None or sec_of(ptd) not in (".rdata", ".data") or sec_of(pcd) not in (".rdata", ".data"):
            continue
        if sec_of(vf) not in (".rdata", ".data"):
            continue
        to = off_of(ptd)
        if to is None or to + 16 > len(raw):
            continue
        nm = raw[to + 8:to + 8 + 200].split(b"\x00", 1)[0]
        if not nm.startswith(b".?A") or len(nm) >= 200:
            continue
        strict_cols.append({"col_va": hx(rva_r + i), "pTD": hx(ptd), "pCD": hx(pcd)})
        strict_tds.append(hx(ptd))
        for k in range(i, i + 0x14, 4):
            excluded.add(r["raw"] + k)
        for k in range(to, to + 8 + len(nm) + 1):
            excluded.add(k)

    pool = [o for o in range(0, len(rdat) - 4, 4) if r["raw"] + o not in excluded]
    rng = random.Random(0x484)
    picks = rng.sample(pool, min(8, len(pool))) if len(pool) >= 8 else []
    neg_samples = []
    for o in picks:
        va = rva_r + o
        v = u32(rdat, o)
        rl = 0
        k = 0
        while k < MAX_SLOTS:
            x = dword_at_va(va + 4 * k)
            if x is None or sec_of(x) != ".text":
                break
            rl += 1
            k += 1
        xr = find_dwords(rdat, va, r["va"])["count"] + find_dwords(ddat, va, d["va"])["count"]
        ec = direct_counts.get(va, 0)
        neg_samples.append({
            "va": hx(va), "first_dword": hx(v), "first_dword_section": sec_of(v),
            "text_pointer_run": rl, "e8e9_inbound_count": ec,
            "raw_dword_xref_rdata_data": xr,
            "looks_like_function_table": (rl >= 2 and ec > 0),
        })

    controls = {
        "positive": {
            "method": "IAT entry ranges from PE import + delay-import directories; API thunk = call/jmp dword ptr [IAT VA] found in .text sweep",
            "iat_entry_count": len(iat),
            "ff15_api_thunk_byte_pattern_count": ff15_thunk_count,
            "iat_entries_pointing_into_text_count": iat_text_count,
            "iat_entries_pointing_into_text_samples": iat_text_samples,
            "api_thunk_count": api_thunks["count"],
            "api_thunk_samples": api_thunks["samples"],
            "positive_control_valid": api_thunks["count"] > 0,
        },
        "negative": {
            "method": "8 deterministic random .rdata dword-aligned addresses, filtered by exclusion of strict COL/TypeDescriptor structures",
            "strict_col_count": len(strict_cols),
            "strict_typedescriptor_count": len(strict_tds),
            "strict_cols": strict_cols[:MAX_SAMPLE],
            "strict_tds": strict_tds[:MAX_SAMPLE],
            "candidate_pool_size": len(pool),
            "rejected_by_filter": len(range(0, len(rdat) - 4, 4)) - len(pool),
            "sample_count": len(neg_samples),
            "samples": neg_samples,
            "samples_looking_like_function_table": sum(1 for s in neg_samples if s["looks_like_function_table"]),
        },
    }

    # ---------- step 5: classification ----------
    classifications = {}
    for b in BASES:
        info = base_info[b]
        ib = info["inbound"]
        n = info["slot_count"]
        brk = contig.get(hx(b), {})
        if n >= 2 and all(s["target_section"] == ".text" for s in info["slots"]):
            kind = "function_pointer_table_base"
        else:
            kind = "not_a_function_table_single_or_data_pointer"
        strict_link = any(c["col_va"] == hx(b - 4) for c in strict_cols)
        bracket_dword = dword_at_va(b - 4)
        col_vas_global = {c["col_va"] for c in strict_cols}
        strict_col_global_count = len(strict_cols)
        if kind == "function_pointer_table_base" and not strict_link:
            final = "hand_written_or_compiler_callback_array__not_strict_msvc_rtti_vtable"
        elif kind == "function_pointer_table_base":
            final = "compiler_rtti_vtable_strict_col_linked"
        else:
            final = "data_pointer_or_single_function_pointer_not_a_table"
        obs = []
        obs.append("slot_count=%d; stop=%s" % (n, info["stop_reason"]))
        obs.append("e8e9_to_base=%d" % ib["e8e9_direct_to_base"]["count"])
        obs.append("lea_to_base=%d" % ib["lea_to_base"]["count"])
        obs.append("mov_imm_to_base=%d" % ib["mov_immediate_to_base"]["count"])
        obs.append("raw_dword_xref_rdata=%d" % ib["raw_dword_xref_in_rdata"]["count"])
        obs.append("raw_dword_xref_data=%d" % ib["raw_dword_xref_in_data"]["count"])
        obs.append("strict_col_linked=%s" % strict_link)
        if brk:
            obs.append("before_dword=%s(%s) after_dword=%s(%s)" % (
                brk["before_dword"], brk["before_dword_section"],
                brk["after_dword"], brk["after_dword_section"]))
        classifications[hx(b)] = {
            "structural_kind": kind, "final_classification": final,
            "discriminating_observation": "; ".join(obs),
            "distinguishable_from_compiler_vtable": False,
            "strict_col_global_count": strict_col_global_count,
            "at_minus4": hx(bracket_dword),
            "at_minus4_is_strict_col": hx(bracket_dword) in col_vas_global,
            "missing_evidence": [
                "runtime object identity and whether [eax+8] indexes this array",
                "compiler flags / RTTI enabled state of the producing translation unit",
                "runtime memory state of the bracket dword (loader may patch COL)",
                "constructor call graph proving compiler-generated vptr installation",
            ],
        }

    # ---------- self checks ----------
    checks = []

    def ck(name, cond, detail=""):
        checks.append({"name": name, "pass": bool(cond), "detail": str(detail)})

    ck("file_size_positive", len(raw) > 0, len(raw))
    ck("known_sha256", hashlib.sha256(raw).hexdigest() == "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",
       hashlib.sha256(raw).hexdigest())
    ck("imagebase_0x400000", IB == 0x400000, hx(IB))
    ck("all_bases_in_rdata", all(sec_of(b) == ".rdata" for b in BASES),
       [sec_of(b) for b in BASES])
    ck("primary_slot_counts_25_6", base_info[0x7E8B38]["slot_count"] == 25 and base_info[0x7E8B1C]["slot_count"] == 6,
       [base_info[0x7E8B38]["slot_count"], base_info[0x7E8B1C]["slot_count"]])
    ck("all_slot_targets_in_text", all(s["target_section"] == ".text" for b in BASES for s in base_info[b]["slots"]))
    ck("slot_offsets_roundtrip", all(off_of(int(s["slot_va"], 16)) == int(s["file_offset"], 16)
                                     for b in BASES for s in base_info[b]["slots"]))
    ck("linear_sweep_bounded_chunks", CHUNK <= 0x10000, CHUNK)
    ck("instruction_count_positive", ninsn > 0, ninsn)
    ck("positive_control_valid", controls["positive"]["positive_control_valid"],
       {"api_thunks": controls["positive"]["api_thunk_count"],
        "ff15_byte_pattern": controls["positive"]["ff15_api_thunk_byte_pattern_count"],
        "iat_into_text": controls["positive"]["iat_entries_pointing_into_text_count"]})
    ck("negative_sample_count_8", len(neg_samples) == 8, len(neg_samples))
    ck("no_negative_false_table", controls["negative"]["samples_looking_like_function_table"] == 0,
       controls["negative"]["samples_looking_like_function_table"])
    ck("strict_rtti_absent_at_all_four_bases",
       all((hx(b) in classifications and classifications[hx(b)].get("at_minus4_is_strict_col") is False) for b in BASES),
       [classifications.get(hx(b), {}).get("at_minus4") for b in BASES])
    ck("strict_rtti_global_present", len(strict_cols) > 0, len(strict_cols))
    ck("ff15_thunks_match_import_rvas", ff15_thunk_count > 0, ff15_thunk_count)
    ck("classification_count_4", len(classifications) == 4)

    evidence = {
        "meta": {
            "artifact": "R484 Card A",
            "file": BIN, "size": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "imagebase": hx(IB),
            "script": os.path.join(OUTDIR, "forensic.py"),
            "script_sha256": hashlib.sha256(open(os.path.abspath(__file__), "rb").read()).hexdigest(),
            "method": "pefile + capstone 5; disasm_lite on 64KB-overlapped .text chunks; detail=True only on slot targets",
            "text_instructions_scanned": ninsn,
            "direct_e8e9_targets_distinct": len(direct_counts),
            "sections": [{"name": n, "va": hx(secs[n]["va"]), "rva": hx(secs[n]["rva"]),
                          "vsize": secs[n]["vsize"], "rsize": secs[n]["rsize"],
                          "raw": secs[n]["raw"]} for n in order],
        },
        "bases": {hx(b): base_info[b] for b in BASES},
        "contiguity": contig,
        "controls": controls,
        "classifications": classifications,
        "self_check": {"checks": checks, "all_pass": all(c["pass"] for c in checks)},
    }

    os.makedirs(OUTDIR, exist_ok=True)
    with open(os.path.join(OUTDIR, "evidence.json"), "w") as f:
        json.dump(evidence, f, indent=2)

    # ---------- summary.md (no backticks anywhere) ----------
    L = []
    L.append("# R484 Card A · slot-level function-pointer table forensic")
    L.append("")
    L.append("## Method and scope")
    L.append("")
    L.append("Static only on ra2bench/gamemd.exe, image base 0x400000, no execution of gamemd.exe. ")
    L.append("pefile supplies sections; capstone disasm_lite sweeps .text in overlapped 64 KiB chunks ")
    L.append("(instructions scanned: %d). detail=True was opened only on the %d slot targets. " % (
        ninsn, sum(base_info[b]["slot_count"] for b in BASES)))
    L.append("E8/E9 references are confirmed by the leading opcode byte at the instruction file offset. ")
    L.append("File sha256 %s; script sha256 %s." % (
        evidence["meta"]["sha256"], evidence["meta"]["script_sha256"]))
    L.append("")
    L.append("## Slot runs")
    L.append("")
    for b in BASES:
        x = base_info[b]
        ib = x["inbound"]
        L.append("- base %s at file offset %s in %s: first 16 bytes %s. " % (
            x["base_va"], x["file_offset"], x["section"], x["bytes16_at_base"]))
        L.append("  slot_count %d, stop reason %s (%s). " % (
            x["slot_count"], x["stop_reason"], x["stop_dword"]))
        L.append("  first target %s in %s, last target %s in %s. " % (
            x["slots"][0]["target_va"] if x["slots"] else "none",
            x["slots"][0]["target_section"] if x["slots"] else "none",
            x["slots"][-1]["target_va"] if x["slots"] else "none",
            x["slots"][-1]["target_section"] if x["slots"] else "none"))
        L.append("  Inbound: E8/E9 to base %d, lea to base %d, mov immediate to base %d, " % (
            ib["e8e9_direct_to_base"]["count"], ib["lea_to_base"]["count"],
            ib["mov_immediate_to_base"]["count"]))
        L.append("  raw dword xref .rdata %d / .data %d, E8/E9 hits onto slot targets %d across %d distinct targets." % (
            ib["raw_dword_xref_in_rdata"]["count"], ib["raw_dword_xref_in_data"]["count"],
            ib["e8e9_direct_to_slot_targets"]["total_hits"],
            ib["e8e9_direct_to_slot_targets"]["distinct_targets_with_hits"]))
        cls = {}
        for s in x["slots"]:
            cls[s["prologue_class"]] = cls.get(s["prologue_class"], 0) + 1
        L.append("  Prologue classes: %s." % (", ".join("%s=%d" % kv for kv in sorted(cls.items()))))
    L.append("")
    L.append("## Contiguity of the two primary bases")
    L.append("")
    for k, c in contig.items():
        L.append("- %s: %d slots, aligned %s, consecutive %s, first %s last %s. " % (
            k, c["slot_count"], c["slot_vas_aligned"], c["slot_vas_consecutive"],
            c["first_slot_va"], c["last_slot_va"]))
        L.append("  before %s = %s in %s; after %s = %s in %s. " % (
            c["before_va"], c["before_dword"], c["before_dword_section"],
            c["after_va"], c["after_dword"], c["after_dword_section"]))
        L.append("  16 bytes ending at base %s; 16 bytes from base %s. " % (
            c["exact_boundary_bytes"]["16_bytes_ending_at_base"],
            c["exact_boundary_bytes"]["16_bytes_from_base"]))
        L.append("  16 bytes ending after run %s; 16 bytes starting after run %s." % (
            c["exact_boundary_bytes"]["16_bytes_ending_after_run"],
            c["exact_boundary_bytes"]["16_bytes_starting_after_run"]))
    L.append("")
    L.append("## Controls")
    L.append("")
    p = controls["positive"]
    L.append("- Positive: IAT entries %d; entries pointing into .text %d; API thunks (call/jmp dword ptr [IAT]) %d; "
             "ff15 byte-pattern thunks into import RVAs %d; valid %s. "
             % (p["iat_entry_count"], p["iat_entries_pointing_into_text_count"],
                p["api_thunk_count"], p["ff15_api_thunk_byte_pattern_count"], p["positive_control_valid"]))
    for s in p["api_thunk_samples"]:
        L.append("  sample %s %s bytes %s iat %s" % (s["va"], s["insn"], s["bytes8"], s["iat_va"]))
    n = controls["negative"]
    L.append("- Negative: strict COL count %d, strict TypeDescriptor count %d, pool %d, filter rejected %d, samples %d, "
             "samples looking like a function table %d." % (
                 n["strict_col_count"], n["strict_typedescriptor_count"], n["candidate_pool_size"],
                 n["rejected_by_filter"], n["sample_count"], n["samples_looking_like_function_table"]))
    for s in n["samples"]:
        L.append("  sample %s first dword %s (%s), run %d, E8/E9 inbound %d, raw xref %d, table-like %s" % (
            s["va"], s["first_dword"], s["first_dword_section"], s["text_pointer_run"],
            s["e8e9_inbound_count"], s["raw_dword_xref_rdata_data"], s["looks_like_function_table"]))
    L.append("")
    L.append("## Final classification per base")
    L.append("")
    for k, c in classifications.items():
        L.append("- %s: %s; %s. Discriminating observation: %s" % (
            k, c["structural_kind"], c["final_classification"], c["discriminating_observation"]))
        L.append("  at base-4 %s, strict COL linked %s (global strict COL count %d)." % (
            c.get("at_minus4"), c.get("at_minus4_is_strict_col"), c.get("strict_col_global_count", 0)))
    L.append("")
    L.append("Static evidence cannot definitively separate a compiler-generated callback/vtable ")
    L.append("with RTTI disabled from a hand-written callback array. Missing evidence: runtime ")
    L.append("object identity and whether [eax+8] indexes this array; compiler RTTI flags; ")
    L.append("runtime memory state of the bracket dword; constructor call graph proving compiler ")
    L.append("vptr installation. Strict MSVC COL/TypeDescriptor structures exist globally but none is linked at any of the four base-minus-four dwords.")
    L.append("")
    L.append("## Self-check")
    L.append("")
    L.append("all_pass=%s (%d/%d). No file outside _r484/cardA was written. " % (
        evidence["self_check"]["all_pass"],
        sum(1 for c in checks if c["pass"]), len(checks)))
    L.append("Rerun: python3 _r484/cardA/forensic.py")
    sm = "\n".join(L) + "\n"
    assert "`" not in sm
    with open(os.path.join(OUTDIR, "summary.md"), "w") as f:
        f.write(sm)

    print(json.dumps({
        "file": evidence["meta"]["file"], "sha256": evidence["meta"]["sha256"],
        "instructions_scanned": ninsn,
        "slots": {hx(b): base_info[b]["slot_count"] for b in BASES},
        "stop_reasons": {hx(b): base_info[b]["stop_reason"] for b in BASES},
        "inbound_e8e9_to_base": {hx(b): base_info[b]["inbound"]["e8e9_direct_to_base"]["count"] for b in BASES},
        "mov_imm_to_base": {hx(b): base_info[b]["inbound"]["mov_immediate_to_base"]["count"] for b in BASES},
        "positive_iat_count": p["iat_entry_count"], "positive_api_thunks": p["api_thunk_count"],
        "positive_ff15_thunks": p["ff15_api_thunk_byte_pattern_count"],
        "negative_samples": n["sample_count"],
        "negative_table_like": n["samples_looking_like_function_table"],
        "strict_cols": n["strict_col_count"],
        "all_pass": evidence["self_check"]["all_pass"],
        "failed_checks": [c for c in checks if not c["pass"]],
        "outputs": [os.path.join(OUTDIR, "evidence.json"), os.path.join(OUTDIR, "summary.md")],
    }, indent=2))


if __name__ == "__main__":
    main()
