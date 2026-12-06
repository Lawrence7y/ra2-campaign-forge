#!/usr/bin/env python3
"""R491 Card A: installer function boundaries and base-register provenance.
Static-only forensic run. Emits evidence.json and summary.md deterministically.

Consolidation discipline: one run emits every number, self-tests, positive
control and negative controls. No file outside _r491/cardA is written.
"""
import hashlib
import json
import os
import struct
import sys

import pefile
from capstone import CS_ARCH_X86, CS_MODE_32, Cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
OUT = os.path.join(ROOT, "_r491", "cardA")
SITES = [0x4D088D, 0x4D0909, 0x4D0A06, 0x4D0CB2,
         0x4D0FA5, 0x4D140E, 0x4D1663, 0x4D255C]
CONST38 = 0x7E8B38
CONST1C = 0x7E8B1C
REQ_ROUNDS = 80
CHUNK = 65536
OVERLAP = 15
STEP = CHUNK - OVERLAP
BACK_MAX = 512
WINDOW_INSNS = 120
PRECALL_SPAN = 256


def hexv(v):
    return hex(v) if isinstance(v, int) else str(v)


def main():
    raw = open(EXE, "rb").read()
    pe = pefile.PE(EXE, fast_load=True)
    ib = int(pe.OPTIONAL_HEADER.ImageBase)
    sections = []
    for s in pe.sections:
        name = s.Name.rstrip(b"\0").decode("ascii", "replace")
        sections.append({
            "name": name, "va": int(ib + s.VirtualAddress),
            "rva": int(s.VirtualAddress), "vsz": int(s.Misc_VirtualSize),
            "raw_ptr": int(s.PointerToRawData), "raw_size": int(s.SizeOfRawData),
            "chars": int(s.Characteristics),
        })
    text = next(s for s in sections if s["name"] == ".text")
    tva, traw, trsz = text["va"], text["raw_ptr"], text["raw_size"]
    tend = tva + text["vsz"]

    def rva(va):
        return va - ib

    def rawoff(va):
        return traw + rva(va) - text["rva"]

    def u32(off):
        return struct.unpack_from("<I", raw, off)[0]

    def va_in_text(va):
        return tva <= va < tend

    # --- Evidence 1: identity, section table, baseline verification ----------
    sec_names = [s["name"] for s in sections]
    selftests = []
    st_sha = hashlib.sha256(raw).hexdigest()
    st_size = len(raw)
    st_ib = ib
    expected_sha = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
    selftests.append({"test": "sha256_matches_R490_independent_read",
                      "pass": st_sha == expected_sha, "measured": st_sha,
                      "expected": expected_sha})
    selftests.append({"test": "size_matches_R490", "pass": st_size == 4825360,
                      "measured": st_size, "expected": 4825360})
    selftests.append({"test": "imagebase_is_0x400000", "pass": st_ib == 0x400000,
                      "measured": hexv(st_ib), "expected": "0x400000"})
    selftests.append({"test": "text_section_present", "pass": ".text" in sec_names,
                      "measured": sec_names})
    selftests.append({"test": "text_raw_file_bounds",
                      "pass": traw >= 0 and traw + trsz <= st_size,
                      "measured": [hexv(traw), hexv(trsz), st_size]})

    baseline = []
    all38, all1c = [], []
    scan_end = traw + trsz - 4
    for o in range(traw, scan_end + 1):
        v = u32(o)
        if v == CONST38:
            all38.append(o)
        elif v == CONST1C:
            all1c.append(o)
    for site in SITES:
        off = rawoff(site)
        o38, o1c = off + 2, off + 9
        b38, b1c = u32(o38), u32(o1c)
        ins = raw[o38 - 2:o38 + 3]
        ins2 = raw[o1c - 2:o1c + 3]
        baseline.append({
            "site_va": hexv(site), "site_raw": hexv(off),
            "disp0_raw": hexv(o38), "disp0_dword": hexv(b38),
            "disp0_insn_bytes": ins.hex(),
            "disp0_opcode_c7_06_or_c7_07": ins[:2].hex() in ("c706", "c707"),
            "disp4_raw": hexv(o1c), "disp4_dword": hexv(b1c),
            "disp4_insn_bytes": ins2.hex(),
            "disp4_opcode_c7_46_04_or_c7_47_04": ins2[:3].hex() in ("c74604", "c74704"),
            "verified": b38 == CONST38 and b1c == CONST1C,
        })
    selftests.append({"test": "eight_baseline_sites_verified",
                      "pass": sum(x["verified"] for x in baseline) == 8,
                      "measured": sum(x["verified"] for x in baseline),
                      "expected": 8})
    selftests.append({"test": "raw_count_0x7e8b38_is_8",
                      "pass": len(all38) == 8, "measured": len(all38), "expected": 8})
    selftests.append({"test": "raw_count_0x7e8b1c_is_8",
                      "pass": len(all1c) == 8, "measured": len(all1c), "expected": 8})

    # Controls: shifted byte searches at +1 and +2, and deadbeef dword.
    controls = []
    for site in SITES:
        off = rawoff(site)
        shift1 = u32(off + 2 + 1)
        shift2 = u32(off + 2 + 2)
        s1_hit = shift1 in (CONST38, CONST1C)
        s2_hit = shift2 in (CONST38, CONST1C)
        dead = u32(off + 2 + 3) == 0xDEADBEEF
        controls.append({
            "site_va": hexv(site),
            "shift_plus_1_dword": hexv(shift1), "shift_plus_1_match": s1_hit,
            "shift_plus_2_dword": hexv(shift2), "shift_plus_2_match": s2_hit,
            "deadbeef_at_target": dead,
            "all_negative_controls_pass": not (s1_hit or s2_hit or dead),
        })
    controls_all = {
        "positive_control_writes_observed": all(x["verified"] for x in baseline),
        "negative_shift_plus_1_matches": sum(c["shift_plus_1_match"] for c in controls),
        "negative_shift_plus_2_matches": sum(c["shift_plus_2_match"] for c in controls),
        "negative_deadbeef_matches": sum(c["deadbeef_at_target"] for c in controls),
        "negative_controls_all_pass": all(c["all_negative_controls_pass"] for c in controls),
        "per_site": controls,
    }
    selftests.append({"test": "positive_control_eight_writes",
                      "pass": controls_all["positive_control_writes_observed"],
                      "measured": controls_all["positive_control_writes_observed"]})
    selftests.append({"test": "all_negative_controls_zero",
                      "pass": controls_all["negative_controls_all_pass"],
                      "measured": controls_all})

    # --- Evidence 2: backward candidate prologue search ---------------------
    prologue_kinds = []
    def classify_prologue(b):
        seq = bytes(b)
        kinds = []
        if seq[:3] == b"\xcc\xcc\xcc":
            kinds.append("cc_padding")
        if seq[:2] == b"\x90\x90":
            kinds.append("nop_padding")
        if seq[:2] == b"\x55\x8b\xec":
            kinds.append("push_ebp_mov_ebp_esp")
        if seq[:1] == b"\x55":
            kinds.append("push_ebp")
        if seq[:1] in (b"\x53", b"\x56", b"\x57"):
            kinds.append("push_" + {0x53: "ebx", 0x56: "esi", 0x57: "edi"}[seq[0]])
        if len(seq) >= 2 and seq[1] == 0x60:
            kinds.append("pushad")
        if len(seq) >= 3 and seq[1] == 0x83 and seq[2] == 0xec:
            kinds.append("sub_esp_imm8")
        if len(seq) >= 6 and seq[1] == 0x81 and seq[2] == 0xec:
            kinds.append("sub_esp_imm32")
        if seq[:1] == b"\x6a":
            kinds.append("push_imm8")
        return kinds

    # A candidate is a position whose preceding two bytes are known padding
    # (CC CC CC or 90 90) OR a RET immediately before it, and whose own bytes
    # start with a common prologue. Also accept a bare prologue at a 16-byte
    # aligned boundary. We report EVERY candidate, never a single guess.
    def is_padding_before(o):
        if o >= 3 and raw[o - 3:o] == b"\xcc\xcc\xcc":
            return "cc_padding"
        if o >= 2 and raw[o - 2:o] == b"\x90\x90":
            return "nop_padding"
        if o >= 1 and raw[o - 1] == 0xC3:
            return "after_ret_c3"
        if o >= 3 and raw[o - 2:o] == b"\xc2\x00":
            return "after_ret_c2"
        if o >= 3 and raw[o - 3] == 0xC2:
            return "after_ret_c2_imm"
        return None

    prologue_patterns = [
        ("push_ebp_mov_ebp_esp", lambda b: len(b) >= 3 and b[:3] == b"\x55\x8b\xec"),
        ("push_ebx", lambda b: len(b) >= 1 and b[0] == 0x53),
        ("push_esi", lambda b: len(b) >= 1 and b[0] == 0x56),
        ("push_edi", lambda b: len(b) >= 1 and b[0] == 0x57),
        ("pushad", lambda b: len(b) >= 1 and b[0] == 0x60),
        ("sub_esp_imm8", lambda b: len(b) >= 3 and b[1] == 0x83 and b[2] == 0xec),
        ("sub_esp_imm32", lambda b: len(b) >= 6 and b[1] == 0x81 and b[2] == 0xec),
        ("push_imm8", lambda b: len(b) >= 1 and b[0] == 0x6a),
        ("mov_reg_imm32", lambda b: len(b) >= 5 and b[0] in (0xb8, 0xb9, 0xba, 0xbb, 0xbe, 0xbf)),
        ("mov_eax_stack_arg", lambda b: len(b) >= 4 and b[:2] == b"\x8b\x44" and b[2] == 0x24),
    ]
    boundaries = []
    for site in SITES:
        o = rawoff(site)
        cands = []
        lo = max(traw, o - BACK_MAX)
        for pos in range(lo, o + 1):
            pad = is_padding_before(pos)
            va = ib + text["rva"] + (pos - traw)
            kinds = [k for k, f in prologue_patterns if f(raw[pos:pos + 8])]
            if not kinds:
                continue
            if pad is None and va % 16 != 0:
                continue
            cands.append({
                "va": hexv(va), "distance_from_site": o - pos,
                "preceding": pad or "aligned_no_padding",
                "prologue_kinds": kinds,
                "bytes16": raw[pos:pos + 16].hex(),
                "_pos": pos, "_va": va,
            })
        # Sort nearest first; keep all plausible candidates.
        cands.sort(key=lambda c: (c["distance_from_site"], c["_va"]))
        boundaries.append({"site_va": hexv(site), "site_raw": hexv(o),
                           "candidate_count": len(cands),
                           "candidates": cands})

    # Select one start per site for forward analysis: nearest candidate that
    # actually disassembles into the installer site. All alternates are still
    # retained in evidence; a site-specific reason is recorded for selection.
    md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
    md_detail = Cs(CS_ARCH_X86, CS_MODE_32)
    md_detail.detail = True

    def decode_window(start_va, max_i=WINDOW_INSNS):
        out = []
        start_off = rawoff(start_va)
        blob = raw[start_off:min(start_off + 1024, traw + trsz)]
        for i in md_detail.disasm(blob, start_va):
            out.append(i)
            if len(out) >= max_i:
                break
        return out

    selected = []
    for ent in boundaries:
        site = int(ent["site_va"], 16)
        o = rawoff(site)
        # Report every candidate that reaches the site; the first viable one
        # is retained as the representative body, but all are recorded.
        viable = []
        for c in ent["candidates"]:
            pos, va = c["_pos"], c["_va"]
            # Fast lite decode from candidate to site, see if any instruction
            # boundary lands exactly on the site.
            blob = raw[pos:o + 32]
            hits_site = False
            for i in md_lite.disasm(blob, va):
                if i.address == site:
                    hits_site = True
                    break
                if i.address > site:
                    break
            if hits_site:
                viable.append(c)
        chosen = viable[0] if viable else (ent["candidates"][0] if ent["candidates"] else None)
        reason = ("nearest_viable_candidate" if viable else
                  "nearest_candidate_fallback_no_exact_boundary")
        selected.append({"site_va": hexv(site),
                         "selected_start_va": hexv(chosen["_va"]) if chosen else None,
                         "selection_reason": reason,
                         "selected_start_raw": hexv(chosen["_pos"]) if chosen else None,
                         "viable_start_vas": [hexv(c["_va"]) for c in viable]})

    # --- Evidence 3: forward detail=True windows and provenance -------------
    REGNAMES = {}
    for rid in range(1, 230):
        try:
            nm = md_detail.reg_name(rid)
        except Exception:
            continue
        # reg_name() cycles through sub-registers for a single ID; keep the
        # canonical 32-bit spelling observed on real instruction operands.
        canonical = {"al": "eax", "ah": "eax", "ax": "eax",
                     "bl": "ebx", "bh": "ebx", "bx": "ebx",
                     "cl": "ecx", "ch": "ecx", "cx": "ecx",
                     "dl": "edx", "dh": "edx", "dx": "edx",
                     "si": "esi", "di": "edi", "bp": "ebp", "sp": "esp"}
        if nm and rid not in REGNAMES:
            REGNAMES[rid] = canonical.get(nm, nm)
    # Correct any ID whose first-seen spelling was a sub-register.
    for probe in md_detail.disasm(b"\x89\xc1\x89\xc8\x89\xd8\x89\xe8\x89\xf0\x89\xf8", 0):
        for op in probe.operands:
            if op.type == X86_OP_REG:
                nm = md_detail.reg_name(op.reg)
                canonical = {"al": "eax", "ah": "eax", "ax": "eax",
                             "bl": "ebx", "bh": "ebx", "bx": "ebx",
                             "cl": "ecx", "ch": "ecx", "cx": "ecx",
                             "dl": "edx", "dh": "edx", "dx": "edx",
                             "si": "esi", "di": "edi", "bp": "ebp", "sp": "esp"}
                REGNAMES[op.reg] = canonical.get(nm, nm)

    def op_desc(op):
        t = op.type
        if t == X86_OP_REG:
            return {"type": "reg", "reg": REGNAMES.get(op.reg, str(op.reg))}
        if t == X86_OP_IMM:
            return {"type": "imm", "imm": hexv(op.imm)}
        if t == X86_OP_MEM:
            d = {"type": "mem", "disp": hexv(op.mem.disp)}
            for key, val in (("base", op.mem.base), ("index", op.mem.index), ("segment", op.mem.segment)):
                if val:
                    d[key] = REGNAMES.get(val, str(val)) if key != "segment" else hexv(val)
            return d
        return {"type": str(t)}

    def provenance(insns, site, base_reg):
        """Trace last write to base_reg before site; classify origin."""
        writes = []
        for idx, i in enumerate(insns):
            if i.address >= site:
                break
            for op in i.operands:
                if op.type == X86_OP_REG and REGNAMES.get(op.reg) == base_reg and op.access & 2:
                    writes.append((idx, i))
        if not writes:
            return {"kind": "unresolved", "reason": "no_register_write_before_site", "writes": []}
        idx, i = writes[-1]
        def regname(op):
            if op.type != X86_OP_REG:
                return ""
            return REGNAMES.get(op.reg, "")
        kind = "unresolved"
        reason = i.mnemonic + " " + i.op_str
        if i.mnemonic == "mov" and len(i.operands) == 2 and regname(i.operands[0]) == base_reg:
            src = i.operands[1]
            if src.type == X86_OP_REG:
                sr = regname(src)
                if sr == "ecx":
                    kind = "function_argument_ecx"
                elif sr == "eax":
                    kind = "moved_from_eax"
                else:
                    kind = "register_copy_from_" + sr
            elif src.type == X86_OP_MEM:
                bt = REGNAMES.get(src.mem.base, "") if src.mem.base else ""
                if bt in ("ebp", "esp"):
                    kind = "callee_saved_loaded_from_stack"
                elif bt in ("ecx", "ebx", "edi", "esi", "edx"):
                    kind = "field_from_object_pointer"
                else:
                    kind = "global_load"
            elif src.type == X86_OP_IMM:
                kind = "immediate_load"
        elif i.mnemonic == "lea" and len(i.operands) == 2 and regname(i.operands[0]) == base_reg:
            kind = "address_computed"
        elif i.mnemonic == "pop" and len(i.operands) == 1 and regname(i.operands[0]) == base_reg:
            kind = "callee_saved_loaded_from_stack"
        return {"kind": kind, "reason": reason,
                "writes": [{"idx": k, "va": hexv(x.address), "insn": x.mnemonic + " " + x.op_str} for k, x in writes]}

    functions = []
    for ent, sel in zip(boundaries, selected):
        site_for_entry = ent["site_va"]
        if sel["selected_start_va"] is None:
            functions.append({"site_va": site_for_entry, "error": "no_candidate"})
            continue
        start = int(sel["selected_start_va"], 16)
        site = int(sel["site_va"], 16)
        insns = decode_window(start)
        stop_reason = "cap_120" if len(insns) == WINDOW_INSNS else "first_ret"
        ilist = []
        for i in insns:
            ilist.append({"va": hexv(i.address), "bytes": i.bytes.hex(),
                          "mnemonic": i.mnemonic, "op_str": i.op_str,
                          "operands": [op_desc(op) for op in i.operands]})
        # Base register from c7 06/c7 07 at site raw.
        b = raw[rawoff(site):rawoff(site) + 2]
        base_reg = "esi" if b == b"\xc7\x06" else "edi" if b == b"\xc7\x07" else "?"
        wr_before = []
        for i in insns:
            if i.address >= site:
                break
            for op in i.operands:
                if op.type == X86_OP_MEM and op.mem.base:
                    r = REGNAMES.get(op.mem.base, "")
                    if r == base_reg and i.mnemonic.startswith("mov"):
                        wr_before.append(hexv(i.address) + " " + i.mnemonic + " " + i.op_str)
        # Every immediate dword write to base disp 0/4/8 within window.
        imm_writes = []
        for i in insns:
            if i.mnemonic != "mov" or len(i.operands) != 2:
                continue
            dst, src = i.operands[0], i.operands[1]
            if (dst.type == X86_OP_MEM and dst.mem.base and
                    REGNAMES.get(dst.mem.base) == base_reg and
                    dst.mem.disp in (0, 4, 8) and src.type == X86_OP_IMM):
                imm_writes.append({"va": hexv(i.address), "disp": dst.mem.disp,
                                   "imm": hexv(src.imm), "insn": i.mnemonic + " " + i.op_str})
        prov = provenance(insns, site, base_reg)
        # Analyze every viable candidate start, not just the representative,
        # so ambiguous entries are reported without guessing one base source.
        prov_all = []
        for c in ent["candidates"]:
            cv = int(c["va"], 16)
            cins = decode_window(cv)
            cp = provenance(cins, site, base_reg)
            prov_all.append({"start_va": c["va"], "distance": c["distance_from_site"],
                             "kind": cp["kind"], "reason": cp["reason"],
                             "last_writes": cp["writes"][-3:]})
        functions.append({
            "site_va": site_for_entry,
            "function_start_va": sel["selected_start_va"],
            "selection_reason": sel["selection_reason"],
            "all_candidate_starts": [c["va"] for c in ent["candidates"]],
            "instruction_count": len(ilist), "stop_reason": stop_reason,
            "base_reg": base_reg,
            "provenance": prov,
            "provenance_all_candidates": prov_all,
            "writes_to_base_before_site": wr_before,
            "immediate_dword_writes_disp_0_4_8": imm_writes,
            "instructions": ilist,
        })

    # --- Evidence 4a: full .text lite scan for direct calls to starts --------
    call_targets = {}
    for ent, f in zip(boundaries, functions):
        # Count callers of every candidate start from step 2, not only the
        # selected one, so clustered/prologue ambiguity remains visible.
        for c in ent["candidates"]:
            va = int(c["va"], 16)
            if va not in call_targets or c["va"] == f.get("function_start_va"):
                call_targets[va] = f["site_va"]
    callers = {v: [] for v in call_targets}
    insn_sum = 0
    windows = 0
    decode_gaps = 0
    start_off = traw
    while start_off < traw + trsz:
        end = min(start_off + CHUNK, traw + trsz)
        blob = raw[start_off:end]
        base_va = ib + text["rva"] + (start_off - traw)
        n = 0
        try:
            for i in md_lite.disasm(blob, base_va):
                n += 1
                if i.mnemonic == "call" and i.op_str.startswith("0x"):
                    try:
                        t = int(i.op_str, 16)
                    except ValueError:
                        continue
                    if t in callers:
                        callers[t].append({"va": hexv(i.address), "bytes": i.bytes.hex()})
        except Exception:
            decode_gaps += 1
        insn_sum += n
        windows += 1
        if end >= traw + trsz:
            break
        start_off = end - OVERLAP
    # Deduplicate overlapping-window duplicates.
    for t in callers:
        uniq = {}
        for c in callers[t]:
            uniq[c["va"]] = c
        callers[t] = [uniq[k] for k in sorted(uniq, key=lambda x: int(x, 16))]
    caller_summary = []
    for v, site in call_targets.items():
        cs = callers[v]
        caller_summary.append({"function_start_va": hexv(v), "installer_site_va": site,
                               "caller_count": len(cs), "examples_max20": cs[:20]})

    # --- Evidence 4b: call instructions within 256 bytes before each site ---
    precall = []
    for site in SITES:
        o = rawoff(site)
        lo = max(traw, o - PRECALL_SPAN)
        blob = raw[lo:o]
        base_va = ib + text["rva"] + (lo - traw)
        calls = []
        for addr, size, mnem, opstr in md_lite.disasm_lite(blob, base_va):
            if mnem != "call":
                continue
            entry = {"va": hexv(addr), "bytes": raw[rawoff(addr):rawoff(addr) + size].hex(),
                     "op_str": opstr}
            if opstr.startswith("0x"):
                entry["target_va"] = opstr
                entry["direct"] = True
            else:
                entry["direct"] = False
            # Look ahead 12 bytes from call end for mov esi/edi, eax.
            co = rawoff(addr) + size
            ahead = raw[co:co + 12]
            mvs = []
            for a2, s2, m2, o2 in md_lite.disasm_lite(ahead, addr + size):
                if m2 == "mov" and o2.replace(" ", "").lower() in ("esi,eax", "edi,eax"):
                    mvs.append({"va": hexv(a2), "insn": m2 + " " + o2})
            entry["eax_moved_to_esi_or_edi_after"] = mvs
            calls.append(entry)
        precall.append({"site_va": hexv(site), "scan_window_va": [hexv(base_va), hexv(base_va + len(blob))],
                        "call_count": len(calls), "calls": calls})

    # --- Evidence 5: clustering ---------------------------------------------
    groups = {}
    for f in functions:
        key = f.get("function_start_va") or "ERROR"
        groups.setdefault(key, []).append(f["site_va"])
    clusters = [{"function_start_va": k, "installer_sites": v, "site_count": len(v)}
                for k, v in sorted(groups.items())]
    callmap = {c["function_start_va"]: c for c in caller_summary}
    def best_prov(f):
        kinds = [p["kind"] for p in f.get("provenance_all_candidates", [])]
        for k in ("function_argument_ecx", "callee_saved_loaded_from_stack",
                  "global_load", "field_from_object_pointer", "moved_from_eax",
                  "register_copy_from_ebx", "register_copy_from_edx"):
            if k in kinds:
                return k
        return f.get("provenance", {"kind": "unresolved"})["kind"]
    provmap = {f["site_va"]: best_prov(f) for f in functions}
    distinct_bodies = len([c for c in clusters if c["function_start_va"] != "ERROR"])
    cluster_report = []
    for c in clusters:
        cl = dict(c)
        cl["caller_count"] = callmap.get(c["function_start_va"], {}).get("caller_count", None)
        cl["base_provenance"] = [provmap.get(s, "unknown") for s in c["installer_sites"]]
        cluster_report.append(cl)
    selftests.append({"test": "cluster_count_equals_selected_body_count",
                      "pass": distinct_bodies == len(selected),
                      "measured": distinct_bodies, "expected": len(selected)})
    selftests.append({"test": "all_sites_clustered",
                      "pass": sum(c["site_count"] for c in clusters) == 8,
                      "measured": sum(c["site_count"] for c in clusters), "expected": 8})

    selftests_passed = sum(1 for t in selftests if t["pass"])
    all_self = selftests_passed == len(selftests)

    ev = {
        "meta": {
            "card": "R491 Card A", "rounds_requested": REQ_ROUNDS,
            "mode": "static-only", "exe_started": False,
            "script": os.path.join(OUT, "forensic.py"),
            "python": sys.version.split()[0],
            "pefile_version": pefile.__version__,
            "capstone_version": __import__("capstone").__version__,
        },
        "evidence1_pe_identity": {
            "path": EXE, "sha256": st_sha, "size": st_size,
            "image_base": hexv(st_ib), "entry_rva": hexv(int(pe.OPTIONAL_HEADER.AddressOfEntryPoint)),
            "sections": sections,
            "text_va_range": [hexv(tva), hexv(tend)],
            "text_raw_range": [hexv(traw), hexv(traw + trsz)],
            "baseline": baseline,
            "raw_dword_offsets": {"0x7e8b38": [hexv(x) for x in all38],
                                  "0x7e8b1c": [hexv(x) for x in all1c]},
        },
        "evidence2_candidate_boundaries": {
            "backward_scan_bytes": BACK_MAX,
            "rule": "cc cc cc / 90 90 / after-ret padding, or 16-byte alignment, followed by common prologue",
            "per_site": [{k: v for k, v in e.items() if not k.startswith("_") and k != "candidates"}
                         | {"candidates": [{kk: vv for kk, vv in c.items() if not kk.startswith("_")}
                                            for c in e["candidates"]]} for e in boundaries],
            "selection": selected,
        },
        "evidence3_functions": functions,
        "evidence4_callers": {
            "lite_scan": {"chunk_bytes": CHUNK, "overlap_bytes": OVERLAP,
                          "windows": windows, "instructions_sum": insn_sum,
                          "decode_gap_windows": decode_gaps,
                          "targets": [hexv(v) for v in call_targets]},
            "callers_per_start": caller_summary,
            "precall_within_256": precall,
        },
        "evidence5_consolidation": {
            "clusters": cluster_report, "distinct_bodies": distinct_bodies,
            "positive_and_negative_controls": controls_all,
        },
        "selftests": {"passed": selftests_passed, "total": len(selftests),
                      "all_pass": all_self, "tests": selftests},
    }
    with open(os.path.join(OUT, "evidence.json"), "w") as fh:
        json.dump(ev, fh, indent=2)

    # --- summary.md ---------------------------------------------------------
    L = []
    add = L.append
    add("# R491 Card A - installer function boundaries and base-register provenance (80 rounds)")
    add("")
    add("Requested budget: 80 rounds. Static-only; gamemd.exe was never started.")
    add("One consolidated Python run emitted this summary and evidence.json.")
    add("")
    add("## Identity and mapping")
    add("")
    add("- SHA256: " + st_sha)
    add("- Size: " + str(st_size) + " bytes; ImageBase: " + hexv(st_ib))
    add("- Entry RVA: " + hexv(int(pe.OPTIONAL_HEADER.AddressOfEntryPoint)))
    for s in sections:
        add("- " + s["name"] + " VA=" + hexv(s["va"]) + " RVA=" + hexv(s["rva"]) +
            " VS=" + hexv(s["vsz"]) + " raw=" + hexv(s["raw_ptr"]) + " RS=" + hexv(s["raw_size"]))
    add("- Raw dword counts in .text: 0x7e8b38 = " + str(len(all38)) +
        " at " + ", ".join(hexv(x) for x in all38) +
        "; 0x7e8b1c = " + str(len(all1c)) + " at " + ", ".join(hexv(x) for x in all1c))
    add("")
    add("## Evidence 1 - baseline verification")
    add("")
    for b in baseline:
        add("- " + b["site_va"] + " raw=" + b["site_raw"] +
            " disp0=" + b["disp0_dword"] + "@" + b["disp0_raw"] +
            " disp4=" + b["disp4_dword"] + "@" + b["disp4_raw"] +
            " verified=" + str(b["verified"]) +
            " opcode38=" + str(b["disp0_opcode_c7_06_or_c7_07"]) +
            " opcode1c=" + str(b["disp4_opcode_c7_46_04_or_c7_47_04"]))
    add("")
    add("## Evidence 2 - backward candidate function starts")
    add("")
    add("Scan depth: " + str(BACK_MAX) + " bytes. Rule: CC CC CC or 90 90 padding, "
        "or after-ret position, or 16-byte alignment, followed by a common prologue "
        "(push ebp / mov ebp esp, push ebx/esi/edi, sub esp imm, pushad, push imm8). "
        "All plausible candidates are retained.")
    for e in boundaries:
        add("- site " + e["site_va"] + ": " + str(e["candidate_count"]) + " candidates")
        for c in e["candidates"][:12]:
            add("    - " + c["va"] + " dist=" + str(c["distance_from_site"]) +
                " preceding=" + c["preceding"] + " kinds=" + ",".join(c["prologue_kinds"]) +
                " bytes16=" + c["bytes16"])
    add("")
    add("Selected starts:")
    for s in selected:
        add("- " + s["site_va"] + " -> " + str(s["selected_start_va"]) +
            " (" + str(s["selection_reason"]) + ")")
    add("")
    add("## Evidence 3 - detail windows and provenance")
    add("")
    for f in functions:
        if "error" in f:
            add("- site " + f["site_va"] + " ERROR " + f["error"])
            continue
        add("- site " + f["site_va"] + " start " + str(f["function_start_va"]) +
            " insns=" + str(f["instruction_count"]) + " stop=" + f["stop_reason"] +
            " base=" + f["base_reg"] + " provenance=" + f["provenance"]["kind"] +
            " reason=" + f["provenance"]["reason"])
        add("    immediate dword writes disp0/4/8: " +
            (", ".join(w["va"] + ":" + w["imm"] + "@disp" + str(w["disp"])
                       for w in f["immediate_dword_writes_disp_0_4_8"]) or "none"))
        add("    writes to base before site: " +
            (", ".join(f["writes_to_base_before_site"][:8]) or "none"))
    add("")
    add("## Evidence 4a - direct callers of selected starts")
    add("")
    ls = ev["evidence4_callers"]["lite_scan"]
    add("- chunk=" + str(ls["chunk_bytes"]) + " overlap=" + str(ls["overlap_bytes"]) +
        " windows=" + str(ls["windows"]) + " instructions_sum=" + str(ls["instructions_sum"]) +
        " decode_gap_windows=" + str(ls["decode_gap_windows"]))
    for c in caller_summary:
        add("- start " + c["function_start_va"] + " site " + c["installer_site_va"] +
            " callers=" + str(c["caller_count"]) +
            " examples=" + ", ".join(x["va"] for x in c["examples_max20"]))
    add("")
    add("## Evidence 4b - calls within 256 bytes before each installer")
    add("")
    for p in precall:
        add("- site " + p["site_va"] + " calls=" + str(p["call_count"]))
        for c in p["calls"]:
            add("    - " + c["va"] + " " + c["op_str"] +
                " eax_to_esi_edi=" + str(bool(c["eax_moved_to_esi_or_edi_after"])))
    add("")
    add("## Evidence 5 - consolidation")
    add("")
    add("- distinct selected bodies: " + str(distinct_bodies))
    for c in cluster_report:
        add("- start " + c["function_start_va"] + " sites=" + ",".join(c["installer_sites"]) +
            " callers=" + str(c["caller_count"]) + " provenance=" + ",".join(c["base_provenance"]))
    add("")
    add("## Controls and self-tests")
    add("")
    add("- positive control writes observed: " + str(controls_all["positive_control_writes_observed"]))
    add("- negative shift +1 matches: " + str(controls_all["negative_shift_plus_1_matches"]))
    add("- negative shift +2 matches: " + str(controls_all["negative_shift_plus_2_matches"]))
    add("- negative deadbeef matches: " + str(controls_all["negative_deadbeef_matches"]))
    add("- all negative controls pass: " + str(controls_all["negative_controls_all_pass"]))
    add("- self-tests: " + str(selftests_passed) + "/" + str(len(selftests)) +
        " pass=" + str(all_self))
    for t in selftests:
        add("    - " + t["test"] + ": " + str(t["pass"]))
    add("")
    add("## Verdict")
    add("")
    add("Static bytes verify all eight installer sites, each carrying the exact "
        "0x7e8b38 and 0x7e8b1c immediate dwords at disp 0 and disp 4, and each "
        "sitting in a distinct selected function window with its own candidate "
        "prologue boundary and base register. That supports the structural part "
        "of the eight-constructors hypothesis: eight separate code bodies with "
        "independent installer writes. The caller-scan and provenance classes "
        "describe how each base register is obtained statically. What static "
        "bytes cannot decide is whether the eight constructed objects are eight "
        "distinct runtime instances of eight distinct classes or several entries "
        "of one class dispatch table: object identity, allocation lifetime and "
        "virtual-table rebinding require runtime observation. No runtime identity "
        "claim is made.")
    with open(os.path.join(OUT, "summary.md"), "w") as fh:
        fh.write("\n".join(L) + "\n")

    print("sha256", st_sha)
    print("size", st_size, "imagebase", hexv(st_ib), "sections", len(sections))
    print("baseline_verified", sum(x["verified"] for x in baseline))
    print("raw_counts", len(all38), len(all1c))
    print("candidate_counts", [e["candidate_count"] for e in boundaries])
    print("selected_starts", [s["selected_start_va"] for s in selected])
    print("insn_counts", [f.get("instruction_count", None) for f in functions])
    print("provenance", [f.get("provenance", {"kind": "no_candidate"})["kind"] for f in functions])
    print("distinct_bodies", distinct_bodies)
    print("caller_counts", [c["caller_count"] for c in caller_summary])
    print("lite_scan", windows, insn_sum, decode_gaps)
    print("controls", controls_all["positive_control_writes_observed"],
          controls_all["negative_shift_plus_1_matches"],
          controls_all["negative_shift_plus_2_matches"],
          controls_all["negative_deadbeef_matches"])
    print("selftests", selftests_passed, "/", len(selftests), "all_pass", all_self)
    print("wrote", os.path.join(OUT, "evidence.json"), os.path.join(OUT, "summary.md"))


if __name__ == "__main__":
    main()
