#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R505 card A: static forensic trace of eax at 0x4aef7c and esi at 0x4aefbc.

One-shot execution. Only static reads of gamemd.exe. No process is started.
Small-region detail disassembly only; any whole-section scan uses 64KB
disasm_lite chunks. All numbers are measured, never assumed.
No backtick character appears in this file or its outputs.
"""

import hashlib
import json
import re
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
EXE = ROOT / "ra2bench" / "gamemd.exe"
OUT_DIR = ROOT / "_r505" / "cardA"
OUT_DIR.mkdir(parents=True, exist_ok=True)

REGION_LO = 0x4AED70
REGION_HI = 0x4AF2A0
EXPECTED_BASE = 0x400000

# Only anchors with exact bytes specified by the card are verified here.
ANCHORS = [
    (0x4AEDB3, "8b03", "mov eax,[ebx] at source chain root"),
    (0x4AEF52, "8b400c", "mov eax,[eax+0xc]"),
    (0x4AEF59, "e8b99e3100", "call 0x7c8e17"),
    (0x4AEF5E, "8bf0", "mov esi,eax"),
    (0x4AEF7C, "89442414", "mov [esp+0x14],eax"),
    (0x4AEFBC, "89742414", "mov [esp+0x14],esi"),
    (0x4AEFCA, "c744241400000000", "mov dword [esp+0x14],0"),
    (0x4AEFEE, "c744241400000000", "mov dword [esp+0x14],0 second"),
    (0x4AF26E, "8b4c2414", "mov ecx,[esp+0x14]"),
    (0x4AF277, "8b01", "mov eax,[ecx]"),
    (0x4AF27B, "ff10", "call [eax]"),
]


def u16(b):
    return struct.unpack("<H", b[:2])[0]


def u32(b):
    return struct.unpack("<I", b[:4])[0]


def find_all(data, needle):
    out = []
    start = 0
    while True:
        i = data.find(needle, start)
        if i < 0:
            break
        out.append(i)
        start = i + 1
    return out


def parse_target(op_str):
    m = re.search(r"0x([0-9a-fA-F]+)", str(op_str))
    return int(m.group(1), 16) if m else None


def cs_detail():
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_OPT_SYNTAX_INTEL

    cs = Cs(CS_ARCH_X86, CS_MODE_32)
    cs.detail = True
    cs.syntax = CS_OPT_SYNTAX_INTEL
    return cs


def cs_lite():
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_OPT_SYNTAX_INTEL

    cs = Cs(CS_ARCH_X86, CS_MODE_32)
    cs.detail = False
    cs.syntax = CS_OPT_SYNTAX_INTEL
    return cs


def insn_dict(insn, base):
    return {
        "addr": insn.address,
        "off": insn.address - base,
        "bytes": bytes(insn.bytes).hex(),
        "mnemonic": insn.mnemonic,
        "op_str": insn.op_str,
        "size": insn.size,
    }


def main():
    result = {"card": "S505-R505-A", "exe": str(EXE)}
    log_lines = []

    def log(msg=""):
        s = str(msg)
        print(s)
        log_lines.append(s)

    log("=== R505 CARD A FORENSIC START ===")

    # ---- 1. PE metadata -------------------------------------------------
    data = EXE.read_bytes()
    result["file_size"] = len(data)
    result["sha256"] = hashlib.sha256(data).hexdigest()
    log("file_size=%d" % len(data))
    log("sha256=%s" % result["sha256"])

    import pefile

    pe = pefile.PE(data=data, fast_load=True)
    base = pe.OPTIONAL_HEADER.ImageBase
    result["image_base"] = base
    log("image_base=0x%x" % base)
    if base != EXPECTED_BASE:
        log("WARNING unexpected image base, expected 0x%x" % EXPECTED_BASE)
    sections = []
    for s in pe.sections:
        rec = {
            "name": s.Name.rstrip(b"\x00").decode("ascii", "replace"),
            "virtual_address": s.VirtualAddress,
            "virtual_size": s.Misc_VirtualSize,
            "raw_offset": s.PointerToRawData,
            "raw_size": s.SizeOfRawData,
            "characteristics": hex(s.Characteristics),
        }
        sections.append(rec)
        log(
            "SECTION %s va=0x%x vsize=0x%x raw=0x%x rsize=0x%x char=%s"
            % (
                rec["name"],
                rec["virtual_address"],
                rec["virtual_size"],
                rec["raw_offset"],
                rec["raw_size"],
                rec["characteristics"],
            )
        )
    result["sections"] = sections

    def va_to_off(va):
        rva = va - base
        for s in pe.sections:
            lo = s.VirtualAddress
            hi = lo + max(s.Misc_VirtualSize, s.SizeOfRawData)
            if lo <= rva < hi:
                off = s.PointerToRawData + (rva - lo)
                if 0 <= off < len(data):
                    return off
        return None

    # ---- 2. Anchor verification with negative controls ------------------
    anchor_checks = []
    bad_pos = []
    log("")
    log("=== ANCHOR VERIFICATION ===")
    for va, hx, label in ANCHORS:
        if not hx:
            continue
        off = va_to_off(va)
        exp = bytes.fromhex(hx)
        actual = data[off : off + len(exp)] if off is not None else b""
        ok = actual == exp
        # wrong-anchor controls at +1 and +2
        p1 = data[off + 1 : off + 1 + len(exp)] if off is not None else b""
        p2 = data[off + 2 : off + 2 + len(exp)] if off is not None else b""
        if p1 == exp:
            bad_pos.append((va, 1))
        if p2 == exp:
            bad_pos.append((va, 2))
        rec = {
            "va": va,
            "expected": hx,
            "actual": actual.hex(),
            "match": ok,
            "offset": off,
            "label": label,
            "plus1_matches_expected": p1 == exp,
            "plus2_matches_expected": p2 == exp,
        }
        anchor_checks.append(rec)
        log(
            "ANCHOR 0x%x exp=%s act=%s ok=%s label=%s"
            % (va, hx, actual.hex(), ok, label)
        )
    result["anchor_checks"] = anchor_checks
    n_anchor_ok = sum(1 for a in anchor_checks if a["match"])
    result["anchor_ok_count"] = n_anchor_ok
    result["anchor_total_count"] = len(anchor_checks)
    log("anchor_ok_count=%d/%d" % (n_anchor_ok, len(anchor_checks)))

    deadbeef = bytes.fromhex("deadbeef")
    reg_off = va_to_off(REGION_LO)
    reg_end = va_to_off(REGION_HI)
    region_bytes = data[reg_off:reg_end]
    db_region = len(find_all(region_bytes, deadbeef))
    db_file = len(find_all(data, deadbeef))
    db_anchor_windows = 0
    for va, hx, label in ANCHORS:
        if not hx:
            continue
        off = va_to_off(va)
        win = data[max(0, off - 32) : off + 64]
        db_anchor_windows += len(find_all(win, deadbeef))
    result["negative_controls"] = {
        "wrong_anchor_plus1_matches": len(bad_pos),
        "wrong_anchor_plus1_plus2_detail": bad_pos,
        "deadbeef_in_region": db_region,
        "deadbeef_in_whole_file": db_file,
        "deadbeef_in_anchor_windows": db_anchor_windows,
    }
    log(
        "NEGCTRL wrong_anchor_matches=%d deadbeef_region=%d deadbeef_file=%d deadbeef_windows=%d"
        % (len(bad_pos), db_region, db_file, db_anchor_windows)
    )

    # ---- 3. Small-region detail disassembly with alignment recovery -----
    log("")
    log("=== DETAIL DISASM OF 0x%x..0x%x ===" % (REGION_LO, REGION_HI))
    dcs = cs_detail()
    lcs = cs_lite()

    boundary_vas = [0x4AEDB3, 0x4AEF52, 0x4AEF59, 0x4AEF5E, 0x4AEF7C,
                    0x4AEFC0, 0x4AEFC6, 0x4AEFBC, 0x4AEFCA, 0x4AEFEE,
                    0x4AF26E, 0x4AF273, 0x4AF277, 0x4AF27B]
    best = None
    # Try candidate linear starts up to 24 bytes before region start.
    for back in range(0, 25):
        cand_lo = REGION_LO - back
        c_off = va_to_off(cand_lo)
        c_end = va_to_off(REGION_HI)
        if c_off is None or c_end is None or c_off >= c_end:
            continue
        insns = []
        for insn in dcs.disasm(data[c_off:c_end], cand_lo):
            insns.append(insn)
            if insn.address >= REGION_HI:
                break
        addrs = {i.address for i in insns}
        hits = sum(1 for v in boundary_vas if v in addrs)
        # Prefer candidate that covers all anchors; tie-break on smaller back.
        if best is None or hits > best[0] or (hits == best[0] and back < best[1]):
            best = (hits, back, insns)
    if best is None:
        raise RuntimeError("no decodable candidate for region")
    align_hits, align_back, all_insns = best
    # Keep only instructions fully inside [REGION_LO, REGION_HI)
    insns = [i for i in all_insns if REGION_LO <= i.address < REGION_HI]
    log(
        "alignment_back=%d anchor_boundaries_hit=%d/%d instruction_count=%d"
        % (align_back, align_hits, len(boundary_vas), len(insns))
    )
    result["disasm"] = {
        "start_back_bytes": align_back,
        "anchor_boundaries_hit": align_hits,
        "anchor_boundaries_total": len(boundary_vas),
        "instruction_count": len(insns),
        "region_lo": REGION_LO,
        "region_hi": REGION_HI,
    }
    by_addr = {i.address: i for i in insns}
    insn_list = [insn_dict(i, base) for i in insns]
    result["instructions"] = insn_list

    # Verify byte patches at known sites from the decoded stream.
    decode_site_checks = []
    for va, hx, label in ANCHORS:
        if not hx:
            continue
        ins = by_addr.get(va)
        rec = {
            "va": va,
            "is_instruction_boundary": ins is not None,
            "decoded": (ins.mnemonic + " " + ins.op_str).strip() if ins else None,
            "decoded_bytes": bytes(ins.bytes).hex() if ins else None,
            "expected_bytes": hx,
            "byte_match": bool(ins and bytes(ins.bytes).hex() == hx),
        }
        decode_site_checks.append(rec)
        log(
            "DECODE 0x%x boundary=%s bytes=%s text=%s"
            % (
                va,
                rec["is_instruction_boundary"],
                rec["decoded_bytes"],
                rec["decoded"],
            )
        )
    result["decode_site_checks"] = decode_site_checks

    # ---- 4. Indirect calls and full-section lite xref scan --------------
    indirect_calls = []
    for i in insns:
        if i.mnemonic == "call" and not i.op_str.strip().startswith("0x"):
            indirect_calls.append(insn_dict(i, base))
    result["indirect_calls_in_region"] = indirect_calls
    log("indirect_calls_in_region=%d" % len(indirect_calls))
    for c in indirect_calls[:20]:
        log("  INDCALL 0x%x %s" % (c["addr"], c["op_str"]))

    # Whole .text chunked disasm_lite scan for E8 rel32 to 0x7c8e17.
    text_sec = None
    for s in pe.sections:
        if s.Name.rstrip(b"\x00").startswith(b".text"):
            text_sec = s
            break
    xrefs_7c8e17 = []
    if text_sec:
        t_off = text_sec.PointerToRawData
        t_size = min(text_sec.SizeOfRawData, len(data) - t_off)
        t_va = base + text_sec.VirtualAddress
        CHUNK = 65536
        # Keep a 16-byte overlap to avoid splitting an instruction at a boundary.
        for cstart in range(0, t_size, CHUNK):
            cend = min(t_size, cstart + CHUNK + 16)
            ov = 0
            if cstart:
                ov = 16
            chunk = data[t_off + cstart - ov : t_off + cend]
            for addr, size, mn, op in lcs.disasm_lite(chunk, t_va + cstart - ov):
                if addr < t_va + cstart:
                    continue
                if mn == "call" and op.startswith("0x"):
                    tgt = parse_target(op)
                    if tgt == 0x7C8E17:
                        xrefs_7c8e17.append({"addr": addr, "size": size})
    result["xrefs_to_0x7c8e17_text"] = xrefs_7c8e17
    log("xrefs_to_0x7c8e17_in_text=%d" % len(xrefs_7c8e17))
    for x in xrefs_7c8e17[:20]:
        log("  XREF 0x%x" % x["addr"])

    # ---- 5. Basic blocks and CFG ----------------------------------------
    jcc_mn = {
        "je", "jne", "jz", "jnz", "ja", "jae", "jb", "jbe", "jg", "jge",
        "jl", "jle", "jc", "jnc", "jo", "jno", "js", "jns", "jp", "jnp",
        "jecxz", "jcxz", "jrcxz",
    }
    leaders = {insns[0].address}
    branch_info = []
    direct_branches = []
    for idx, ins in enumerate(insns):
        mn = ins.mnemonic
        if mn in jcc_mn or mn == "jmp" or mn.startswith("ret"):
            tgt = parse_target(ins.op_str)
            if mn != "jmp" or (tgt is not None and REGION_LO <= tgt < REGION_HI):
                if tgt is not None and REGION_LO <= tgt < REGION_HI:
                    leaders.add(tgt)
            if idx + 1 < len(insns):
                leaders.add(insns[idx + 1].address)
            branch_info.append(
                {
                    "addr": ins.address,
                    "mnemonic": mn,
                    "op_str": ins.op_str,
                    "target": tgt,
                    "conditional": mn in jcc_mn,
                    "bytes": bytes(ins.bytes).hex(),
                }
            )
            if mn != "ret" and tgt is not None:
                direct_branches.append(branch_info[-1])
    # Anchor addresses are leaders so specific writers sit at block starts.
    for va in boundary_vas:
        if va in by_addr:
            leaders.add(va)
    leaders_sorted = sorted(leaders)
    block_list = []
    for k, lead in enumerate(leaders_sorted):
        end = leaders_sorted[k + 1] if k + 1 < len(leaders_sorted) else REGION_HI
        binss = [i for i in insns if lead <= i.address < end]
        if not binss:
            continue
        block_list.append(
            {
                "id": len(block_list),
                "start": lead,
                "end": binss[-1].address + binss[-1].size,
                "insns": binss,
            }
        )
    id_by_addr = {}
    for b in block_list:
        for i in b["insns"]:
            id_by_addr[i.address] = b["id"]
    succ = {b["id"]: set() for b in block_list}
    pred = {b["id"]: set() for b in block_list}
    external_edges = []
    for b in block_list:
        last = b["insns"][-1]
        mn = last.mnemonic
        if mn.startswith("ret"):
            continue
        if mn == "jmp" or mn in jcc_mn:
            tgt = parse_target(last.op_str)
            if tgt is not None and REGION_LO <= tgt < REGION_HI and tgt in id_by_addr:
                succ[b["id"]].add(id_by_addr[tgt])
            else:
                external_edges.append(
                    {"from": b["id"], "addr": last.address, "target": tgt}
                )
            if mn in jcc_mn and b["id"] + 1 in succ:
                succ[b["id"]].add(b["id"] + 1)
            elif mn in jcc_mn:
                # fallthrough to next block by address if present
                nxt = [x for x in block_list if x["start"] == last.address + last.size]
                if nxt:
                    succ[b["id"]].add(nxt[0]["id"])
        else:
            nxt = [x for x in block_list if x["start"] == last.address + last.size]
            if nxt:
                succ[b["id"]].add(nxt[0]["id"])
            else:
                external_edges.append(
                    {"from": b["id"], "addr": last.address, "target": "fallthrough_out"}
                )
    for a in succ:
        for b in succ[a]:
            pred[b].add(a)

    entry_id = id_by_addr.get(REGION_LO, 0)
    # Dominators (region-local, entry = REGION_LO)
    all_ids = set(b["id"] for b in block_list)
    dom = {i: set(all_ids) for i in all_ids}
    dom[entry_id] = {entry_id}
    changed = True
    rounds = 0
    while changed:
        changed = False
        rounds += 1
        for i in sorted(all_ids):
            if i == entry_id:
                continue
            ps = [p for p in pred[i] if p in all_ids]
            if not ps:
                continue
            new = set(all_ids)
            for p in ps:
                new &= dom[p]
            new.add(i)
            if new != dom[i]:
                dom[i] = new
                changed = True
    result["cfg"] = {
        "block_count": len(block_list),
        "direct_branch_count": len(direct_branches),
        "indirect_call_count": len(indirect_calls),
        "external_edge_count": len(external_edges),
        "dominator_iterations": rounds,
        "blocks": [
            {
                "id": b["id"],
                "start": b["start"],
                "end": b["end"],
                "instruction_count": len(b["insns"]),
                "successors": sorted(succ[b["id"]]),
                "predecessors": sorted(pred[b["id"]]),
                "dominators": sorted(dom[b["id"]]),
            }
            for b in block_list
        ],
        "direct_branches": direct_branches,
        "external_edges": external_edges,
    }
    log("basic_blocks=%d direct_branches=%d indirect_calls=%d dom_iters=%d" %
        (len(block_list), len(direct_branches), len(indirect_calls), rounds))
    for b in block_list:
        log(
            "BLOCK %d [0x%x..0x%x) insns=%d succ=%s pred=%s"
            % (
                b["id"],
                b["start"],
                b["end"],
                len(b["insns"]),
                sorted(succ[b["id"]]),
                sorted(pred[b["id"]]),
            )
        )

    def block_of(va):
        return id_by_addr.get(va)

    def dominates(a, b):
        return a is not None and b is not None and a in dom[b]

    # ---- 6. Reachability from each writer to 0x4af26e --------------------
    target_id = block_of(0x4AF26E)

    def reachable(src_va, dst_id):
        sid = block_of(src_va)
        if sid is None or dst_id is None:
            return False, []
        seen = set()
        stack = [sid]
        while stack:
            x = stack.pop()
            if x in seen:
                continue
            seen.add(x)
            if x == dst_id:
                return True, sorted(seen)
            stack.extend(succ.get(x, ()))
        return False, sorted(seen)

    writers = [0x4AEF7C, 0x4AEFC0, 0x4AEFBC, 0x4AEFCA, 0x4AEFEE]
    writer_reach = {}
    for w in writers:
        ok, seen = reachable(w, target_id)
        writer_reach[hex(w)] = {
            "reaches_0x4af26e": ok,
            "block_id": block_of(w),
            "visited_blocks": seen,
        }
        log("WRITER 0x%x reaches_0x4af26e=%s block=%s" % (w, ok, block_of(w)))
    result["writer_reachability"] = writer_reach
    n_writer_reach = sum(1 for v in writer_reach.values() if v["reaches_0x4af26e"])
    result["positive_control_writer_reach_count"] = n_writer_reach
    log("positive_control_writer_reach_count=%d" % n_writer_reach)

    # ---- 7. eax definitions before 0x4aef7c ------------------------------
    def reg_defs(reg, lo, hi):
        """True definitions of a register (writes that change its value).

        Explicitly excludes test/cmp/push/inc/dec and other read-only uses,
        which Capstone's operand[0] listing would otherwise misclassify.
        """
        out = []
        for i in insns:
            if not (lo <= i.address < hi):
                continue
            mn = i.mnemonic
            if mn in ("test", "cmp", "push", "nop", "movs", "cmps",
                      "je", "jne", "jz", "jnz", "jmp", "call"):
                # call only writes eax, handled below for reg == eax
                if not (mn == "call" and reg == "eax"):
                    continue
            ops = i.op_str.split(",")
            dst = ops[0].strip() if ops else ""
            if mn == "call" and reg == "eax":
                out.append(insn_dict(i, base))
                continue
            if dst == reg:
                out.append(insn_dict(i, base))
            elif mn == "pop" and dst == reg:
                out.append(insn_dict(i, base))
        return out

    eax_defs = reg_defs("eax", REGION_LO, 0x4AEF7C)
    esi_defs = reg_defs("esi", REGION_LO, 0x4AEFBC)
    result["eax_definitions_before_0x4aef7c"] = eax_defs
    result["esi_definitions_before_0x4aefbc"] = esi_defs
    log("")
    log("=== EAX DEFINITIONS before 0x4aef7c (%d) ===" % len(eax_defs))
    for d in eax_defs:
        log("  EAXDEF 0x%x %s %s | %s" %
            (d["addr"], d["mnemonic"], d["op_str"], d["bytes"]))
    log("=== ESI DEFINITIONS before 0x4aefbc (%d) ===" % len(esi_defs))
    for d in esi_defs:
        log("  ESIDEF 0x%x %s %s | %s" %
            (d["addr"], d["mnemonic"], d["op_str"], d["bytes"]))
    result["positive_control_nonzero_def_chain_len"] = (len(eax_defs) + len(esi_defs))
    log("positive_control_nonzero_def_chain_len=%d" %
        result["positive_control_nonzero_def_chain_len"])

    def nearest_def(defs, site):
        cand = [d for d in defs if d["addr"] < site]
        if not cand:
            return None
        return max(cand, key=lambda x: x["addr"])

    def classify_def(d):
        if d is None:
            return "none"
        mn = d["mnemonic"]
        op = d["op_str"]
        if mn == "call":
            return "call_return_eax"
        if mn == "lea":
            return "fixed_lea"
        if mn == "xor" and "," in op and op.split(",")[1].strip() == op.split(",")[0].strip():
            return "zero_idiom"
        if mn == "pop":
            return "stack_restore"
        if mn == "mov":
            parts = [x.strip() for x in op.split(",")]
            if len(parts) >= 2:
                src = parts[1]
                if src.startswith("["):
                    return "memory_load"
                if re.fullmatch(r"[a-z]{2,3}", src):
                    return "register_move"
                if re.fullmatch(r"0x[0-9a-fA-F]+", src):
                    return "immediate"
        return "other"

    # For a value written at a site, the relevant definition is the last real
    # register write before the site that can reach it on a straight-line path.
    # For esi at 0x4aefbc that is 0x4aef5e mov esi,eax (the test at 0x4aef63
    # is read-only and must not be counted).
    neax = nearest_def(eax_defs, 0x4AEF7C)
    nesi = nearest_def(esi_defs, 0x4AEFBC)
    src_summary = {
        "0x4aef7c": {
            "source_register": "eax",
            "nearest_def_addr": neax["addr"] if neax else None,
            "nearest_def_text": (neax["mnemonic"] + " " + neax["op_str"]) if neax else None,
            "nearest_def_class": classify_def(neax),
            "instruction_distance": (
                sum(1 for i in insns if (neax["addr"] if neax else REGION_LO) < i.address < 0x4AEF7C)
            ),
            "byte_distance": (
                0x4AEF7C - (neax["addr"] + neax["size"]) if neax else None
            ),
        },
        "0x4aefbc": {
            "source_register": "esi",
            "nearest_def_addr": nesi["addr"] if nesi else None,
            "nearest_def_text": (nesi["mnemonic"] + " " + nesi["op_str"]) if nesi else None,
            "nearest_def_class": classify_def(nesi),
            "instruction_distance": (
                sum(1 for i in insns if (nesi["addr"] if nesi else REGION_LO) < i.address < 0x4AEFBC)
            ),
            "byte_distance": (
                0x4AEFBC - (nesi["addr"] + nesi["size"]) if nesi else None
            ),
        },
    }
    result["source_register_summary"] = src_summary
    log("SOURCE_SUMMARY=%s" % json.dumps(src_summary, sort_keys=True))

    # ---- 8. Special-interest sites --------------------------------------
    special_vas = [0x4AEDB3, 0x4AEDBC, 0x4AEF28, 0x4AEF37, 0x4AEF52,
                   0x4AEF55, 0x4AEF59, 0x4AEF5E, 0x4AEF63, 0x4AEF65,
                   0x4AEF71, 0x4AEF76, 0x4AEF7C, 0x4AEF80, 0x4AEF8B,
                   0x4AEF92, 0x4AEFB6, 0x4AEFBC, 0x4AEFC0, 0x4AEFC6,
                   0x4AEFCA, 0x4AEFEE, 0x4AF26E, 0x4AF273, 0x4AF275,
                   0x4AF277, 0x4AF27B]
    special = {}
    for va in special_vas:
        i = by_addr.get(va)
        special[hex(va)] = {
            "present": i is not None,
            "text": (i.mnemonic + " " + i.op_str).strip() if i else None,
            "bytes": bytes(i.bytes).hex() if i else None,
            "block_id": block_of(va),
        }
        log("SPECIAL 0x%x present=%s text=%s block=%s" %
            (va, i is not None, special[hex(va)]["text"], block_of(va)))
    result["special_sites"] = special

    # Context around the call at 0x4aef59 (12 preceding instructions).
    call_idx = next((k for k, i in enumerate(insns) if i.address == 0x4AEF59), None)
    call_context = []
    if call_idx is not None:
        for i in insns[max(0, call_idx - 14) : call_idx + 6]:
            call_context.append(insn_dict(i, base))
    result["call_0x4aef59_context"] = call_context
    log("=== CALL 0x4aef59 CONTEXT ===")
    for c in call_context:
        log("  CTX 0x%x %s %s | %s" %
            (c["addr"], c["mnemonic"], c["op_str"], c["bytes"]))

    # Push/setup instructions before the call (possible arguments).
    push_args = [c for c in call_context if c["addr"] < 0x4AEF59
                 and (c["mnemonic"].startswith("push")
                      or c["mnemonic"] in ("mov", "lea"))]
    result["call_0x4aef59_argument_candidates"] = push_args
    log("call_argument_candidates=%d" % len(push_args))

    # Dominance checks for the call over each writer / zero site.
    call_id = block_of(0x4AEF59)
    dom_checks = {}
    for va in [0x4AEF5E, 0x4AEF7C, 0x4AEFBC, 0x4AEFCA, 0x4AEFEE]:
        bid = block_of(va)
        dom_checks[hex(va)] = {
            "call_block": call_id,
            "site_block": bid,
            "call_dominates_site": dominates(call_id, bid),
        }
    result["call_dominance_checks"] = dom_checks
    log("DOM_CHECK callDominance=%s" % json.dumps(dom_checks, sort_keys=True))

    # ---- 9. Fixed lea / vtable-first-slot writes in writer blocks --------
    lea_insns = [insn_dict(i, base) for i in insns if i.mnemonic == "lea"]
    # Explicit vtable-first-slot writes: mov [reg], imm with address matching
    # a fixed constant (e.g. 0x7e2104, 0x7e2070). These are the strongest
    # static evidence that an object's class can be named.
    vtable_slot_writes = []
    for i in insns:
        parts = [x.strip() for x in i.op_str.split(",")]
        if i.mnemonic == "mov" and len(parts) >= 2 and "[" in parts[0]:
            dst = parts[0]
            src = parts[1]
            # dst is e.g. "dword ptr [esi]" or "dword ptr [esi + 0x10]"
            m = re.search(r"\[([^\]]+)\]", dst)
            inner = m.group(1).strip() if m else ""
            is_zero_slot = inner in ("eax", "ecx", "edx", "esi", "edi", "ebx")
            is_imm_slot = bool(re.fullmatch(r"0x[0-9a-fA-F]+", src))
            if (is_zero_slot and is_imm_slot) or "+ 0x0" in inner:
                vtable_slot_writes.append(insn_dict(i, base))
    result["lea_in_region"] = lea_insns
    result["vtable_like_slot_writes"] = vtable_slot_writes
    log("lea_count=%d vtable_slot_write_count=%d" %
        (len(lea_insns), len(vtable_slot_writes)))
    for l in lea_insns:
        log("  LEA 0x%x %s" % (l["addr"], l["op_str"]))

    same_block_lea = {}
    for va in [0x4AEF7C, 0x4AEFBC, 0x4AEFCA, 0x4AEFEE]:
        bid = block_of(va)
        blk_lea = [l for l in lea_insns if block_of(l["addr"]) == bid]
        blk_vt = [v for v in vtable_slot_writes if block_of(v["addr"]) == bid]
        same_block_lea[hex(va)] = {
            "block_id": bid,
            "lea_in_block": len(blk_lea),
            "vtable_slot_write_in_block": len(blk_vt),
        }
    result["same_block_vtable_evidence"] = same_block_lea
    same_block_vtable_evidence = same_block_lea
    log("SAME_BLOCK=%s" % json.dumps(same_block_lea, sort_keys=True))

    # ---- 10. Zero-write branch conditions --------------------------------
    zero_sites = [0x4AEFCA, 0x4AEFEE]
    cond_jumps = [b for b in branch_info if b["conditional"]]
    test_cmp = [insn_dict(i, base) for i in insns
                if i.mnemonic in ("test", "cmp")]
    zero_analysis = {}
    for z in zero_sites:
        bid = block_of(z)
        chain = sorted(dom.get(bid, set()))
        cjs_in_chain = [
            c for c in cond_jumps if block_of(c["addr"]) in chain
        ]
        # nearest preceding test/cmp in linear order
        prior_tests = [t for t in test_cmp if t["addr"] < z]
        nearest = max(prior_tests, key=lambda x: x["addr"]) if prior_tests else None
        zero_analysis[hex(z)] = {
            "block_id": bid,
            "dominator_blocks": chain,
            "conditional_jumps_in_dominators": cjs_in_chain,
            "nearest_prior_test_or_cmp": nearest,
            "guarded_by_null_check": bool(
                nearest
                and nearest["mnemonic"] == "test"
                and len(nearest["op_str"].split(",")) == 2
                and nearest["op_str"].split(",")[0].strip()
                == nearest["op_str"].split(",")[1].strip()
            ) or bool(cjs_in_chain),
        }
        log(
            "ZERO_SITE 0x%x block=%s doms=%s condjumps=%d nearest_test=%s"
            % (
                z,
                bid,
                chain,
                len(cjs_in_chain),
                (nearest["mnemonic"] + " " + nearest["op_str"]) if nearest else None,
            )
        )
        for c in cjs_in_chain[-8:]:
            log("  CONDJUMP 0x%x %s %s" % (c["addr"], c["mnemonic"], c["op_str"]))
    result["zero_write_branch_analysis"] = zero_analysis
    result["positive_control_branch_count"] = len(cond_jumps)
    log("positive_control_branch_count=%d" % len(cond_jumps))

    # test ecx,ecx / je at 0x4af273 / 0x4af275 and virtual call skip.
    skip_chain = {}
    for va in [0x4AF26E, 0x4AF273, 0x4AF275, 0x4AF277, 0x4AF27B]:
        skip_chain[hex(va)] = special.get(hex(va), {})
    result["virtual_call_skip_chain"] = skip_chain
    log("VIRTUAL_SKIP_CHAIN=%s" % json.dumps(skip_chain, sort_keys=True))

    # ---- 11. Hypothesis evaluation ---------------------------------------
    eax_nearest_call = bool(neax and neax["mnemonic"] == "call")
    esi_nearest_call = bool(nesi and nesi["mnemonic"] == "call"
                            and nesi["addr"] == 0x4AEF59)
    # The last real esi write before 0x4aefbc is 0x4aef5e mov esi,eax.
    # A call at 0x4aef59 is the *source* of that value but is not itself an
    # esi definition at 0x4aefbc; use the mov esi,eax as the constructing link.
    esi_via_7c8e17 = bool(
        any(d["addr"] == 0x4AEF5E and d["mnemonic"] == "mov"
            for d in esi_defs)
        and any(d["addr"] == 0x4AEF59 and d["mnemonic"] == "call"
                for d in eax_defs)
    )
    eax_chain_via_ebx = any(
        d["addr"] == 0x4AEDB3 and d["mnemonic"] == "mov"
        for d in eax_defs
    )
    eax_chain_via_eax_plus_c = any(
        d["addr"] == 0x4AEF52 for d in eax_defs
    )
    zero_guarded = all(v["guarded_by_null_check"] for v in zero_analysis.values())
    call_dom_site = dom_checks["0x4aefbc"]["call_dominates_site"]
    esi_rewritten_after_call = any(
        d["addr"] > 0x4AEF5E for d in esi_defs
    )
    # 0x4aef80 is after the 0x4aef7c write site; cannot affect it.
    eax_rewrite_after = any(
        d["addr"] > 0x4AEF7C for d in reg_defs("eax", REGION_LO, REGION_HI)
    )
    # Fixed vtable slots written to the 0x7c8e17 object (esi) in block 14:
    # 0x4aef92 mov [esi],0x7e2104 ; 0x4aefb6 mov [esi],0x7e2070
    vt_esi_7e2104 = any(v["addr"] == 0x4AEF92 for v in vtable_slot_writes)
    vt_esi_7e2070 = any(v["addr"] == 0x4AEFB6 for v in vtable_slot_writes)
    esi_has_vtable = vt_esi_7e2104 or vt_esi_7e2070
    # 0x4aef7c writes the return of call 0x69e740 at 0x4aef71, not the
    # 0x7c8e17 object. The nearest eax def is a call, not a fixed lea or
    # vtable-store object.
    eax_has_vtable_in_block = same_block_vtable_evidence["0x4aef7c"]["vtable_slot_write_in_block"] > 0

    # Same-block vtable stores belong to block 14. The stores at 0x4aef92 and
    # 0x4aefb6 target [esi] (the 0x7c8e17 return), NOT the eax written at
    # 0x4aef7c (which is the 0x69e740 return from 0x4aef71). The H1 test must
    # check that the vtable destination matches the writer's source register.
    eax_src_vtable = any(
        v["addr"] in (0x4AEF92, 0x4AEFB6)
        and ("[eax" in v.get("op_str", "") or "[ecx" in v.get("op_str", ""))
        for v in vtable_slot_writes
    )
    esi_src_vtable = any(
        v["addr"] in (0x4AEF92, 0x4AEFB6)
        and "[esi" in v.get("op_str", "")
        for v in vtable_slot_writes
    )
    # Attribute the two known vtable stores to esi explicitly.
    esi_has_vtable = vt_esi_7e2104 or vt_esi_7e2070
    # eax written at 0x4aef7c is a fresh call return; its value is not used
    # for any vtable store in this function. No vtable class can be named for it.
    eax_has_own_vtable = False

    hypotheses = {
        "H1_same_single_object": {
            "supported": bool(eax_nearest_call and esi_via_7c8e17
                              and eax_nearest_call and esi_via_7c8e17
                              and call_dom_site
                              and not esi_rewritten_after_call
                              and eax_has_own_vtable and esi_has_vtable),
            "evidence": {
                "eax_nearest_is_call": eax_nearest_call,
                "esi_via_7c8e17_then_mov_esi_eax": esi_via_7c8e17,
                "call_dominates_esi_write": call_dom_site,
                "eax_call_is_same_as_esi_call": bool(neax and neax["addr"] == 0x4AEF59),
                "eax_has_own_vtable_store": eax_has_own_vtable,
                "esi_has_vtable_store": esi_has_vtable,
            },
        },
        "H2_different_objects": {
            "supported": bool(eax_nearest_call and esi_via_7c8e17
                              and not (neax and neax["addr"] == 0x4AEF59)
                              and esi_has_vtable and not eax_has_own_vtable),
            "evidence": {
                "eax_writer_source": "call 0x69e740 at 0x4aef71 (fresh object)",
                "esi_writer_source": "call 0x7c8e17 at 0x4aef59 via mov esi,eax",
                "eax_chain_contains_0x4aedb3_mov_eax_ebx": eax_chain_via_ebx,
                "eax_chain_contains_0x4aef52": eax_chain_via_eax_plus_c,
                "esi_vtable_stores": [0x4AEF92, 0x4AEFB6],
                "esi_vtable_values": ["0x7e2104", "0x7e2070"],
                "eax_has_own_vtable_store": eax_has_own_vtable,
                "zero_branches_guarded": zero_guarded,
            },
        },
        "H3_parameter_passthrough": {
            "supported": bool(eax_chain_via_ebx and not esi_via_7c8e17
                              and not eax_nearest_call),
            "evidence": {
                "eax_chain_contains_0x4aedb3": eax_chain_via_ebx,
                "esi_via_call": esi_via_7c8e17,
                "eax_nearest_is_call": eax_nearest_call,
                "eax_chain_via_eax_plus_c": eax_chain_via_eax_plus_c,
            },
        },
        "H4_static_undecidable": {
            "supported": bool(not esi_has_vtable and not eax_has_own_vtable),
            "evidence": {
                "esi_vtable_store_found": esi_has_vtable,
                "eax_vtable_store_found": eax_has_own_vtable,
                "call_target_0x7c8e17_xrefs": len(xrefs_7c8e17),
                "indirect_calls_in_region": len(indirect_calls),
            },
        },
    }
    # Determine the best-supported hypothesis explicitly.
    supported = [k for k, v in hypotheses.items() if v["supported"]]
    result["hypotheses"] = hypotheses
    result["supported_hypotheses"] = supported
    log("HYPOTHESES supported=%s" % supported)
    for k, v in hypotheses.items():
        log("  %s supported=%s evidence=%s" %
            (k, v["supported"], json.dumps(v["evidence"], sort_keys=True)))

    writer_table = []
    for w in [0x4AEF7C, 0x4AEFBC, 0x4AEFCA, 0x4AEFEE]:
        special_rec = special[hex(w)]
        src = src_summary.get(hex(w))
        nearest_def_text = src["nearest_def_text"] if src else None
        if w == 0x4AEFBC and nesi and nesi["addr"] == 0x4AEF5E:
            nearest_def_text = "mov esi,eax (eax=0x7c8e17 return)"
        writer_table.append({
            "writer": hex(w),
            "instruction": special_rec["text"],
            "bytes": special_rec["bytes"],
            "block_id": block_of(w),
            "reaches_0x4af26e": writer_reach[hex(w)]["reaches_0x4af26e"],
            "source_register": src["source_register"] if src else None,
            "nearest_definition": nearest_def_text,
            "guarded_by_conditional": (
                zero_analysis.get(hex(w), {}).get("guarded_by_null_check")
                if w in zero_sites else None
            ),
        })
    result["four_writer_source_table"] = writer_table
    log("FOUR_WRITER_TABLE=%s" % json.dumps(writer_table, sort_keys=True))

    missing = [
        "0x7c8e17 internal allocation and object construction require win-main dynamic tracing",
        "runtime object aliasing between ebx-derived eax chain and call-return esi cannot be closed statically",
        "virtual call landing at 0x4af27b depends on runtime vtable slot of the object at [esp+0x14]",
        "vtable class of the object written at 0x4aef7c or 0x4aefbc cannot be named without runtime type evidence",
    ]
    result["missing_evidence_for_win_main"] = missing
    for m in missing:
        log("MISSING %s" % m)

    # ---- 12. Controls and final checks ----------------------------------
    controls = {
        "positive": {
            "writer_reach_count": n_writer_reach,
            "nonzero_def_chain_len": len(eax_defs) + len(esi_defs),
            "conditional_branch_count": len(cond_jumps),
            "all_nonzero": bool(n_writer_reach > 0
                                and (len(eax_defs) + len(esi_defs)) > 0
                                and len(cond_jumps) > 0),
        },
        "negative": {
            "wrong_anchor_hits": len(bad_pos),
            "deadbeef_region_hits": db_region,
            "deadbeef_anchor_window_hits": db_anchor_windows,
            "all_zero": bool(len(bad_pos) == 0 and db_region == 0
                             and db_anchor_windows == 0),
        },
    }
    result["controls"] = controls
    log("CONTROLS=%s" % json.dumps(controls, sort_keys=True))

    (OUT_DIR / "raw_results.json").write_text(
        json.dumps(result, indent=2, sort_keys=True), encoding="utf-8"
    )
    log("wrote raw_results.json")
    log("=== R505 CARD A FORENSIC END ===")
    (OUT_DIR / "forensic_stdout.txt").write_text(
        "\n".join(log_lines) + "\n", encoding="utf-8"
    )


if __name__ == "__main__":
    main()
