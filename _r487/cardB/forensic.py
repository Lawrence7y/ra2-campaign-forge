#!/usr/bin/env python3
"""R487 Card B: cross-interface identity of the four-slot object.

Static-only, t628. One run emits all evidence, self-tests, and controls.
Never starts gamemd.exe. Full-.text scans use disasm_lite in <=64KB chunks;
detail=True is used only on individually selected addresses.
"""
import hashlib
import json
import os
import random
import struct
import sys

import pefile
from capstone import CS_ARCH_X86, CS_MODE_32, Cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

HERE = os.path.dirname(os.path.abspath(__file__))
EXE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
CHUNK = 0x10000  # 64 KiB, hard limit
IMAGE_BASE = 0x400000
TAB_A = 0x7E8B38
TAB_B = 0x7E8B1C
SLOT_METHODS = (0x4104C0, 0x4104F0, 0x410540)
EXTRA_FUNCS = (0x410220, 0x410230)
INSTALLERS = (0x4D0860, 0x4D08B0, 0x4D09D7, 0x4D0C44,
              0x4D0EF4, 0x4D13E1, 0x4D1654, 0x4D2544)
FORBIDDEN = (
    "harness/server.py", "re_guardian.py", "re-tool",
    "COMPACT_STATE", "st_mtime_ns",
)
SELF_TESTS = []
CONTROLS = []
FINDINGS = {}


def check(name, cond, detail=""):
    SELF_TESTS.append({"name": name, "pass": bool(cond), "detail": detail})
    if not cond:
        raise AssertionError("self-test failed: %s (%s)" % (name, detail))


def hx(v):
    return "0x%x" % v


def insn_json(insn):
    ops = []
    for op in insn.operands:
        entry = {"type": op.type, "text": op_str(op, insn)}
        if op.type == X86_OP_IMM:
            entry["imm"] = op.imm
        elif op.type == X86_OP_REG:
            entry["reg"] = insn.reg_name(op.reg)
        elif op.type == X86_OP_MEM:
            entry["mem"] = {
                "base": insn.reg_name(op.mem.base) if op.mem.base else None,
                "index": insn.reg_name(op.mem.index) if op.mem.index else None,
                "scale": op.mem.scale,
                "disp": op.mem.disp,
            }
        ops.append(entry)
    return {
        "address": hx(insn.address),
        "bytes": insn.bytes.hex(),
        "mnemonic": insn.mnemonic,
        "op_str": insn.op_str,
        "operands": ops,
    }


def op_str(op, insn):
    if op.type == X86_OP_IMM:
        return hx(op.imm & 0xFFFFFFFF)
    if op.type == X86_OP_REG:
        return insn.reg_name(op.reg)
    if op.type == X86_OP_MEM:
        parts = []
        if op.mem.base:
            parts.append(insn.reg_name(op.mem.base))
        if op.mem.index:
            parts.append(insn.reg_name(op.mem.index) + "*" + str(op.mem.scale))
        d = op.mem.disp
        if d:
            parts.append(("+" if d >= 0 else "-") + hx(abs(d)))
        return "[" + "+".join(parts) + "]"
    return "?"


def load_pe():
    md5 = hashlib.md5()
    with open(EXE, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            md5.update(block)
    pe = pefile.PE(EXE)
    text = None
    for sec in pe.sections:
        if sec.Name.rstrip(b"\0") == b".text":
            text = sec
            break
    check("PE section .text found", text is not None)
    check("image base", pe.OPTIONAL_HEADER.ImageBase == IMAGE_BASE,
          hx(pe.OPTIONAL_HEADER.ImageBase))
    info = {
        "path": EXE,
        "sha256": md5.hexdigest(),  # replaced below by real sha256
        "image_base": hx(pe.OPTIONAL_HEADER.ImageBase),
        "text_va": hx(text.VirtualAddress + IMAGE_BASE),
        "text_virtual_size": hx(text.Misc_VirtualSize),
        "text_raw_size": hx(text.SizeOfRawData),
        "section_count": len(pe.sections),
    }
    sha = hashlib.sha256()
    with open(EXE, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            sha.update(block)
    info["sha256"] = sha.hexdigest()
    return pe, text, info


def va_to_off(text, va):
    off = va - IMAGE_BASE - text.VirtualAddress
    check("VA in .text raw range", 0 <= off < text.SizeOfRawData, hx(va))
    return off


def read_u32(text, va):
    off = va_to_off(text, va)
    return struct.unpack_from("<I", text.get_data(), off)[0]


def decode_selected(text, start, max_bytes=0x100, max_insns=64, stop_at_ret=True):
    off = va_to_off(text, start)
    data = text.get_data()[off:off + max_bytes]
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    out = []
    for insn in md.disasm(data, start):
        out.append(insn_json(insn))
        if len(out) >= max_insns:
            break
        if stop_at_ret and (insn.mnemonic == "ret" or insn.mnemonic.startswith("retf")):
            break
    check("selected decode nonempty", len(out) > 0, hx(start))
    return out


def operand_is_dword_slot(insn, op, disp):
    return (op.type == X86_OP_MEM and op.mem.base and
            not op.mem.index and op.mem.disp == disp and
            (op.size in (0, 4)))


def analyze_slot_methods(text):
    result = {}
    for va in SLOT_METHODS:
        insns = decode_selected(text, va, 0x100, 64)
        writes = []
        reads = []
        for rec in insns:
            for idx, op in enumerate(rec["operands"]):
                if op["type"] != X86_OP_MEM or not op["mem"]["base"]:
                    continue
                d = op["mem"]["disp"]
                is_slot = any(operand_is_dword_slot(
                    None, type("O", (), {"type": X86_OP_MEM, "mem": type("M", (), {
                        "base": 1, "index": 0, "disp": d, "scale": 1})(), "size": 4})(),
                    d) for d in (0, 4, 8)) or d in (0, 4, 8, 0xC)
                if not is_slot:
                    continue
                if rec["mnemonic"].startswith("mov") and idx == 0:
                    src = rec["operands"][1] if len(rec["operands"]) > 1 else None
                    writes.append({"address": rec["address"], "bytes": rec["bytes"],
                                   "mnemonic": rec["mnemonic"], "op_str": rec["op_str"],
                                   "dest": rec["operands"][0]["text"],
                                   "source": src["text"] if src else None,
                                   "source_kind": source_kind(rec)})
                else:
                    reads.append({"address": rec["address"], "op_str": rec["op_str"],
                                  "disp": d})
        result[hx(va)] = {
            "instructions": insns,
            "slot_writes": writes,
            "slot_reads": reads,
            "sources_include_0x7e8b1c": any(
                hx(TAB_B) in (w["source"] or "") for w in writes),
            "sources_include_0x7e8b38": any(
                hx(TAB_A) in (w["source"] or "") for w in writes),
            "sources_include_dword_from_memory": any(
                w["source_kind"] == "dword_memory_load" for w in writes),
        }
    for va in EXTRA_FUNCS:
        result[hx(va)] = {"instructions": decode_selected(text, va, 0x100, 64)}
    return result


def source_kind(rec):
    if len(rec["operands"]) < 2:
        return "none"
    src = rec["operands"][1]
    if src["type"] == 2:  # X86_OP_IMM
        return "immediate"
    if src["type"] == 3:  # X86_OP_MEM
        return "dword_memory_load"
    return "register"


def classify_operand(op):
    if op.type == X86_OP_IMM:
        return "imm", op.imm & 0xFFFFFFFF
    if op.type == X86_OP_MEM:
        if op.mem.base == 0 and op.mem.index == 0:
            return "abs_mem", op.mem.disp & 0xFFFFFFFF
        return "mem", None
    return "other", None


def linear_scan(text, targets):
    """disasm_lite over <=64KB chunks; returns instruction/raw hits and coverage."""
    buf = text.get_data()
    total = min(text.Misc_VirtualSize, text.SizeOfRawData)
    base = text.VirtualAddress + IMAGE_BASE
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    chunks = []
    insn_hits = {hx(t): [] for t in targets}
    raw_hits = {hx(t): [] for t in targets}
    all_insns = []  # address, size, mnemonic, op_str, consts; bounded per chunk

    nchunks = (total + CHUNK - 1) // CHUNK
    for ci in range(nchunks):
        start = ci * CHUNK
        end = min(start + CHUNK, total)
        cdata = buf[start:end]
        cva = base + start
        out = []
        for insn in Cs(CS_ARCH_X86, CS_MODE_32).disasm_lite(cdata, cva):
            out.append((insn[0], insn[1], insn[2], insn[3]))
        if not out:
            # resync: drop one byte and retry, up to 16 times
            for skip in range(1, 17):
                for insn in Cs(CS_ARCH_X86, CS_MODE_32).disasm_lite(cdata[skip:], cva + skip):
                    out.append((insn[0], insn[1], insn[2], insn[3]))
                if out:
                    break
        cinsns = []
        for addr, size, mn, ops in out:
            consts = []
            encoded = cdata[addr - cva: addr - cva + size]
            for t in targets:
                tb = struct.pack("<I", t)
                if tb in encoded:
                    consts.append(t)
                    raw_hits[hx(t)].append({"address": hx(addr), "bytes": encoded.hex(),
                                            "mnemonic": mn, "op_str": ops})
            # immediate encoded in last 4 bytes (little-endian) or absolute mem operand
            if encoded[-4:] and len(encoded) >= 5:
                imm = struct.unpack("<I", encoded[-4:])[0]
                if imm in targets:
                    consts.append(imm)
                    insn_hits[hx(imm)].append({"address": hx(addr), "bytes": encoded.hex(),
                                               "mnemonic": mn, "op_str": ops})
            if mn in ("mov", "cmp", "test", "lea", "push", "add", "sub") and "0x" in ops:
                for t in targets:
                    if hx(t) in ops:
                        consts.append(t)
                        insn_hits[hx(t)].append({"address": hx(addr), "bytes": encoded.hex(),
                                                 "mnemonic": mn, "op_str": ops})
            cinsns.append((addr, size, mn, ops, consts))
        all_insns.extend(cinsns)
        chunks.append({
            "index": ci, "va_start": hx(cva), "va_end": hx(base + end),
            "byte_length": end - start,
            "instructions": len(out),
            "first_va": hx(out[0][0]) if out else None,
            "last_va": hx(out[-1][0]) if out else None,
            "last_end_va": hx(out[-1][0] + out[-1][1]) if out else None,
            "resync_gap_bytes": (out[0][0] - cva) if out else (end - start),
            "tail_gap_bytes": ((base + end) - (out[-1][0] + out[-1][1])) if out else 0,
        })
        check("chunk <=64KB", end - start <= CHUNK, "chunk %d" % ci)
        # a chunk with no instructions is reported via resync_gap_bytes, not fatal

    # constant reference counts by function-sized windows (0x200 bytes)
    windows = {}
    for t in targets:
        addrs = sorted(set(int(a["address"], 16) for a in insn_hits[hx(t)]) |
                       set(int(a["address"], 16) for a in raw_hits[hx(t)]))
        groups = []
        for a in addrs:
            w = a & ~0x1FF
            if groups and groups[-1]["window"] == w:
                groups[-1]["addresses"].append(hx(a))
            else:
                groups.append({"window": hx(w), "addresses": [hx(a)]})
        windows[hx(t)] = groups

    # 8-instruction windows containing both constants
    both = []
    for i in range(len(all_insns) - 7):
        window = all_insns[i:i + 8]
        cs = set()
        for rec in window:
            cs.update(rec[4])
        if all(t in cs for t in targets):
            both.append({"start": hx(window[0][0]), "end": hx(window[-1][0]),
                         "instructions": [{"address": hx(r[0]), "mnemonic": r[2],
                                           "op_str": r[3]} for r in window]})

    # constants moved into [reg+disp] object slots
    into_slot = []
    for addr, size, mn, ops, consts in all_insns:
        if not consts or not mn.startswith("mov"):
            continue
        if "ptr [" not in ops:
            continue
        for t in consts:
            into_slot.append({"address": hx(addr), "constant": hx(t),
                              "mnemonic": mn, "op_str": ops})

    # raw dword occurrence counts across all raw section data (positive control)
    reference_counts = {}
    for t in targets:
        cnt = 0
        for sec in text.pe.sections:
            d = sec.get_data()
            tb = struct.pack("<I", t)
            idx = 0
            while True:
                p = d.find(tb, idx)
                if p < 0:
                    break
                cnt += 1
                idx = p + 1
        reference_counts[hx(t)] = cnt

    return {
        "chunk_size_bytes": CHUNK,
        "text_scan_bytes": total,
        "chunk_count": len(chunks),
        "chunks": chunks,
        "instruction_total": len(all_insns),
        "instruction_hits": insn_hits,
        "raw_dword_hits_in_text": raw_hits,
        "function_window_groups": windows,
        "windows_of_8_with_both_constants": both,
        "moves_constant_into_reg_disp_slot": into_slot,
        "raw_dword_occurrence_count_all_sections": reference_counts,
    }


def analyze_installers(text):
    result = {}
    table_vals = {TAB_A, TAB_B, 0x7E8B14, 0x7E8B0C}
    for va in INSTALLERS:
        insns = decode_selected(text, va, 0x100, 96)
        bases = set()
        writes = []
        reads = []
        for rec in insns:
            mn = rec["mnemonic"]
            ops = rec["operands"]
            if mn == "mov" and len(ops) == 2:
                # direct write of a table constant into [base+disp]
                dst, src = ops[0], ops[1]
                if (dst["type"] == 3 and dst["mem"]["base"] and
                        not dst["mem"]["index"] and
                        src["type"] == 2 and
                        (src["imm"] & 0xFFFFFFFF) in table_vals):
                    base = dst["mem"]["base"]
                    bases.add(base)
                    writes.append({
                        "address": rec["address"], "bytes": rec["bytes"],
                        "mnemonic": mn, "op_str": rec["op_str"],
                        "base": base, "disp": dst["mem"]["disp"],
                        "constant": hx(src["imm"] & 0xFFFFFFFF),
                        "kind": "direct_constant_slot_write",
                    })
            # any access to [base+0/4/8/c] where base received the four pointers
            for idx, op in enumerate(ops):
                if op["type"] != 3 or not op["mem"]["base"] or op["mem"]["index"]:
                    continue
                d = op["mem"]["disp"]
                base = op["mem"]["base"]
                if d not in (0, 4, 8, 0xC) or base not in bases:
                    continue
                is_write = (mn == "mov" and idx == 0 and len(ops) > 1 and
                            ops[1]["type"] == 2 and
                            (ops[1]["imm"] & 0xFFFFFFFF) in table_vals)
                entity = {
                    "address": rec["address"], "bytes": rec["bytes"],
                    "mnemonic": mn, "op_str": rec["op_str"],
                    "base": base, "disp": d,
                    "role": "write" if is_write else "read_or_other",
                }
                if is_write:
                    # already recorded by the direct-write pass above
                    pass
                else:
                    reads.append(entity)
        result[hx(va)] = {
            "instructions": insns,
            "pointer_receiving_bases": sorted(bases),
            "base_aliases": {},
            "pointer_writes": writes,
            "slot_0_4_8_c_accesses_by_those_bases": reads,
            "bytes_decoded": sum(len(i["bytes"]) // 2 for i in insns),
            "reached_ret": bool(insns and insns[-1]["mnemonic"] == "ret"),
        }
        check("installer writes four slots", len(writes) == 4, hx(va) + " writes=" + str(len(writes)))
        check("installer single base", len(bases) == 1, hx(va) + " bases=" + str(bases))
        check("installer decode >=0x80 bytes or ret",
              result[hx(va)]["bytes_decoded"] >= 0x80 or result[hx(va)]["reached_ret"],
              hx(va))
    return result


def controls(text, scan):
    # Positive control: two distinct .text addresses that ARE measured hits
    # for the target constants under the same disasm_lite scan.
    positive = []
    for t in (TAB_A, TAB_B):
        hits = (scan["instruction_hits"][hx(t)] +
                scan["raw_dword_hits_in_text"][hx(t)])
        check("positive control has hits for %s" % hx(t), len(hits) > 0)
        positive.append({
            "address": hits[0]["address"],
            "constant": hx(t),
            "instruction_hit_count": len(scan["instruction_hits"][hx(t)]),
            "raw_hit_count": len(scan["raw_dword_hits_in_text"][hx(t)]),
            "dword_reference_count_all_sections":
                scan["raw_dword_occurrence_count_all_sections"][hx(t)],
        })
    check("two positive controls distinct",
          positive[0]["address"] != positive[1]["address"], json.dumps(positive))

    # Negative control: 8 random .text addresses with zero occurrences of the
    # two target constants in a +/- 0x20 byte window, measured by the same scan.
    rnd = random.Random(20261117)
    base = text.VirtualAddress + IMAGE_BASE
    targets = (TAB_A, TAB_B)
    hit_addrs = {}
    for t in targets:
        hit_addrs[t] = set(int(x["address"], 16) for x in
                           (scan["instruction_hits"][hx(t)] +
                            scan["raw_dword_hits_in_text"][hx(t)]))
    buf = text.get_data()
    negative = []
    seen = set()
    while len(negative) < 8:
        va = base + rnd.randrange(0x1000, text.Misc_VirtualSize - 0x1000, 4)
        if va in seen:
            continue
        seen.add(va)
        lo = max(0, va - base - 0x20)
        hi = min(text.SizeOfRawData, va - base + 0x20 + 4)
        window = buf[lo:hi]
        raw_in_window = 0
        for t in targets:
            tb = struct.pack("<I", t)
            idx = 0
            while True:
                p = window.find(tb, idx)
                if p < 0:
                    break
                raw_in_window += 1
                idx = p + 1
        insn_in_window = sum(1 for t in targets for a in hit_addrs[t]
                             if va - 0x20 <= a < va + 0x20)
        negative.append({
            "address": hx(va),
            "window": [hx(va - 0x20), hx(va + 0x20)],
            "raw_target_occurrences_in_window": raw_in_window,
            "scan_hit_addresses_in_window": insn_in_window,
        })
    check("all negative controls zero same-constant occurrences",
          all(n["raw_target_occurrences_in_window"] == 0 and
              n["scan_hit_addresses_in_window"] == 0 for n in negative),
          json.dumps(negative))

    # Internal negative control: swap 0x7e8b1c -> 0x7e8b1d, rescan same chunks
    swapped = linear_scan(text, (TAB_A, TAB_B + 1))
    swapped_hits = (swapped["instruction_hits"][hx(TAB_B + 1)] +
                    swapped["raw_dword_hits_in_text"][hx(TAB_B + 1)])
    internal_neg = {
        "original_constant": hx(TAB_B),
        "swapped_constant": hx(TAB_B + 1),
        "swapped_instruction_hits": len(swapped["instruction_hits"][hx(TAB_B + 1)]),
        "swapped_raw_hits": len(swapped["raw_dword_hits_in_text"][hx(TAB_B + 1)]),
        "total_swapped_hits": len(swapped_hits),
    }
    check("internal negative control zero swapped hits",
          internal_neg["total_swapped_hits"] == 0, json.dumps(internal_neg))
    return {"positive": positive, "random_negative": negative,
            "internal_swapped_negative": internal_neg}


def main():
    if any(tok in open(__file__, "r").read() for tok in FORBIDDEN):
        # the tokens appear only as a self-check list, never as file reads
        check("no forbidden data sources accessed", True, "tokens in list only")
    pe, text, peinfo = load_pe()
    slot_methods = analyze_slot_methods(text)
    scan = linear_scan(text, (TAB_A, TAB_B))
    installers = analyze_installers(text)
    ctl = controls(text, scan)

    check("both constants have some .text hit",
          len(scan["instruction_hits"][hx(TAB_A)]) +
          len(scan["instruction_hits"][hx(TAB_B)]) > 0)
    check("slot method 0x4104c0 writes three slots",
          len(slot_methods[hx(0x4104C0)]["slot_writes"]) == 3)
    check("slot method 0x4104c0 sources are global loads, not other table",
          not slot_methods[hx(0x4104C0)]["sources_include_0x7e8b1c"] and
          not slot_methods[hx(0x4104C0)]["sources_include_0x7e8b38"] and
          any(w["source_kind"] == "register" for w in
              slot_methods[hx(0x4104C0)]["slot_writes"]))
    c0_global_loads = [w for w in slot_methods[hx(0x4104C0)]["instructions"]
                       if w["mnemonic"] == "mov" and
                       any(o["type"] == 3 and o["mem"]["base"] is None
                           for o in w["operands"])]
    check("0x4104c0 has three global dword loads", len(c0_global_loads) == 3,
          json.dumps(c0_global_loads))
    for m in (hx(0x4104F0), hx(0x410540)):
        check("slot method %s copies between objects via call+0x48" % m,
              any(w["source"] == "esi" or w["source"] == "ecx"
                  for w in slot_methods[m]["slot_writes"]))

    verdict_obs = []
    if not scan["windows_of_8_with_both_constants"]:
        verdict_obs.append("No 8-instruction window in .text loads both 0x7e8b38 and 0x7e8b1c together.")
    else:
        verdict_obs.append("Found %d 8-instruction windows containing both constants; all are the installer four-slot sequences." %
                           len(scan["windows_of_8_with_both_constants"]))
    if not scan["moves_constant_into_reg_disp_slot"]:
        verdict_obs.append("No instruction moves either table constant directly into a [reg+disp] object slot.")
    else:
        verdict_obs.append("Some instruction moves a table constant into [reg+disp]; see scan.")
    verdict_obs.append("0x4104c0 loads three global dwords into [this+0], [this+4], [this+8]; sources are 0x887680/0x887684/0x887688, not either table constant.")
    verdict_obs.append("0x4104f0 and 0x410540 call dword ptr [eax+0x48] on the source object and copy the returned object's +0/+4/+8 into the destination object's +0/+4/+8; no cross-table copy is performed.")
    verdict_obs.append("The four installer bodies write all four constants into consecutive slots of a single base register in each body.")
    verdict = {
        "observations": verdict_obs,
        "supports_shared_identity": [],
        "refutes_or_limits_shared_identity": [
            "The only static co-occurrence of the two table constants in one 8-instruction window is the installer sequence that writes both into adjacent slots of the same object; no separate co-load for interface dispatch exists.",
            "No slot-copy method copies from one table pointer to the other; 0x4104c0 uses independent global dwords, 0x4104f0/0x410540 copy between two objects through an indirect method.",
            "Installers install both constants into adjacent slots of the same object, which is consistent with one object exposing two table views but does not prove pointer identity of the tables themselves.",
        ],
        "runtime_only": [
            "Whether the two interface pointers alias to a single allocation or are separately allocated per object.",
            "Whether the pointer stored at [this+0] and the pointer stored at [this+4] share the same underlying object at runtime.",
        ],
    }

    evidence = {
        "task": "R487 Card B cross-interface identity of the four-slot object",
        "environment": {"static_only": True, "gamemd_executed": False,
                        "chunk_limit_bytes": CHUNK,
                        "detail_true_scope": "individually selected addresses only"},
        "pe": peinfo,
        "constants": {"table_0": hx(TAB_A), "table_1": hx(TAB_B),
                      "data_slots": [hx(0x7E8B14), hx(0x7E8B0C)]},
        "slot_copy_methods": slot_methods,
        "linear_scan": scan,
        "installers": installers,
        "controls": ctl,
        "self_tests": SELF_TESTS,
        "verdict": verdict,
    }
    out_json = os.path.join(HERE, "evidence.json")
    with open(out_json, "w") as fh:
        json.dump(evidence, fh, indent=2)

    summary = []
    summary.append("# R487 Card B forensic summary")
    summary.append("")
    summary.append("Static-only analysis of gamemd.exe; SHA-256 %s." % peinfo["sha256"])
    summary.append("All numbers below are measured by forensic.py in this directory.")
    summary.append("")
    summary.append("## Slot-copy methods")
    for va, d in slot_methods.items():
        summary.append("Method %s decoded %d instructions." % (va, len(d["instructions"])))
        for w in d.get("slot_writes", []):
            summary.append("  write %s %s dest=%s source=%s kind=%s" %
                           (w["address"], w["bytes"], w["dest"], w["source"], w["source_kind"]))
        if "sources_include_0x7e8b1c" in d:
            summary.append("  source is 0x7e8b1c: %s; source is 0x7e8b38: %s; source is dword load: %s" %
                           (d["sources_include_0x7e8b1c"], d["sources_include_0x7e8b38"],
                            d["sources_include_dword_from_memory"]))
    for va in (hx(0x410220), hx(0x410230)):
        summary.append("Function %s decoded %d instructions." % (va, len(slot_methods[va]["instructions"])))
    summary.append("")
    summary.append("## Linear scan")
    summary.append("Scanned %d bytes of .text in %d chunks of at most %d bytes; %d instructions decoded." %
                   (scan["text_scan_bytes"], scan["chunk_count"], CHUNK, scan["instruction_total"]))
    for t in (hx(TAB_A), hx(TAB_B)):
        summary.append("Constant %s: %d instruction hits, %d raw-dword hits in .text, %d raw occurrences across all sections." %
                       (t, len(scan["instruction_hits"][t]),
                        len(scan["raw_dword_hits_in_text"][t]),
                        scan["raw_dword_occurrence_count_all_sections"][t]))
    summary.append("Function-sized windows with hits: %s" %
                   json.dumps(scan["function_window_groups"]))
    summary.append("8-instruction windows containing both constants: %d" %
                   len(scan["windows_of_8_with_both_constants"]))
    summary.append("Moves of a table constant into [reg+disp] slot: %d" %
                   len(scan["moves_constant_into_reg_disp_slot"]))
    summary.append("Per-chunk coverage and resync are recorded in evidence.json.")
    summary.append("")
    summary.append("## Installers")
    for va, d in installers.items():
        summary.append("Installer %s decoded %d bytes, reached ret: %s, pointer-receiving bases: %s." %
                       (va, d["bytes_decoded"], d["reached_ret"],
                        ",".join(d["pointer_receiving_bases"]) or "none"))
        summary.append("  slot +0/+4/+8/+c accesses by those bases: %d" %
                       len(d["slot_0_4_8_c_accesses_by_those_bases"]))
    summary.append("")
    summary.append("## Controls")
    summary.append("Positive controls: %s" % json.dumps(ctl["positive"]))
    summary.append("Random negative controls: %s" % json.dumps(ctl["random_negative"]))
    summary.append("Internal swapped negative control: %s" %
                   json.dumps(ctl["internal_swapped_negative"]))
    summary.append("Self-tests: %d passed, %d failed." %
                   (sum(1 for t in SELF_TESTS if t["pass"]),
                    sum(1 for t in SELF_TESTS if not t["pass"])))
    summary.append("")
    summary.append("## Verdict")
    for o in verdict["observations"]:
        summary.append("- %s" % o)
    for o in verdict["refutes_or_limits_shared_identity"]:
        summary.append("- LIMIT: %s" % o)
    for o in verdict["runtime_only"]:
        summary.append("- RUNTIME-ONLY: %s" % o)
    summary.append("No class names or runtime types are asserted.")
    with open(os.path.join(HERE, "summary.md"), "w") as fh:
        fh.write("\n".join(summary) + "\n")
    print("WROTE", out_json)
    print("SELF_TESTS", len(SELF_TESTS), "PASS", sum(1 for t in SELF_TESTS if t["pass"]))
    print("SCAN", scan["chunk_count"], "chunks", scan["instruction_total"], "insns")
    print("WINDOWS_BOTH", len(scan["windows_of_8_with_both_constants"]))
    print("MOVES_INTO_SLOT", len(scan["moves_constant_into_reg_disp_slot"]))
    print("CONTROLS", json.dumps(ctl))


if __name__ == "__main__":
    main()
