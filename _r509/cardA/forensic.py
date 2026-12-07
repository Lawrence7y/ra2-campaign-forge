#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R509 S509-R509-A forensic collector: static only, single run, no backticks."""
import os
import sys
import json
import hashlib
import struct
import re
from collections import defaultdict

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_AC_READ, CS_AC_WRITE
from capstone.x86 import (
    X86_OP_IMM, X86_OP_REG, X86_OP_MEM, X86_REG_ESP, X86_REG_EBP,
)

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
EXE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
OUT = os.path.join(HERE, "raw_results.json")

FN_ENTRY = 0x7c9442
THUNK = 0x7c9430
SITE_B3 = 0x7c94b3
SITE_D9 = 0x7cd9f5
IAT_SLOT = 0x7e1278
G_LIMIT = 0x87c584
G_TABLE = 0x87c2a8
FAKE = 0xdeadbeef

ANCHORS = [
    (SITE_B3, "0x7c94b3"),
    (G_LIMIT, "0x87c584"),
    (G_TABLE, "0x87c2a8"),
    (IAT_SLOT, "0x7e1278"),
    (THUNK, "0x7c9430"),
    (FN_ENTRY, "0x7c9442"),
    (SITE_D9, "0x7cd9f5"),
]
REF_TARGETS = [G_LIMIT, G_TABLE, FAKE]
E8_TARGETS = [THUNK, FN_ENTRY, SITE_B3]

results = {"errors": []}


def H(va):
    return "0x%x" % va


def phase(name):
    def deco(fn):
        def wrap(*a, **k):
            try:
                return fn(*a, **k)
            except Exception as e:
                msg = name + ": " + repr(e)
                results["errors"].append(msg)
                print("[ERROR] " + msg)
                return None
        return wrap
    return deco


def find_all(hay, needle):
    out = []
    if not needle:
        return out
    i = hay.find(needle)
    while i != -1:
        out.append(i)
        i = hay.find(needle, i + 1)
    return out


def ins_text(ins):
    return ins.mnemonic + " " + ins.op_str if ins.op_str else ins.mnemonic


def ins_record(ins):
    return {
        "addr": H(ins.address),
        "bytes": ins.bytes.hex(),
        "size": ins.size,
        "mnemonic": ins.mnemonic,
        "op_str": ins.op_str,
        "text": ins_text(ins),
    }


def main():
    data = open(EXE, "rb").read()
    results["meta"] = {
        "exe_path": EXE,
        "file_size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
    }
    pe = pefile.PE(data=data, fast_load=False)
    image_base = pe.OPTIONAL_HEADER.ImageBase
    results["meta"]["image_base"] = H(image_base)
    results["meta"]["machine"] = H(pe.FILE_HEADER.Machine)

    sections = []
    for s in pe.sections:
        sections.append({
            "name": s.Name.decode("ascii", "replace").rstrip("\x00"),
            "virtual_address": H(s.VirtualAddress),
            "virtual_size": s.Misc_VirtualSize,
            "size_of_raw_data": s.SizeOfRawData,
            "pointer_to_raw_data": s.PointerToRawData,
            "characteristics": H(s.Characteristics),
        })
    results["sections"] = sections
    print("=== META ===")
    print("sha256", results["meta"]["sha256"], "size", len(data), "imagebase", H(image_base))
    for s in sections:
        print("SECTION", s["name"], s["virtual_address"], "VS", s["virtual_size"],
              "RAW", s["size_of_raw_data"], "PTR", s["pointer_to_raw_data"])

    def va_to_rva(va):
        return va - image_base

    def find_sec(va):
        rva = va - image_base
        for s in pe.sections:
            sv = s.VirtualAddress
            span = max(s.Misc_VirtualSize, s.SizeOfRawData)
            if sv <= rva < sv + span:
                delta = rva - sv
                in_raw = delta < s.SizeOfRawData
                off = s.PointerToRawData + delta if in_raw else None
                return s, off, in_raw, delta
        return None, None, None, None

    def read_va(va, n):
        s, off, in_raw, delta = find_sec(va)
        if off is None:
            return b""
        if off + n > len(data):
            n = max(0, len(data) - off)
        return data[off:off + n]

    md_detail = Cs(CS_ARCH_X86, CS_MODE_32)
    md_detail.detail = True
    md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
    md_lite.detail = False

    # Phase 1: anchors and negative controls
    anchors_out = {}
    shifted_bad = 0
    print("=== ANCHORS ===")
    for va, label in ANCHORS:
        b = read_va(va, 32)
        sig = read_va(va, 12)
        rec = {
            "va": H(va), "label": label,
            "bytes32": b.hex(), "in_section": None, "file_offset": None,
            "signature12": sig.hex(), "sig_total_hits": 0,
            "sig_exact_hit": False, "sig_hit_plus1": False, "sig_hit_plus2": False,
            "byte_equal_plus1": False, "byte_equal_plus2": False,
        }
        s, off, in_raw, delta = find_sec(va)
        if s is not None:
            rec["in_section"] = s.Name.decode("ascii", "replace").rstrip("\x00")
            rec["file_offset"] = off
            rec["in_raw"] = bool(in_raw)
        if sig:
            hits = find_all(data, sig)
            rec["sig_total_hits"] = len(hits)
            if off is not None:
                rec["sig_exact_hit"] = off in hits
                _, off1, _, _ = find_sec(va + 1)
                _, off2, _, _ = find_sec(va + 2)
                rec["sig_hit_plus1"] = bool(off1 is not None and off1 in hits)
                rec["sig_hit_plus2"] = bool(off2 is not None and off2 in hits)
            rec["byte_equal_plus1"] = (read_va(va + 1, 12) == sig)
            rec["byte_equal_plus2"] = (read_va(va + 2, 12) == sig)
        bad = any([rec["sig_hit_plus1"], rec["sig_hit_plus2"],
                   rec["byte_equal_plus1"], rec["byte_equal_plus2"]])
        rec["negative_control_bad"] = bad
        shifted_bad += 1 if bad else 0
        anchors_out[label] = rec
        print(label, H(va), "off", rec["file_offset"], "bytes", b[:16].hex(),
              "sig_hits", rec["sig_total_hits"], "shift_bad", bad)
    results["anchors"] = anchors_out
    results["controls_shifted_bad"] = shifted_bad
    db_bytes = struct.pack("<I", FAKE)
    db_hits = find_all(data, db_bytes)
    results["controls_deadbeef_byte_hits"] = len(db_hits)
    print("NEGCTRL shifted_bad", shifted_bad, "deadbeef_bytes", len(db_hits))

    # IAT resolution
    iat_map = {}
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        dll = entry.dll.decode("ascii", "replace")
        for imp in entry.imports:
            if imp.address:
                nm = imp.name.decode("ascii", "replace") if imp.name else "ordinal" + str(imp.ordinal)
                iat_map[imp.address] = dll + "!" + nm
    for entry in getattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT", []):
        dll = entry.dll.decode("ascii", "replace")
        for imp in entry.imports:
            if imp.address:
                nm = imp.name.decode("ascii", "replace") if imp.name else "ordinal" + str(imp.ordinal)
                iat_map[imp.address] = "DELAY:" + dll + "!" + nm
    results["iat_map"] = {H(k): v for k, v in sorted(iat_map.items())}
    print("IAT", H(IAT_SLOT), "->", iat_map.get(IAT_SLOT, "UNRESOLVED"))

    # Phase 2: function body detail disasm with ret boundary
    body_bytes = read_va(FN_ENTRY, 8192)
    insns = []
    for ins in md_detail.disasm(body_bytes, FN_ENTRY):
        insns.append(ins)
    first_ret = None
    for idx, ins in enumerate(insns):
        if ins.mnemonic in ("ret", "retf") and first_ret is None:
            first_ret = idx
    results["function"] = {
        "entry": H(FN_ENTRY), "scanned_bytes": len(body_bytes),
        "instruction_count": len(insns),
        "first_ret_index": first_ret,
        "first_ret_addr": H(insns[first_ret].address) if first_ret is not None else None,
        "listing": [ins_record(i) for i in insns],
    }
    print("=== FUNCTION 0x7c9442 ===")
    print("instructions", len(insns), "first_ret",
          H(insns[first_ret].address) if first_ret is not None else None)

    idx_b3 = None
    for idx, ins in enumerate(insns):
        if ins.address == SITE_B3:
            idx_b3 = idx
            break
    window = []
    if idx_b3 is not None:
        lo = max(0, idx_b3 - 12)
        hi = min(len(insns), idx_b3 + 13)
        window = insns[lo:hi]
    results["window_b3"] = {
        "found": idx_b3 is not None,
        "index": idx_b3,
        "count": len(window),
        "listing": [ins_record(i) for i in window],
    }
    print("=== WINDOW around 0x7c94b3 (count %d) ===" % len(window))
    for ins in window:
        marker = " <== SITE" if ins.address == SITE_B3 else ""
        print(H(ins.address), ins.bytes.hex().ljust(20), ins.mnemonic, ins.op_str, marker)

    # Linear last-definition dataflow from function entry up to SITE_B3
    defs_reg = {}
    defs_stack = {}
    push_seq = []
    for ins in insns:
        if ins.address >= SITE_B3:
            break
        if ins.mnemonic == "push":
            push_seq.append({"addr": H(ins.address), "op_str": ins.op_str})
        try:
            rr, wr = ins.regs_access()
        except Exception:
            rr, wr = [], []
        for rid in wr:
            nm = ins.reg_name(rid)
            if nm:
                defs_reg[nm] = {"addr": H(ins.address), "text": ins_text(ins)}
        for op in ins.operands:
            if op.type == X86_OP_MEM and (op.access & CS_AC_WRITE):
                b = op.mem.base
                if b in (X86_REG_ESP, X86_REG_EBP):
                    bn = ins.reg_name(b)
                    key = str(bn) + "+" + str(op.mem.disp)
                    defs_stack[key] = {"addr": H(ins.address), "text": ins_text(ins)}

    site_ins = None
    for ins in insns:
        if ins.address == SITE_B3:
            site_ins = ins
            break
    reads = []
    if site_ins is not None:
        try:
            rr, wr = site_ins.regs_access()
        except Exception:
            rr, wr = [], []
        for rid in rr:
            nm = site_ins.reg_name(rid)
            if nm:
                reads.append({
                    "kind": "reg", "name": nm,
                    "last_def": defs_reg.get(nm),
                })
        for op in site_ins.operands:
            if op.type == X86_OP_MEM and (op.access & CS_AC_READ):
                b = op.mem.base
                bn = site_ins.reg_name(b) if b else "ABS"
                key = str(bn) + "+" + str(op.mem.disp)
                operand_repr = ins_text(site_ins)
                if op.type == X86_OP_MEM:
                    parts = []
                    if op.mem.base:
                        parts.append(site_ins.reg_name(op.mem.base))
                    if op.mem.index:
                        parts.append(site_ins.reg_name(op.mem.index))
                    if op.mem.scale and op.mem.index:
                        parts.append(str(op.mem.scale))
                    operand_repr = "mem[" + "+".join(parts) + "+" + str(op.mem.disp) + "]"
                reads.append({
                    "kind": "mem", "name": key, "op_str": operand_repr,
                    "last_def": defs_stack.get(key),
                })
    results["dataflow_b3"] = {
        "reg_defs": defs_reg, "stack_defs": defs_stack,
        "push_sequence": push_seq, "site_reads": reads,
        "site_text": ins_text(site_ins) if site_ins is not None else None,
    }
    print("=== DATAFLOW at 0x7c94b3 ===")
    print("site:", ins_text(site_ins) if site_ins is not None else "NOT FOUND")
    print("pushes before site:", push_seq[-8:])
    for r in reads:
        print("READ", r["kind"], r["name"], "last_def", r["last_def"])

    # Phase 3: allocation calls inside 0x7c9442
    calls = []
    for idx, ins in enumerate(insns):
        if ins.mnemonic != "call":
            continue
        rec = {
            "addr": H(ins.address), "text": ins_text(ins),
            "kind": None, "target": None, "symbol": None,
            "preceding_pushes": [],
        }
        for op in ins.operands:
            if op.type == X86_OP_IMM:
                rec["kind"] = "direct_E8"
                rec["target"] = H(op.imm)
                if op.imm in (FN_ENTRY, THUNK, SITE_B3):
                    rec["symbol"] = "internal:" + H(op.imm)
            elif op.type == X86_OP_MEM:
                d = op.mem.disp
                rec["kind"] = "iat_ff15"
                rec["target"] = H(d)
                rec["symbol"] = iat_map.get(d, "UNRESOLVED")
        for j in range(max(0, idx - 10), idx):
            if insns[j].mnemonic == "push":
                rec["preceding_pushes"].append({
                    "addr": H(insns[j].address), "op_str": insns[j].op_str,
                })
        calls.append(rec)
    results["alloc_calls_in_function"] = calls
    print("=== CALLS inside 0x7c9442 ===")
    for c in calls:
        print(c["addr"], c["kind"], c["target"], c["symbol"], "pushes", c["preceding_pushes"][-6:])

    # Site 0x7cd9f5 detail window
    # Site 0x7cd9f5 is a function prologue (push ebp / mov ebp, esp).
    # Start decoding exactly at the entry to avoid mid-instruction misalignment.
    d9_bytes = read_va(SITE_D9, 96)
    d9_list = [ins_record(i) for i in md_detail.disasm(d9_bytes, SITE_D9)]
    results["site_d9_window"] = d9_list
    print("=== WINDOW around 0x7cd9f5 ===")
    for r in d9_list:
        marker = " <== SITE" if int(r["addr"], 16) == SITE_D9 else ""
        print(r["addr"], r["bytes"].ljust(20), r["mnemonic"], r["op_str"], marker)

    # Phase 4: globals mapping and initial bytes
    globals_out = {}
    for va, label in [(G_LIMIT, "0x87c584"), (G_TABLE, "0x87c2a8")]:
        s, off, in_raw, delta = find_sec(va)
        if s is not None:
            name = s.Name.decode("ascii", "replace").rstrip("\x00")
            if in_raw:
                raw = read_va(va, 32)
                init = raw.hex()
            else:
                init = None
        else:
            name, off, in_raw, delta, init = None, None, None, None, None
        globals_out[label] = {
            "va": H(va), "section": name, "file_offset": off,
            "delta_in_section": delta, "in_raw": in_raw,
            "virtual_size": s.Misc_VirtualSize if s is not None else None,
            "size_of_raw_data": s.SizeOfRawData if s is not None else None,
            "initial_32_hex": init,
            "initial_8_hex": init[:16] if init else None,
            "note": ("uninitialized tail: VirtualSize greater than SizeOfRawData"
                     if (s is not None and not in_raw) else "backed by raw data"),
        }
    results["globals"] = globals_out
    print("=== GLOBALS ===")
    for k, v in globals_out.items():
        print(k, v)

    # Phase 5: chunked disasm_lite over .text and reference sites
    text_sec = None
    for s in pe.sections:
        if s.Name.decode("ascii", "replace").rstrip("\x00") == ".text":
            text_sec = s
            break
    text_va = image_base + text_sec.VirtualAddress
    text_len = min(text_sec.Misc_VirtualSize, text_sec.SizeOfRawData)
    text_off = text_sec.PointerToRawData
    text_bytes = data[text_off:text_off + text_len]
    print("=== TEXT ===", H(text_va), "len", text_len)

    refs = {H(t): [] for t in REF_TARGETS}
    lite_call_counts = {H(t): 0 for t in E8_TARGETS}
    lite_call_sites = {H(t): [] for t in E8_TARGETS}
    entries = set([text_va])
    last_ret_end = None
    lite_insn_count = 0
    start = 0
    chunk_no = 0
    call_pats = {}
    for t in E8_TARGETS:
        alts = [re.escape(H(t)), re.escape(str(t))]
        call_pats[t] = re.compile(r"^(" + "|".join(alts) + r")$")
    while start < len(text_bytes):
        chunk_no += 1
        chunk = text_bytes[start:start + 65536]
        end_abs = start + len(chunk)
        decoded = list(md_lite.disasm_lite(chunk, text_va + start))
        full = [d for d in decoded if d[0] + d[1] <= text_va + end_abs]
        if not full:
            break
        for addr, size, mn, opstr in full:
            lite_insn_count += 1
            for t in E8_TARGETS:
                if mn == "call" and call_pats[t].match(opstr.strip()):
                    lite_call_counts[H(t)] += 1
                    lite_call_sites[H(t)].append(H(addr))
            if last_ret_end is not None and 0 <= addr - last_ret_end <= 5:
                if (mn == "push" and opstr.strip() == "ebp") or mn == "call":
                    entries.add(addr)
            if mn in ("ret", "retf"):
                last_ret_end = addr + size
            elif last_ret_end is not None and addr - last_ret_end > 5:
                last_ret_end = None
        nxt = full[-1][0] + full[-1][1] - text_va
        if nxt <= start:
            nxt = start + 1
        start = nxt

    # Detail-based reference detection: anchor on 4-byte little-endian VA encoding,
    # then disassemble a small window and accept only operands whose disp or imm
    # equals the target VA. This avoids false positives from opcode bytes.
    for t in REF_TARGETS:
        enc = struct.pack("<I", t)
        pos = 0
        while True:
            pos = text_bytes.find(enc, pos)
            if pos == -1:
                break
            anchor_va = text_va + pos
            wlo = max(0, pos - 8)
            whi = min(len(text_bytes), pos + 12)
            wbytes = text_bytes[wlo:whi]
            for ins in md_detail.disasm(wbytes, text_va + wlo):
                if not (ins.address <= anchor_va < ins.address + ins.size):
                    continue
                for op in ins.operands:
                    hit = False
                    if op.type == X86_OP_IMM and op.imm == t:
                        hit = True
                    if op.type == X86_OP_MEM and op.mem.disp == t:
                        hit = True
                    if hit:
                        refs[H(t)].append({
                            "addr": H(ins.address), "mnemonic": ins.mnemonic,
                            "op_str": ins.op_str, "bytes": ins.bytes.hex(),
                        })
                        break
            pos += 1

    def func_entry(addr):
        # Walk backward up to 4096 bytes with detail decoding to find the nearest
        # standard function prologue or post-ret boundary at or before addr.
        lo = max(text_va, addr - 4096)
        boundary = []
        buf = text_bytes[lo - text_va:addr - text_va + 16]
        ins_list = list(md_detail.disasm(buf, lo))
        prev_ret = False
        for idx, ins in enumerate(ins_list):
            if prev_ret:
                boundary.append(ins.address)
                prev_ret = False
            if ins.mnemonic in ("ret", "retf"):
                prev_ret = True
            if ins.mnemonic == "push" and ins.op_str in ("ebp", "esi", "edi", "ebx"):
                if idx + 1 < len(ins_list):
                    nxt = ins_list[idx + 1]
                    if (nxt.mnemonic == "mov" and
                            nxt.op_str.startswith(ins.op_str + ", dword ptr [esp")):
                        boundary.append(ins.address)
        cand = [b for b in boundary if b <= addr]
        return max(cand) if cand else text_va

    ref_detail = {}
    for t in REF_TARGETS:
        key = H(t)
        detail_list = []
        for hit in refs[key]:
            addr = int(hit["addr"], 16)
            one = list(md_detail.disasm(read_va(addr, 16), addr))
            if not one:
                detail_list.append(dict(hit, detail=None, access=None, function_entry=H(func_entry(addr))))
                continue
            ins = one[0]
            access = None
            for op in ins.operands:
                if op.type == X86_OP_IMM and op.imm == t:
                    access = "write" if (op.access & CS_AC_WRITE) else "read"
                    break
                if op.type == X86_OP_MEM and op.mem.disp == t:
                    access = "write" if (op.access & CS_AC_WRITE) else "read"
                    break
            detail_list.append({
                "addr": H(addr), "detail": ins_record(ins), "access": access,
                "function_entry": H(func_entry(addr)),
            })
        ref_detail[key] = detail_list
    results["refs_lite_counts"] = {k: len(v) for k, v in refs.items()}
    results["refs_detail"] = ref_detail
    results["lite_call_counts"] = lite_call_counts
    results["lite_stats"] = {"chunks": chunk_no, "instructions": lite_insn_count,
                             "function_entries": len(entries)}
    print("=== REF SITES ===")
    for k, v in ref_detail.items():
        print("TARGET", k, "count", len(v))
        for d in v:
            print("  ", d["addr"], d["function_entry"], d["access"],
                  d["detail"]["text"] if d["detail"] else d.get("op_str"))

    g_funcs = set(d["function_entry"] for d in ref_detail[H(G_LIMIT)])
    t_funcs = set(d["function_entry"] for d in ref_detail[H(G_TABLE)])
    results["ref_function_sets"] = {
        "0x87c584_entries": sorted(g_funcs),
        "0x87c2a8_entries": sorted(t_funcs),
        "intersection": sorted(g_funcs & t_funcs),
    }
    print("FUNCSETS limit", sorted(g_funcs))
    print("FUNCSETS table", sorted(t_funcs))
    print("FUNCSETS intersection", sorted(g_funcs & t_funcs))

    # Phase 6: pure byte E8 rel32 scan
    e8_hits = defaultdict(list)
    n = len(text_bytes)
    i = 0
    while True:
        i = text_bytes.find(b"\xe8", i)
        if i == -1 or i + 5 > n:
            break
        rel = struct.unpack_from("<i", text_bytes, i + 1)[0]
        tgt = text_va + i + 5 + rel
        if tgt in E8_TARGETS:
            e8_hits[tgt].append(text_va + i)
        i += 1
    e8_out = {}
    for t in E8_TARGETS:
        sites = sorted(e8_hits[t])
        classified = []
        for a in sites:
            classified.append({"call_site": H(a), "function_entry": H(func_entry(a))})
        lite_sites = [int(x, 16) for x in lite_call_sites[H(t)]]
        e8_out[H(t)] = {
            "count": len(sites),
            "sites": classified,
            "lite_call_count": lite_call_counts[H(t)],
            "lite_call_sites": sorted(lite_call_sites[H(t)]),
            "byte_contains_lite": all(a in sites for a in lite_sites),
            "note": ("byte E8 scan counts raw rel32 byte patterns and may include "
                     "non-instruction alignment or data hits; disasm_lite counts "
                     "decoded call instructions only"),
        }
    results["e8_scan"] = e8_out
    print("=== E8 INBOUND ===")
    for k, v in e8_out.items():
        print(k, "byte_count", v["count"], "lite_count", v["lite_call_count"],
              "byte_contains_lite", v["byte_contains_lite"])
        for s in v["sites"]:
            print("   ", s["call_site"], "entry", s["function_entry"])

    # Phase 8: control summary
    pos1 = results["window_b3"]["count"]
    pos2 = len(ref_detail[H(G_LIMIT)])
    pos3 = e8_out[H(THUNK)]["count"]
    controls = {
        "positive_1_window_b3_instruction_count": pos1,
        "positive_2_limit_ref_site_count": pos2,
        "positive_3_thunk_e8_inbound_count": pos3,
        "negative_1_shifted_anchor_bad": shifted_bad,
        "negative_2_deadbeef_byte_hits": len(db_hits),
        "negative_3_deadbeef_ref_hits": len(ref_detail[H(FAKE)]),
        "positive_all_nonzero": bool(pos1 > 0 and pos2 > 0 and pos3 > 0),
        "negative_all_zero": bool(shifted_bad == 0 and len(db_hits) == 0
                                  and len(ref_detail[H(FAKE)]) == 0),
    }
    results["controls"] = controls
    print("=== CONTROLS ===")
    print(json.dumps(controls, ensure_ascii=False))

    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(results, f, ensure_ascii=False, indent=2)
    print("WROTE", OUT)
    print("DONE errors", len(results["errors"]))


if __name__ == "__main__":
    main()
