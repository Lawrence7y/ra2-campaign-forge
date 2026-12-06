#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
S482-R482-A · R91 三站点逐站点虚调用上下文静态取证
One-shot forensic: PE independent verification, per-site detail disasm,
vtable derivation attempt, preceding/following pattern stats, E8 inbound
counts, positive/negative controls, and cross-check against R481 evidence.

All numbers are measured, never copied. Output: stdout digest + evidence.json.
"""
import os
import sys
import json
import hashlib
import struct
import re
from collections import deque

from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_OP_REG, CS_OP_IMM, CS_OP_MEM
import pefile

# ---------------------------------------------------------------------------
# Configuration (VAs supplied by the dispatch card / R481; bytes re-measured)
# ---------------------------------------------------------------------------
ROOT = "/home/t628/projects/ra2-campaign-forge"
BIN = os.path.join(ROOT, "ra2bench/gamemd.exe")
R481_EVIDENCE = os.path.join(ROOT, "_r481/cardB/evidence.json")
OUTDIR = os.path.join(ROOT, "_r482/cardA")
EVIDENCE_PATH = os.path.join(OUTDIR, "evidence.json")

# (label, mov_va, call_va, expected_base_reg, expected_call_op_from_R481)
SITES = [
    {"id": "S1", "mov_va": 0x4D1010, "call_va": 0x4D101A,
     "reg": "eax", "r481_mov_op": "eax, [eax]", "r481_call_op": "dword ptr [eax + 8]"},
    {"id": "S2", "mov_va": 0x6BA83B, "call_va": 0x6BA83E,
     "reg": "edx", "r481_mov_op": "edx, [edx]", "r481_call_op": "dword ptr [edx + 0x5c]"},
    {"id": "S3", "mov_va": 0x6BA870, "call_va": 0x6BA87A,
     "reg": "edx", "r481_mov_op": "edx, [edx]", "r481_call_op": "dword ptr [edx + 0x5c]"},
]

CHUNK = 64 * 1024
DEADBEEF = b"\xde\xad\xbe\xef"

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def hx(v):
    return hex(v) if isinstance(v, int) else v


def va_to_off(pe, va):
    ib = pe.OPTIONAL_HEADER.ImageBase
    rva = va - ib
    for s in pe.sections:
        vsize = max(s.Misc_VirtualSize, s.SizeOfRawData)
        if s.VirtualAddress <= rva < s.VirtualAddress + vsize:
            delta = rva - s.VirtualAddress
            if delta < s.SizeOfRawData:
                return s.PointerToRawData + delta
    return None


def section_of_va(pe, va):
    ib = pe.OPTIONAL_HEADER.ImageBase
    rva = va - ib
    for s in pe.sections:
        vsize = max(s.Misc_VirtualSize, s.SizeOfRawData)
        if s.VirtualAddress <= rva < s.VirtualAddress + vsize:
            return s.Name.rstrip(b"\x00").decode("ascii", "replace")
    return None


def read_u32(data, off):
    return struct.unpack_from("<I", data, off)[0]


def read_i32(data, off):
    return struct.unpack_from("<i", data, off)[0]


def insn_to_dict(insn):
    d = {
        "addr": hx(insn.address),
        "bytes": insn.bytes.hex(),
        "mnem": insn.mnemonic,
        "op": insn.op_str,
        "size": insn.size,
    }
    ops = []
    for op in insn.operands:
        o = {"type": op.type}
        if op.type == CS_OP_REG:
            o["reg"] = insn.reg_name(op.reg)
        elif op.type == CS_OP_IMM:
            o["imm"] = hx(op.imm & 0xffffffff)
        elif op.type == CS_OP_MEM:
            o["base"] = insn.reg_name(op.mem.base) if op.mem.base else None
            o["index"] = insn.reg_name(op.mem.index) if op.mem.index else None
            o["disp"] = hx(op.mem.disp & 0xffffffff)
            o["segment"] = insn.reg_name(op.mem.segment) if op.mem.segment else None
        ops.append(o)
    d["operands"] = ops
    d["regs_read"] = [insn.reg_name(r) for r in insn.regs_read]
    d["regs_write"] = [insn.reg_name(r) for r in insn.regs_write]
    return d


def detail_at(md_detail, data, off, va):
    it = md_detail.disasm(data[off:off + 16], va, count=1)
    return next(it, None)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main():
    os.makedirs(OUTDIR, exist_ok=True)
    ev = {}

    # ---------- Work item 1: independent PE / file verification ----------
    raw = open(BIN, "rb").read()
    sha = hashlib.sha256(raw).hexdigest()
    pe = pefile.PE(BIN, fast_load=False)
    ib = pe.OPTIONAL_HEADER.ImageBase
    sections = []
    for s in pe.sections:
        sections.append({
            "name": s.Name.rstrip(b"\x00").decode("ascii", "replace"),
            "va": hx(ib + s.VirtualAddress),
            "rva": hx(s.VirtualAddress),
            "raw": hx(s.PointerToRawData),
            "vsize": hx(s.Misc_VirtualSize),
            "rsize": hx(s.SizeOfRawData),
            "readable": bool(s.Characteristics & 0x40000000),
            "writable": bool(s.Characteristics & 0x80000000),
            "executable": bool(s.Characteristics & 0x20000000),
        })
    sec_by_name = {s["name"]: s for s in sections}
    text = sec_by_name[" .text".strip()]  # ".text"
    rdata = sec_by_name[".rdata"]
    data_sec = sec_by_name[".data"]
    text_lo = int(text["va"], 16)
    text_hi = text_lo + int(text["vsize"], 16)
    text_off = int(text["raw"], 16)
    text_rsize = int(text["rsize"], 16)

    ev["file"] = {"path": "ra2bench/gamemd.exe", "sha256": sha, "size": len(raw)}
    ev["image_base"] = hx(ib)
    ev["sections"] = sections
    ev["key_sections"] = {
        ".text": {"va": text["va"], "raw": text["raw"], "vsize": text["vsize"], "rsize": text["rsize"]},
        ".rdata": {"va": rdata["va"], "raw": rdata["raw"], "vsize": rdata["vsize"], "rsize": rdata["rsize"]},
        ".data": {"va": data_sec["va"], "raw": data_sec["raw"], "vsize": data_sec["vsize"], "rsize": data_sec["rsize"]},
    }
    ev["text_range"] = {"lo": hx(text_lo), "hi": hx(text_hi)}

    # ---------- Capstone setup ----------
    mdl = Cs(CS_ARCH_X86, CS_MODE_32)
    mdl.detail = False
    mdd = Cs(CS_ARCH_X86, CS_MODE_32)
    mdd.detail = True

    # ---------- Work item 6 (part A): independent R91 re-scan ----------
    # Faithful reproduction of R481 cardB's streaming scanner: disasm_lite,
    # last_mov state machine, 12-byte window. No full disasm list retained.
    mov_reg_brk_re = re.compile(r"^(\w+), (?:dword|byte|word) ptr \[(\w+)\]$")
    call_brk_re = re.compile(r"^dword ptr \[(\w+)(?:\s*([+\-])\s*(0x[0-9a-f]+|\d+))?\]$")
    r91_hits = []
    last_mov = None
    insn_count = 0
    pos = 0
    while pos < text_rsize:
        n = min(CHUNK, text_rsize - pos)
        blob = raw[text_off + pos: text_off + pos + n]
        for (a, sz, mn, op) in mdl.disasm_lite(blob, text_lo + pos):
            insn_count += 1
            if mn == "mov":
                m = mov_reg_brk_re.match(op)
                if m:
                    last_mov = (a, m.group(1), m.group(2))
            elif mn == "call":
                m = call_brk_re.match(op)
                if m and last_mov and last_mov[2] == m.group(1) and (a - last_mov[0]) <= 12:
                    r91_hits.append({"mov_va": hx(last_mov[0]), "mov_op": ("%s, [%s]" % (last_mov[1], last_mov[2])),
                                     "call_va": hx(a), "call_op": op})
        pos += n
    ev["r91_rescan"] = {
        "text_insns_scanned": insn_count,
        "pattern_count": len(r91_hits),
        "hits": r91_hits,
    }

    # ---------- Work items 2/3/4/5: per-site context ----------
    site_results = []
    for s in SITES:
        cva = s["call_va"]
        mva = s["mov_va"]
        assert section_of_va(pe, cva) == ".text", "call VA not in .text"
        assert section_of_va(pe, mva) == ".text", "mov VA not in .text"
        coff = va_to_off(pe, cva)
        assert coff is not None

        # Build an aligned linear window around the call site.
        wstart = cva - 300
        woff = va_to_off(pe, wstart)
        assert woff is not None
        wlen = 700
        lite = [(x.address, x.size, x.mnemonic, x.op_str) for x in mdl.disasm(raw[woff:woff + wlen], wstart)]
        idx = next((i for i, x in enumerate(lite) if x[0] == cva), None)
        assert idx is not None, "alignment failed: no lite insn at call VA %s" % hx(cva)

        # Detail disasm for each instruction of interest (single-address detail).
        def det_at_va(va):
            off = va_to_off(pe, va)
            if off is None:
                return None
            return detail_at(mdd, raw, off, va)

        before = []
        for (a, sz, m, o) in lite[max(0, idx - 24):idx]:
            ins = det_at_va(a)
            before.append(insn_to_dict(ins) if ins else {"addr": hx(a), "bytes": raw[va_to_off(pe, a):va_to_off(pe, a)+sz].hex(), "mnem": m, "op": o, "size": sz})
        call_ins = det_at_va(cva)
        call_d = insn_to_dict(call_ins)
        after = []
        for (a, sz, m, o) in lite[idx + 1: idx + 1 + 24]:
            ins = det_at_va(a)
            after.append(insn_to_dict(ins) if ins else {"addr": hx(a), "bytes": raw[va_to_off(pe, a):va_to_off(pe, a)+sz].hex(), "mnem": m, "op": o, "size": sz})

        # Cross-check op strings against R481 evidence values in the card.
        mov_ins = det_at_va(mva)
        mov_d = insn_to_dict(mov_ins) if mov_ins else None
        # R481 stored mov ops without the "dword ptr " prefix and call ops with it.
        # Normalise only the mov side to R481's compact form.
        r481_match = bool(
            mov_d
            and mov_d["op"].replace("dword ptr ", "") == s["r481_mov_op"]
            and call_d["op"] == s["r481_call_op"]
        )

        # --- Work item 4: preceding 128 bytes pattern stats ---
        prec = [x for x in lite if (cva - 128) <= x[0] < cva]
        mov_mem_imm = []      # mov [reg+disp], imm32
        lea_reg_addr = []     # lea reg,[addr]
        mov_reg_imm = []      # mov reg,imm32
        for (a, sz, m, o) in prec:
            ins = det_at_va(a)
            if not ins:
                continue
            ops = ins.operands
            if m == "mov" and len(ops) == 2:
                if ops[0].type == CS_OP_MEM and ops[1].type == CS_OP_IMM:
                    mov_mem_imm.append({"addr": hx(a), "bytes": ins.bytes.hex(), "op": o})
                if ops[0].type == CS_OP_REG and ops[1].type == CS_OP_IMM:
                    mov_reg_imm.append({"addr": hx(a), "bytes": ins.bytes.hex(), "op": o})
            if m == "lea" and len(ops) == 2 and ops[0].type == CS_OP_REG and ops[1].type == CS_OP_MEM:
                lea_reg_addr.append({"addr": hx(a), "bytes": ins.bytes.hex(), "op": o})

        # --- Work item 5: following 64 bytes EAX use + param prep ---
        call_end = cva + call_ins.size
        foll = [x for x in lite if call_end <= x[0] < call_end + 64]
        eax_use = []
        push_prep = []
        mov_esp_prep = []
        for (a, sz, m, o) in foll:
            ins = det_at_va(a)
            if not ins:
                continue
            rec = {"addr": hx(a), "bytes": ins.bytes.hex(), "mnem": m, "op": o}
            # textual detection: 'eax' appears as a standalone token in mnemonic+operands
            if re.search(r'(?<![a-z0-9])eax(?![a-z0-9])', m + " " + o):
                eax_use.append(rec)
            if m == "push":
                push_prep.append(rec)
            if m == "mov" and "[esp" in o.replace(" ", "").lower():
                mov_esp_prep.append(rec)

        # --- Work item 3: vtable base derivation attempt ---
        base_reg = s["reg"]
        # The call base reg is loaded by mov reg,[reg] at mva (a memory deref).
        # Look for an earlier lea reg,[addr] or mov reg,imm32 in the 128B window
        # that establishes the object/vtable pointer statically.
        seeds = []
        for row in lea_reg_addr + mov_reg_imm:
            if row["op"].split(",")[0].strip() == base_reg:
                seeds.append(row)
        if seeds:
            derivation = {"status": "static_seed_found", "seeds": seeds,
                          "note": "seed establishes base reg; final [reg+off] dword still depends on runtime memory unless seed is the vtable itself"}
        else:
            derivation = {"status": "needs_runtime_value",
                          "note": "call base reg loaded via mov reg,[reg] (memory deref); no preceding lea/mov imm seed in 128B window; vtable pointer and slot dword are runtime values"}

        # No reliable static vtable address can be established: the call base
        # register is loaded via 'mov reg,[reg]' (a runtime memory deref).  We
        # report this honestly rather than fabricating an address.
        ev_slot = {"resolved": False, "reason": "base reg is runtime-loaded; no static vtable base established"}

        site_results.append({
            "id": s["id"],
            "mov_va": hx(mva), "call_va": hx(cva),
            "call_bytes": call_d["bytes"],
            "call_file_offset": hx(coff),
            "call_mnem": call_d["mnem"], "call_op": call_d["op"],
            "mov_bytes": mov_d["bytes"] if mov_d else None,
            "mov_op_measured": mov_d["op"] if mov_d else None,
            "r481_op_match": r481_match,
            "insns_before_24": before,
            "call_detail": call_d,
            "insns_after_24": after,
            "preceding_128B": {
                "mov_mem_imm32": mov_mem_imm,
                "lea_reg_addr": lea_reg_addr,
                "mov_reg_imm32": mov_reg_imm,
            },
            "following_64B": {
                "eax_use": eax_use,
                "push": push_prep,
                "mov_esp": mov_esp_prep,
            },
            "vtable_derivation": derivation,
            "slot_dword": ev_slot,
        })

    # Extra: scan the 128B preceding window for mov [reg+disp],imm32 whose imm
    # lands in a readable data section (a common vtable-pointer store pattern).
    for x in site_results:
        w = []
        for row in x["preceding_128B"]["mov_mem_imm32"]:
            # extract imm via '0x...' at end of op
            mm = re.search(r'0x[0-9a-f]+$', row["op"])
            if mm:
                imm = int(mm.group(0), 16)
                sc = section_of_va(pe, imm)
                if sc in (".rdata", ".data"):
                    w.append({"addr": row["addr"], "bytes": row["bytes"], "op": row["op"],
                              "imm": hx(imm), "imm_section": sc})
        x["vtable_ptr_init_candidates"] = w

    ev["sites"] = site_results

    # ---------- Work item 6 (part B): E8 inbound count for all 6 site VAs ----------
    targets = []
    for s in SITES:
        targets.extend([s["mov_va"], s["call_va"]])
    inbound = {hx(t): [] for t in targets}
    for base in range(0, text_rsize, CHUNK):
        n = min(CHUNK, text_rsize - base)
        block = raw[text_off + base: text_off + base + n]
        i = 0
        while True:
            j = block.find(b"\xe8", i)
            if j < 0:
                break
            if j + 5 <= n:
                rel = read_i32(block, j + 1)
                callsite_va = text_lo + base + j
                tgt = (callsite_va + 5 + rel) & 0xffffffff
                key = hx(tgt)
                if key in inbound:
                    inbound[key].append(hx(callsite_va))
            i = j + 1
    ev["e8_inbound"] = {
        "method": "raw byte E8 + rel32 exact target match over .text (may include false positives from immediate bytes)",
        "counts": {k: len(v) for k, v in inbound.items()},
        "addresses": inbound,
    }

    # ---------- Work item 7: positive control (dword -> .text) ----------
    rdata_off = int(rdata["raw"], 16)
    rdata_rsize = int(rdata["rsize"], 16)
    pos_hits = []
    pos_count = 0
    for off in range(rdata_off, rdata_off + rdata_rsize - 4, 4):
        v = read_u32(raw, off)
        if text_lo <= v < text_hi:
            pos_count += 1
            if len(pos_hits) < 8:
                rva = int(rdata["rva"], 16) + (off - rdata_off)
                pos_hits.append({"at_va": hx(ib + rva), "dword": hx(v), "section": section_of_va(pe, v)})
    ev["positive_control"] = {
        "description": "scan .rdata dwords that land inside .text (validates the dword->.text check logic)",
        "count": pos_count,
        "samples": pos_hits,
    }

    # ---------- Work item 7: negative controls ----------
    # (a) wrong anchor +1/+2: decode at call_va+1 / call_va+2; must not be a
    #     call [reg+off] matching the site pattern.
    wrong_anchor = {}
    for s in SITES:
        for delta in (1, 2):
            va = s["call_va"] + delta
            off = va_to_off(pe, va)
            ins = detail_at(mdd, raw, off, va) if off is not None else None
            wrong_anchor["%s_plus%d" % (s["id"], delta)] = {
                "va": hx(va),
                "bytes": ins.bytes.hex() if ins else None,
                "mnem": ins.mnemonic if ins else None,
                "op": ins.op_str if ins else None,
                "is_matching_call": bool(ins and ins.mnemonic == "call" and "[" in ins.op_str and s["reg"] in ins.op_str),
            }
    ev["control_wrong_anchor"] = wrong_anchor

    # (b) last byte 01: patch the final byte of each call instruction to 0x01
    #     and search .text for that exact patched byte string -> must be 0.
    lastbyte01 = {}
    for s in SITES:
        ins = detail_at(mdd, raw, va_to_off(pe, s["call_va"]), s["call_va"])
        cb = bytearray(ins.bytes)
        cb[-1] = 0x01
        pat = bytes(cb)
        cnt = raw[text_off:text_off + text_rsize].count(pat)
        lastbyte01[s["id"]] = {"pattern": pat.hex(), "count": cnt}
    ev["control_last_byte_01"] = lastbyte01

    # (c) deadbeef count over whole file
    deadbeef_count = raw.count(DEADBEEF)
    ev["control_deadbeef"] = {"pattern": DEADBEEF.hex(), "count": deadbeef_count}

    # (d) section range assertions
    assertions = {
        "all_site_vas_in_text": all(section_of_va(pe, s["call_va"]) == ".text" and section_of_va(pe, s["mov_va"]) == ".text" for s in SITES),
        "call_bytes_start_ff": all(detail_at(mdd, raw, va_to_off(pe, s["call_va"]), s["call_va"]).bytes[0] == 0xFF for s in SITES),
        "r481_ops_match_all": all(x["r481_op_match"] for x in site_results),
        "r91_rescan_finds_all_three": len(r91_hits) == 3,
    }
    ev["assertions"] = assertions

    # Self-test summary: all negative controls must be 0.
    neg_ok = (
        all(not v["is_matching_call"] for v in wrong_anchor.values())
        and all(v["count"] == 0 for v in lastbyte01.values())
        and deadbeef_count == 0
    )
    ev["self_test"] = {"negative_controls_all_zero": neg_ok,
                       "r481_op_match_all": all(x["r481_op_match"] for x in site_results),
                       "r91_rescan_pattern_count": len(r91_hits)}

    # ---------- Dump evidence.json ----------
    with open(EVIDENCE_PATH, "w") as f:
        json.dump(ev, f, indent=2)

    # ---------- stdout digest ----------
    print("=== S482-R482-A FORENSIC DIGEST ===")
    print("file sha256=%s size=%d" % (sha, len(raw)))
    print("image_base=%s sections=%s" % (hx(ib), ",".join(s["name"] for s in sections)))
    print("text %s rsize=%s ; rdata %s ; data %s" % (
        ev["key_sections"][".text"]["va"], ev["key_sections"][".text"]["rsize"],
        ev["key_sections"][".rdata"]["va"], ev["key_sections"][".data"]["va"]))
    print("r91_rescan insns=%d pattern_count=%d hits=%s" % (
        insn_count, len(r91_hits), [h["call_va"] for h in r91_hits]))
    for x in site_results:
        print("--- %s mov=%s call=%s bytes=%s op=%s r481_match=%s" % (
            x["id"], x["mov_va"], x["call_va"], x["call_bytes"], x["call_op"], x["r481_op_match"]))
        print("    before=%d after=%d ; prec mov_mem_imm=%d lea=%d mov_reg_imm=%d ; foll eax=%d push=%d mov_esp=%d" % (
            len(x["insns_before_24"]), len(x["insns_after_24"]),
            len(x["preceding_128B"]["mov_mem_imm32"]), len(x["preceding_128B"]["lea_reg_addr"]),
            len(x["preceding_128B"]["mov_reg_imm32"]),
            len(x["following_64B"]["eax_use"]), len(x["following_64B"]["push"]),
            len(x["following_64B"]["mov_esp"])))
        print("    vtable_derivation=%s" % x["vtable_derivation"]["status"])
    print("E8 inbound counts=%s" % ev["e8_inbound"]["counts"])
    print("positive_control dwords->.text count=%d samples=%s" % (pos_count, pos_hits[:3]))
    print("neg controls: wrong_anchor matching=%s lastbyte01=%s deadbeef=%d" % (
        [k for k, v in wrong_anchor.items() if v["is_matching_call"]],
        {k: v["count"] for k, v in lastbyte01.items()}, deadbeef_count))
    print("assertions=%s" % assertions)
    print("self_test=%s" % ev["self_test"])
    print("evidence written to %s" % EVIDENCE_PATH)
    return 0


if __name__ == "__main__":
    sys.exit(main())
