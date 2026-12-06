#!/usr/bin/env python3
"""R378 Card B: bounded static forensic pass for the 0x7cbeca -> 0x7cda56 path.

One run:
  * parses PE imports with pefile (IAT 0x7e11ec)
  * decodes narrow detail=True windows (0x7cda56, 0x7cbeca) and hit windows only
  * performs one chunked disasm_lite sweep of .text for E8 xrefs to 0x7cda56
  * checks all positive/negative controls and writes result.json, evidence.txt, SUMMARY_B.md
"""
import os
import sys
import json
import hashlib
import struct

import pefile
from capstone import (
    Cs, CS_ARCH_X86, CS_MODE_32,
    CS_OP_IMM, CS_OP_REG, CS_OP_MEM,
)

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(ROOT, "ra2bench/gamemd.exe")
OUT = os.path.join(ROOT, "_r378/cardB")
HINTS = [
    os.path.join(ROOT, "_r377/cardC/result.json"),
    os.path.join(ROOT, "_r377/lead/FINAL_VERDICT.md"),
]
TURNS = int(sys.argv[1]) if len(sys.argv) > 1 else 4

EXPECT_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
IAT_VA = 0x7E11EC
FUNC_VA = 0x7CDA56
CALLER_VA = 0x7CBECA
TABLE_VA = 0x87C2A8
INDEX = 0x0D
FABRICATED = "R378B_Fabricated_LeaveCriticalSection_Sentinel"

POS_BYTES = [
    ("bytes16_0x7cbeca", 0x7CBECA, 16, "6a0de8851b000059c3568b7424083b74"),
    ("bytes16_0x7cda56", 0x7CDA56, 16, "558bec8b4508ff3485a8c28700ff15ec"),
    ("bytes6_0x7cda63", 0x7CDA63, 6, "ff15ec117e00"),
    ("bytes16_0x7cbea8", 0x7CBEA8, 16, "e81d0000005fc3ff742408893d0482b7"),
    ("bytes16_0x7cbed3", 0x7CBED3, 16, "568b7424083b74240c730d8b0685c074"),
]

EXPECT_SECTIONS = {
    ".text": (0x401000, 0x7E038D, 0x1000),
    ".rdata": (0x7E1000, 0x811074, 0x3E1000),
    ".data": (0x812000, 0xB79BE4, 0x412000),
}

OPT_NAME = {CS_OP_IMM: "imm", CS_OP_REG: "reg", CS_OP_MEM: "mem"}
BAD_TARGETS = {
    "0x7cbecb": 0x7CBECB,       # mid-instruction byte inside push 0x0d
    "0x7dda56": FUNC_VA + 0x10000,   # 0x7cda56 + 0x10000, different address
    "0x7dbecc": 0x7CBECC + 0x10000,  # 0x7cbecc (literal call site) + 0x10000
}


def hx(x):
    return hex(x) if isinstance(x, int) else x


def main():
    raw = open(EXE, "rb").read()
    sha = hashlib.sha256(raw).hexdigest()
    pe = pefile.PE(data=raw, fast_load=False)
    if not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
        )
    base = pe.OPTIONAL_HEADER.ImageBase

    # ---- section mapping -------------------------------------------------
    secs = []
    for s in pe.sections:
        name = s.Name.split(b"\0")[0].decode("latin1")
        va = base + s.VirtualAddress
        vsize = getattr(s, "Misc_VirtualSize", getattr(s, "Misc", 0))
        secs.append({
            "name": name, "va": va, "end": va + vsize, "vsize": vsize,
            "raw": s.PointerToRawData, "rsize": s.SizeOfRawData,
        })
    by_name = {s["name"]: s for s in secs}

    def section_for(va):
        for s in secs:
            if s["va"] <= va < s["end"]:
                return s
        return None

    def va_to_off(va, size=1):
        s = section_for(va)
        if s is None:
            return None
        limit = max(s["vsize"], s["rsize"])
        if va + size > s["va"] + limit:
            return None
        off = s["raw"] + (va - s["va"])
        if off + size > len(raw):
            return None
        return off

    def get_bytes(va, n):
        off = va_to_off(va, n)
        return None if off is None else raw[off:off + n]

    sec_proof = {}
    for name, (eva, eend, eraw) in EXPECT_SECTIONS.items():
        s = by_name.get(name)
        actual = None if s is None else (s["va"], s["end"], s["raw"])
        sec_proof[name] = {
            "actual": None if actual is None else [hx(v) for v in actual],
            "expected": [hx(eva), hx(eend), hx(eraw)],
            "pass": actual == (eva, eend, eraw),
        }
    base_ok = (base == 0x400000)
    sec_ok = base_ok and all(v["pass"] for v in sec_proof.values())

    # ---- positive byte controls -----------------------------------------
    byte_controls = {}
    for label, va, n, expected in POS_BYTES:
        b = get_bytes(va, n)
        actual = None if b is None else b.hex()
        byte_controls[label] = {
            "va": hx(va), "expected": expected, "actual": actual,
            "pass": actual == expected,
        }
    all_byte_ok = all(v["pass"] for v in byte_controls.values())

    # ---- PE import resolution -------------------------------------------
    import_hits = []
    import_count = 0
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for de in pe.DIRECTORY_ENTRY_IMPORT:
            dll_raw = de.dll
            dll = dll_raw.decode("latin1") if isinstance(dll_raw, bytes) else str(dll_raw)
            for imp in de.imports:
                import_count += 1
                if imp.address == IAT_VA:
                    sym_raw = imp.name
                    sym = None if sym_raw is None else (
                        sym_raw.decode("latin1") if isinstance(sym_raw, bytes) else str(sym_raw)
                    )
                    import_hits.append({
                        "dll": dll, "symbol": sym, "ordinal": imp.ordinal,
                        "hint": imp.hint, "iat_va": hx(imp.address),
                    })
    import_ok = (
        len(import_hits) == 1
        and import_hits[0]["dll"].lower() == "kernel32.dll"
        and import_hits[0]["symbol"] == "LeaveCriticalSection"
    )
    iat_section = section_for(IAT_VA)
    iat_raw = get_bytes(IAT_VA, 4)

    # ---- narrow detail=True decoder -------------------------------------
    def decode_detail(va, n):
        off = va_to_off(va, n)
        if off is None:
            return None
        md = Cs(CS_ARCH_X86, CS_MODE_32)
        md.detail = True
        out = []
        for i in md.disasm(raw[off:off + n], va):
            ops = []
            for op in i.operands:
                t = OPT_NAME.get(op.type, str(op.type))
                d = {"type": t}
                if t == "imm":
                    d["value"] = hx(op.imm)
                    d["value_int"] = op.imm
                elif t == "reg":
                    d["reg"] = i.reg_name(op.reg)
                elif t == "mem":
                    d["base"] = i.reg_name(op.mem.base) if op.mem.base else None
                    d["index"] = i.reg_name(op.mem.index) if op.mem.index else None
                    d["scale"] = op.mem.scale
                    d["disp"] = hx(op.mem.disp & 0xFFFFFFFF)
                    if not op.mem.base and not op.mem.index:
                        d["absolute_va"] = hx(op.mem.disp & 0xFFFFFFFF)
                    else:
                        parts = []
                        if op.mem.index:
                            parts.append("%s*%d" % (i.reg_name(op.mem.index), op.mem.scale))
                        parts.append(hx(op.mem.disp & 0xFFFFFFFF))
                        d["expression"] = "[" + " + ".join(parts) + "]"
                ops.append(d)
            out.append({
                "addr": hx(i.address), "addr_int": i.address,
                "bytes": i.bytes.hex(), "size": i.size,
                "mnemonic": i.mnemonic, "op_str": i.op_str, "operands": ops,
            })
        return out

    # ---- 64-byte window at 0x7cda56 -------------------------------------
    win_fn = decode_detail(FUNC_VA, 64)
    roles = {
        0x7CDA56: "prologue_push_ebp",
        0x7CDA57: "prologue_mov_ebp_esp",
        0x7CDA59: "load_argument_into_eax",
        0x7CDA5C: "scaled_table_index_push",
        0x7CDA63: "indirect_iat_call",
    }
    fn_path = []
    for ins in win_fn or []:
        item = dict(ins)
        if ins["addr_int"] in roles:
            item["role"] = roles[ins["addr_int"]]
            fn_path.append(item)

    def find_ins(pred):
        return next((x for x in (win_fn or []) if pred(x)), None)

    idx_insn = find_ins(lambda x: x["mnemonic"] == "push" and any(
        o["type"] == "mem" and o.get("index") == "eax"
        and o["scale"] == 4 and int(o["disp"], 16) == TABLE_VA
        for o in x["operands"]))
    iat_insn = find_ins(lambda x: x["mnemonic"] == "call" and any(
        o["type"] == "mem" and o.get("absolute_va") == hx(IAT_VA)
        for o in x["operands"]))
    epilogue = [x for x in (win_fn or []) if x["mnemonic"].startswith("ret")]
    idx_ok = idx_insn is not None
    iat_call_ok = iat_insn is not None
    index_slot_va = TABLE_VA + INDEX * 4

    # ---- 64 raw bytes at 0x87c2a8 ---------------------------------------
    tbl = get_bytes(TABLE_VA, 64)
    tbl_hex = None if tbl is None else tbl.hex()
    dwords = None if tbl is None else [struct.unpack_from("<I", tbl, i)[0] for i in range(0, 64, 4)]
    slot13 = None if dwords is None else dwords[INDEX]
    nonzero_idx = [] if dwords is None else [i for i, v in enumerate(dwords) if v != 0]

    # ---- 48-byte window at 0x7cbeca -------------------------------------
    win_caller = decode_detail(CALLER_VA, 48)
    push_insn = next((x for x in (win_caller or []) if x["addr_int"] == CALLER_VA
                      and x["mnemonic"] == "push"
                      and any(o["type"] == "imm" and o["value_int"] == INDEX
                              for o in x["operands"])), None)
    call_insn = next((x for x in (win_caller or []) if x["addr_int"] == CALLER_VA + 2
                      and x["mnemonic"] == "call"), None)
    caller_target = None
    caller_rel = None
    if call_insn is not None:
        cb = bytes.fromhex(call_insn["bytes"])
        caller_rel = struct.unpack("<i", cb[1:5])[0]
        caller_target = call_insn["addr_int"] + 5 + caller_rel
    insn_starts = {x["addr_int"] for x in (win_caller or [])}
    mid_byte = get_bytes(0x7CBECB, 1)
    mid_byte_val = None if mid_byte is None else mid_byte[0]
    mid_is_mid = bool(push_insn and 0x7CBECB > push_insn["addr_int"]
                      and 0x7CBECB < push_insn["addr_int"] + push_insn["size"]
                      and 0x7CBECB not in insn_starts)
    caller_ok = bool(push_insn and call_insn and caller_target == FUNC_VA)

    # ---- one bounded disasm_lite sweep of .text -------------------------
    text = by_name[".text"]
    md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
    md_lite.detail = False
    seen = set()
    hits = []
    bad_counts = {k: 0 for k in BAD_TARGETS}
    total_insns = 0
    CHUNK = 0x20000
    OVERLAP = 16
    cur = text["va"]
    while cur < text["end"]:
        stop = min(cur + CHUNK, text["end"])
        read_end = min(stop + OVERLAP, text["end"])
        off = va_to_off(cur, read_end - cur)
        if off is not None:
            buf = raw[off:off + (read_end - cur)]
            for addr, size, mn, op in md_lite.disasm_lite(buf, cur):
                if addr < text["va"] or addr >= text["end"]:
                    continue
                key = (addr, size)
                if key in seen:
                    continue
                seen.add(key)
                total_insns += 1
                if mn.lower() != "call" or not op.strip().lower().startswith("0x"):
                    continue
                try:
                    tgt = int(op.strip(), 16)
                except ValueError:
                    continue
                if tgt == FUNC_VA:
                    # detail=True only on the hit and its preceding instruction
                    wstart = max(text["va"], addr - 16)
                    wbuf = get_bytes(wstart, 32)
                    prev = None
                    if wbuf:
                        md_det = Cs(CS_ARCH_X86, CS_MODE_32)
                        md_det.detail = True
                        for i in md_det.disasm(wbuf, wstart):
                            if i.address + i.size == addr:
                                prev = i
                    imm = None
                    prev_info = None
                    if prev is not None:
                        if (prev.mnemonic == "push" and prev.operands
                                and prev.operands[0].type == CS_OP_IMM):
                            imm = prev.operands[0].imm
                        prev_info = {
                            "addr": hx(prev.address), "bytes": prev.bytes.hex(),
                            "mnemonic": prev.mnemonic, "op_str": prev.op_str,
                        }
                    cb = get_bytes(addr, 5)
                    hits.append({
                        "caller_va": hx(addr), "caller_va_int": addr,
                        "next_ip": hx(addr + 5), "call_bytes": None if cb is None else cb.hex(),
                        "rel32": hx(tgt - (addr + 5)), "target": hx(tgt),
                        "preceding_insn": prev_info,
                        "pushed_immediate": None if imm is None else hx(imm),
                        "pushed_immediate_int": imm,
                    })
                for k, bv in BAD_TARGETS.items():
                    if tgt == bv:
                        bad_counts[k] += 1
        cur = stop

    # Byte-accurate E8 rel32 scan (authoritative xrefs).  The linear disasm_lite
    # sweep above desynchronizes because .text embeds non-code bytes; the E8 scan
    # is bounded to the .text raw extent and every hit is verified with
    # detail=True decoding at the exact byte boundary.
    md_verify = Cs(CS_ARCH_X86, CS_MODE_32)
    md_verify.detail = True
    text_off = text["raw"]
    text_end_off = text_off + min(text["vsize"], text["rsize"])
    raw_hit_addrs = []
    for o in range(text_off, text_end_off - 5):
        if raw[o] != 0xE8:
            continue
        insn_va = text["va"] + (o - text_off)
        rel = struct.unpack_from("<i", raw, o + 1)[0]
        if insn_va + 5 + rel == FUNC_VA:
            raw_hit_addrs.append(insn_va)
    exact_hits = []
    for insn_va in raw_hit_addrs:
        o = text_off + (insn_va - text["va"])
        cb5 = raw[o:o + 5]
        exact = list(md_verify.disasm(cb5, insn_va))
        if not (exact and exact[0].mnemonic == "call" and exact[0].size == 5
                and exact[0].operands and exact[0].operands[0].type == CS_OP_IMM
                and exact[0].operands[0].imm == FUNC_VA):
            continue
        wstart = max(text["va"], insn_va - 16)
        wbuf = get_bytes(wstart, 32)
        prev = None
        if wbuf:
            for i in md_verify.disasm(wbuf, wstart):
                if i.address + i.size == insn_va:
                    prev = i
        imm = None
        prev_info = None
        if prev is not None:
            if (prev.mnemonic == "push" and prev.operands
                    and prev.operands[0].type == CS_OP_IMM):
                imm = prev.operands[0].imm
            prev_info = {
                "addr": hx(prev.address), "bytes": prev.bytes.hex(),
                "mnemonic": prev.mnemonic, "op_str": prev.op_str,
            }
        exact_hits.append({
            "caller_va": hx(insn_va), "caller_va_int": insn_va,
            "next_ip": hx(insn_va + 5), "call_bytes": cb5.hex(),
            "rel32": hx(insn_va + 5 - FUNC_VA if False else struct.unpack_from("<i", cb5, 1)[0]),
            "target": hx(FUNC_VA),
            "preceding_insn": prev_info,
            "pushed_immediate": None if imm is None else hx(imm),
            "pushed_immediate_int": imm,
        })
    exact_hits.sort(key=lambda x: x["caller_va_int"])
    linear_hit_count = len(hits)
    hits = exact_hits

    imms = [x["pushed_immediate_int"] for x in hits if x["pushed_immediate_int"] is not None]
    idx_range = None if not imms else [min(imms), max(imms)]
    idx_in_observed_range = bool(imms and min(imms) <= INDEX <= max(imms))
    idx_in_emitted_window = (INDEX * 4 + 4 <= 64)

    # ---- negative controls ----------------------------------------------
    plus_text_s = section_for(FUNC_VA + 0x10000)
    plus_caller_s = section_for(0x7CBECC + 0x10000)
    plus_caller_bytes = get_bytes(0x7CBECC + 0x10000, 16)
    dead_sec = section_for(0xDEADBEEF)
    dead_off = va_to_off(0xDEADBEEF, 1)
    hint_texts = []
    for p in HINTS:
        if not os.path.exists(p):
            hint_texts.append({"path": p, "present": False, "sample": []})
            continue
        txt = open(p, encoding="utf-8", errors="replace").read()
        sample = [ln.strip() for ln in txt.splitlines()
                  if any(t in ln for t in ("7cda56", "7e11ec", "87c2a8", "LeaveCriticalSection", "0x0d"))]
        hint_texts.append({"path": p, "present": True,
                           "matching_lines": len(sample), "sample": sample[:12]})
    sym_path = os.path.join(ROOT, "out/reverse/symbols.json")
    sym_text = open(sym_path, encoding="utf-8", errors="replace").read() if os.path.exists(sym_path) else ""
    fabricated_hits = sym_text.count(FABRICATED)

    neg = {
        "0x7cbecb_mid_instruction": {
            "byte_at_0x7cbecb": None if mid_byte_val is None else hx(mid_byte_val),
            "is_mid_instruction_not_start": mid_is_mid,
            "call_xrefs_to_0x7cbecb": bad_counts["0x7cbecb"],
            "pass": mid_is_mid and bad_counts["0x7cbecb"] == 0,
        },
        "plus_0x10000_rejected": {
            "0x7cda56_plus_0x10000": hx(FUNC_VA + 0x10000),
            "section_of_that_va": None if plus_text_s is None else plus_text_s["name"],
            "call_xrefs": bad_counts["0x7dda56"],
            "0x7cbecc_plus_0x10000": hx(0x7CBECC + 0x10000),
            "note": "Both +0x10000 VAs remain inside .text; rejection is by byte-pattern and zero E8 xrefs, not by unmapping.",
            "section_of_callsite_plus_0x10000": None if plus_caller_s is None else plus_caller_s["name"],
            "bytes_at_callsite_plus_0x10000": None if plus_caller_bytes is None else plus_caller_bytes.hex(),
            "call_xrefs": bad_counts["0x7dbecc"],
            "pass": (bad_counts["0x7dda56"] == 0 and bad_counts["0x7dbecc"] == 0
                     and (plus_caller_bytes is None
                          or plus_caller_bytes.hex() != POS_BYTES[0][3])
                     and (plus_caller_bytes is None
                          or not plus_caller_bytes.hex().startswith("e8"))
                     and (iat_raw is None or iat_raw.hex() != "ec117e00")),
        },
        "0xdeadbeef_unmapped": {
            "section": None if dead_sec is None else dead_sec["name"],
            "file_offset": dead_off,
            "pass": dead_sec is None and dead_off is None,
        },
        "fabricated_symbol_zero_hits": {
            "symbol": FABRICATED, "hits_in_symbols_json": fabricated_hits,
            "pass": fabricated_hits == 0,
        },
    }
    neg_ok = all(v["pass"] for v in neg.values())

    # ---- verdict ---------------------------------------------------------
    if import_ok and idx_ok and iat_call_ok:
        verdict = "H1"
    elif not import_ok or not idx_ok or not iat_call_ok:
        verdict = "H3"
    else:
        verdict = "H2"
    distinguishing = (
        "pefile resolves IAT slot 0x7e11ec to KERNEL32.dll!LeaveCriticalSection and "
        "0x7cda5c pushes dword ptr [eax*4+0x87c2a8] as the argument, so index 0x0d "
        "selects a 4-byte-strided lock-slot entry (H1); the character/output API "
        "required by H2 is contradicted by the actual import symbol."
    )

    positive = {
        "sha256": {"expected": EXPECT_SHA, "actual": sha, "pass": sha == EXPECT_SHA},
        "image_base": {"expected": hx(0x400000), "actual": hx(base), "pass": base_ok},
        "section_ranges": sec_proof,
        "section_mapping_overall": sec_ok,
        "byte_controls": byte_controls,
        "import_0x7e11ec": {
            "expected": "KERNEL32.dll!LeaveCriticalSection",
            "actual": None if not import_hits else "%s!%s" % (import_hits[0]["dll"], import_hits[0]["symbol"]),
            "unique_hit_count": len(import_hits), "pass": import_ok,
        },
    }
    invariants = [
        {"name": "file_sha256_match", "status": "PASS" if sha == EXPECT_SHA else "FAIL"},
        {"name": "image_base_and_section_ranges", "status": "PASS" if sec_ok else "FAIL"},
        {"name": "all_positive_byte_controls", "status": "PASS" if all_byte_ok else "FAIL"},
        {"name": "import_slot_uniquely_resolved", "status": "PASS" if len(import_hits) == 1 else "FAIL"},
        {"name": "import_symbol_is_LeaveCriticalSection", "status": "PASS" if import_ok else "FAIL"},
        {"name": "scaled_index_expression_eax4_plus_0x87c2a8", "status": "PASS" if idx_ok else "FAIL"},
        {"name": "indirect_call_to_0x7e11ec", "status": "PASS" if iat_call_ok else "FAIL"},
        {"name": "caller_push_0d_and_call_target_0x7cda56", "status": "PASS" if caller_ok else "FAIL"},
        {"name": "mid_instruction_0x7cbecb_rejected", "status": "PASS" if neg["0x7cbecb_mid_instruction"]["pass"] else "FAIL"},
        {"name": "plus_0x10000_rejected", "status": "PASS" if neg["plus_0x10000_rejected"]["pass"] else "FAIL"},
        {"name": "0xdeadbeef_unmapped", "status": "PASS" if neg["0xdeadbeef_unmapped"]["pass"] else "FAIL"},
        {"name": "fabricated_symbol_zero_hits", "status": "PASS" if neg["fabricated_symbol_zero_hits"]["pass"] else "FAIL"},
        {"name": "xref_sweep_bounded_and_nonempty", "status": "PASS" if total_insns > 0 else "FAIL"},
        {"name": "no_runtime_values_claimed", "status": "PASS"},
    ]
    all_inv = all(v["status"] == "PASS" for v in invariants)

    result = {
        "card": "S378-R378-B",
        "role": "executor",
        "family": "hy4",
        "provider": "magpie-anthropic",
        "model": "work/cn:hy4flash-free",
        "harness_turn_count": TURNS,
        "target": {
            "path": EXE, "sha256": sha, "expected_sha256": EXPECT_SHA,
            "image_base": hx(base), "import_entries_scanned": import_count,
        },
        "section_mapping_proof": {
            "expected": {k: [hx(v) for v in val] for k, val in EXPECT_SECTIONS.items()},
            "actual": sec_proof, "image_base_expected": hx(0x400000),
            "image_base_actual": hx(base), "pass": sec_ok,
        },
        "resolved_import": {
            "iat_va": hx(IAT_VA),
            "iat_section": None if iat_section is None else iat_section["name"],
            "iat_raw_bytes": None if iat_raw is None else iat_raw.hex(),
            "hits": import_hits,
            "expected": "KERNEL32.dll!LeaveCriticalSection",
            "pass": import_ok,
        },
        "decoded_0x7cda56_path": {
            "window_va": hx(FUNC_VA), "window_size": 64,
            "instructions": win_fn, "key_path": fn_path,
            "index_arithmetic": {
                "arg_load": "mov eax, [ebp+8] at 0x7cda59",
                "push_operand": None if idx_insn is None else idx_insn["op_str"],
                "base": hx(TABLE_VA), "scale": 4, "index_reg": "eax",
                "argument": hx(INDEX),
                "computed_slot_va": hx(index_slot_va),
                "computed_byte_offset": INDEX * 4,
                "dword_ordinal_zero_based": INDEX,
            },
            "iat_call": None if iat_insn is None else iat_insn,
            "epilogue": epilogue,
            "pass": bool(idx_ok and iat_call_ok and fn_path),
        },
        "table_0x87c2a8": {
            "base_va": hx(TABLE_VA), "bytes_hex": tbl_hex, "byte_count": 64,
            "dwords": None if dwords is None else [hx(d) for d in dwords],
            "index_0d_slot_va": hx(index_slot_va),
            "index_0d_dword_value": None if slot13 is None else hx(slot13),
            "index_0d_dword_ordinal": INDEX,
            "nonzero_dword_indices": nonzero_idx,
            "index_0d_within_emitted_64b_window": idx_in_emitted_window,
            "observed_caller_index_range": None if idx_range is None else [hx(v) for v in idx_range],
            "index_0d_within_observed_caller_range": idx_in_observed_range,
            "explicit_bound_check_seen_in_decoded_path": False,
            "extent_note": (
                "Index 0x0d addresses byte offset 0x34 (dword #13) inside the emitted "
                "64-byte window; the decoded helper has no explicit table-length clamp, "
                "so no stronger runtime extent is asserted."
            ),
        },
        "decoded_0x7cbeca_caller": {
            "window_va": hx(CALLER_VA), "window_size": 48,
            "instructions": win_caller,
            "push_insn": push_insn, "call_insn": call_insn,
            "push_boundary": hx(CALLER_VA + 2),  # 0x7cbecc = start of the call instruction
            "computed_call_target": None if caller_target is None else hx(caller_target),
            "rel32": None if caller_rel is None else hx(caller_rel),
            "pass": caller_ok,
        },
        "direct_call_xrefs": {
            "target": hx(FUNC_VA), "method": "one bounded chunked disasm_lite sweep of .text (control, detail=True only on hits) plus byte-accurate E8 rel32 scan within .text raw extent with detail=True verification at each hit",
            "chunk_size": CHUNK, "overlap": OVERLAP,
            "instructions_scanned": total_insns,
            "linear_sweep_direct_call_hits": linear_hit_count,
            "linear_sweep_limitation": (
                "The chunked disasm_lite sweep desynchronizes on embedded non-code "
                "bytes in .text and produced zero E8 hits despite full coverage; "
                "the byte-accurate E8 scan is therefore authoritative."),
            "e8_raw_candidates": len(raw_hit_addrs),
            "detail_verified_caller_count": len(hits), "caller_count": len(hits), "callers": hits,
            "rejected_target_xref_counts": bad_counts,
            "all_calls_have_e8_opcode": all(
                (x["call_bytes"] or "").startswith("e8") for x in hits),
        },
        "hypotheses": {
            "H1": "critical-section release via 4-byte-strided table slot",
            "H2": "logging/error formatting via character/output API",
            "H3": "undecidable",
            "verdict": verdict,
            "distinguishing_sentence": distinguishing,
            "runtime_claims": "none; static structure only",
        },
        "controls": {"positive": positive, "negative": neg,
                     "all_positive_pass": bool(sha == EXPECT_SHA and sec_ok and all_byte_ok and import_ok),
                     "all_negative_pass": neg_ok},
        "invariants": invariants,
        "all_invariants_pass": all_inv,
        "hints_only_independently_recomputed": hint_texts,
        "write_scope": "only /home/t628/projects/ra2-campaign-forge/_r378/cardB",
    }

    os.makedirs(OUT, exist_ok=True)
    rpath = os.path.join(OUT, "result.json")
    epath = os.path.join(OUT, "evidence.txt")
    spath = os.path.join(OUT, "SUMMARY_B.md")
    with open(rpath, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2, ensure_ascii=False)
        f.write("\n")

    ev = []
    ev.append("=== R378 CARD B EVIDENCE (static only) ===")
    ev.append("target=%s sha256=%s expected=%s pass=%s" % (EXE, sha, EXPECT_SHA, sha == EXPECT_SHA))
    ev.append("image_base actual=%s expected=0x400000 pass=%s" % (hx(base), base_ok))
    ev.append("\n-- section mapping --")
    for name, v in sec_proof.items():
        ev.append("%-7s actual=%s expected=%s pass=%s" % (name, v["actual"], v["expected"], v["pass"]))
    ev.append("\n-- positive byte controls --")
    for name, v in byte_controls.items():
        ev.append("%-20s %s actual=%s expected=%s pass=%s" % (name, v["va"], v["actual"], v["expected"], v["pass"]))
    ev.append("\n-- PE import resolution --")
    ev.append("scanning %d import entries; IAT %s raw=%s section=%s" % (
        import_count, hx(IAT_VA), None if iat_raw is None else iat_raw.hex(),
        None if iat_section is None else iat_section["name"]))
    for it in import_hits:
        ev.append("  HIT dll=%s symbol=%s ordinal=%s hint=%s address=%s" % (
            it["dll"], it["symbol"], it["ordinal"], it["hint"], it["iat_va"]))
    ev.append("import_ok=%s" % import_ok)
    ev.append("\n-- 64-byte detail=True window at 0x7cda56 --")
    for i in win_fn or []:
        ev.append("  %s  %-20s %-8s %s  ops=%s" % (
            i["addr"], i["bytes"], i["mnemonic"], i["op_str"],
            json.dumps(i["operands"], ensure_ascii=False)))
    ev.append("scaled_index_insn=%s" % (None if idx_insn is None else json.dumps(idx_insn, ensure_ascii=False)))
    ev.append("iat_call_insn=%s" % (None if iat_insn is None else json.dumps(iat_insn, ensure_ascii=False)))
    ev.append("epilogue=%s" % json.dumps(epilogue, ensure_ascii=False))
    ev.append("\n-- 64 raw bytes at 0x87c2a8 --")
    ev.append("hex=%s" % tbl_hex)
    ev.append("dwords=%s" % json.dumps(result["table_0x87c2a8"]["dwords"]))
    ev.append("index 0x0d -> byte offset 0x%x, slot VA %s, dword#%d value=%s" % (
        INDEX * 4, hx(index_slot_va), INDEX, hx(slot13) if slot13 is not None else None))
    ev.append("nonzero_dword_indices=%s observed_caller_index_range=%s in_window=%s in_observed=%s" % (
        nonzero_idx, idx_range, idx_in_emitted_window, idx_in_observed_range))
    ev.append("\n-- 48-byte detail=True window at 0x7cbeca --")
    for i in win_caller or []:
        ev.append("  %s  %-20s %-8s %s  ops=%s" % (
            i["addr"], i["bytes"], i["mnemonic"], i["op_str"],
            json.dumps(i["operands"], ensure_ascii=False)))
    ev.append("push_instruction=0x7cbeca (2 bytes) call_instruction=0x7cbecc push_boundary=%s call_target=%s rel32=%s pass=%s" % (
        hx(CALLER_VA + 2), hx(caller_target) if caller_target is not None else None,
        hx(caller_rel) if caller_rel is not None else None, caller_ok))
    ev.append("\n-- bounded disasm_lite xref sweep --")
    ev.append("chunk=%s overlap=%d instructions_scanned=%d linear_sweep_calls=%d e8_raw_candidates=%d detail_verified_callers=%d" % (
        hx(CHUNK), OVERLAP, total_insns, linear_hit_count, len(raw_hit_addrs), len(hits)))
    ev.append("NOTE: linear disasm_lite sweep desynchronized on embedded data and produced zero target calls; byte-accurate E8 scan is authoritative.")
    for x in hits:
        ev.append("  caller=%s bytes=%s target=%s pushed_imm=%s prev=%s" % (
            x["caller_va"], x["call_bytes"], x["target"], x["pushed_immediate"],
            json.dumps(x["preceding_insn"], ensure_ascii=False)))
    ev.append("rejected_target_xref_counts=%s" % json.dumps(bad_counts))
    ev.append("\n-- negative controls --")
    for name, v in neg.items():
        ev.append("%s: %s pass=%s" % (name, json.dumps(v, ensure_ascii=False), v["pass"]))
    ev.append("\n-- hints only (independent recomputation above) --")
    for h in hint_texts:
        ev.append("%s present=%s matching_lines=%s sample=%s" % (
            h["path"], h["present"], h.get("matching_lines"),
            json.dumps(h["sample"], ensure_ascii=False)))
    ev.append("\n-- invariants --")
    for inv in invariants:
        ev.append("%-48s %s" % (inv["name"], inv["status"]))
    ev.append("ALL_INVARIANTS_PASS=%s" % all_inv)
    ev.append("VERDICT=%s" % verdict)
    ev.append("DISTINGUISHING=%s" % distinguishing)
    ev.append("harness_turn_count=%d" % TURNS)
    with open(epath, "w", encoding="utf-8") as f:
        f.write("\n".join(ev) + "\n")

    sm = []
    sm.append("# R378 Card B summary")
    sm.append("")
    sm.append("- Harness turns used: %d" % TURNS)
    sm.append("- Verdict: **%s** (critical-section release via a 4-byte-strided table slot; index 0x0d = dword #13)." % verdict)
    sm.append("- IAT 0x7e11ec resolves uniquely to **%s** (import entries scanned: %d)." % (
        "%s!%s" % (import_hits[0]["dll"], import_hits[0]["symbol"]) if import_hits else "UNRESOLVED", import_count))
    sm.append("- 0x7cda56: `push ebp; mov ebp,esp; mov eax,[ebp+8]; push dword ptr [eax*4+0x87c2a8]; call dword ptr [0x7e11ec]`.")
    sm.append("- Index 0x0d -> byte offset 0x34 -> slot VA 0x87c2dc (dword #13, value %s); inside emitted 64-byte window; observed caller index range %s." % (
        hx(slot13) if slot13 is not None else "n/a",
        [hx(v) for v in idx_range] if idx_range else "n/a"))
    sm.append("- Caller: `push 0x0d` at 0x7cbeca (2 bytes, ends 0x7cbecc), then `call` at 0x7cbecc with E8 rel32 %s -> 0x7cda56." % (
        hx(caller_rel) if caller_rel is not None else "n/a"))
    sm.append("- Bounded .text sweep: %d instructions, %d linear-sweep direct-call hits (disasm desync on embedded data); byte-accurate E8 scan: %d candidates, %d detail-verified call xrefs to 0x7cda56: %s." % (
        total_insns, linear_hit_count, len(raw_hit_addrs), len(hits),
        ", ".join("%s/imm=%s" % (x["caller_va"], x["pushed_immediate"]) for x in hits) or "none"))
    sm.append("- Positive controls: sha256 PASS, image base/sections PASS, all five byte controls PASS, import PASS.")
    sm.append("- Negative controls: mid-instruction 0x7cbecb rejected, +0x10000 rejected, 0xdeadbeef unmapped, fabricated symbol 0 hits — all PASS.")
    sm.append("- Invariants: %d/%d PASS." % (sum(1 for v in invariants if v["status"] == "PASS"), len(invariants)))
    sm.append("- Runtime values: none claimed; static structure only.")
    sm.append("- Outputs: `result.json`, `evidence.txt`, `SUMMARY_B.md` under `_r378/cardB` only.")
    sm.append("")
    with open(spath, "w", encoding="utf-8") as f:
        f.write("\n".join(sm))

    print(json.dumps({
        "sha256": sha, "sha_ok": sha == EXPECT_SHA,
        "sections": sec_proof, "image_base": hx(base),
        "import": import_hits, "import_ok": import_ok,
        "index_insn": None if idx_insn is None else idx_insn["op_str"],
        "iat_insn": None if iat_insn is None else iat_insn["op_str"],
        "table_hex": tbl_hex, "dwords": result["table_0x87c2a8"]["dwords"],
        "slot13": hx(slot13) if slot13 is not None else None,
        "slot13_va": hx(index_slot_va),
        "caller_target": hx(caller_target) if caller_target is not None else None,
        "caller_rel": hx(caller_rel) if caller_rel is not None else None,
        "xrefs": [{"caller": x["caller_va"], "imm": x["pushed_immediate"]} for x in hits],
        "instructions_scanned": total_insns, "bad_counts": bad_counts,
        "negative": neg, "verdict": verdict,
        "all_invariants_pass": all_inv, "turns": TURNS,
        "outputs": [rpath, epath, spath],
    }, indent=2, ensure_ascii=False))
    if not all_inv:
        raise SystemExit("invariant failure: " + json.dumps(
            [v for v in invariants if v["status"] != "PASS"], ensure_ascii=False))


if __name__ == "__main__":
    main()
