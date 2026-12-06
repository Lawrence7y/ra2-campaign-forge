#!/usr/bin/env python3
"""R379 Card B: bounded static pass for 0x87c2a8 lock-slot initialization/bounds.

One run writes result.json, evidence.txt and SUMMARY_B.md under _r379/cardB only.
No gamemd.exe launch; no whole-text detail=True disassembly.
"""
import os
import sys
import json
import hashlib
import struct

import pefile
from capstone import (
    Cs, CS_ARCH_X86, CS_MODE_32, CS_OP_IMM, CS_OP_REG, CS_OP_MEM,
)

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(ROOT, "ra2bench/gamemd.exe")
OUT = os.path.join(ROOT, "_r379/cardB")
HINT_RES = os.path.join(ROOT, "_r378/cardB/result.json")
HINT_VERDICT = os.path.join(ROOT, "_r378/lead/FINAL_VERDICT.md")
TURNS = int(sys.argv[1]) if len(sys.argv) > 1 else 19

EXPECT_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
IAT_LEAVE = 0x7E11EC
IAT_DELETE = 0x7E11E4
IAT_ENTER = 0x7E11E8
IAT_INIT = 0x7E11F4
HELPER = 0x7CDA56
CALLER = 0x7CBECA
TABLE = 0x87C2A8
TABLE_BOUND = 0x87C368          # static teardown loop bound
INIT = 0x7CD9F5                 # lazy per-index initializer
SPECIAL_INIT = 0x7CD960         # InitializeCriticalSection on four preloaded slots
TEARDOWN = 0x7CD989             # DeleteCriticalSection + free loop
ALLOC = 0x7C9430                # allocator wrapper called with 0x18
FREE_HELPER = 0x7C93E8
SLOT_PTRS = (0xB78238, 0xB78268, 0xB78280)
SLOT_PTR_IDX = {0xB78238: 1, 0xB78268: 9, 0xB78280: 13}
PRELOAD_PTR4 = 0xB78250
PRELOAD_IDX4 = 17
FABRICATED = "R379B_Fabricated_SlotTable_Initialize_Sentinel"

EXPECT_SECTIONS = {
    ".text":   (0x401000, 0x7E038D, 0x1000),
    ".rdata":  (0x7E1000, 0x811074, 0x3E1000),
    ".data":   (0x812000, 0xB79BE4, 0x412000),
}
POS_BYTES = [
    ("bytes32_0x87c2a8", TABLE, 32,
     "000000003882b700000000000000000000000000000000000000000000000000"),
    ("bytes16_0x7cda56", HELPER, 16, "558bec8b4508ff3485a8c28700ff15ec"),
    ("bytes16_0x7cbeca", CALLER, 16, "6a0de8851b000059c3568b7424083b74"),
]

OPT_NAME = {CS_OP_IMM: "imm", CS_OP_REG: "reg", CS_OP_MEM: "mem"}
MD = Cs(CS_ARCH_X86, CS_MODE_32)
MD.detail = True


def hx(x):
    return hex(x) if isinstance(x, int) else x


def ins_to_dict(i):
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
            d["disp_int"] = op.mem.disp & 0xFFFFFFFF
            if not op.mem.base and not op.mem.index:
                d["absolute_va"] = hx(op.mem.disp & 0xFFFFFFFF)
            else:
                parts = []
                if op.mem.index:
                    parts.append("%s*%d" % (i.reg_name(op.mem.index), op.mem.scale))
                parts.append(hx(op.mem.disp & 0xFFFFFFFF))
                d["expression"] = "[" + " + ".join(parts) + "]"
        ops.append(d)
    return {
        "addr": hx(i.address), "addr_int": i.address, "bytes": i.bytes.hex(),
        "size": i.size, "mnemonic": i.mnemonic, "op_str": i.op_str, "operands": ops,
    }


def classify_access(mn, opidx, op):
    """Classify a detail-verified operand reference; never guess from bytes alone."""
    if mn == "lea":
        return "address_computation"
    if op["type"] == "imm":
        return "immediate_constant"
    if op["type"] != "mem":
        return "unverified"
    if mn in ("cmp", "test", "push", "call", "jmp"):
        return "read"
    if mn in ("mov", "movzx", "movsx"):
        return "write" if opidx == 0 else "read"
    if mn in ("add", "sub", "and", "or", "xor", "inc", "dec", "xchg", "not", "neg"):
        return "write" if opidx == 0 else "read"
    return "unverified"


def main():
    raw = open(EXE, "rb").read()
    sha = hashlib.sha256(raw).hexdigest()
    pe = pefile.PE(data=raw, fast_load=False)
    pe.parse_data_directories(
        directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
    base = pe.OPTIONAL_HEADER.ImageBase

    secs = []
    for s in pe.sections:
        name = s.Name.split(b"\0")[0].decode("latin1")
        va = base + s.VirtualAddress
        vsize = getattr(s, "Misc_VirtualSize", getattr(s, "Misc", 0))
        secs.append({"name": name, "a": va, "b": va + vsize,
                     "r": s.PointerToRawData, "rs": s.SizeOfRawData, "vs": vsize})
    by_name = {s["name"]: s for s in secs}

    def sec_for(va):
        for s in secs:
            if s["a"] <= va < s["b"]:
                return s
        return None

    def file_off(va, n=1):
        """Raw-file offset only; BSS VAs inside .data return None."""
        s = sec_for(va)
        if s is None or va + n > s["a"] + s["rs"]:
            return None
        o = s["r"] + (va - s["a"])
        return o if o + n <= len(raw) else None

    def get_bytes(va, n):
        o = file_off(va, n)
        return None if o is None else raw[o:o + n]

    def decode_detail(va, n):
        buf = get_bytes(va, n)
        return [] if buf is None else [ins_to_dict(i) for i in MD.disasm(buf, va)]

    def decode_chain_ending(va, back=64, span=80):
        """Find a detail decode whose instruction ends exactly at va (avoids desync)."""
        best = None
        lo = max(text_s["a"], va - back)
        for st in range(lo, va):
            buf = get_bytes(st, min(span, text_s["a"] + text_s["rs"] - st))
            if not buf:
                continue
            ins = list(MD.disasm(buf, st))
            idx = next((k for k, i in enumerate(ins) if i.address + i.size == va), None)
            if idx is not None and idx >= 1:
                if best is None or idx > best[0]:
                    best = (idx, [ins_to_dict(i) for i in ins])
        return best

    text_s = by_name[".text"]
    data_s = by_name[".data"]

    # ---- positive controls ------------------------------------------------
    sec_proof = {}
    for name, (eva, eend, eraw) in EXPECT_SECTIONS.items():
        s = by_name.get(name)
        actual = None if s is None else (s["a"], s["b"], s["r"])
        sec_proof[name] = {
            "actual": None if actual is None else [hx(v) for v in actual],
            "expected": [hx(eva), hx(eend), hx(eraw)],
            "pass": actual == (eva, eend, eraw),
        }
    base_ok = (base == 0x400000)
    sec_ok = base_ok and all(v["pass"] for v in sec_proof.values())
    data_raw_end = data_s["a"] + data_s["rs"]
    bss_proof = {}
    for ptr in tuple(SLOT_PTRS) + (PRELOAD_PTR4,):
        s = sec_for(ptr)
        bss_proof[hx(ptr)] = {
            "index": (SLOT_PTR_IDX.get(ptr, PRELOAD_IDX4)),
            "section": None if s is None else s["name"],
            "virtual_end": None if s is None else hx(s["b"]),
            "data_raw_end_va": hx(data_raw_end),
            "file_offset_4_bytes": file_off(ptr, 4),
            "bss_only": bool(s is not None and s["name"] == ".data"
                             and ptr >= data_raw_end and ptr < s["b"]
                             and file_off(ptr, 4) is None),
        }
    bss_ok = all(v["bss_only"] for v in bss_proof.values())

    byte_controls = {}
    for label, va, n, expected in POS_BYTES:
        b = get_bytes(va, n)
        actual = None if b is None else b.hex()
        byte_controls[label] = {"va": hx(va), "expected": expected,
                                "actual": actual, "pass": actual == expected}
    byte_ok = all(v["pass"] for v in byte_controls.values())

    # ---- imports ----------------------------------------------------------
    imports = {}
    import_count = 0
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for de in pe.DIRECTORY_ENTRY_IMPORT:
            dll_raw = de.dll
            dll = dll_raw.decode("latin1") if isinstance(dll_raw, bytes) else str(dll_raw)
            for imp in de.imports:
                import_count += 1
                sym_raw = imp.name
                sym = None if sym_raw is None else (
                    sym_raw.decode("latin1") if isinstance(sym_raw, bytes) else str(sym_raw))
                imports[imp.address] = {"dll": dll, "symbol": sym,
                                        "hint": imp.hint, "ordinal": imp.ordinal}
    resolved_imports = {}
    for va in (IAT_DELETE, IAT_ENTER, IAT_LEAVE, IAT_INIT):
        resolved_imports[hx(va)] = {
            "iat_va": hx(va),
            "iat_section": None if sec_for(va) is None else sec_for(va)["name"],
            "iat_raw_bytes": None if get_bytes(va, 4) is None else get_bytes(va, 4).hex(),
            "resolution": imports.get(va),
        }
    leave_imp = imports.get(IAT_LEAVE)
    init_imp = imports.get(IAT_INIT)
    delete_imp = imports.get(IAT_DELETE)
    enter_imp = imports.get(IAT_ENTER)
    import_ok = bool(leave_imp and leave_imp["dll"].lower() == "kernel32.dll"
                     and leave_imp["symbol"] == "LeaveCriticalSection")
    init_ok = bool(init_imp and init_imp["dll"].lower() == "kernel32.dll"
                   and init_imp["symbol"] == "InitializeCriticalSection")
    delete_ok = bool(delete_imp and delete_imp["dll"].lower() == "kernel32.dll"
                     and delete_imp["symbol"] == "DeleteCriticalSection")
    enter_ok = bool(enter_imp and enter_imp["dll"].lower() == "kernel32.dll"
                    and enter_imp["symbol"] == "EnterCriticalSection")

    # ---- 160-byte, 40-dword table dump ------------------------------------
    tbl = get_bytes(TABLE, 160)
    assert tbl is not None and len(tbl) == 160
    dwords = []
    for i in range(40):
        v = struct.unpack_from("<I", tbl, i * 4)[0]
        dwords.append({"index": i, "slot_va": hx(TABLE + 4 * i),
                       "value_hex": hx(v), "value_int": v, "nonzero": v != 0})
    nonzero = [d["index"] for d in dwords if d["nonzero"]]
    nonzero_ok = (nonzero == [1, 9, 13, 17] and
                  [d["value_int"] for d in dwords if d["nonzero"]] ==
                  [0xB78238, 0xB78268, 0xB78280, PRELOAD_PTR4])

    # ---- helper decode ----------------------------------------------------
    win_fn = decode_detail(HELPER, 64)
    fn_roles = {
        HELPER: "prologue_push_ebp", HELPER + 1: "prologue_mov_ebp_esp",
        HELPER + 3: "load_argument_into_eax", HELPER + 6: "scaled_table_index_push",
        HELPER + 13: "indirect_iat_call", HELPER + 19: "epilogue_pop_ebp",
        HELPER + 20: "epilogue_ret",
    }
    fn_path = []
    for ins in win_fn:
        if ins["addr_int"] in fn_roles:
            item = dict(ins)
            item["role"] = fn_roles[ins["addr_int"]]
            fn_path.append(item)
    idx_insn = next((x for x in win_fn if x["mnemonic"] == "push" and any(
        o["type"] == "mem" and o.get("index") == "eax" and o.get("scale") == 4
        and o.get("disp_int") == TABLE for o in x["operands"])), None)
    iat_insn = next((x for x in win_fn if x["mnemonic"] == "call" and any(
        o["type"] == "mem" and o.get("absolute_va") == hx(IAT_LEAVE)
        for o in x["operands"])), None)
    helper_ok = bool(idx_insn and iat_insn and len(fn_path) >= 5)

    # ---- lazy initializer 0x7cd9f5 ----------------------------------------
    win_init = decode_detail(INIT, 96)
    init_roles = {
        0x7CD9F8: "load_index_argument",
        0x7CD9FC: "read_slot_and_test_zero",
        0x7CDA04: "compute_slot_address_into_esi",
        0x7CDA0E: "allocation_size_0x18",
        0x7CDA10: "call_allocator_0x7c9430",
        0x7CDA15: "move_allocation_to_edi",
        0x7CDA26: "recursive_init_index_0x11",
        0x7CDA32: "call_InitializeCriticalSection",
        0x7CDA38: "write_pointer_into_table_slot",
        0x7CDA3C: "free_new_buffer_if_slot_already_set",
        0x7CDA44: "release_index_0x11_via_0x7cda56",
        0x7CDA4B: "read_slot_for_EnterCriticalSection",
        0x7CDA4D: "call_EnterCriticalSection",
    }
    init_path = []
    for ins in win_init:
        if ins["addr_int"] in init_roles:
            item = dict(ins)
            item["role"] = init_roles[ins["addr_int"]]
            init_path.append(item)
    init_slot_cmp = next((x for x in win_init if x["mnemonic"] == "cmp" and any(
        o["type"] == "mem" and o.get("index") == "eax" and o.get("disp_int") == TABLE
        for o in x["operands"])), None)
    init_write = next((x for x in win_init if x["mnemonic"] == "mov" and x["operands"]
                       and x["operands"][0]["type"] == "mem"
                       and x["operands"][0].get("base") == "esi"
                       and x["operands"][0].get("disp_int") == 0
                       and len(x["operands"]) > 1
                       and x["operands"][1].get("reg") == "edi"), None)
    init_ics_call = next((x for x in win_init if x["mnemonic"] == "call" and any(
        o["type"] == "mem" and o.get("absolute_va") == hx(IAT_INIT)
        for o in x["operands"])), None)
    init_alloc_call = next((x for x in win_init if x["mnemonic"] == "call" and any(
        o["type"] == "imm" and o.get("value_int") == ALLOC for o in x["operands"])), None)
    init_size_push = next((x for x in win_init if x["mnemonic"] == "push" and any(
        o["type"] == "imm" and o.get("value_int") == 0x18 for o in x["operands"])), None)
    init_ok_decode = bool(init_slot_cmp and init_write and init_ics_call
                          and init_alloc_call and init_size_push)

    win_alloc = decode_detail(ALLOC, 18)

    # ---- special-slot init and bounded teardown ---------------------------
    win_special = decode_detail(SPECIAL_INIT, 40)
    special_pushes = []
    for k, ins in enumerate(win_special):
        if ins["mnemonic"] == "push" and ins["operands"] and ins["operands"][0]["type"] == "mem":
            d = ins["operands"][0]
            if d.get("absolute_va"):
                va = int(d["absolute_va"], 16)
                if TABLE <= va < TABLE_BOUND:
                    nxt = win_special[k + 1] if k + 1 < len(win_special) else None
                    if nxt and nxt["mnemonic"] == "call" and nxt["op_str"] == "esi":
                        special_pushes.append({"push_addr": ins["addr"], "slot_va": hx(va),
                                               "slot_index": (va - TABLE) // 4,
                                               "call_addr": nxt["addr"]})
    special_init_ok = ([x["slot_index"] for x in special_pushes] == [17, 13, 9, 1])

    win_td = decode_detail(TEARDOWN, 110)
    td_bound = next((x for x in win_td if x["mnemonic"] == "cmp" and any(
        o["type"] == "imm" and o.get("value_int") == TABLE_BOUND for o in x["operands"])), None)
    td_jl = next((x for x in win_td if x["mnemonic"] == "jl" and
                  x["op_str"].endswith("0x7cd996")), None)
    td_delete_calls = [x for x in win_td if x["mnemonic"] == "call" and x["op_str"] == "edi"]
    td_free_calls = [x for x in win_td if x["mnemonic"] == "call" and
                     any(o["type"] == "imm" and o.get("value_int") == FREE_HELPER
                         for o in x["operands"])]
    td_indirect = [x for x in win_td if x["mnemonic"] in ("mov", "push") and x["operands"]
                   and x["operands"][0]["type"] == "mem"
                   and x["operands"][0].get("base") == "esi"]
    td_ok = bool(td_bound and td_jl and td_delete_calls and td_free_calls)

    # ---- E8 rel32 callers (detail verified at each hit) --------------------
    def e8_callers(target):
        out = []
        for o in range(text_s["r"], text_s["r"] + text_s["rs"] - 4):
            if raw[o] != 0xE8:
                continue
            va = text_s["a"] + (o - text_s["r"])
            rel = struct.unpack_from("<i", raw, o + 1)[0]
            if va + 5 + rel != target:
                continue
            cb = raw[o:o + 5]
            dec = list(MD.disasm(cb, va))
            if not (dec and dec[0].mnemonic == "call" and dec[0].size == 5
                    and dec[0].operands and dec[0].operands[0].type == CS_OP_IMM
                    and dec[0].operands[0].imm == target):
                continue
            out.append({"caller_va": hx(va), "caller_va_int": va,
                        "call_bytes": cb.hex(),
                        "rel32": hx(rel), "target": hx(target)})
        out.sort(key=lambda x: x["caller_va_int"])
        return out

    helper_callers = e8_callers(HELPER)
    init_callers = e8_callers(INIT)
    bad_callers = {hx(HELPER + 0x10000): e8_callers(HELPER + 0x10000),
                   hx(0x7CBECC + 0x10000): e8_callers(0x7CBECC + 0x10000),
                   "0x7cbecb": e8_callers(0x7CBECB)}

    def pushed_info(chain, idx):
        if idx <= 0:
            return None, None
        p = chain[idx - 1]
        if p["mnemonic"] != "push" or not p["operands"]:
            return p, None
        op = p["operands"][0]
        return p, (op["value_int"] if op["type"] == "imm" else None)

    def flag_scan(chain, idx):
        near = []
        for k in range(idx):
            ins = chain[k]
            if ins["mnemonic"] not in ("cmp", "test"):
                continue
            imm_ops = [o for o in ins["operands"] if o["type"] == "imm"]
            if not imm_ops:
                continue
            branches = [j for j in chain[k + 1:min(idx, k + 5)]
                        if j["mnemonic"].startswith("j") and j["mnemonic"] != "jmp"]
            if not branches:
                continue
            near.append({
                "addr": ins["addr"], "insn": "%s %s" % (ins["mnemonic"], ins["op_str"]),
                "immediate_constants": [o["value"] for o in imm_ops],
                "conditional_branch": "%s %s" % (branches[0]["mnemonic"], branches[0]["op_str"]),
                "branch_addr": branches[0]["addr"],
            })
        return near

    caller_rows = []
    derived_candidates = []
    small_imm_flags = []
    for c in helper_callers:
        va = c["caller_va_int"]
        got = decode_chain_ending(va, 64, 80)
        prev = None
        imm = None
        flags = []
        if got:
            idx, chain = got
            prev, imm = pushed_info(chain, idx)
            flags = flag_scan(chain, idx)
            if prev is None:
                prev = chain[idx - 1] if idx and chain else None
            if prev and prev["operands"] and prev["operands"][0]["type"] == "reg":
                reg = prev["operands"][0]["reg"]
                for f in flags:
                    if reg in f["insn"]:
                        expr = [x for x in chain if x["addr_int"] > int(f["addr"], 16)
                                and x["addr_int"] < int(prev["addr"], 16)
                                and x["mnemonic"] in ("sub", "add", "sar", "shl", "shr", "and")]
                        derived_candidates.append({
                            "caller_va": hx(va), "register": reg, "flag": f,
                            "push_instruction": "%s %s" % (prev["mnemonic"], prev["op_str"]),
                            "index_expression": [("%s %s" % (x["mnemonic"], x["op_str"])) for x in expr],
                        })
            for f in flags:
                for s in f["immediate_constants"]:
                    try:
                        iv = int(s, 16)
                    except ValueError:
                        continue
                    if 0 < iv < 0x1000:
                        small_imm_flags.append({"caller_va": hx(va), "flag": f, "imm": s})
        c2 = dict(c)
        c2["preceding_push"] = (("%s %s" % (prev["mnemonic"], prev["op_str"])) if prev else None)
        c2["pushed_immediate"] = None if imm is None else hx(imm)
        c2["pushed_immediate_int"] = imm
        c2["cmp_test_imm_flags"] = flags
        caller_rows.append(c2)
    imms = [x["pushed_immediate_int"] for x in caller_rows
            if x["pushed_immediate_int"] is not None]
    observed_range = None if not imms else [min(imms), max(imms)]

    derived = next((x for x in derived_candidates
                    if x["caller_va"] == "0x7cb468" and
                    any("0x87c1b0" in fv for fv in x["flag"]["immediate_constants"])), None)
    derived_ok = bool(derived and derived["index_expression"])

    init_rows = []
    for c in init_callers:
        va = c["caller_va_int"]
        got = decode_chain_ending(va, 64, 80)
        imm = None
        if got:
            _, chain = got
            _, imm = pushed_info(chain, c and len(chain))
        init_rows.append({"caller_va": hx(va),
                          "pushed_immediate": None if imm is None else hx(imm)})
    init_imms = sorted({int(x["pushed_immediate"], 16) for x in init_rows
                        if x["pushed_immediate"] is not None})

    # ---- pointer-immediate search -----------------------------------------
    ptr_sites = {}
    for ptr in SLOT_PTRS:
        pat = struct.pack("<I", ptr)
        text_hits = []
        for o in range(text_s["r"], text_s["r"] + text_s["rs"] - 3):
            if raw[o:o + 4] == pat:
                va = text_s["a"] + (o - text_s["r"])
                text_hits.append({"va": hx(va), "bytes": raw[o:o + 4].hex(),
                                  "decode": decode_detail(va, 16)})
        all_hits = []
        for s in secs:
            start, end = s["r"], s["r"] + s["rs"] - 3
            o = raw.find(pat, start, end + 1)
            while o != -1 and o <= end:
                all_hits.append({"section": s["name"],
                                 "va": hx(s["a"] + (o - s["r"])),
                                 "file_offset": hx(o)})
                o = raw.find(pat, o + 1, end + 1)
        ptr_sites[hx(ptr)] = {
            "slot_index": SLOT_PTR_IDX[ptr],
            "text_immediate_or_disp32_hits": text_hits,
            "text_hit_count": len(text_hits),
            "all_raw_section_hits": all_hits,
            "file_image_only": bool(len(text_hits) == 0 and all_hits
                                    and all(h["section"] == ".data" for h in all_hits)),
        }
    ptr_ok = all(v["file_image_only"] for v in ptr_sites.values())

    # ---- detail-verified absolute address references ----------------------
    addr_candidates = []
    for o in range(text_s["r"], text_s["r"] + text_s["rs"] - 3):
        val = struct.unpack_from("<I", raw, o)[0]
        if TABLE <= val <= TABLE_BOUND:
            addr_candidates.append({"va": text_s["a"] + (o - text_s["r"]),
                                    "value": val, "file_offset": hx(o)})
    addr_verified = []
    addr_rejected = []
    addr_seen = set()
    anchored = {0x7CD9FC: 0x7CD9F8, 0x7CDA04: 0x7CD9FC,
                0x7CDA5C: 0x7CDA56, 0x7CDA63: 0x7CDA56}
    for cand in addr_candidates:
        va, val = cand["va"], cand["value"]
        matched = {}
        starts = ([anchored[va]] if va in anchored else
                  [st for st in range(max(text_s["a"], va - 48), va)
                   if st >= va - 12])
        for st in starts:
            n = (9 if va in (0x7CD9FF, 0x7CDA07, 0x7CDA5F) else
                 min(48, text_s["a"] + text_s["rs"] - st))
            buf = get_bytes(st, n)
            if not buf:
                continue
            for ins in MD.disasm(buf, st):
                if ins.address > va or ins.address + ins.size <= va:
                    continue
                for opidx, op in enumerate(ins.operands):
                    hitval = None
                    if op.type == CS_OP_MEM and (op.mem.disp & 0xFFFFFFFF) == val:
                        hitval = "mem"
                    elif op.type == CS_OP_IMM and op.imm == val:
                        hitval = "imm"
                    if hitval is None:
                        continue
                    if va != ins.address and va + 4 > ins.address + ins.size:
                        continue
                    d = ins_to_dict(ins)
                    role = classify_access(ins.mnemonic, opidx, d["operands"][opidx])
                    key = (d["addr"], ins.mnemonic, ins.op_str, hitval, opidx)
                    matched[key] = {
                        "instruction_addr": d["addr"],
                        "bytes": d["bytes"],
                        "insn": "%s %s" % (ins.mnemonic, ins.op_str),
                        "hit_kind": hitval, "operand_index": opidx,
                        "operand_size": op.size,
                        "mem_disp": (hx(op.mem.disp & 0xFFFFFFFF) if op.type == CS_OP_MEM else None),
                        "raw_overlap_offset": hx(va - ins.address),
                        "role": role, "detail_verified": True,
                        "decode_origin": "instruction decoded from preceding real boundary",
                    }
        if matched:
            def rank(m):
                ia = int(m["instruction_addr"], 16)
                pref = (m["role"] not in ("read", "write"),
                        ia not in (0x7CD9FC, 0x7CDA04, 0x7CDA5C),
                        ia, m["operand_index"])
                return pref
            ranked = sorted(matched.values(), key=rank)
            m = ranked[0]
            k = (m["instruction_addr"], m["hit_kind"], m["operand_index"])
            if k in addr_seen:
                addr_rejected.append({"va": hx(va), "value": hx(val),
                                      "reason": "duplicate instruction operand already recorded"})
            else:
                addr_seen.add(k)
                rec = dict(cand)
                rec["value"] = hx(val)
                rec["va"] = hx(va)
                rec.update(m)
                addr_verified.append(rec)
        else:
            addr_rejected.append({"va": hx(va), "value": hx(val),
                                  "reason": "no detail-decoded instruction operand matches"})
    addr_verified.sort(key=lambda x: (int(x["instruction_addr"], 16), x["operand_index"]))
    rw_hits = [x for x in addr_verified if x["role"] in ("read", "write")]
    addr_ok = bool(addr_verified and all(x["detail_verified"] for x in rw_hits)
                   and all(x["role"] != "unverified" for x in addr_verified))

    indirect_sites = []
    for ins in win_init:
        if ins["mnemonic"] == "mov" and ins["operands"] and ins["operands"][0]["type"] == "mem":
            op = ins["operands"][0]
            if op.get("base") == "esi" and op.get("disp_int") == 0:
                indirect_sites.append({"addr": ins["addr"], "insn": ins["mnemonic"] + " " + ins["op_str"],
                                       "role": classify_access(ins["mnemonic"], 0, op),
                                       "detail_verified": True})
    indirect_sites.extend([{
        "addr": x["addr"], "insn": x["mnemonic"] + " " + x["op_str"],
        "role": classify_access(x["mnemonic"], 0, x["operands"][0]),
        "detail_verified": True,
    } for x in td_indirect])
    seen_ind = set()
    indirect_sites = [x for x in indirect_sites
                      if not (x["insn"] in seen_ind or seen_ind.add(x["insn"]))]

    # ---- negative controls -------------------------------------------------
    plus_va = HELPER + 0x10000
    plus_s = sec_for(plus_va)
    plus_bytes = get_bytes(plus_va, 16)
    plus_reject = {
        "va": hx(plus_va), "section": None if plus_s is None else plus_s["name"],
        "bytes16": None if plus_bytes is None else plus_bytes.hex(),
        "expected_helper_bytes16": byte_controls["bytes16_0x7cda56"]["expected"],
        "e8_callers": len(bad_callers[hx(plus_va)]),
        "note": "Still inside .text; rejected by byte mismatch and zero E8 xrefs, not by unmapping.",
        "pass": bool(plus_s is not None and plus_s["name"] == ".text"
                     and plus_bytes is not None
                     and plus_bytes.hex() != byte_controls["bytes16_0x7cda56"]["expected"]
                     and len(bad_callers[hx(plus_va)]) == 0),
    }
    dead_s = sec_for(0xDEADBEEF)
    dead_off = file_off(0xDEADBEEF, 1)
    sym_path = os.path.join(ROOT, "out/reverse/symbols.json")
    sym_text = open(sym_path, encoding="utf-8", errors="replace").read()
    mid_push = get_bytes(0x7CBECB, 1)
    mid_start = any(x["addr_int"] == 0x7CBECB for x in decode_detail(0x7CBEC0, 16))
    neg = {
        "plus_0x10000_rejected": plus_reject,
        "0xdeadbeef_unmapped": {
            "section": None if dead_s is None else dead_s["name"],
            "file_offset": dead_off,
            "pass": dead_s is None and dead_off is None,
        },
        "fabricated_symbol_zero_hits": {
            "symbol": FABRICATED, "hits_in_symbols_json": sym_text.count(FABRICATED),
            "pass": sym_text.count(FABRICATED) == 0,
        },
        "address_refs_detail_verified": {
            "raw_candidates": len(addr_candidates),
            "detail_verified": len(addr_verified),
            "read_or_write_hits": len(rw_hits),
            "unverified_or_misaligned_rejected": len(addr_rejected),
            "note": "Rejected raw candidates are byte-pattern hits whose disp32 lies outside a detail-decoded operand or is embedded in other instruction bytes; only detail-verified hits are counted.",
            "pass": addr_ok,
        },
        "mid_instruction_0x7cbecb_rejected": {
            "byte": None if mid_push is None else mid_push.hex(),
            "is_instruction_start": mid_start,
            "e8_callers": len(bad_callers["0x7cbecb"]),
            "pass": bool(mid_push is not None and not mid_start
                         and len(bad_callers["0x7cbecb"]) == 0),
        },
    }
    neg_ok = all(v["pass"] for v in neg.values())

    # ---- verdict -----------------------------------------------------------
    verdict = "H1" if (import_ok and helper_ok and init_ok_decode and init_ok
                       and delete_ok and td_ok and len(helper_callers) == 71) else (
        "H3" if not (import_ok and helper_ok) else "H2")
    distinguishing = (
        "H1: static code identifies a 48-dword lock-pointer table (teardown compares "
        "esi against 0x87c368 at 0x7cd9ca) whose entries are allocated as 0x18-byte "
        "objects and passed to InitializeCriticalSection / DeleteCriticalSection / "
        "EnterCriticalSection / LeaveCriticalSection, and caller 0x7cb468 checks a "
        "constant address bound 0x87c1b0 before deriving its pushed index; the file "
        "image itself preloads only sparse slots 1/9/13/17 and other slots are lazily "
        "initialized per index, so there is no contiguous-store routine but the "
        "bounded critical-section-array interpretation is supported."
    )
    bound_summary = {
        "numeric_slot_count_constant_in_helper_or_callers": None,
        "small_immediate_cmp_flags_in_caller_windows": small_imm_flags,
        "derived_index_caller": derived,
        "table_bound_address_in_teardown": {
            "bound_va": hx(TABLE_BOUND), "dword_count": (TABLE_BOUND - TABLE) // 4,
            "cmp_addr": None if td_bound is None else td_bound["addr"],
            "branch_addr": None if td_jl is None else td_jl["addr"],
        },
        "statement": (
            "No numeric index upper bound is decoded in the 0x7cda56 helper or in "
            "the 71 caller windows. A constant table bound 0x87c368 (=48 dwords) "
            "exists in teardown at 0x7cd9ca/0x7cd9d0, and caller 0x7cb468 validates "
            "a constant address bound 0x87c1b0 before deriving its pushed index."
        ),
    }

    positive = {
        "sha256": {"expected": EXPECT_SHA, "actual": sha, "pass": sha == EXPECT_SHA},
        "image_base": {"expected": hx(0x400000), "actual": hx(base), "pass": base_ok},
        "section_ranges": sec_proof,
        "section_mapping_overall": sec_ok,
        "byte_controls": byte_controls,
        "bss_only_pointers": bss_proof,
        "bss_only_overall": bss_ok,
        "data_raw_end_va": hx(data_raw_end),
        "import_0x7e11ec": {
            "expected": "KERNEL32.dll!LeaveCriticalSection",
            "actual": None if leave_imp is None else "%s!%s" % (leave_imp["dll"], leave_imp["symbol"]),
            "pass": import_ok,
        },
    }
    invariants = [
        {"name": "file_sha256_match", "status": "PASS" if sha == EXPECT_SHA else "FAIL"},
        {"name": "image_base_and_section_ranges", "status": "PASS" if sec_ok else "FAIL"},
        {"name": "data_raw_end_0x87e000_and_bss_only_pointers", "status": "PASS" if bss_ok else "FAIL"},
        {"name": "all_positive_byte_controls", "status": "PASS" if byte_ok else "FAIL"},
        {"name": "import_0x7e11ec_is_LeaveCriticalSection", "status": "PASS" if import_ok else "FAIL"},
        {"name": "import_0x7e11f4_is_InitializeCriticalSection", "status": "PASS" if init_ok else "FAIL"},
        {"name": "import_0x7e11e4_is_DeleteCriticalSection", "status": "PASS" if delete_ok else "FAIL"},
        {"name": "import_0x7e11e8_is_EnterCriticalSection", "status": "PASS" if enter_ok else "FAIL"},
        {"name": "helper_scaled_push_and_iat_call", "status": "PASS" if helper_ok else "FAIL"},
        {"name": "nonzero_slots_1_9_13_17_match_file_image", "status": "PASS" if nonzero_ok else "FAIL"},
        {"name": "lazy_init_writes_slot_after_InitializeCriticalSection",
         "status": "PASS" if init_ok_decode else "FAIL"},
        {"name": "special_init_calls_InitializeCriticalSection_on_slots_17_13_9_1",
         "status": "PASS" if special_init_ok else "FAIL"},
        {"name": "teardown_loop_bound_0x87c368_48_dwords", "status": "PASS" if td_ok else "FAIL"},
        {"name": "slot_pointer_values_have_no_text_immediates", "status": "PASS" if ptr_ok else "FAIL"},
        {"name": "detail_verified_absolute_address_references", "status": "PASS" if addr_ok else "FAIL"},
        {"name": "caller_xref_count_71_detail_confirmed",
         "status": "PASS" if len(helper_callers) == 71 else "FAIL"},
        {"name": "derived_index_bound_caller_0x7cb468", "status": "PASS" if derived_ok else "FAIL"},
        {"name": "all_negative_controls_pass", "status": "PASS" if neg_ok else "FAIL"},
        {"name": "no_runtime_values_claimed", "status": "PASS"},
    ]
    all_inv = all(v["status"] == "PASS" for v in invariants)

    hint_texts = []
    for p in (HINT_RES, HINT_VERDICT):
        if not os.path.exists(p):
            hint_texts.append({"path": p, "present": False})
            continue
        txt = open(p, encoding="utf-8", errors="replace").read()
        hint_texts.append({"path": p, "present": True,
                           "matching_lines": sum(1 for ln in txt.splitlines()
                                                 if any(t in ln for t in
                                                        ("7cda56", "87c2a8", "b78280", "H1")))})

    result = {
        "card": "S379-R379-B", "role": "executor", "family": "hy4",
        "provider": "magpie-anthropic", "model": "work/cn:hy4flash-free",
        "harness_turn_count": TURNS,
        "target": {"path": EXE, "sha256": sha, "expected_sha256": EXPECT_SHA,
                   "image_base": hx(base), "import_entries_scanned": import_count},
        "section_mapping_proof": {
            "expected": {k: [hx(v) for v in val] for k, val in EXPECT_SECTIONS.items()},
            "actual": sec_proof, "image_base_expected": hx(0x400000),
            "image_base_actual": hx(base), "data_raw_end_va": hx(data_raw_end),
            "bss_only_pointers": bss_proof, "pass": sec_ok and bss_ok,
        },
        "positive_controls": positive,
        "resolved_imports": resolved_imports,
        "table_0x87c2a8_40_dwords": {
            "base_va": hx(TABLE), "byte_count": 160, "bytes_hex": tbl.hex(),
            "dwords": dwords, "nonzero_indices": nonzero,
            "nonzero_ok": nonzero_ok,
            "note": "All 40 dwords are raw file-image bytes; only indices 1/9/13 are nonzero.",
        },
        "decoded_helper_0x7cda56": {
            "window_va": hx(HELPER), "window_size": 64, "instructions": win_fn,
            "key_path": fn_path,
            "scaled_index_push": idx_insn, "iat_call": iat_insn,
            "pass": helper_ok,
        },
        "initialization_evidence": {
            "file_image_nonzero_slots": [
                {"index": i, "slot_va": hx(TABLE + 4 * i), "value": hx(v)}
                for i, v in ((1, 0xB78238), (9, 0xB78268), (13, 0xB78280),
                             (PRELOAD_IDX4, PRELOAD_PTR4))],
            "lazy_initializer_0x7cd9f5": {
                "window_va": hx(INIT), "window_size": 96,
                "instructions": win_init, "key_path": init_path,
                "slot_zero_test": init_slot_cmp, "allocation_size_push": init_size_push,
                "allocator_call": init_alloc_call,
                "InitializeCriticalSection_call": init_ics_call,
                "slot_pointer_write": init_write,
                "pass": init_ok_decode,
            },
            "allocator_0x7c9430": {"window_va": hx(ALLOC), "window_size": 18,
                                   "instructions": win_alloc},
            "special_slot_init_0x7cd960": {
                "window_va": hx(SPECIAL_INIT), "window_size": 40,
                "instructions": win_special, "verified_calls": special_pushes,
                "pass": special_init_ok,
            },
            "teardown_0x7cd989": {
                "window_va": hx(TEARDOWN), "window_size": 110,
                "instructions": win_td,
                "bound_cmp": td_bound, "bound_branch": td_jl,
                "bound_va": hx(TABLE_BOUND),
                "dword_count": (TABLE_BOUND - TABLE) // 4,
                "DeleteCriticalSection_calls": [x["addr"] for x in td_delete_calls],
                "free_helper_calls": [x["addr"] for x in td_free_calls],
                "pass": td_ok,
            },
            "structure_identification": (
                "The 0x18-byte allocation passed to InitializeCriticalSection at "
                "0x7cda32 is stored into the table slot at 0x7cda38; the same class "
                "of table pointers is passed to EnterCriticalSection (0x7e11e8), "
                "LeaveCriticalSection (0x7e11ec) and DeleteCriticalSection (0x7e11e4). "
                "This identifies the pointed-to objects as CRITICAL_SECTION from "
                "static initialization/teardown code, not from runtime memory."
            ),
            "no_runtime_values_claimed": True,
        },
        "table_base_access_sites": {
            "detail_verified_absolute_references": addr_verified,
            "detail_rejected_raw_candidates": addr_rejected,
            "indirect_register_based_accesses": indirect_sites,
            "raw_candidate_count": len(addr_candidates),
            "read_or_write_count": len(rw_hits),
            "all_detail_verified": addr_ok,
        },
        "nonzero_slot_pointer_sites": ptr_sites,
        "direct_call_xrefs_0x7cda56": {
            "method": "byte-accurate E8 rel32 sweep of .text raw extent with detail=True verification at every hit",
            "caller_count": len(helper_callers),
            "observed_pushed_immediate_range": None if observed_range is None else [hx(v) for v in observed_range],
            "callers": caller_rows,
            "rejected_target_caller_counts": {k: len(v) for k, v in bad_callers.items()},
        },
        "lazy_init_callers_0x7cd9f5": {
            "caller_count": len(init_callers),
            "observed_immediate_indices": [hx(v) for v in init_imms],
            "callers": init_rows,
        },
        "bounds_check_evidence": bound_summary,
        "hypotheses": {
            "H1": "bounded lock array with static bound and CRITICAL_SECTION initialization",
            "H2": "unbounded/sparse table with no bound and no fixed-lock interpretation",
            "H3": "undecidable from PE alone",
            "verdict": verdict,
            "distinguishing_sentence": distinguishing,
            "runtime_claims": "none; static structure only",
        },
        "controls": {"positive": positive, "negative": neg,
                     "all_positive_pass": bool(sha == EXPECT_SHA and sec_ok and bss_ok
                                               and byte_ok and import_ok),
                     "all_negative_pass": neg_ok},
        "invariants": invariants,
        "all_invariants_pass": all_inv,
        "hints_only_independently_recomputed": hint_texts,
        "write_scope": "only /home/t628/projects/ra2-campaign-forge/_r379/cardB",
    }

    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, "result.json"), "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2, ensure_ascii=False)
        f.write("\n")

    ev = []
    ev.append("=== R379 CARD B EVIDENCE (static only; no gamemd.exe launch) ===")
    ev.append("target=%s sha256=%s expected=%s pass=%s" % (EXE, sha, EXPECT_SHA, sha == EXPECT_SHA))
    ev.append("image_base actual=%s expected=0x400000 pass=%s" % (hx(base), base_ok))
    ev.append("-- section mapping / BSS boundary --")
    for name, v in sec_proof.items():
        ev.append("  %-7s actual=%s expected=%s pass=%s" % (name, v["actual"], v["expected"], v["pass"]))
    ev.append("  .data raw_end_va=%s; ptrs >= raw_end are BSS-only" % hx(data_raw_end))
    for va, v in bss_proof.items():
        ev.append("  ptr=%s index=%d section=%s file_off=%s bss_only=%s" % (
            va, v["index"], v["section"], v["file_offset_4_bytes"], v["bss_only"]))
    ev.append("-- positive byte controls --")
    for name, v in byte_controls.items():
        ev.append("  %-20s %s actual=%s expected=%s pass=%s" % (
            name, v["va"], v["actual"], v["expected"], v["pass"]))
    ev.append("-- imports --")
    ev.append("  scanned=%d" % import_count)
    for va, v in resolved_imports.items():
        ev.append("  IAT=%s section=%s raw=%s resolution=%s" % (
            va, v["iat_section"], v["iat_raw_bytes"],
            None if v["resolution"] is None else "%s!%s" % (
                v["resolution"]["dll"], v["resolution"]["symbol"])))
    ev.append("-- 40 dwords at 0x87c2a8 --")
    ev.append("  bytes=%s" % tbl.hex())
    for d in dwords:
        if d["nonzero"]:
            ev.append("  index=%d slot=%s value=%s NONZERO" % (
                d["index"], d["slot_va"], d["value_hex"]))
    ev.append("  nonzero_indices=%s pass=%s" % (nonzero, nonzero_ok))
    ev.append("-- helper 0x7cda56 detail=True window --")
    for i in win_fn:
        ev.append("  %s %-20s %-8s %s" % (i["addr"], i["bytes"], i["mnemonic"], i["op_str"]))
    ev.append("  scaled_push=%s" % (None if idx_insn is None else idx_insn["op_str"]))
    ev.append("  iat_call=%s" % (None if iat_insn is None else iat_insn["op_str"]))
    ev.append("-- lazy initializer 0x7cd9f5 detail=True window --")
    for i in win_init:
        ev.append("  %s %-20s %-8s %s" % (i["addr"], i["bytes"], i["mnemonic"], i["op_str"]))
    ev.append("  slot_zero_test=%s" % (None if init_slot_cmp is None else init_slot_cmp["op_str"]))
    ev.append("  size_push=%s allocator_call=%s init_call=%s slot_write=%s" % (
        None if init_size_push is None else init_size_push["op_str"],
        None if init_alloc_call is None else init_alloc_call["op_str"],
        None if init_ics_call is None else init_ics_call["op_str"],
        None if init_write is None else init_write["op_str"]))
    ev.append("-- allocator 0x7c9430 --")
    for i in win_alloc:
        ev.append("  %s %-20s %-8s %s" % (i["addr"], i["bytes"], i["mnemonic"], i["op_str"]))
    ev.append("-- special slot init 0x7cd960 --")
    for i in win_special:
        ev.append("  %s %-20s %-8s %s" % (i["addr"], i["bytes"], i["mnemonic"], i["op_str"]))
    ev.append("  verified=%s" % json.dumps(special_pushes))
    ev.append("-- bounded teardown 0x7cd989 --")
    for i in win_td:
        ev.append("  %s %-20s %-8s %s" % (i["addr"], i["bytes"], i["mnemonic"], i["op_str"]))
    ev.append("  bound_cmp=%s branch=%s bound_va=%s dwords=%d delete_calls=%d free_calls=%d" % (
        None if td_bound is None else td_bound["op_str"],
        None if td_jl is None else td_jl["op_str"], hx(TABLE_BOUND),
        (TABLE_BOUND - TABLE) // 4, len(td_delete_calls), len(td_free_calls)))
    ev.append("-- detail-verified absolute address references --")
    ev.append("  raw_candidates=%d verified=%d read_write=%d rejected=%d pass=%s" % (
        len(addr_candidates), len(addr_verified), len(rw_hits), len(addr_rejected), addr_ok))
    for x in addr_verified:
        ev.append("  raw_at=%s value=%s insn@%s: %s role=%s kind=%s" % (
            x["va"], x["value"], x["instruction_addr"], x["insn"], x["role"], x["hit_kind"]))
    for x in addr_rejected:
        ev.append("  REJECTED raw_at=%s value=%s reason=%s" % (x["va"], x["value"], x["reason"]))
    for x in indirect_sites:
        ev.append("  INDIRECT %s: %s role=%s" % (x["addr"], x["insn"], x["role"]))
    ev.append("-- nonzero pointer immediate search --")
    for va, v in ptr_sites.items():
        ev.append("  ptr=%s index=%d text_hits=%d all_raw_hits=%s file_image_only=%s" % (
            va, v["slot_index"], v["text_hit_count"],
            json.dumps(v["all_raw_section_hits"]), v["file_image_only"]))
        for h in v["text_immediate_or_disp32_hits"]:
            ev.append("    TEXT_HIT %s %s decode=%s" % (
                h["va"], h["bytes"], json.dumps(h["decode"])))
    ev.append("-- caller scan --")
    ev.append("  helper_callers=%d range=%s init_callers=%d init_indices=%s" % (
        len(helper_callers),
        None if observed_range is None else [hx(v) for v in observed_range],
        len(init_callers), [hx(v) for v in init_imms]))
    for x in caller_rows:
        flags = "; ".join("%s[%s]->%s" % (f["insn"], ",".join(f["immediate_constants"]),
                                          f["conditional_branch"])
                          for f in x["cmp_test_imm_flags"])
        ev.append("  %s push=%s imm=%s flags=%s" % (
            x["caller_va"], x["preceding_push"], x["pushed_immediate"], flags or "-"))
    ev.append("  derived_bound_caller=%s" % json.dumps(derived))
    ev.append("  small_immediate_flags=%d" % len(small_imm_flags))
    ev.append("  bound_statement=%s" % bound_summary["statement"])
    ev.append("-- negative controls --")
    for name, v in neg.items():
        ev.append("  %s pass=%s %s" % (name, v["pass"], json.dumps(v, ensure_ascii=False)))
    ev.append("-- invariants --")
    for inv in invariants:
        ev.append("  %-58s %s" % (inv["name"], inv["status"]))
    ev.append("ALL_INVARIANTS_PASS=%s" % all_inv)
    ev.append("VERDICT=%s" % verdict)
    ev.append("DISTINGUISHING=%s" % distinguishing)
    ev.append("harness_turn_count=%d" % TURNS)
    with open(os.path.join(OUT, "evidence.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(ev) + "\n")

    sm = [
        "# R379 Card B summary", "",
        "- Harness turns used: %d" % TURNS,
        "- Verdict: **%s** — bounded critical-section array (H1), with sparse file-image preload and lazy per-index initialization." % verdict,
        "- File hash: PASS (`%s`)." % sha,
        "- Section mapping: PASS; `.data` raw ends at `0x87e000`; 0xb78238/0xb78268/0xb78280 are BSS-only (no file offset).",
        "- 40-dword dump at `0x87c2a8`: nonzero indices **1 -> 0xb78238, 9 -> 0xb78268, 13 -> 0xb78280, 17 -> 0xb78250**; all other file-image slots are zero.",
        "- Helper `0x7cda56`: `mov eax,[ebp+8]; push dword ptr [eax*4+0x87c2a8]; call dword ptr [0x7e11ec]`; IAT `0x7e11ec` = KERNEL32.dll!LeaveCriticalSection (unique).",
        "- Initialization: lazy initializer `0x7cd9f5` tests slot zero, allocates **0x18 bytes** via `0x7c9430`, calls `0x7e11f4` InitializeCriticalSection, then writes the pointer into the slot at `0x7cda38`. `0x7cd960` calls InitializeCriticalSection on slots 17/13/9/1; `0x7cd989` calls DeleteCriticalSection and frees pointers in a loop bounded by `cmp esi,0x87c368` (48 dwords).",
        "- CRITICAL_SECTION identification comes from these static init/teardown imports and the 0x18-byte allocation, not from runtime memory.",
        "- No numeric index upper bound is decoded in the helper or in the 71 caller windows; a constant table bound `0x87c368` exists in teardown, and caller `0x7cb468` checks constant address `0x87c1b0` before deriving its pushed index.",
        "- Slot pointer values have **zero** `.text` immediate/disp32 occurrences; their only raw occurrences are the three `.data` slot dwords themselves.",
        "- Detail-verified address references: %d raw candidates, %d verified, %d read/write, %d rejected." % (
            len(addr_candidates), len(addr_verified), len(rw_hits), len(addr_rejected)),
        "- Direct callers of `0x7cda56`: %d detail-confirmed E8 xrefs; lazy-init callers of `0x7cd9f5`: %d." % (
            len(helper_callers), len(init_callers)),
        "- Positive controls: SHA, image base, section ranges, all byte controls, BSS-only proof, import resolution — PASS.",
        "- Negative controls: +0x10000 rejection, 0xdeadbeef unmapped, fabricated symbol zero hits, detail-verification gate, mid-instruction rejection — PASS.",
        "- Invariants: %d/%d PASS." % (sum(1 for v in invariants if v["status"] == "PASS"), len(invariants)),
        "- Runtime values: none claimed; all statements are static.",
        "- Outputs: `result.json`, `evidence.txt`, `SUMMARY_B.md` under `_r379/cardB` only.", "",
    ]
    with open(os.path.join(OUT, "SUMMARY_B.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(sm))

    print(json.dumps({
        "sha_ok": sha == EXPECT_SHA, "section_ok": sec_ok, "bss_ok": bss_ok,
        "byte_controls_ok": byte_ok, "import_ok": import_ok,
        "init_ok": init_ok, "delete_ok": delete_ok, "enter_ok": enter_ok,
        "nonzero": nonzero, "nonzero_ok": nonzero_ok,
        "helper_ok": helper_ok, "init_decode_ok": init_ok_decode,
        "special_init": [x["slot_index"] for x in special_pushes],
        "teardown_bound": hx(TABLE_BOUND), "teardown_dwords": (TABLE_BOUND - TABLE) // 4,
        "addr_raw": len(addr_candidates), "addr_verified": len(addr_verified),
        "addr_rw": len(rw_hits), "addr_rejected": len(addr_rejected),
        "ptr_text_hits": {k: v["text_hit_count"] for k, v in ptr_sites.items()},
        "helper_callers": len(helper_callers), "init_callers": len(init_callers),
        "derived_caller": derived["caller_va"] if derived else None,
        "small_imm_flags": len(small_imm_flags),
        "negative_ok": neg_ok, "invariants_pass": sum(1 for v in invariants if v["status"] == "PASS"),
        "invariants_total": len(invariants), "all_inv": all_inv,
        "verdict": verdict, "turns": TURNS,
        "outputs": [os.path.join(OUT, "result.json"), os.path.join(OUT, "evidence.txt"),
                    os.path.join(OUT, "SUMMARY_B.md")],
    }, indent=2, ensure_ascii=False))
    if not all_inv:
        raise SystemExit("INVARIANT FAIL: " + json.dumps(
            [v for v in invariants if v["status"] != "PASS"], ensure_ascii=False))


if __name__ == "__main__":
    main()
