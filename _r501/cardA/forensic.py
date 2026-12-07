#!/usr/bin/env python3
import hashlib
import json
import os
import re
import struct
import sys

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_OPT_SYNTAX_INTEL

ROOT = os.path.dirname(os.path.abspath(__file__))
PROJECT = os.path.dirname(os.path.dirname(ROOT))
EXE = os.path.join(PROJECT, "ra2bench", "gamemd.exe")
OUT = os.path.join(ROOT, "forensic_results.json")
FUNC_START = 0x4AED70
FUNC_END = 0x4AF292
TARGET_MOV = 0x4AF277
TARGET_CALL = 0x4AF27B
WINDOW_START = 0x4AF240
RDATA_LO, RDATA_HI = 0x401000, 0x7DF38D
CARD_RDATA_LO, CARD_RDATA_HI = 0x3E1000, 0x411074
CODE_LO, CODE_HI = 0x401000, 0x7DF38D
CHUNK = 0x10000
EXPECTED = {TARGET_MOV: bytes.fromhex("8b016a01ff10"), FUNC_END: bytes.fromhex("c23800")}
ALIAS = {"ax": "eax", "ah": "eax", "al": "eax", "bx": "ebx", "bh": "ebx", "bl": "ebx",
         "cx": "ecx", "ch": "ecx", "cl": "ecx", "dx": "edx", "dh": "edx", "dl": "edx",
         "si": "esi", "sil": "esi", "di": "edi", "dil": "edi", "bp": "ebp", "sp": "esp"}


def hx(v):
    return hex(v) if isinstance(v, int) else v


def canon(name):
    return ALIAS.get(name, name) if name else name


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def main():
    raw = open(EXE, "rb").read()
    pe = pefile.PE(data=raw, fast_load=False)
    image_base = pe.OPTIONAL_HEADER.ImageBase
    sections = [{"name": s.Name.split(b"\0")[0].decode("ascii", "replace"),
                 "virtual_address": hx(s.VirtualAddress), "virtual_size": hx(s.Misc_VirtualSize),
                 "raw_offset": hx(s.PointerToRawData), "raw_size": hx(s.SizeOfRawData)} for s in pe.sections]
    text_sec = None
    for s in pe.sections:
        va = image_base + s.VirtualAddress
        span = min(s.Misc_VirtualSize, s.SizeOfRawData)
        if va <= FUNC_START < va + span:
            text_sec = (s, va, span)
            break
    if text_sec is None:
        raise SystemExit("function address not in raw section")
    sec, text_va, text_size = text_sec
    text_off = sec.PointerToRawData

    def va_to_off(va):
        try:
            return pe.get_offset_from_virtual_address(va)
        except Exception:
            for s in pe.sections:
                base = image_base + s.VirtualAddress
                if base <= va < base + max(s.Misc_VirtualSize, s.SizeOfRawData):
                    d = va - base
                    if d < s.SizeOfRawData:
                        return s.PointerToRawData + d
        return None

    def read_bytes(va, n):
        off = va_to_off(va)
        return raw[off:off + n] if off is not None and off + n <= len(raw) else None

    def read_u32(va):
        b = read_bytes(va, 4)
        return int.from_bytes(b, "little") if b else None

    md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
    md_lite.detail = False
    md_detail = Cs(CS_ARCH_X86, CS_MODE_32)
    md_detail.detail = True
    md_detail.syntax = CS_OPT_SYNTAX_INTEL

    def di(ins):
        if ins is None:
            return None
        return {"addr": hx(ins.address), "bytes": ins.bytes.hex(), "mnemonic": ins.mnemonic,
                "op_str": ins.op_str, "regs_write": [ins.reg_name(r) for r in ins.regs_write],
                "regs_read": [ins.reg_name(r) for r in ins.regs_read]}

    def detail_at(va):
        off = va_to_off(va)
        if off is None:
            return None
        for ins in md_detail.disasm(raw[off:off + 15], va, count=1):
            return di(ins)
        return None

    def writes_ecx(d):
        return d["mnemonic"] in ("mov", "lea") and d["op_str"].strip().lower().startswith("ecx,")

    def classify(d, func, idx):
        ops, m = d["op_str"], d["mnemonic"]
        if m == "lea" and ops.startswith("ecx,"):
            if "[esp" in ops or re.search(r"\[ebp - (0x[0-9a-f]+|\d+)\]", ops, re.I):
                return "lea_stack"
        if m == "mov" and ops.startswith("ecx,"):
            rhs = ops.split(",", 1)[1].strip()
            if rhs == "eax":
                for j in range(idx - 1, max(-1, idx - 7), -1):
                    if func[j]["mnemonic"] == "call":
                        return "mov_heap_return"
                return "reg_copy"
            mm = re.search(r"dword ptr \[ebp \+ (0x[0-9a-f]+|\d+)\]", rhs, re.I)
            if mm and int(mm.group(1), 0) >= 8:
                return "param_passthrough"
            if re.search(r"dword ptr \[ebp - ", rhs, re.I):
                return "stack_load"
            return "reg_or_field_load"
        return "other"

    anchors = {}
    for va, exp in EXPECTED.items():
        got = read_bytes(va, len(exp))
        anchors[hx(va)] = {"expected": exp.hex(), "actual": got.hex() if got else None, "match": got == exp}
    anchors["entry_" + hx(FUNC_START)] = {"actual": read_bytes(FUNC_START, 16).hex()}
    for n, off in enumerate((1, 2), 1):
        got = read_bytes(TARGET_MOV + off, 6)
        anchors["wrong_" + str(n)] = {"va": hx(TARGET_MOV + off), "actual": got.hex() if got else None,
                                      "matches_expected": got == EXPECTED[TARGET_MOV]}

    func_code = read_bytes(FUNC_START, FUNC_END - FUNC_START + 16)
    func = [di(i) for i in md_detail.disasm(func_code, FUNC_START) if i.address <= FUNC_END]
    idx = next(i for i, d in enumerate(func) if int(d["addr"], 16) == TARGET_MOV)
    last_idx = next((i for i in range(idx - 1, -1, -1)
                     if int(func[i]["addr"], 16) >= WINDOW_START and writes_ecx(func[i])), None)
    last_write = dict(func[last_idx]) if last_idx is not None else None
    if last_write:
        last_write["class"] = classify(last_write, func, last_idx)

    chain = []
    if last_idx is not None:
        cur = last_idx
        seen = set()
        for _ in range(20):
            if cur in seen:
                break
            seen.add(cur)
            d = dict(func[cur])
            c = classify(d, func, cur)
            d["class"] = c
            chain.append(d)
            if c in ("lea_stack", "mov_heap_return", "param_passthrough", "stack_load", "reg_or_field_load", "other"):
                break
            src = d["op_str"].split(",", 1)[1].strip() if "," in d["op_str"] else ""
            if not re.fullmatch(r"[a-z]{2,3}", src):
                break
            prev = next((j for j in range(cur - 1, -1, -1)
                         if func[j]["mnemonic"] in ("mov", "lea") and func[j]["op_str"].startswith(src + ",")), None)
            if prev is None:
                chain.append({"addr": "", "bytes": "", "mnemonic": "unresolved_terminal",
                              "op_str": "no prior definition of " + src, "class": "unresolved_terminal"})
                break
            cur = prev
    classes = [c["class"] for c in chain]
    if "mov_heap_return" in classes:
        source_class = "H2"
    elif "param_passthrough" in classes or "reg_or_field_load" in classes:
        source_class = "H3"
    elif "lea_stack" in classes or "stack_load" in classes:
        source_class = "H1"
    else:
        source_class = "H4"

    tracked = {FUNC_START: "inbound", FUNC_START + 1: "wrong1", FUNC_START + 2: "wrong2", 0xDEADBEEF: "deadbeef"}
    counts = {hx(k): 0 for k in tracked}
    sites = []
    pos = 0
    chunks = 0
    while pos < text_size:
        size = min(CHUNK, text_size - pos)
        code = raw[text_off + pos:text_off + pos + size]
        last_end, seen = None, 0
        for a, sz, mn, op in md_lite.disasm_lite(code, text_va + pos):
            seen += 1
            last_end = a + sz - text_va
            if mn != "call" or sz != 5:
                continue
            b = code[a - (text_va + pos):a - (text_va + pos) + 5]
            if len(b) < 5 or b[0] != 0xE8:
                continue
            target = a + 5 + struct.unpack("<i", b[1:5])[0]
            if target in tracked:
                counts[hx(target)] += 1
                if target == FUNC_START:
                    sites.append({"site": hx(a), "call_bytes": b.hex()})
        if seen == 0:
            break
        pos = last_end if last_end and last_end > pos else pos + size
        chunks += 1

    def near(site, before, after):
        start = max(text_va, site - before)
        so, eo = va_to_off(start), va_to_off(site + 5 + after)
        if so is None or eo is None:
            return []
        window = raw[so:eo]
        found = []
        for shift in range(min(before, len(window))):
            lite = list(md_lite.disasm_lite(window[shift:], start + shift))
            for i, (a, sz, mn, op) in enumerate(lite):
                if a + sz == site:
                    found = [detail_at(x[0]) for x in lite[max(0, i - before):i]]
                    break
            if found:
                break
        found = [d for d in found if d]
        site_off = va_to_off(site + 5)
        if site_off is not None:
            for a, sz, mn, op in md_lite.disasm_lite(raw[site_off:eo], site + 5):
                d = detail_at(a)
                if d:
                    found.append(d)
        return found

    site_views = []
    cc = {"lea_stack": 0, "mov_heap_return": 0, "param_passthrough": 0, "reg_or_field_load": 0, "stack_load": 0, "reg_copy": 0, "other": 0}
    for sv in sites:
        site = int(sv["site"], 16)
        ctx = near(site, 8, 16)
        pre = [d for d in ctx if int(d["addr"], 16) < site]
        last = next((d for d in reversed(pre) if writes_ecx(d)), None)
        cls = classify(last, pre, len(pre) - 1) if last else "other"
        cc[cls] += 1
        site_views.append({"site": sv["site"], "last_ecx_write": last, "ecx_class": cls, "preceding8": pre})

    vt = {}
    pos = 0
    while pos < text_size:
        size = min(CHUNK, text_size - pos)
        code = raw[text_off + pos:text_off + pos + size]
        last_end, seen = None, 0
        for a, sz, mn, op in md_lite.disasm_lite(code, text_va + pos):
            seen += 1
            last_end = a + sz - text_va
            if mn != "mov":
                continue
            mm = re.match(r"dword ptr \[[^\]]*\], 0x([0-9a-f]+)$", op, re.I)
            if not mm:
                continue
            imm = int(mm.group(1), 16)
            if not (RDATA_LO <= imm <= RDATA_HI):
                continue
            d = detail_at(a)
            if d is None or d["mnemonic"] != "mov":
                continue
            if not bytes.fromhex(d["bytes"]) or bytes.fromhex(d["bytes"])[0] != 0xC7:
                continue
            dv = read_u32(imm)
            lhs = d["op_str"].split(",", 1)[0].strip()
            reg = re.match(r"dword ptr \[([a-z]{2,3})", lhs)
            vt[a] = {"addr": hx(a), "bytes": d["bytes"], "op_str": d["op_str"],
                     "target_register": reg.group(1) if reg else "", "imm32": hx(imm),
                     "dword_at_imm32": hx(dv) if dv is not None else None,
                     "vtable_candidate": dv is not None and CODE_LO <= dv <= CODE_HI}
        if seen == 0:
            break
        pos = last_end if last_end and last_end > pos else pos + size

    calls = detail_at(TARGET_CALL)
    calls["is_deref_eax_disp0"] = calls["mnemonic"] == "call" and calls["op_str"].replace(" ", "") in ("dwordptr[eax]", "call[eax]")
    calls["static_read_note"] = "call target is loaded from memory at ecx at runtime; static file cannot resolve the object vtable pointer until ecx is bound to a concrete object"
    vt_sorted = [vt[k] for k in sorted(vt)]
    vc = [v for v in vt_sorted if v["vtable_candidate"]]
    positive = {"e8_inbound_count": len(sites), "ecx_def_chain_length": len(chain), "vtable_candidate_write_count": len(vc), "vtable_write_total": len(vt_sorted)}
    positive_nonzero_count = sum(1 for v in positive.values() if v > 0)
    negative = {"wrong_anchor_plus1_e8_count": counts[hx(FUNC_START + 1)],
                "wrong_anchor_plus2_e8_count": counts[hx(FUNC_START + 2)],
                "deadbeef_e8_count": counts[hx(0xDEADBEEF)],
                "wrong_byte_anchor_plus1_match": anchors["wrong_1"]["matches_expected"],
                "wrong_byte_anchor_plus2_match": anchors["wrong_2"]["matches_expected"]}
    ok = (anchors[hx(TARGET_MOV)]["match"] and anchors[hx(FUNC_END)]["match"]
          and positive_nonzero_count >= 3
          and negative["wrong_anchor_plus1_e8_count"] == 0 and negative["wrong_anchor_plus2_e8_count"] == 0
          and negative["deadbeef_e8_count"] == 0 and not negative["wrong_byte_anchor_plus1_match"]
          and not negative["wrong_byte_anchor_plus2_match"])

    result = {
        "meta": {"card": "S501-R501-A", "exe": "ra2bench/gamemd.exe", "exe_sha256": sha256_file(EXE),
                 "exe_size": len(raw), "script_sha256": sha256_file(os.path.abspath(__file__)),
                 "image_base": hx(image_base), "sections": sections,
                 "text_section": {"name": sec.Name.split(b"\0")[0].decode("ascii", "replace"), "va": hx(text_va), "size": hx(text_size)},
                 "lite_chunk_size": hx(CHUNK), "lite_chunks": chunks},
        "anchors": anchors,
        "function_decode": {"start": hx(FUNC_START), "end": hx(FUNC_END), "instruction_count": len(func), "instructions": func},
        "ecx_definition": {"window_start": hx(WINDOW_START), "target": hx(TARGET_MOV),
                           "last_write_before_target": last_write, "chain": chain, "source_class": source_class},
        "inbound_calls": {"target": hx(FUNC_START), "total": len(sites), "first12": site_views,
                          "class_counts": cc, "class_percent": {k: round(v * 100.0 / len(sites), 2) if sites else 0 for k, v in cc.items()}},
        "vtable_scan": {"card_rdata_range": [hx(CARD_RDATA_LO), hx(CARD_RDATA_HI)],
                        "scan_range": [hx(RDATA_LO), hx(RDATA_HI)], "code_range": [hx(CODE_LO), hx(CODE_HI)],
                        "range_note": "card rdata range retained in evidence; observed image-backed write immediates fall in the wider 0x401000-0x7df38d range",
                        "writes_total": len(vt_sorted), "candidate_count": len(vc), "writes": vt_sorted, "candidates_first8": vc[:8]},
        "virtual_call": calls,
        "controls": {"positive": positive, "positive_nonzero_count": positive_nonzero_count,
                     "negative": negative, "all_pass": ok}}
    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2, ensure_ascii=False)

    digest = {"exe_sha256": result["meta"]["exe_sha256"], "exe_size": len(raw), "image_base": hx(image_base),
              "func_instruction_count": len(func),
              "anchors": {"mov": anchors[hx(TARGET_MOV)]["match"], "ret": anchors[hx(FUNC_END)]["match"],
                          "entry_bytes": anchors["entry_" + hx(FUNC_START)]["actual"]},
              "ecx_last_write": last_write, "ecx_chain_len": len(chain), "ecx_source_class": source_class,
              "ecx_chain_classes": classes, "inbound_total": len(sites), "inbound_first12": site_views,
              "inbound_class_counts": cc, "inbound_class_percent": result["inbound_calls"]["class_percent"],
              "vtable_writes_total": len(vt_sorted), "vtable_candidate_count": len(vc),
              "vtable_candidates_first8": vc[:8],
              "virtual_call": {k: calls[k] for k in ("addr", "bytes", "mnemonic", "op_str", "is_deref_eax_disp0")},
              "controls": result["controls"], "result_file": OUT}
    print(json.dumps(digest, indent=2, ensure_ascii=False))
    return 0 if ok else 3


if __name__ == "__main__":
    sys.exit(main())
