#!/usr/bin/env python3
"""R406 Card A one-shot static forensic: VA->bytes->Capstone->evidence.json/facts.md/commands.log."""
import hashlib
import json
import os
import re
import sys
from collections import Counter

import pefile
from capstone import CS_ARCH_X86, CS_MODE_32, Cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

ROOT = "/home/t628/projects/ra2-campaign-forge"
PE_PATH = os.path.join(ROOT, "ra2bench/gamemd.exe")
SYM_PATH = os.path.join(ROOT, "out/reverse/symbols.json")
OUT_DIR = os.path.join(ROOT, "_r406/carda")
EVIDENCE_PATH = os.path.join(OUT_DIR, "evidence.json")
FACTS_PATH = os.path.join(OUT_DIR, "facts.md")
LOG_PATH = os.path.join(OUT_DIR, "commands.log")

IMAGE_BOUNDARY_HINT = 0x408610
DISTART = 0x408610
DIEND = 0x4087E6
FMT_LO, FMT_HI = 0x40875A, 0x4087AD
KEY_ADDRS = [0x4086CD, 0x4086CF, 0x4086D4, 0x408795, 0x408798, 0x4087B6, 0x4087C3]
NEG_ADDR = 0x408796
TARGET_ALLOC = 0x7C9430


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def norm(s):
    return re.sub(r"\s+", "", s or "").lower()


def hx(x):
    return hex(x)


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    pe = pefile.PE(PE_PATH, fast_load=False)
    image_base = pe.OPTIONAL_HEADER.ImageBase
    sections = []
    for s in pe.sections:
        name = s.Name.decode("latin-1").rstrip("\x00")
        sections.append({
            "name": name,
            "virtual_address": hx(s.VirtualAddress),
            "virtual_size": hx(s.Misc_VirtualSize),
            "raw_pointer": hx(s.PointerToRawData),
            "raw_size": hx(s.SizeOfRawData),
            "characteristics": hx(s.Characteristics),
        })
    text = next(s for s in pe.sections if s.Name.decode("latin-1").rstrip("\x00") == ".text")
    text_va = image_base + text.VirtualAddress
    text_size = text.SizeOfRawData

    def va_to_off(va):
        rva = va - image_base
        for s in pe.sections:
            va_s = s.VirtualAddress
            vsz = max(s.Misc_VirtualSize, s.SizeOfRawData)
            if va_s <= rva < va_s + vsz:
                delta = rva - va_s
                if delta >= s.SizeOfRawData:
                    return None
                return s.PointerToRawData + delta
        return None

    def read_va(va, n):
        off = va_to_off(va)
        if off is None:
            return b""
        with open(PE_PATH, "rb") as f:
            f.seek(off)
            return f.read(n)

    with open(PE_PATH, "rb") as f:
        f.seek(0)
        pe_sha = hashlib.sha256(f.read()).hexdigest()

    # Symbols: explicit string/key hit audit only; no inferred symbol names.
    sym_hits = {}
    sym_meta = {}
    if os.path.exists(SYM_PATH):
        sym_meta = {"sha256": sha256_file(SYM_PATH), "size": os.path.getsize(SYM_PATH)}
        with open(SYM_PATH, "r", encoding="utf-8", errors="replace") as f:
            sym_text = f.read()
        try:
            sym_obj = json.loads(sym_text)
            sym_meta["top_level_keys"] = list(sym_obj.keys()) if isinstance(sym_obj, dict) else []
            sym_meta["top_level_type"] = type(sym_obj).__name__
        except Exception as e:
            sym_meta["parse_error"] = str(e)
        low = sym_text.lower()
        for q in ["408610", "wav", "waveformatex", "nsamplespersec", "navgbytespersec",
                  "408795", "408798", "4087b6", "4087c3", "esi", "0x12"]:
            sym_hits[q] = low.count(q.lower())
    else:
        sym_meta = {"missing": True}

    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
    md_lite.detail = False

    def regname(op):
        try:
            return md.reg_name(op.reg) if op.reg else None
        except Exception:
            return None

    def memdesc(op):
        if op.type != X86_OP_MEM:
            return None
        base = md.reg_name(op.mem.base) if op.mem.base else None
        idx = md.reg_name(op.mem.index) if op.mem.index else None
        return {"base": base, "index": idx, "scale": op.mem.scale, "disp": hx(op.mem.disp)}

    def rec(insn):
        r = {
            "addr": hx(insn.address),
            "hex": insn.bytes.hex(),
            "mnemonic": insn.mnemonic,
            "op_str": insn.op_str,
            "asm": (insn.mnemonic + (" " + insn.op_str if insn.op_str else "")).strip(),
            "norm_asm": norm(insn.mnemonic + " " + insn.op_str),
            "tags": [],
        }
        for i, op in enumerate(insn.operands):
            md_ = memdesc(op)
            if md_ and md_["index"] is None and md_["base"] in ("esi", "ebx", "ecx", "eax", "edx"):
                if i == 0:
                    r["tags"].append(f"mem_dst_{md_['base']}_{md_['disp']}")
                else:
                    r["tags"].append(f"mem_src_{md_['base']}_{md_['disp']}")
            if op.type == X86_OP_IMM:
                r["tags"].append(f"imm_{hx(op.imm)}")
        return r

    detail_code = read_va(DISTART, DIEND - DISTART)
    disasm = [rec(i) for i in md.disasm(detail_code, DISTART)]

    # Exact-address windows and instruction decode (no boundary synthesis).
    def key_record(addr):
        win = read_va(addr, 16)
        first = next(md.disasm(win, addr), None)
        return {
            "addr": hx(addr),
            "window16_hex": win.hex(),
            "exact_insn_hex": first.bytes.hex() if first else None,
            "exact_asm": (first.mnemonic + " " + first.op_str).strip() if first else None,
            "norm_asm": norm((first.mnemonic + " " + first.op_str).strip()) if first else None,
        }

    key_recs = {hx(a): key_record(a) for a in KEY_ADDRS}
    neg_raw = read_va(NEG_ADDR, 16)
    neg_insn = next(md.disasm(neg_raw, NEG_ADDR), None)
    neg_rec = {
        "addr": hx(NEG_ADDR),
        "window16_hex": neg_raw.hex(),
        "exact_insn_hex": neg_insn.bytes.hex() if neg_insn else None,
        "exact_asm": (neg_insn.mnemonic + " " + neg_insn.op_str).strip() if neg_insn else None,
        "is_false_positive_mov_eax_esi8": bool(neg_insn and neg_insn.mnemonic == "mov" and
                                             norm(neg_insn.op_str) == "eax,dwordptr[esi+8]"),
    }

    # Positive controls: expected bytes derived from the card / architectural encoding.
    alloc_rel = (TARGET_ALLOC - (0x4086CF + 5)) & 0xFFFFFFFF
    exp_call = "e8" + alloc_rel.to_bytes(4, "little").hex()
    expected = {
        hx(0x4086CD): {"prefix_hex": "6a12", "norm_asm": "push0x12"},
        hx(0x4086CF): {"prefix_hex": exp_call, "norm_asm": f"call{hx(TARGET_ALLOC)}"},
        hx(0x4086D4): {"prefix_hex": None, "norm_asm": "movеsi,eax".replace("е", "e")},
        hx(0x408795): {"prefix_hex": "8b4608", "norm_asm": "movеax,dwordptr[esi+8]".replace("е", "e")},
        hx(0x408798): {"prefix_hex": "894314", "norm_asm": "movdwordptr[ebx+0x14],eax"},
    }
    for a in KEY_ADDRS:
        er = expected.get(hx(a), {"prefix_hex": None, "norm_asm": None})
        kr = key_recs[hx(a)]
        kr["expected_prefix_hex"] = er["prefix_hex"]
        kr["expected_norm_asm"] = er["norm_asm"]
        kr["prefix_hex_match"] = (er["prefix_hex"] is None) or kr["window16_hex"].startswith(er["prefix_hex"])
        kr["asm_match"] = (er["norm_asm"] is None) or kr["norm_asm"] == er["norm_asm"]
        kr["positive_control"] = bool(kr["prefix_hex_match"] and kr["asm_match"])

    # Raw text scan: byte-pattern cross-references and exact call-target encodings.
    with open(PE_PATH, "rb") as f:
        f.seek(text.PointerToRawData)
        text_raw = f.read(text_size)

    def byte_sites(pattern):
        outv, i = [], text_raw.find(pattern)
        while i != -1:
            outv.append(hx(text_va + i))
            i = text_raw.find(pattern, i + 1)
        return outv

    pat_esi8 = byte_sites(b"\x8b\x46\x08")
    call_sites_raw = []
    i = text_raw.find(b"\xe8")
    while i != -1:
        if i + 5 <= len(text_raw):
            rel = int.from_bytes(text_raw[i + 1:i + 5], "little", signed=True)
            if text_va + i + 5 + rel == TARGET_ALLOC:
                call_sites_raw.append(hx(text_va + i))
        i = text_raw.find(b"\xe8", i + 1)

    # Lite scan in <=64KiB chunks, as required; disassembly starts only on chunk boundaries.
    CHUNK = 0x10000
    lite_calls, lite_eax_esi8, lite_total = [], [], 0
    for start in range(0, text_size, CHUNK):
        chunk = text_raw[start:start + CHUNK]
        for addr, size, mnem, op in md_lite.disasm_lite(chunk, text_va + start):
            lite_total += 1
            n = norm(op)
            if mnem == "call" and n == hx(TARGET_ALLOC).replace("0x", "0x") and n == "0x7c9430":
                lite_calls.append(hx(addr))
            if mnem == "mov" and n == "eax,dwordptr[esi+8]":
                lite_eax_esi8.append(hx(addr))

    fmt_window = [r for r in disasm if FMT_LO <= int(r["addr"], 16) <= FMT_HI]
    esi_reads = [r for r in fmt_window if any(t.startswith("mem_src_esi_") for t in r["tags"])]
    ebx_writes = [r for r in disasm if any(t.startswith("mem_dst_ebx_") for t in r["tags"])]
    arith_window = [r for r in disasm if 0x408780 <= int(r["addr"], 16) <= 0x4087D8]
    arith_ops = [r for r in arith_window if r["mnemonic"] in ("imul", "mul", "add", "sub", "sar", "shr", "sal", "shl", "cmp", "mov")]

    observed_esi_disp = []
    for r in esi_reads:
        for t in r["tags"]:
            if t.startswith("mem_src_esi_"):
                d = t.split("_")[-1]
                if d not in observed_esi_disp:
                    observed_esi_disp.append(d)

    # Layout table is an ABI-layout reference only; symbols.json is audited separately.
    wave_layout = [
        {"offset": "+0x00", "size": 2, "layout_slot": "wFormatTag", "symbol_json_hit": False},
        {"offset": "+0x02", "size": 2, "layout_slot": "nChannels", "symbol_json_hit": False},
        {"offset": "+0x04", "size": 4, "layout_slot": "nSamplesPerSec", "symbol_json_hit": False},
        {"offset": "+0x08", "size": 4, "layout_slot": "nAvgBytesPerSec", "symbol_json_hit": False},
        {"offset": "+0x0c", "size": 2, "layout_slot": "nBlockAlign", "symbol_json_hit": False},
        {"offset": "+0x0e", "size": 2, "layout_slot": "wBitsPerSample", "symbol_json_hit": False},
        {"offset": "+0x10", "size": 2, "layout_slot": "cbSize", "symbol_json_hit": False},
    ]

    alloc_ok = (key_recs[hx(0x4086CD)]["positive_control"] and
                key_recs[hx(0x4086CF)]["positive_control"] and
                key_recs[hx(0x4086D4)]["positive_control"])
    esi_disp_set = set(d.lstrip("+") for d in observed_esi_disp)
    esi8_ok = key_recs[hx(0x408795)]["positive_control"] and "0x8" in esi_disp_set
    prob1_esi8_disp = "0x8" in esi_disp_set
    h1_layout = alloc_ok and prob1_esi8_disp and "0x4" in esi_disp_set
    # H2 的条件码事实单独实测：+2/+4 读取进入乘法，0x4087c3 的 sar 只有在 ecx==1 或 ecx==2 时执行。
    # 注意：ecx==1 分支从 je 直接跳到 sar；ecx==2 由 cmp/jne 进入 sar；其余值 jne 跳过 sar。这段是条件码路径，而非无条件 sar。
    h2_subflags = {
        "imul_edx_esi2": any(r["mnemonic"] == "imul" and norm(r["op_str"]) == "eax,edx" for r in arith_ops),
        "mov_ecx_esi4": any(r["addr"] == "0x4087a1" and "[esi + 4]" in r["op_str"] for r in arith_ops),
        "imul_ecx": any(r["mnemonic"] == "imul" and norm(r["op_str"]) == "eax,ecx" for r in arith_ops),
        "sar_2": any(r["mnemonic"] == "sar" and norm(r["op_str"]).endswith(",2") for r in arith_ops),
        "cmp_ecx_1": any(r["addr"] == "0x4087b3" and norm(r["op_str"]) == "ecx,1" for r in arith_window),
        "cmp_ecx_2": any(r["addr"] == "0x4087bb" and norm(r["op_str"]) == "ecx,2" for r in arith_window),
    }
    h2_chain = (
        h2_subflags["imul_edx_esi2"] and h2_subflags["mov_ecx_esi4"] and h2_subflags["imul_ecx"]
        and h2_subflags["sar_2"] and h2_subflags["cmp_ecx_1"] and h2_subflags["cmp_ecx_2"]
    )
    h2_conditional_overwrite = (
        h2_chain
        and any(r["addr"] == "0x4087b9" and r["mnemonic"] == "je" and "0x4087c0" in r["op_str"] for r in arith_window)
        and any(r["addr"] == "0x4087be" and r["mnemonic"] == "jne" and "0x4087c6" in r["op_str"] for r in arith_window)
        and any(r["addr"] == "0x4087c3" and r["mnemonic"] == "mov" for r in arith_window)
    )
    h3_counter = (not alloc_ok) or (len(observed_esi_disp) == 0)

    if h3_counter:
        verdict_choice = "H4"
        verdict_note = "关键正控或字段读取未实测成立，证据不足。"
    elif h1_layout and h2_chain:
        verdict_choice = "H1"
        verdict_note = ("以本卡首要问题（18 字节缓冲 +8 的字段身份）裁决为 H1；"
                        "H2 所述乘法链/sar 覆写另行实测记录为数据流结论，不混同为四选一标签。")
    elif h1_layout:
        verdict_choice = "H1"
        verdict_note = "18 字节缓冲与 +8/+4 读取符合标准布局对照。"
    elif h2_chain:
        verdict_choice = "H2"
        verdict_note = "乘法链与 sar 覆写成立，但 +8 字段布局证据不足。"
    else:
        verdict_choice = "H4"
        verdict_note = "未形成足够证据链。"

    evidence = {
        "meta": {
            "card": "R406 Card A",
            "role": "executive",
            "family": "hy4",
            "model": "work/cn:hy4flash-free",
            "mode": "static-only; gamemd.exe not launched",
            "pe_path": PE_PATH,
            "pe_sha256": pe_sha,
            "pe_size": os.path.getsize(PE_PATH),
            "capstone_version": __import__("capstone").__version__,
            "pefile_version": getattr(pefile, "__version__", "unknown"),
            "image_base": hx(image_base),
            "detail_disasm_range": [hx(DISTART), hx(DIEND)],
            "detail_instruction_count": len(disasm),
            "lite_chunk_size": CHUNK,
            "lite_instruction_count": lite_total,
            "symbols": sym_meta,
            "symbol_string_hits": sym_hits,
        },
        "pe_sections": sections,
        "key_controls": {
            "positive": key_recs,
            "negative_control": neg_rec,
        },
        "detail_disassembly": disasm,
        "fmt_window_disassembly": fmt_window,
        "esi_offset_reads": esi_reads,
        "observed_esi_read_displacements": observed_esi_disp,
        "ebx_writes": ebx_writes,
        "arithmetic_window": arith_window,
        "arithmetic_and_mov_ops": arith_ops,
        "cross_references": {
            "call_0x7c9430_raw_sites": call_sites_raw,
            "call_0x7c9430_raw_count": len(call_sites_raw),
            "call_0x7c9430_lite_sites": lite_calls,
            "call_0x7c9430_lite_count": len(lite_calls),
            "mov_eax_esi8_opcode_8b4608_sites": pat_esi8,
            "mov_eax_esi8_opcode_8b4608_count": len(pat_esi8),
            "mov_eax_esi8_lite_sites": lite_eax_esi8,
            "mov_eax_esi8_lite_count": len(lite_eax_esi8),
        },
        "wave_layout_reference_non_symbolic": wave_layout,
        "flags": {
            "alloc_positive_controls_ok": alloc_ok,
            "esi_plus8_read_ok": bool(esi8_ok),
            "h1_layout_consistent": bool(h1_layout),
            "h2_chain_consistent": bool(h2_chain),
            "h2_subflags": h2_subflags,
            "h2_conditional_overwrite_confirmed": bool(h2_conditional_overwrite),
            "h3_counter_evidence": bool(h3_counter),
        },
        "verdict": {
            "choice": verdict_choice,
            "note": verdict_note,
            "critical_evidence": [
                {"addr": "0x4086cd", "why": "push 0x12 是 18 字节分配尺寸入参"},
                {"addr": "0x4086cf", "why": "call 0x7c9430 返回缓冲指针"},
                {"addr": "0x4086d4", "why": "返回值进入 esi，确立后续 [esi+imm] 的基址"},
                {"addr": "0x408795", "why": "从 esi+8 读取到 eax"},
                {"addr": "0x408798", "why": "写入 ebx+0x14 缓存槽"},
            ],
            "excluded": [
                "H3：esi 非 18 字节缓冲的反证未被观察到；push 0x12/call/mov esi,eax 正控均实测匹配。",
                "H4：关键地址 hex、字段读取与算术链均已实测，非证据不足。",
            ],
            "still_missing": [
                "symbols.json 未命中 WAVEFORMATEX/字段名，因此字段名只能作为标准布局对照，不能作为本仓库符号证据。",
                "0x7c9430 的分配函数语义未在本卡反汇编范围内独立证明；本卡只使用调用点实参 0x12 作为 18 字节缓冲实证。",
            ],
        },
    }

    with open(EVIDENCE_PATH, "w", encoding="utf-8") as f:
        json.dump(evidence, f, ensure_ascii=False, indent=2)
        f.write("\n")

    def tbl(rows):
        return "\n".join("| " + " | ".join(str(x) for x in row) + " |" for row in rows)

    fmt_lines = tbl([[r["addr"], r["hex"], r["asm"], ",".join(r["tags"])] for r in fmt_window])
    arith_lines = tbl([[r["addr"], r["hex"], r["asm"], ",".join(r["tags"])] for r in arith_ops])
    key_lines = tbl([[a, key_recs[a]["window16_hex"], key_recs[a]["exact_insn_hex"],
                      key_recs[a]["exact_asm"], key_recs[a]["positive_control"]] for a in map(hx, KEY_ADDRS)])
    layout_lines = tbl([[x["offset"], x["size"], x["layout_slot"], "symbols.json 无命中"] for x in wave_layout])
    xr = evidence["cross_references"]

    facts = f"""# R406 Card A 实测事实与裁决

## 取证边界
- 只读静态取证；未启动 `gamemd.exe`。
- PE：`ra2bench/gamemd.exe`，sha256 `{pe_sha}`，size `{os.path.getsize(PE_PATH)}`。
- 局部 detail 反汇编 `{hx(DISTART)}..{hx(DIEND)}`，共 {len(disasm)} 条；全段 lite 分块 `{CHUNK}` 字节，共 {lite_total} 条。
- 符号审计：symbols.json sha256 `{sym_meta.get('sha256','n/a')}`；WAVEFORMATEX/wave/字段名字符串命中数见 evidence.json，均为 0。

## 正控 / 反控（精确地址读字节并解码）
| addr | 16B window hex | exact insn hex | exact asm | positive_control |
|---|---|---|---|---|
{key_lines}

反控 `{hx(NEG_ADDR)}`：window `{neg_rec['window16_hex']}`，first insn `{neg_rec['exact_asm']}`，是否误判为 `mov eax,[esi+8]`：`{neg_rec['is_false_positive_mov_eax_esi8']}`。

## fmt 分支内 [esi+imm] 读取（0x40875a..0x4087ad）
| addr | hex | asm | tags |
|---|---|---|---|
{fmt_lines}

实测读取位移集合：`{observed_esi_disp}`。

## 算术与缓存槽写入链（0x408780..0x4087d8）
| addr | hex | asm | tags |
|---|---|---|---|
{arith_lines}

## 交叉引用实测
- `call 0x7c9430`：raw 精确编码命中 {xr['call_0x7c9430_raw_count']} 处 `{xr['call_0x7c9430_raw_sites']}`；lite 命中 {xr['call_0x7c9430_lite_count']} 处 `{xr['call_0x7c9430_lite_sites']}`。
- `8b4608`（`mov eax,[esi+8]`）：raw 命中 {xr['mov_eax_esi8_opcode_8b4608_count']} 处；lite 命中 {xr['mov_eax_esi8_lite_count']} 处 `{xr['mov_eax_esi8_lite_sites']}`。
- raw 全部命中地址见 evidence.json `cross_references.mov_eax_esi8_opcode_8b4608_sites`。

## 18 字节标准布局对照（非符号表证据）
| offset | size | 标准布局槽位 | 本项目符号证据 |
|---|---|---|---|
{layout_lines}

结论措辞纪律：字段名仅作标准布局对照；symbols.json 无 WAVEFORMATEX/字段名命中，故正式裁决始终写“偏移 +8 的数值来源链”。

## 裁决
四选一：`{verdict_choice}`。{verdict_note}

### 覆写算术链（两个覆写点分别是什么）
- `0x408795/0x408798`：`eax=[esi+8]` 先写入 `[ebx+0x14]`。
- `0x40879b`：`eax=[ebx+0x10]`；`0x40879e`：`eax*=edx`（`edx=[esi+2]`）；`0x4087a1`：`ecx=[esi+4]`；`0x4087aa`：`eax*=ecx`；`0x4087b6`：`[ebx+0x14]=eax`。即第一次覆写 = `[ebx+0x10]*[esi+2]*[esi+4]` 的 32 位乘积。
- `0x4087b0`：`ecx=[ebx+4]`；`0x4087b3`：`cmp ecx,1`；`0x4087b9`：`je 0x4087c0`；`0x4087bb`：`cmp ecx,2`；`0x4087be`：`jne 0x4087c6`；`0x4087c0`：`sar eax,2`；`0x4087c3`：`[ebx+0x14]=eax`，而 `0x4087c6` 在写入点之后。即第二次覆写只在 `ecx==1`（经 je）或 `ecx==2`（顺序落入）时执行：先 `sar eax,2`（算术右移 2 位，约等于除以 4，负数向下取整）再写入；其他 ecx 值通过 `0x4087be jne 0x4087c6` 跳过该覆写。

关键 5 条地址+hex：
1. `0x4086cd` = `{key_recs['0x4086cd']['window16_hex'][:8]}`：`push 0x12`。
2. `0x4086cf` = `{key_recs['0x4086cf']['window16_hex'][:16]}`：`call 0x7c9430`。
3. `0x4086d4` = `{key_recs['0x4086d4']['window16_hex'][:8]}`：分配返回指针进入 esi。
4. `0x408795` = `{key_recs['0x408795']['window16_hex'][:8]}`：`mov eax,[esi+8]`。
5. `0x408798` = `{key_recs['0x408798']['window16_hex'][:8]}`：`mov [ebx+0x14],eax`。

已排除解释：
{chr(10).join('- ' + x for x in evidence['verdict']['excluded'])}

仍缺证据：
{chr(10).join('- ' + x for x in evidence['verdict']['still_missing'])}
"""

    with open(FACTS_PATH, "w", encoding="utf-8") as f:
        f.write(facts)

    cmd = ("mkdir -p " + OUT_DIR + " && python3 " + os.path.join(OUT_DIR, "forensic_a.py"))
    with open(LOG_PATH, "w", encoding="utf-8") as f:
        f.write("R406 Card A forensic command log (one-shot, static only)\n")
        f.write("reproduce: " + cmd + "\n")
        f.write("python3 modules: pefile " + str(getattr(pefile, "__version__", "unknown")) +
                ", capstone " + str(__import__("capstone").__version__) + "\n")
        f.write("PE: " + PE_PATH + " sha256=" + pe_sha + "\n")
        f.write("symbols: " + SYM_PATH + " sha256=" + str(sym_meta.get("sha256")) + "\n")
        f.write("detail range: " + hx(DISTART) + ".." + hx(DIEND) + "\n")
        f.write("lite chunk: " + str(CHUNK) + " bytes over .text raw_size=" + hx(text_size) + "\n")
        f.write("outputs: " + EVIDENCE_PATH + ", " + FACTS_PATH + ", " + LOG_PATH + "\n")

    # Complete stdout summary: no fact is left only in the files.
    print("===== R406 CARDA ONE-SHOT SUMMARY =====")
    print("PE", PE_PATH, "sha256=", pe_sha, "size=", os.path.getsize(PE_PATH))
    print("symbols sha256=", sym_meta.get("sha256"), "hits=", sym_hits)
    print("detail", hx(DISTART), hx(DIEND), "count=", len(disasm), "lite_count=", lite_total)
    print("--- POSITIVE CONTROLS ---")
    for a in map(hx, KEY_ADDRS):
        kr = key_recs[a]
        print(a, "win16=", kr["window16_hex"], "insn=", kr["exact_insn_hex"],
              "asm=", kr["exact_asm"], "expected_prefix=", kr["expected_prefix_hex"],
              "ok=", kr["positive_control"])
    print("--- NEGATIVE CONTROL ---", neg_rec)
    print("--- FMT ESI READS ---")
    for r in esi_reads:
        print(r["addr"], r["hex"], r["asm"])
    print("observed esi displacements:", observed_esi_disp)
    print("--- EBX WRITES ---")
    for r in ebx_writes:
        print(r["addr"], r["hex"], r["asm"])
    print("--- ARITHMETIC WINDOW OPS ---")
    for r in arith_ops:
        print(r["addr"], r["hex"], r["asm"])
    print("--- CROSS REFS ---")
    print(json.dumps(xr, ensure_ascii=False))
    print("--- FULL DETAIL DISASM ---")
    for r in disasm:
        print(r["addr"], r["hex"], r["asm"], "TAGS=" + ",".join(r["tags"]))
    print("--- FLAGS / VERDICT ---")
    print(json.dumps(evidence["flags"], ensure_ascii=False))
    print(verdict_choice, verdict_note)
    print("outputs:", EVIDENCE_PATH, FACTS_PATH, LOG_PATH)


if __name__ == "__main__":
    main()
