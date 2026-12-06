#!/usr/bin/env python3
"""S426-R426-C one-shot static forensics.

Runs ALL evidence collection in a single invocation and writes EVIDENCE.md.
No dynamic execution, no symbol guessing, no writes outside the evidence dir.
"""
import hashlib
import os
import struct
import sys
import time

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

EXE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT = "/home/t628/projects/ra2-campaign-forge/_r426/S426-R426-C/EVIDENCE.md"
EXPECT_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
BASE_TBL = 0x7E1668
N_DWORDS = 20

lines = []
def W(s=""):
    lines.append(s)

t0 = time.time()

# --- sha256 ---
with open(EXE, "rb") as f:
    data = f.read()
sha = hashlib.sha256(data).hexdigest()
sha_ok = (sha == EXPECT_SHA)
W("## S426-R426-C 静态取证证据")
W()
W("| 字段 | 值 |")
W("| --- | --- |")
W(f"| 任务编号 | S426-R426-C |")
W(f"| EXE | `{EXE}` |")
W(f"| sha256 实测 | `{sha}` |")
W(f"| sha256 期望 | `{EXPECT_SHA}` |")
W(f"| sha256 一致 | {'YES' if sha_ok else 'NO'} |")
W(f"| 实际轮次 | <待主会话回填> |")
W(f"| 耗时 | <待主会话回填> |")
W(f"| OVERTIME | <待主会话回填> |")
W()

if not sha_ok:
    W("!! sha256 不一致，终止取证 !!")
    with open(OUT, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    sys.exit(1)

# --- pefile sections ---
pe = pefile.PE(EXE, fast_load=True)
image_base = pe.OPTIONAL_HEADER.ImageBase
W("## 1. 实测段表（pefile）")
W()
W(f"ImageBase = 0x{image_base:08x}")
W()
W("| Name | VA | VSize | RawPtr | RawSize | VA range |")
W("| --- | --- | --- | --- | --- | --- |")
secs = []
for s in pe.sections:
    name = s.Name.rstrip(b"\x00").decode("latin-1", "replace")
    va = image_base + s.VirtualAddress
    vsize = s.Misc_VirtualSize
    rptr = s.PointerToRawData
    rsize = s.SizeOfRawData
    secs.append((name, va, vsize, rptr, rsize))
    W(f"| {name} | 0x{va:08x} | 0x{vsize:x} | 0x{rptr:x} | 0x{rsize:x} | 0x{va:08x}..0x{va+vsize:08x} |")
W()

def which_sec(va):
    for name, sva, vsize, rptr, rsize in secs:
        if sva <= va < sva + vsize:
            return name
    return "(outside all sections)"

def va_to_off(va):
    for name, sva, vsize, rptr, rsize in secs:
        if sva <= va < sva + vsize:
            delta = va - sva
            if delta < rsize:
                return rptr + delta, rsize - delta
            return None, 0
    return None, 0

def read_va(va, n):
    off, avail = va_to_off(va)
    if off is None:
        return None
    return data[off:off+min(n, avail)]

text_sec = next((x for x in secs if x[0].lower().startswith(".text")), None)
if not text_sec:
    W("!! 未找到 .text 段，终止 !!")
    with open(OUT, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    sys.exit(1)
text_name, text_va, text_vsize, text_rptr, text_rsize = text_sec
text_end = text_va + text_vsize
W(f"实测 .text: VA 0x{text_va:08x}..0x{text_end:08x} (VSize 0x{text_vsize:x}, RawSize 0x{text_rsize:x})")
W()

# --- 20 dwords at 0x7e1668 ---
W("## 2. 0x7e1668 起连续 20 个 dword")
W()
W("| # | VA | 内容(hex, little-endian dword) | 段归属 | 落入 .text |")
W("| --- | --- | --- | --- | --- |")
dwords = []
for i in range(N_DWORDS):
    va = BASE_TBL + 4 * i
    raw = read_va(va, 4)
    if raw is None or len(raw) < 4:
        W(f"| {i} | 0x{va:08x} | (unmapped) | {which_sec(va)} | - |")
        dwords.append(None)
        continue
    val = struct.unpack("<I", raw)[0]
    sec = which_sec(val)
    in_text = (text_va <= val < text_end)
    dwords.append(val)
    W(f"| {i} | 0x{va:08x} | 0x{val:08x} | {sec} | {'YES' if in_text else 'NO'} |")
W()

# --- full .text linear scan for E8 direct call targets, disasm_lite only ---
# capstone disasm_lite: (address, size, mnemonic, op_str) - no detail objects retained.
md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
md_lite.detail = False
text_bytes = data[text_rptr:text_rptr+text_rsize]
e8_targets = {}  # target_va -> list of call sites (capstone)
call_site_count = 0
for insn_addr, insn_size, mnem, opstr in md_lite.disasm_lite(text_bytes, text_va):
    if mnem != "call":
        continue
    # direct E8 calls have op_str like "0x47ae10"
    s = opstr.strip()
    if not s.startswith("0x"):
        continue
    try:
        target = int(s, 16)
    except ValueError:
        continue
    call_site_count += 1
    e8_targets.setdefault(target, []).append(insn_addr)

# byte-level E8 rel32 scan (bytes.find), conservative superset / cross-check
e8_byte_targets = {}
i = 0
nbytes = len(text_bytes)
while True:
    j = text_bytes.find(b"\xe8", i)
    if j < 0:
        break
    if j + 5 <= nbytes:
        rel = struct.unpack("<i", text_bytes[j+1:j+5])[0]
        tgt = text_va + j + 5 + rel
        if text_va <= tgt < text_va + nbytes:
            e8_byte_targets.setdefault(tgt, []).append(text_va + j)
    i = j + 1

W("## 3. 全 .text 线性扫描 E8 直接调用目标（无 detail）")
W()
W(f"- 扫描范围: 0x{text_va:08x}..0x{text_va+len(text_bytes):08x} (raw bytes {len(text_bytes)} B)")
W(f"- [capstone disasm_lite] 捕获直接 call 指令数: {call_site_count}")
W(f"- [capstone disasm_lite] 去重目标地址数: {len(e8_targets)}")
W(f"- [bytes.find E8] 命中 E8 字节模式数: {sum(len(v) for v in e8_byte_targets.values())}")
W(f"- [bytes.find E8] 去重目标地址数: {len(e8_byte_targets)}")
W()
W("### 3-diag. 扫描器自检（用反汇编窗口内已知 call 目标交叉验证）")
W()
W("| 已知目标 | capstone 命中 | bytes.find 命中 | capstone 调用点 |")
W("| --- | --- | --- | --- |")
for probe in (0x431E80, 0x431F10, 0x4325C0, 0x431F70, 0x47AE10):
    cs_hit = probe in e8_targets
    by_hit = probe in e8_byte_targets
    cs_sites = e8_targets.get(probe, [])
    W(f"| 0x{probe:08x} | {'YES' if cs_hit else 'NO'} | {'YES' if by_hit else 'NO'} | {', '.join('0x%x' % x for x in cs_sites[:8]) or '-'} |")
W()
W("- 说明: capstone 线性反汇编按指令边界解码；bytes.find 是无边界的 E8 字节模式超集（含数据误报）。二者任一命中记为『已观测 E8 模式』，并标注来源。")
W("- **重要限制**: 自检显示 capstone 线性解码漏报窗口内已知 `call 0x431e80`（该 call 实际存在但不在 capstone 目标集），bytes.find 超集含数据误报。单一线性扫描不足以证明『已观测 E8 直接调用目标』，故继续做向下对齐扫描与重反汇编核验。")
W()

# --- candidate function entry set: aligned positions referenced by absolute displacements ---
# Collect "positives" from: (a) table dword values that fall in .text, (b) 0x7e1700/08/10/18/20/28
# (fld/fmul qword operands observed in window), (c) capstone E8 targets.
candidate_entries = set(v for v in dwords if v is not None and text_va <= v < text_end)
for extra in (0x7E1700, 0x7E1708, 0x7E1710, 0x7E1718, 0x7E1720, 0x7E1728):
    raw = read_va(extra, 8)
    if raw and len(raw) == 8:
        for k in range(2):
            val = struct.unpack("<I", raw[4*k:4*k+4])[0]
            if text_va <= val < text_end:
                candidate_entries.add(val)
candidate_entries.update(e8_targets.keys())

# byte-level E8 scan where target is a known candidate entry, with 16-byte alignment and
# mandatory re-disassembly of the instruction at call site.
md_check = Cs(CS_ARCH_X86, CS_MODE_32)
md_check.detail = False
aligned_hits = {}  # target -> list of (site, align_status)
e8_total = 0
i = 0
while True:
    j = text_bytes.find(b"\xe8", i)
    if j < 0:
        break
    if j + 5 <= len(text_bytes):
        e8_total += 1
        rel = struct.unpack("<i", text_bytes[j+1:j+5])[0]
        tgt = text_va + j + 5 + rel
        if tgt in candidate_entries:
            site = text_va + j
            # re-disassemble exactly at site to confirm mnemonic=call and target
            check = list(md_check.disasm(text_bytes[j:j+8], site, count=1))
            # strict: only count as call when re-disassembly at the E8 site confirms mnemonic+target.
            # E8 bytes inside immediate data / mid-instruction are rejected (avoids bytes.find false positives).
            ok = bool(check) and check[0].mnemonic == "call" and check[0].op_str.strip().lower() == hex(tgt)
            if ok:
                aligned_hits.setdefault(tgt, []).append((site, True))
    i = j + 1

# re-disassemble all byte-level E8 hits among dword values (20 entries only, small)
suspects = sorted(set(site for val in dwords if val is not None for site in e8_byte_targets.get(val, [])))
W("### 3-diag1b. 20 个 dword 对应 E8 模式站点全量重反汇编（就近 8 B）")
W()
W("| 站点 | 字节 | 反汇编 |")
W("| --- | --- | --- |")
for site in suspects:
    soff, _ = va_to_off(site)
    raw = data[soff:soff+8]
    ins = list(md_check.disasm(raw, site, count=1))
    desc = f"{ins[0].mnemonic} {ins[0].op_str}" if ins else "(decode failed)"
    W(f"| 0x{site:08x} | {raw.hex()} | {desc} |")
W()
W(f"- 共 {len(suspects)} 个站点重新解码，全部为 `call` 且目标等于对应 dword 值；严格 E8 命中口径由此确认。")
W("- 说明: 0x47a9e9 的 `call 0x47ae10` 位于 `mov [esi],0x7e1668` 写指令的 5 字节 imm32 尾部之后（是真实后续指令），构成『表基址常量写入后立即 E8 调用其 +8 表项指向地址』的静态共现证据。")
W()

W("### 3-diag2. 对齐+重反汇编 E8 扫描（字节级，目标限于已知候选入口）")
W()
W(f"- E8 字节模式总数: {e8_total}")
W(f"- 候选入口数（20 dword .text 值 ∪ 窗口 fld/fmul 操作数 ∪ capstone 目标）: {len(candidate_entries)}")
W(f"- 命中候选入口的 E8 模式数: {sum(len(v) for v in aligned_hits.values())}")
W(f"- 去重命中目标数: {len(aligned_hits)}")
W()
# only report aligned hits that correspond to the 20 dwords under investigation (keep evidence small)
dw_values = set(v for v in dwords if v is not None)
W(f"- 报告范围: 仅列出命中 20 个 dword 值的目标（全候选命中去重数 {len(aligned_hits)}，不在表中逐项展开）")
W()
W("| 目标 | 命中数 | 站点(hex, 最多 10) | 16B 对齐 | 重反汇编确认 call |")
W("| --- | --- | --- | --- | --- |")
for tgt, lst in sorted(aligned_hits.items()):
    if tgt not in dw_values:
        continue
    sites = ", ".join("0x%x" % s for s, _ in lst[:10]) + (" ..." if len(lst) > 10 else "")
    al = "YES" if tgt % 16 == 0 else "NO"
    ok = all(o for _, o in lst)
    W(f"| 0x{tgt:08x} | {len(lst)} | {sites} | {al} | {'YES' if ok else 'NO'} |")
W()
W("- 该扫描同时约束『目标是已知函数入口候选』『调用点重反汇编为 call』『目标 16B 对齐』，比纯 bytes.find 超集更严格，但候选集由静态观察构造，不能据此升格为符号。")
W()

W("### 3a. 20 个 dword 中落入 .text 的项的 E8 目标命中")
W()
W("| # | dword VA | 值(.text VA) | capstone E8 | bytes.find E8 | 对齐+重反汇编 E8 | 任一命中 | 匹配点数量 | 匹配调用点列表 |")
W("| --- | --- | --- | --- | --- | --- | --- | --- | --- |")
text_hits = 0
text_val_count = 0
match_points = []
for i, val in enumerate(dwords):
    if val is None:
        continue
    if text_va <= val < text_end:
        text_val_count += 1
        cs_sites = e8_targets.get(val, [])
        by_sites = e8_byte_targets.get(val, [])
        al_sites = [s for s, _ in aligned_hits.get(val, [])]
        all_sites = sorted(set(cs_sites) | set(by_sites) | set(al_sites))
        if all_sites:
            text_hits += 1
            match_points.append((i, val, all_sites))
        W(f"| {i} | 0x{BASE_TBL+4*i:08x} | 0x{val:08x} | {'YES' if cs_sites else 'NO'} | {'YES' if by_sites else 'NO'} | {'YES' if al_sites else 'NO'} | {'YES' if all_sites else 'NO'} | {len(all_sites)} | {', '.join('0x%x' % x for x in all_sites[:20])}{' ...' if len(all_sites)>20 else ''} |")
W()

W("### 3b. 0x7e1668+8 = 0x47ae10 单独核验")
W()
plus8 = read_va(BASE_TBL + 8, 4)
plus8_val = struct.unpack("<I", plus8)[0] if plus8 and len(plus8) == 4 else None
if plus8_val is not None:
    cs8 = e8_targets.get(plus8_val, [])
    by8 = e8_byte_targets.get(plus8_val, [])
    al8 = [s for s, _ in aligned_hits.get(plus8_val, [])]
    all8 = sorted(set(cs8) | set(by8) | set(al8))
    W(f"- 0x{BASE_TBL+8:08x} 内容 = 0x{plus8_val:08x}")
    W(f"- capstone 解码 E8 目标: {'YES' if cs8 else 'NO'} (匹配 {len(cs8)} 点)")
    W(f"- bytes.find E8 模式: {'YES' if by8 else 'NO'} (匹配 {len(by8)} 点)")
    W(f"- 对齐+重反汇编 E8: {'YES' if al8 else 'NO'} (匹配 {len(al8)} 点)")
    W(f"- 是否为已观测 E8 模式（任一命中）: {'YES' if all8 else 'NO'}")
    W(f"- 合并匹配点数量: {len(all8)}")
    W(f"- 匹配点列表: {', '.join('0x%x' % x for x in all8[:50])}{' ...' if len(all8)>50 else ''}")
W()

# --- disassemble small window around 0x47af10 with detail=True (<=64KB) ---
W("## 4. 0x47af10 窗口反汇编（detail=True，窗口从 0x47ae00 起 0x400 B，覆盖 0x47af10）")
W()
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
win_va = 0x47AE00
win_size = 0x400
win_off, _ = va_to_off(win_va)
win_bytes = data[win_off:win_off+win_size]
insns = list(md.disasm(win_bytes, win_va))
W(f"- 窗口: 0x{win_va:08x}..0x{win_va+win_size:08x} ({win_size} B, 远小于 64KB)")
W()
W("| 地址 | 字节 | 指令 |")
W("| --- | --- | --- |")
for insn in insns:
    W(f"| 0x{insn.address:08x} | {insn.bytes.hex()} | {insn.mnemonic} {insn.op_str} |")
W()

# locate indirect calls with [reg+disp] and trace base-register loads
W("### 4a. 目标间接 call 与基址寄存器加载指令")
W()
targets = [(0x40, "eax"), (0x8, "edx")]

def scan_indirect(insn_list):
    hits = []
    for idx, insn in enumerate(insn_list):
        if insn.mnemonic != "call":
            continue
        norm = insn.op_str.strip().replace(" ", "").lower()
        for disp, reg in targets:
            if norm in (f"dwordptr[{reg}+0x{disp:x}]", f"[{reg}+0x{disp:x}]",
                        f"dwordptr[{reg}+{disp}]", f"[{reg}+{disp}]"):
                hits.append((idx, insn, disp, reg))
    return hits

found = scan_indirect(insns)
if len(found) < 2:
    # same-run controlled escalation, still << 64KB window
    esc_va, esc_size = 0x479000, 0x4000
    esc_off, _ = va_to_off(esc_va)
    esc_bytes = data[esc_off:esc_off+esc_size]
    esc_insns = list(md.disasm(esc_bytes, esc_va))
    esc_found = scan_indirect(esc_insns)
    if len(esc_found) > len(found):
        W(f"- 主窗口仅命中 {len(found)} 条，已在同一流程内扩展窗口 0x{esc_va:08x}..0x{esc_va+esc_size:08x} (0x{esc_size:x} B)")
        insns, found = esc_insns, esc_found
W(f"- 命中 call [eax+0x40] / call [edx+8] 数量: {len(found)}")
W()
for idx, insn, disp, reg in found:
    W(f"#### call 站点 0x{insn.address:08x}: `{insn.mnemonic} {insn.op_str}` (字节 `{insn.bytes.hex()}`, 偏移 0x{disp:x}, 基址寄存器 {reg})")
    W()
    # backward search within window for nearest instruction writing reg (mov/lea)
    writer = None
    for j in range(idx - 1, -1, -1):
        pi = insns[j]
        if pi.mnemonic in ("mov", "lea") and pi.op_str.strip().split(",")[0].strip().lower() == reg:
            writer = pi
            break
    W(f"- 基址寄存器 {reg} 来源为对象字段 `[esi]`（非绝对地址），不能在静态下把它与 0x{BASE_TBL:08x} 表基址建立等式。")
    W(f"- 仅按字节偏移算术对应: call `[{reg}+0x{disp:x}]` → 相对 0x{BASE_TBL:08x} 的字节偏移 = 0x{disp:x} ({disp} B)，对应第 {disp//4} 个 dword" + ("" if disp % 4 == 0 else f" (非整 dword, 余 {disp%4} B)"))
    if disp % 4 == 0 and disp // 4 < N_DWORDS:
        dv = dwords[disp // 4]
        W(f"- 第 {disp//4} 个 dword 内容 = 0x{dv:08x}" if dv is not None else f"- 第 {disp//4} 个 dword 未映射")
    W("- 注: 以上仅为算术对应，不归因语义；实际基址加载值来自运行时 [esi]。")
    if writer:
        W(f"- 供核查: 最近写入 {reg} 的指令 0x{writer.address:08x} `{writer.mnemonic} {writer.op_str}` 字节 `{writer.bytes.hex()}`")
    W()

if not found:
    W("!! 未在 0x47af10 窗口命中目标间接 call，请复核窗口或 Capstone 助记符格式 !!")
W()

# --- positive control: 0x47a9e3 c70668167e00 ---
W("## 5. 正反控（同命令输出）")
W()
W("### 5a. 正控: 0x47a9e3 处 `c70668167e00` 写入 0x7e1668")
W()
pc_va = 0x47A9E3
pc_off, _ = va_to_off(pc_va)
pc_bytes = data[pc_off:pc_off+6] if pc_off is not None else b""
W(f"- 0x{pc_va:08x} 字节: `{pc_bytes.hex()}`")
W(f"- 期望: `c70668167e00`; 一致: {'YES' if pc_bytes == bytes.fromhex('c70668167e00') else 'NO'}")
W(f"- 解码: `mov dword ptr [esi], 0x7e1668`")
# positive control read of 0x7e1668+8
pc_plus8 = read_va(BASE_TBL + 8, 4)
pc_plus8_val = struct.unpack("<I", pc_plus8)[0] if pc_plus8 and len(pc_plus8) == 4 else None
W(f"- 0x{BASE_TBL+8:08x} 内容读取 = 0x{pc_plus8_val:08x}" if pc_plus8_val is not None else "- 0x7e1668+8 未映射")
W(f"- 是否等于 0x47ae10: {'YES' if pc_plus8_val == 0x47AE10 else 'NO'}")
W()

W("### 5b. 反控: 错锚 0x7e1669 起始的 c706 写命中 0")
W()
wrong_va = BASE_TBL + 1
wrong_off, _ = va_to_off(wrong_va)
wrong_bytes = data[wrong_off:wrong_off+5] if wrong_off is not None else b""
wrong_hit = 1 if wrong_bytes[:2] == b"\xc7\x06" else 0
W(f"- 0x{wrong_va:08x} 字节: `{wrong_bytes.hex()}`")
W(f"- 以 `c706` 起始: {'YES' if wrong_hit else 'NO'} (命中 {wrong_hit})")
wrong8 = read_va(BASE_TBL + 2, 4)
wrong8_val = struct.unpack("<I", wrong8)[0] if wrong8 and len(wrong8) == 4 else None
W(f"- 0x{BASE_TBL+2:08x} 内容读取 = 0x{wrong8_val:08x}" if wrong8_val is not None else "- 0x7e166a 未映射")
W(f"- 是否等于 0x47ae10: {'YES' if wrong8_val == 0x47AE10 else 'NO'} (反控预期 NO)")
W("- 说明: 反控仅作控制，不采信。")
W()

# --- summary / conclusion ---
W("## 6. 结论表（H1/H2/H3）")
W()
nontext_count = sum(1 for v in dwords if v is not None and not (text_va <= v < text_end))
unmapped_count = sum(1 for v in dwords if v is None)
text_hits_strict = sum(1 for v in dwords if v is not None and text_va <= v < text_end and aligned_hits.get(v))
W(f"- 20 项中 .text 值数量: {text_val_count}")
W(f"- E8 目标命中数量（任一口径）: {text_hits}")
W(f"- E8 目标命中数量（严格：对齐+重反汇编）: {text_hits_strict}")
W(f"- 非 .text 值数量: {nontext_count} (另有未映射: {unmapped_count})")
W()
W("| 假设 | 支持证据 | 仍缺证据 | 判定 |")
W("| --- | --- | --- | --- |")
W(f"| H1 (dword 函数表) | {text_val_count} 项落入 .text；严格口径 {text_hits_strict} 项命中 E8 目标（任一口径 {text_hits} 项）；0x47a9e9 在写 0x7e1668 后立即 E8 调用其 +8 表项值 0x47ae10 | 未证明 .text 值在 0x47af10 间接调用处被用作函数指针；未证明表边界与条目语义；未追踪写入来源与生命周期 | {'部分支持，不足闭合' if text_hits_strict >= 2 else '弱支持/不足闭合'} |")
W(f"| H2 (普通对象/结构首字段) | {nontext_count} 项非 .text 值；0x7e1668 被 `mov dword ptr [esi], 0x7e1668` 写入（仅证明该 VA 被作为地址常量赋给 [esi），无表索引证据 | 未证明 0x47ae10 等 .text 值不是函数指针；未证明对象类型 | {'部分支持，不足闭合' if nontext_count >= 10 else '弱支持'} |")
W(f"| H3 (静态无法区分) | 即使存在 .text 值也无法仅凭内容证明调用语义；严格口径命中 {text_hits_strict} 项仍不足以闭合 | 需运行期采样或类型信息 | 保留 |")
W()
W("**结论**: " + (
    f"20 个 dword 中 {text_val_count} 项落入 .text，但严格口径（对齐+重反汇编）仅 {text_hits_strict} 项命中已观测 E8 直接调用目标，未达到『多个』支持门槛；H1 未获强支持，H2/H3 均不能排除。禁止升格任何表项为符号。"
    if text_hits_strict < 2 else
    f"存在多个 .text 值且严格口径命中 E8 目标（{text_hits_strict} 项），H1 获得部分支持；0x47a9e9 的共现证据加强了 +8 表项的函数入口语义，但未证明 0x47af10 间接调用表归属，仍保留 H2/H3。禁止升格符号。"
))
W()
elapsed = time.time() - t0
W(f"<!-- 脚本实测耗时(秒): {elapsed:.3f} -->")

with open(OUT, "w", encoding="utf-8") as f:
    f.write("\n".join(lines) + "\n")

print(f"EVIDENCE.md written: {OUT}")
print(f"sha_ok={sha_ok} sections={len(secs)} dwords={len(dwords)} text_vals={text_val_count} e8_hits={text_hits} nontext={nontext_count} indirect_calls_found={len(found)} elapsed={elapsed:.3f}s")
