#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""re_disasm_va.py —— 对指定 VA 窗口做字节级 capstone 反汇编取证。

用途：给定若干 [start,end) VA 窗口，输出
  * PE 段表与窗口的段归属（含 VA->raw 映射一致性校验）
  * 窗口内逐指令反汇编（VA / raw 字节 / mnemonic / op_str / 语义标记）
  * 窗口内的 E8 (near call) 逐字节拆解：E8 位置、rel32、目标 VA、目标是否落在段内
  * 函数边界推断：全 .text 线性扫描收集 call-imm 目标集（候选函数入口），
    取窗口起点前最近的候选入口，并从该入口反汇编到窗口尾，校验指令流是否
    恰好穿过窗口起点（对齐证明）；同时报告真实的 ret 收尾位置。
  * 目标 VA 的直呼 xref（call imm == 目标）计数与前若干条样本及其所属函数。
  * 正控：调用点 -> 期望目标（默认 0x0040100A -> 0x00407100），必须 PASS。

用法：
  python3 tools/re_disasm_va.py \
      --window 0x007C8B00:0x007C8B70 --window 0x00748350:0x00748390 \
      --control 0x0040100A:0x00407100 \
      --xref 0x007C8B3D --xref 0x00748360 \
      --json out/reverse/disasm_va_report.json \
      --text out/reverse/disasm_va_report.txt

退出码：0 全部正控 PASS；1 正控失败；2 参数/文件错误。
"""
from __future__ import annotations

import argparse
import bisect
import hashlib
import json
import struct
import sys
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_32
import capstone as _cs

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _ra2_paths import resolve_root

ROOT = resolve_root(__file__)
DEFAULT_EXE = ROOT / "ra2youli" / "gamemd.exe"
IMAGE_BASE = 0x400000


# ---------------------------------------------------------------- PE 装载
class Image:
    def __init__(self, path: Path):
        self.path = path
        self.data = path.read_bytes()
        d = self.data
        e_lfanew = struct.unpack_from("<I", d, 0x3C)[0]
        assert d[e_lfanew:e_lfanew + 4] == b"PE\0\0", "not a PE"
        nsec = struct.unpack_from("<H", d, e_lfanew + 6)[0]
        opt_size = struct.unpack_from("<H", d, e_lfanew + 20)[0]
        self.image_base = struct.unpack_from("<I", d, e_lfanew + 24 + 28)[0]
        self.size_of_headers = struct.unpack_from("<I", d, e_lfanew + 24 + 60)[0]
        sec_off = e_lfanew + 24 + opt_size
        self.sections = []
        for i in range(nsec):
            o = sec_off + i * 40
            name = d[o:o + 8].rstrip(b"\0").decode("ascii", "replace")
            vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", d, o + 8)
            chars = struct.unpack_from("<I", d, o + 36)[0]
            self.sections.append(dict(
                name=name,
                va=self.image_base + vaddr,
                vsize=vsize,
                rawptr=rawptr,
                rawsize=rawsize,
                chars=chars,
                exec_=bool(chars & 0x20000000),
                write=bool(chars & 0x80000000),
            ))
        lo = min(s["va"] for s in self.sections)
        hi = max(s["va"] + s["vsize"] for s in self.sections)
        img = bytearray(hi - lo)
        for s in self.sections:
            n = min(s["rawsize"], s["vsize"])
            img[s["va"] - lo: s["va"] - lo + n] = d[s["rawptr"]: s["rawptr"] + n]
        self.image = bytes(img)
        self.base = lo

    # VA -> 所在段
    def section_of(self, va: int):
        for s in self.sections:
            if s["va"] <= va < s["va"] + s["vsize"]:
                return s
        return None

    def read(self, va: int, n: int) -> bytes:
        if va < self.base or va + n > self.base + len(self.image):
            raise ValueError("VA 越界: %#x+%#x" % (va, n))
        return self.image[va - self.base: va - self.base + n]

    def file_off(self, va: int):
        """段映射口径的 raw 偏移（含 PE 头）。"""
        s = self.section_of(va)
        if s is not None:
            return s["rawptr"] + (va - s["va"])
        if self.image_base <= va < self.image_base + self.size_of_headers:
            return va - self.image_base
        return None


# ------------------------------------------------- 函数入口候选（.text 一次扫描）
class Scan:
    def __init__(self, img: Image):
        self.img = img
        self.md = Cs(CS_ARCH_X86, CS_MODE_32)
        self.md.detail = True
        self.call_targets = set()
        self.callers = {}      # target_va -> [site_va, ...]
        self.calls = []        # (site_va, target_va) 供边界分析
        self.ret_vAs = set()
        self.jmp_imm = {}      # target_va -> [site_va, ...]（jmp rel32/rel8）
        self.mem_refs = {}     # disp(绝对地址) -> [site_va, ...]（[mem] 操作数引用）
        self.text = next(s for s in img.sections if s["name"] == ".text")
        self._run()

    def _run(self):
        t = self.text
        code = self.img.data[t["rawptr"]: t["rawptr"] + min(t["rawsize"], t["vsize"])]
        base_va = t["va"]
        pos = 0
        md = self.md
        while pos < len(code):
            for insn in md.disasm(code[pos:], base_va + pos):
                mn = insn.mnemonic
                if mn in ("call", "jmp"):
                    for op in insn.operands:
                        if op.type == _cs.x86.X86_OP_IMM:
                            tgt = op.imm & 0xFFFFFFFF
                            if mn == "call":
                                self.call_targets.add(tgt)
                                self.callers.setdefault(tgt, []).append(insn.address)
                                self.calls.append((insn.address, tgt))
                            else:
                                self.jmp_imm.setdefault(tgt, []).append(insn.address)
                elif mn == "ret":
                    self.ret_vAs.add(insn.address)
                for op in insn.operands:
                    if op.type == _cs.x86.X86_OP_MEM:
                        disp = op.mem.disp & 0xFFFFFFFF
                        if IMAGE_BASE <= disp < IMAGE_BASE + 0x800000:
                            self.mem_refs.setdefault(disp, []).append(insn.address)
                pos = insn.address - base_va + insn.size
            if pos < len(code):
                pos += 1        # 无法解码字节，跳 1 续扫（容错线性扫描）
        self.flist = sorted(self.call_targets)
        self.call_sites = sorted(self.calls)

    def fn_of(self, va: int):
        i = bisect.bisect_right(self.flist, va) - 1
        return self.flist[i] if i >= 0 else None

    def fn_after(self, va: int):
        """严格大于 va 的下一个候选入口。"""
        i = bisect.bisect_right(self.flist, va)
        return self.flist[i] if i < len(self.flist) else None


# ---------------------------------------------------------------- 反汇编工具
def disasm_stream(md, img, start, end, limit=20000):
    """从 start 起按指令边界反汇编，返回指令列表（截断到 end）。"""
    code = img.read(start, end - start)
    out = []
    for insn in md.disasm(code, start):
        out.append(insn)
        if len(out) >= limit:
            break
    return out


def insn_json(insn, img):
    d = {
        "va": "0x%08X" % insn.address,
        "bytes": insn.bytes.hex(" "),
        "mnemonic": insn.mnemonic,
        "op_str": insn.op_str,
        "raw_ok": True,
    }
    try:
        d["raw_ok"] = img.read(insn.address, insn.size) == insn.bytes
    except ValueError:
        d["raw_ok"] = False
    imms = []
    for op in insn.operands:
        if op.type == _cs.x86.X86_OP_IMM:
            imms.append("0x%08X" % (op.imm & 0xFFFFFFFF))
    if imms:
        d["imm"] = imms
    return d


def e8_analysis(md, img, start, end):
    """窗口内所有 E8 (near call rel32) 的逐字节拆解。"""
    res = []
    for insn in disasm_stream(md, img, start, end):
        if insn.bytes and insn.bytes[0] == 0xE8:
            rel = struct.unpack("<i", insn.bytes[1:5])[0]
            tgt = (insn.address + 5 + rel) & 0xFFFFFFFF
            sec = img.section_of(tgt)
            res.append({
                "e8_va": "0x%08X" % insn.address,
                "e8_bytes": insn.bytes.hex(" "),
                "rel32": "0x%08X" % (rel & 0xFFFFFFFF),
                "rel32_signed": rel,
                "target_va": "0x%08X" % tgt,
                "target_section": sec["name"] if sec else None,
                "hex_derivation": "0x%X + 5 + 0x%X = 0x%X"
                                   % (insn.address, rel & 0xFFFFFFFF, tgt),
                "decoded_mnemonic": insn.mnemonic,
                "decoded_op_str": insn.op_str,
            })
    return res


def boundary_report(scan, img, window_start, window_end):
    """函数边界推断 + 对齐证明。"""
    md = scan.md
    cand = scan.fn_of(window_start)          # 前最近 call-imm 目标
    is_direct_entry = window_start in scan.call_targets
    r = {
        "window_start": "0x%08X" % window_start,
        "is_call_target_start": is_direct_entry,
        "nearest_entry_before": "0x%08X" % cand if cand is not None else None,
        "offset_into_entry": (window_start - cand) if cand is not None else None,
    }
    if cand is not None:
        # 从候选入口反汇编：检查是否精确落在 window_start 的指令边界上
        stream = disasm_stream(md, img, cand, window_start + 0x20)
        boundary = {i.address for i in stream}
        r["entry_alignment_ok"] = window_start in boundary or window_start == cand
        # 若起点不在指令边界上，指出它落在哪条指令的中间（相对 raw 起点偏移）
        straddle = [i for i in stream
                    if i.address < window_start < i.address + i.size]
        if straddle:
            s = straddle[0]
            r["start_inside_instruction"] = {
                "va": "0x%08X" % s.address,
                "bytes": s.bytes.hex(" "),
                "text": "%s %s" % (s.mnemonic, s.op_str),
                "offset": window_start - s.address,
            }
        r["entry_prefix"] = [insn_json(i, img) for i in stream if i.address < window_start][:40]
        # 该入口函数内真实 ret 收尾（第一处 ret 之后到下一入口之间是否有空洞不做判定）
        rets = [i.address for i in stream if i.mnemonic == "ret"]
        r["first_ret_after_entry"] = "0x%08X" % rets[0] if rets else None
        nxt = scan.fn_after(cand)
        r["next_entry_after"] = "0x%08X" % nxt if nxt is not None else None
        if rets:
            r["fn_extent_by_ret"] = ["0x%08X" % cand, "0x%08X" % (rets[0] + 1)]
    # 整窗口的指令边界集
    wstream = disasm_stream(md, img, window_start, window_end)
    r["window_starts_on_boundary"] = bool(wstream) and wstream[0].address == window_start
    r["window_ends_on_boundary"] = (
        bool(wstream) and wstream[-1].address + wstream[-1].size <= window_end
    )
    r["covered_bytes"] = sum(i.size for i in wstream)
    r["window_size"] = window_end - window_start
    r["insn_count"] = len(wstream)
    # 窗口内偏离「真指令流」的区域（线性扫描窗口起点但实际是数据/中间字节）
    r["data_regions"] = [
        {"va": "0x%08X" % i.address, "bytes": i.bytes.hex(" "),
         "text": "%s %s" % (i.mnemonic, i.op_str)}
        for i in wstream
        if not _plausible_code(i)
    ]
    # 紧邻窗口起点的前一条指令（区分「真入口/跳表数据/内联在他人函数」）
    if cand is not None:
        pred = [i for i in stream if i.address + i.size == window_start]
        if pred:
            p = pred[-1]
            r["insn_ending_at_start"] = insn_json(p, img)
            r["predecessor_kind"] = (
                "ret" if p.mnemonic == "ret"
                else "jmp" if p.mnemonic == "jmp" else p.mnemonic)
    return r


def _plausible_code(insn):
    """粗判一条指令是否是「像样的代码」：排除明显的数据误译（写立即数到可疑绝对地址、
    非法指令 into/ud2 等）。仅用于启发式标注，不作判决依据。"""
    if insn.mnemonic in ("into", "ud2", "iret", "in", "out"):
        return False
    for op in insn.operands:
        if op.type == _cs.x86.X86_OP_MEM and (op.mem.disp & 0xFFFFFFFF) >= 0x80000000:
            return False
    return True


# ---------------------------------------------------------------- 主流程
def window_report(img, scan, start, end):
    md = scan.md
    sec_s = img.section_of(start)
    sec_e = img.section_of(end - 1)
    raw = img.read(start, end - start)
    rep = {
        "start_va": "0x%08X" % start,
        "end_va": "0x%08X" % end,
        "size": end - start,
        "hex": raw.hex(" "),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "file_offset_segmap": img.file_off(start),
        "section": sec_s["name"] if sec_s else None,
        "section_vrange": ["0x%08X" % sec_s["va"],
                           "0x%08X" % (sec_s["va"] + sec_s["vsize"])] if sec_s else None,
        "section_span_only_one": (sec_s is sec_e),
        "exec": sec_s["exec_"] if sec_s else None,
        "disasm": [insn_json(i, img) for i in disasm_stream(md, img, start, end)],
        "e8_calls": e8_analysis(md, img, start, end),
        "boundary": boundary_report(scan, img, start, end),
    }
    # 目标窗口内命中的函数入口
    rep["entries_in_window"] = [
        "0x%08X" % a for a in scan.flist if start <= a < end
    ]
    rep["classification"] = classify_window(rep)
    return rep


def classify_window(rep):
    """把窗口归类：function_entry / mid_instruction / data_or_table / code_region。
    仅基于字节与指令边界证据，不做超出证据的推断。"""
    b = rep["boundary"]
    ent_in = rep["entries_in_window"]
    if b["is_call_target_start"] and b.get("entry_alignment_ok"):
        kind = "function_entry"
        note = "起点被 call 直呼且位于指令边界，是独立函数入口"
        if b.get("predecessor_kind") in ("ret", "jmp"):
            note += "（前一条为 %s）" % b["predecessor_kind"]
        return {"kind": kind, "note": note}
    if b.get("start_inside_instruction") or not b.get("entry_alignment_ok", True):
        return {"kind": "mid_instruction",
                "note": "起点不在指令边界上：窗口首字节是更早指令的操作数，"
                        "按字节线性解码会得到伪指令"}
    if ent_in:
        return {"kind": "code_region",
                "note": "窗口起点不是入口，但窗口内含函数入口 %s" % ", ".join(ent_in)}
    return {"kind": "data_or_table",
            "note": "窗口内无可对齐的指令流，按数据（如 jump table）对待"}


def control_check(img, scan, site, expect):
    md = scan.md
    # 从 site 反汇编最多 3 条，找第一条 call imm
    stream = disasm_stream(md, img, site, site + 16)
    got = None
    insn_hit = None
    for insn in stream:
        if insn.mnemonic == "call":
            for op in insn.operands:
                if op.type == _cs.x86.X86_OP_IMM:
                    got = op.imm & 0xFFFFFFFF
                    insn_hit = insn
                    break
        if got is not None:
            break
    rec = {
        "site_va": "0x%08X" % site,
        "expected_target": "0x%08X" % expect,
        "call_insn": insn_json(insn_hit, img) if insn_hit is not None else None,
        "call_at_site": bool(insn_hit is not None and insn_hit.address == site),
        "decoded_target": "0x%08X" % got if got is not None else None,
        "pass": (got == expect),
    }
    if insn_hit is not None and insn_hit.bytes and insn_hit.bytes[0] == 0xE8:
        rel = struct.unpack("<i", insn_hit.bytes[1:5])[0]
        rec["rel32"] = "0x%08X" % (rel & 0xFFFFFFFF)
        rec["manual_target"] = "0x%08X" % ((insn_hit.address + 5 + rel) & 0xFFFFFFFF)
        rec["manual_matches_decoded"] = rec["manual_target"] == rec["decoded_target"]
    # 目标处反汇编前 8 条，验证目标是合法指令入口
    if got is not None:
        stream_t = disasm_stream(md, img, expect, expect + 0x20)
        rec["target_disasm"] = [insn_json(i, img) for i in stream_t[:8]]
        rec["target_is_call_target"] = expect in scan.call_targets
    return rec


def xref_report(img, scan, target, samples=8):
    sites = scan.callers.get(target, [])
    rec = {
        "target_va": "0x%08X" % target,
        "direct_call_sites": len(sites),
        "target_is_call_target": target in scan.call_targets,
        "target_section": (img.section_of(target) or {}).get("name"),
        "samples": [],
    }
    for s in sites[:samples]:
        fn = scan.fn_of(s)
        rec["samples"].append({
            "site_va": "0x%08X" % s,
            "enclosing_entry": "0x%08X" % fn if fn is not None else None,
        })
    # 也报告落在窗口内的调用点（若有）
    return rec


def all_refs_report(img, scan, target, samples=6):
    """目标的所有静态引用：call / jmp / [mem] 取址（如 vtbl、跳表指针数组）。"""
    def pack(d):
        out = []
        for s in d.get(target, [])[:samples]:
            fn = scan.fn_of(s)
            out.append({"va": "0x%08X" % s,
                        "enclosing_entry": "0x%08X" % fn if fn else None})
        return {"count": len(d.get(target, [])), "samples": out}
    return {
        "target_va": "0x%08X" % target,
        "section": (img.section_of(target) or {}).get("name"),
        "call": pack(scan.callers),
        "jmp_imm": pack(scan.jmp_imm),
        "mem_disp": pack(scan.mem_refs),
    }


def e8_raw_vs_decoded(img, scan, target):
    """原始字节口径 vs 线性反汇编口径的 E8 调用点差异。

    raw 口径：.text 中任意 0xE8 字节使 rel32 命中 target（不看指令边界），
    因此会额外命中「处在数据/jump table/被误对齐区域中的 E8 字节」。
    decoded 口径：线性反汇编把该 E8 当成真指令。
    两者的差集精确指出「哪些调用点位于未按指令边界反汇编的区域」。
    """
    t = scan.text
    d = img.data
    lo, hi = t["rawptr"], t["rawptr"] + min(t["rawsize"], t["vsize"])
    blk = d[lo:hi]
    tva = t["va"]
    raw = set()
    for i in range(len(blk) - 4):
        if blk[i] == 0xE8:
            rel = struct.unpack_from("<i", blk, i + 1)[0]
            if ((tva + i + 5 + rel) & 0xFFFFFFFF) == target:
                raw.add(tva + i)
    dec = set(scan.callers.get(target, []))
    return {
        "target_va": "0x%08X" % target,
        "raw_e8_sites": len(raw),
        "decoded_e8_sites": len(dec),
        "raw_only": ["0x%08X" % x for x in sorted(raw - dec)],
        "decoded_only": ["0x%08X" % x for x in sorted(dec - raw)],
    }


def switch_table_scan(img, scan, start, end):
    """把窗口内的 4 字节小端 dword 当「潜在 jump-table 入口」检测：
    值落在某个可执行段内即记录（含目标段/入口属性）。同时反查
    `jmp dword ptr [reg*4 + start]` 形式的间接跳转，确认窗口是否是跳表数据。
    """
    md = scan.md
    ent = []
    for off in range(0, end - start - 3, 4):
        v = struct.unpack("<I", img.read(start + off, 4))[0]
        s = img.section_of(v)
        if s is not None:
            ent.append({
                "entry_va": "0x%08X" % (start + off),
                "value": "0x%08X" % v,
                "target_section": s["name"],
                "target_is_entry": v in scan.call_targets,
            })
    t = scan.text
    code = img.data[t["rawptr"]: t["rawptr"] + min(t["rawsize"], t["vsize"])]
    tva = t["va"]
    # 廉价定位：jmp [reg*4 + disp32] 的编码为 FF 24 <sib> <disp32>
    disp = struct.pack("<I", start)
    refs = []
    idx = 0
    while True:
        idx = code.find(disp, idx)
        if idx < 0:
            break
        for back in range(1, 5):
            if idx - back < 0:
                continue
            for insn in md.disasm(code[idx - back: idx - back + 6 + back], tva + idx - back):
                if (insn.address == tva + idx - back
                        and insn.mnemonic.startswith("jmp")
                        and any(op.type == _cs.x86.X86_OP_MEM
                                and (op.mem.disp & 0xFFFFFFFF) == start
                                for op in insn.operands)):
                    e = scan.fn_of(insn.address)
                    refs.append({
                        "va": "0x%08X" % insn.address,
                        "bytes": insn.bytes.hex(" "),
                        "text": "%s %s" % (insn.mnemonic, insn.op_str),
                        "enclosing_entry": "0x%08X" % e if e else None,
                    })
                break
        idx += 1
    return {"start_va": "0x%08X" % start, "entries": ent, "indirect_jmp_refs": refs}


def anchor_check(img, spec):
    """文档锚点核验：VA=HEX[;CALLTARGET]。HEX 可含空格，比较前统一大写去空格。"""
    head, _, call_tgt = spec.partition(";")
    va_s, _, exp_hex = head.partition("=")
    va = int(va_s, 16)
    exp = exp_hex.replace(" ", "").upper()
    n = max(len(exp) // 2, 5)
    have = img.read(va, n)
    have_hex = have.hex().upper()
    rec = {
        "va": "0x%08X" % va,
        "expected_hex": exp,
        "actual_hex": have_hex,
        "match": have_hex.startswith(exp),
    }
    if call_tgt:
        tgt = int(call_tgt, 16)
        ins = img.read(va, 5)
        if ins[0] == 0xE8:
            rel = struct.unpack_from("<i", ins, 1)[0]
            got = (va + 5 + rel) & 0xFFFFFFFF
            rec.update({
                "call_target_expected": "0x%08X" % tgt,
                "call_target_actual": "0x%08X" % got,
                "call_target_match": got == tgt,
            })
        else:
            rec.update({"call_target_expected": "0x%08X" % tgt,
                        "call_target_actual": None,
                        "call_target_match": False})
    return rec


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--exe", default=str(DEFAULT_EXE))
    ap.add_argument("--window", action="append", default=[],
                    help="START:END，可重复")
    ap.add_argument("--control", action="append", default=[],
                    help="SITE:EXPECTED，可重复")
    ap.add_argument("--xref", action="append", default=[],
                    help="目标 VA，可重复")
    ap.add_argument("--table", action="append", default=[],
                    help="强制把该 VA 起始的窗口当作跳表数据扫描（start:end），可重复")
    ap.add_argument("--anchor", action="append", default=[],
                    help="VA=HEX[;CALLTARGET] 文档锚点核验，可重复")
    ap.add_argument("--allrefs", action="append", default=[],
                    help="VA；报告 call / jmp / [mem] 三类引用，可重复")
    ap.add_argument("--json", default=None)
    ap.add_argument("--text", default=None)
    a = ap.parse_args()

    def parse_pair(s):
        x, y = s.split(":")
        return int(x, 16), int(y, 16)

    windows = [parse_pair(w) for w in a.window]
    controls = [parse_pair(c) for c in a.control]
    xrefs = [int(t, 16) for t in a.xref]
    tables = [parse_pair(t) for t in a.table]
    if not windows:
        print("至少一个 --window", file=sys.stderr)
        return 2
    exe = Path(a.exe)
    if not exe.is_file():
        print("exe 不存在: %s" % exe, file=sys.stderr)
        return 2

    print("[*] 装载 %s (%.1f MB)" % (exe, exe.stat().st_size / 1e6), file=sys.stderr)
    img = Image(exe)
    print("[*] 线性扫描 .text 收集 call 目标 ...", file=sys.stderr)
    scan = Scan(img)
    print("[*] 候选函数入口 %d 个，直呼记录 %d 条"
          % (len(scan.flist), len(scan.calls)), file=sys.stderr)

    rep = {
        "tool": "tools/re_disasm_va.py",
        "exe": str(exe),
        "exe_sha256": hashlib.sha256(img.data).hexdigest(),
        "image_base": "0x%08X" % img.image_base,
        "size_of_headers": "0x%X" % img.size_of_headers,
        "sections": [{
            "name": s["name"],
            "va": "0x%08X" % s["va"],
            "vsize": "0x%X" % s["vsize"],
            "rawptr": "0x%X" % s["rawptr"],
            "rawsize": "0x%X" % s["rawsize"],
            "exec": s["exec_"],
            "write": s["write"],
        } for s in img.sections],
        "mapping_note": "off = rawptr + (VA - section_va)；.text/.rdata/.data 与 VA-0x400000 等价",
        "call_target_count": len(scan.flist),
        "controls": [control_check(img, scan, s, e) for s, e in controls],
        "windows": [window_report(img, scan, s, e) for s, e in windows],
        "xrefs": [xref_report(img, scan, t) for t in xrefs],
        "all_refs": [all_refs_report(img, scan, t) for t in a.allrefs],
        "e8_raw_vs_decoded": [e8_raw_vs_decoded(img, scan, t) for t in xrefs],
        "switch_tables": [switch_table_scan(img, scan, s, e) for s, e in tables],
        "anchors": [anchor_check(img, s) for s in a.anchor],
    }
    rep["controls_pass"] = all(c["pass"] for c in rep["controls"]) if rep["controls"] else None
    rep["anchors_pass"] = (all(a["match"] and a.get("call_target_match", True)
                               for a in rep["anchors"])
                           if rep["anchors"] else None)

    txt = render_text(rep)
    if a.json:
        p = Path(a.json)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(rep, ensure_ascii=False, indent=2), encoding="utf-8")
        print("[+] JSON -> %s" % p, file=sys.stderr)
    if a.text:
        p = Path(a.text)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(txt, encoding="utf-8")
        print("[+] TXT  -> %s" % p, file=sys.stderr)
    sys.stdout.write(txt)
    ok = (rep["controls_pass"] in (True, None)) and (rep["anchors_pass"] in (True, None))
    return 0 if ok else 1


def render_text(rep):
    L = []
    L.append("=" * 78)
    L.append("字节级反汇编取证报告  tools/re_disasm_va.py")
    L.append("=" * 78)
    L.append("exe            : %s" % rep["exe"])
    L.append("exe sha256     : %s" % rep["exe_sha256"])
    L.append("ImageBase      : %s" % rep["image_base"])
    L.append("映射口径       : %s" % rep["mapping_note"])
    L.append("")
    L.append("-- 段表 --")
    for s in rep["sections"]:
        L.append("  %-9s VA %s .. %#010x  vsize %-8s rawptr %-8s rawsize %-8s %s%s"
                 % (s["name"], s["va"], int(s["va"], 16) + int(s["vsize"], 16), s["vsize"],
                    s["rawptr"], s["rawsize"], "X" if s["exec"] else "-",
                    "W" if s["write"] else "-"))
    L.append("")
    if rep["controls"]:
        L.append("-- 正控 --")
        for c in rep["controls"]:
            L.append("  %s -> %s : %s%s" % (
                c["site_va"], c["expected_target"],
                "PASS" if c["pass"] else "FAIL",
                "" if c["pass"] else " (decoded %s)" % c["decoded_target"]))
            if c.get("call_insn"):
                L.append("      bytes %-14s %s %s" % (c["call_insn"]["bytes"],
                                                      c["call_insn"]["mnemonic"],
                                                      c["call_insn"]["op_str"]))
            if "manual_target" in c:
                L.append("      rel32 %s -> 手算 %s (%s)" % (
                    c["rel32"], c["manual_target"],
                    "一致" if c["manual_matches_decoded"] else "不一致"))
            L.append("      目标入口属候选函数起点: %s"
                     % ("是" if c.get("target_is_call_target") else "否"))
            for i in (c.get("target_disasm") or [])[:4]:
                L.append("        %s  %-20s %s %s" % (i["va"], i["bytes"],
                                                      i["mnemonic"], i["op_str"]))
        L.append("")
    for w in rep["windows"]:
        L.append("-" * 78)
        L.append("窗口 %s .. %s  (%d 字节, 段 %s, exec=%s, 单段=%s)"
                 % (w["start_va"], w["end_va"], w["size"], w["section"],
                    w["exec"], w["section_span_only_one"]))
        L.append("  raw file offset (段映射): %s" % (
            "0x%X" % w["file_offset_segmap"] if w["file_offset_segmap"] is not None else "N/A"))
        L.append("  sha256(raw) : %s" % w["sha256"])
        L.append("  hex         : %s" % w["hex"])
        b = w["boundary"]
        L.append("  -- 函数边界 --")
        L.append("    起点本身是 call 目标(函数入口): %s" % b["is_call_target_start"])
        L.append("    前最近候选入口 %s（偏移 %s）"
                 % (b["nearest_entry_before"],
                    hex(b["offset_into_entry"]) if b["offset_into_entry"] is not None else "-"))
        L.append("    从该入口线性反汇编能精确对齐到窗口起点: %s"
                 % b.get("entry_alignment_ok"))
        if b.get("start_inside_instruction"):
            si = b["start_inside_instruction"]
            L.append("    !! 窗口起点落在指令 %s (%s) 的第 %d 字节 —— 窗口首字节仅是"
                     "上一条指令的操作数，不是指令边界"
                     % (si["va"], si["text"], si["offset"]))
        L.append("    该入口首处 ret: %s" % b.get("first_ret_after_entry"))
        L.append("    下一个候选入口: %s" % b.get("next_entry_after"))
        if b.get("fn_extent_by_ret"):
            L.append("    按 ret 推断的函数体: %s .. %s"
                     % tuple(b["fn_extent_by_ret"]))
        L.append("    窗口内候选入口: %s" % (w["entries_in_window"] or "无"))
        if b.get("predecessor_kind"):
            L.append("    紧邻窗口起点的前一条指令: %s  %s (kind=%s)"
                     % (b["insn_ending_at_start"]["va"],
                        b["insn_ending_at_start"]["bytes"],
                        b["predecessor_kind"]))
        L.append("  -- 逐指令 --")
        for i in w["disasm"]:
            tail = "" if i["raw_ok"] else "   <!! raw 不匹配>"
            L.append("    %s  %-22s %-8s %s%s"
                     % (i["va"], i["bytes"], i["mnemonic"], i["op_str"], tail))
        L.append("  -- E8 (near call) 拆解 --")
        if not w["e8_calls"]:
            L.append("    (窗口内无 E8 指令)")
        for e in w["e8_calls"]:
            L.append("    E8 @ %s  bytes=%s  rel32=%s(%d)"
                     % (e["e8_va"], e["e8_bytes"], e["rel32"], e["rel32_signed"]))
            L.append("        目标 %s  段=%s  (%s)"
                     % (e["target_va"], e["target_section"], e["hex_derivation"]))
            L.append("        capstone: %s %s"
                     % (e["decoded_mnemonic"], e["decoded_op_str"]))
        L.append("")
    if rep["xrefs"]:
        L.append("-" * 78)
        L.append("-- 直呼 xref --")
        for x in rep["xrefs"]:
            L.append("  目标 %s：直接 call 共 %d 处（段 %s，属候选入口：%s）"
                     % (x["target_va"], x["direct_call_sites"],
                        x["target_section"],
                        "是" if x["target_is_call_target"] else "否"))
            for s in x["samples"]:
                L.append("    %s  in 入口 %s" % (s["site_va"], s["enclosing_entry"]))
    if rep.get("e8_raw_vs_decoded"):
        L.append("-" * 78)
        L.append("-- E8 口径差异（raw 字节扫描 vs 线性反汇编）--")
        for x in rep["e8_raw_vs_decoded"]:
            L.append("  目标 %s：raw %d / decoded %d"
                     % (x["target_va"], x["raw_e8_sites"], x["decoded_e8_sites"]))
            if x["raw_only"]:
                L.append("    仅 raw 命中（不在任何反汇编指令边界上，说明该处未被当作代码）: %s"
                         % ", ".join(x["raw_only"]))
            if x["decoded_only"]:
                L.append("    仅 decoded 命中: %s" % ", ".join(x["decoded_only"]))
    if rep.get("switch_tables"):
        L.append("-" * 78)
        L.append("-- 跳表扫描（4 字节小端），间接跳转反查 --")
        for t in rep["switch_tables"]:
            L.append("  表基址 %s，落在可执行段内的项 %d 个:"
                     % (t["start_va"], len(t["entries"])))
            for e in t["entries"]:
                L.append("    [%s] = %s  段=%s  %s"
                         % (e["entry_va"], e["value"], e["target_section"],
                            "(call 目标)" if e["target_is_entry"] else ""))
            for r in t["indirect_jmp_refs"]:
                L.append("    引用: %s  %s  %s  in 入口 %s"
                         % (r["va"], r["bytes"], r["text"], r["enclosing_entry"]))
    L.append("=" * 78)
    if rep.get("anchors"):
        L.append("-- 文档锚点核验 --")
        for a in rep["anchors"]:
            L.append("  %s  exp %s  act %s  %s"
                     % (a["va"], a["expected_hex"], a["actual_hex"][:len(a["expected_hex"])],
                        "OK" if a["match"] else "MISMATCH"))
            if "call_target_expected" in a:
                L.append("      call 目标 exp %s act %s %s"
                         % (a["call_target_expected"], a["call_target_actual"],
                            "OK" if a["call_target_match"] else "MISMATCH"))
        L.append("")
    return "\n".join(L) + "\n"


if __name__ == "__main__":
    sys.exit(main())
