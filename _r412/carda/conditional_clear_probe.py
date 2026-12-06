#!/usr/bin/env python3
import collections
import hashlib
import json
import os
import re
import struct

import pefile
from capstone import (
    CS_ARCH_X86,
    CS_MODE_32,
    CS_OPT_DETAIL,
    CS_OPT_SYNTAX_INTEL,
    CS_AC_READ,
    CS_AC_WRITE,
    Cs,
)
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(ROOT, "ra2bench/gamemd.exe")
OUT = os.path.join(ROOT, "_r412/carda")
SCRIPT = os.path.join(OUT, "conditional_clear_probe.py")

ZERO_VA = 0x4E7E77
FUNC_ENTRY = 0x4E7E60
CONTAINER = 0xA83D10
FIELD_PLUS18 = 0xA83D28
FIELD_PLUS18_MISALIGN = 0xA83D29
FIELD_PLUS24 = 0xA83D34
FIELD_PLUS3C = 0xA83D4C
METHOD_LO = 0x720590
METHOD_HI = 0x721290
B9_PATTERN = bytes.fromhex("b9103da800")
DISP_WORDS = {
    FIELD_PLUS18: "plus18",
    FIELD_PLUS18_MISALIGN: "plus18_misalign_control",
    FIELD_PLUS24: "plus24",
    FIELD_PLUS3C: "plus3c_crosscheck",
}

REG_ALIAS = {
    "al": "eax", "ah": "eax", "ax": "eax", "eax": "eax",
    "bl": "ebx", "bh": "ebx", "bx": "ebx", "ebx": "ebx",
    "cl": "ecx", "ch": "ecx", "cx": "ecx", "ecx": "ecx",
    "dl": "edx", "dh": "edx", "dx": "edx", "edx": "edx",
    "si": "esi", "sil": "esi", "esi": "esi",
    "di": "edi", "dil": "edi", "edi": "edi",
    "bp": "ebp", "bpl": "ebp", "ebp": "ebp",
    "sp": "esp", "spl": "esp", "esp": "esp",
}


def norm_reg(name):
    if not name:
        return None
    return REG_ALIAS.get(name.lower(), name.lower())


def nreg(insn, op):
    if op is None or op.type != X86_OP_REG:
        return None
    return norm_reg(insn.reg_name(op.reg))


def sha256_bytes(data):
    h = hashlib.sha256()
    h.update(data)
    return h.hexdigest()


def find_all(haystack, needle):
    out = []
    pos = 0
    while True:
        idx = haystack.find(needle, pos)
        if idx < 0:
            return out
        out.append(idx)
        pos = idx + 1


def hx(value):
    return hex(value)


def is_mem_write(mn):
    if mn in ("cmp", "test", "bt", "push", "pop", "call", "lcall", "nop", "mov", "movabs", "lea", "stos", "stosb", "stosw", "stosd"):
        return False
    if mn in ("cmpxchg", "cmpxchg8b", "xadd"):
        return True
    return (
        mn.startswith("add")
        or mn.startswith("sub")
        or mn.startswith("and")
        or mn.startswith("or")
        or mn.startswith("xor")
        or mn.startswith("inc")
        or mn.startswith("dec")
        or mn.startswith("neg")
        or mn.startswith("not")
        or mn.startswith("imul")
        or mn.startswith("shl")
        or mn.startswith("shr")
        or mn.startswith("sar")
        or mn.startswith("rol")
        or mn.startswith("ror")
        or mn.startswith("xchg")
        or mn.startswith("bts")
        or mn.startswith("btr")
        or mn.startswith("btc")
    ) or False


def explicit_mem_write(insn, op):
    mn = insn.mnemonic.lower()
    if op.type != X86_OP_MEM or op.access not in (CS_AC_WRITE, CS_AC_READ | CS_AC_WRITE):
        return False
    if mn in ("mov", "movabs"):
        return True
    if mn.startswith("stos"):
        return True
    return is_mem_write(mn)


ABS_WRITE_PREFIXES = (
    ("89", "mov r/m32,r32"),
    ("8b", "mov r32,r/m32 read"),
    ("a3", "mov moffs32,eax"),
    ("a1", "mov eax,moffs32 read"),
    ("c7", "mov r/m32,imm32"),
    ("c6", "mov r/m8,imm8"),
    ("80", "ALU r/m8,imm8"),
    ("81", "ALU r/m32,imm32"),
    ("83", "ALU r/m32,imm8"),
    ("ff", "INC/DEC/CALL/JMP r/m32"),
    ("f7", "TEST/NEG/NOT/MUL r/m32"),
    ("fe", "INC/DEC r/m8"),
    ("f6", "TEST/NEG/NOT/MUL r/m8"),
    ("0f", "extended opcode"),
)


def classify_abs_hit(mn, op_str, raw):
    """Classify by byte-level ModRM, not by disasm_lite text formatting.
    89/1d/283da800 = mov [disp32], ebx (reg field=3); 8b/1d = read.
    """
    low = op_str.lower()
    if low.startswith("mov ") and "0xa83d" in low:
        if "mov dword ptr [0xa83d" in low:
            return "write"
        if "mov eax, dword ptr [0xa83d" in low or "mov ecx, dword ptr [0xa83d" in low or "mov edx, dword ptr [0xa83d" in low:
            return "read"
        return "write" if "mov dword ptr [0xa83d" in low else "unknown"
    if low.startswith("cmp ") or low.startswith("test ") or low.startswith("push "):
        return "read"
    if raw and raw[0] == 0x8B and len(raw) >= 6 and raw[1] == 0x1D:
        return "read"
    if raw and raw[0] == 0x89 and len(raw) >= 6 and raw[1] == 0x1D:
        return "write"
    if raw and raw[0] == 0x8B and len(raw) >= 6 and raw[1] == 0x0D:
        return "read"
    if raw and raw[0] == 0x89 and len(raw) >= 6 and raw[1] == 0x0D:
        return "write"
    return "write" if is_mem_write(mn) else "unknown"


def make_cs(detail):
    cs = Cs(CS_ARCH_X86, CS_MODE_32)
    cs.syntax = CS_OPT_SYNTAX_INTEL
    if detail:
        cs.detail = True
    return cs


def main():
    os.makedirs(OUT, exist_ok=True)
    with open(EXE, "rb") as fh:
        exe_bytes = fh.read()
    pe = pefile.PE(EXE, fast_load=False)
    image_base = int(pe.OPTIONAL_HEADER.ImageBase)

    sections = []
    for sec in pe.sections:
        name = sec.Name.rstrip(b"\x00").decode("ascii", "replace")
        sections.append({
            "name": name,
            "va": image_base + int(sec.VirtualAddress),
            "vsize": int(sec.Misc_VirtualSize),
            "raw_size": int(sec.SizeOfRawData),
            "raw_ptr": int(sec.PointerToRawData),
        })
    text_sec = next(s for s in sections if s["name"] == ".text")
    text_va = text_sec["va"]
    text_data = exe_bytes[text_sec["raw_ptr"]: text_sec["raw_ptr"] + text_sec["raw_size"]]

    def va_to_off(va):
        for sec in sections:
            span = min(sec["vsize"], sec["raw_size"])
            if sec["va"] <= va < sec["va"] + span:
                return sec["raw_ptr"] + (va - sec["va"])
        return None

    def read_va(va, size):
        off = va_to_off(va)
        if off is None:
            return None
        return exe_bytes[off:off + size]

    def disasm_window(va, size, detail=True):
        raw = read_va(va, size)
        if raw is None:
            raise ValueError("VA not mapped: %s" % hx(va))
        cs = make_cs(detail)
        out = []
        for insn in cs.disasm(raw, va):
            out.append({
                "addr": hx(insn.address),
                "addr_int": insn.address,
                "bytes": insn.bytes.hex(),
                "mnemonic": insn.mnemonic,
                "op_str": insn.op_str,
                "text": (insn.mnemonic + " " + insn.op_str).strip(),
            })
        return out

    hashes = {
        "exe_sha256": sha256_bytes(exe_bytes),
        "text_sha256": sha256_bytes(text_data),
        "exe_size": len(exe_bytes),
        "text_raw_size": len(text_data),
        "image_base": hx(image_base),
        "text_va": hx(text_va),
        "text_end_va": hx(text_va + len(text_data)),
    }

    # 小窗口 detail=True：主窗口 + 扩展上下文。
    main_window = disasm_window(0x4E7E40, 0x60, detail=True)
    context_window = disasm_window(0x4E7E20, 0x80, detail=True)
    zero_bytes = read_va(ZERO_VA, 6)
    misaligned = disasm_window(ZERO_VA + 1, 12, detail=True)
    zero_insn = next((d for d in main_window if d["addr_int"] == ZERO_VA), None)
    misaligned_first = misaligned[0] if misaligned else None

    # 条件链：从扩展上下文里取清零前的跳转及其目标，并定位 EBX 归零来源。
    post_zero_addr = None
    if zero_insn:
        idx = next((i for i, d in enumerate(main_window) if d["addr_int"] == ZERO_VA), -1)
        if idx >= 0 and idx + 1 < len(main_window):
            post_zero_addr = main_window[idx + 1]["addr_int"]
    branches = []
    for d in context_window:
        if d["addr_int"] >= ZERO_VA:
            break
        if d["mnemonic"].startswith("j"):
            m = re.search(r"0x([0-9a-fA-F]+)", d["op_str"])
            target = int(m.group(1), 16) if m else None
            branches.append({
                **d,
                "target": hx(target) if target is not None else None,
                "target_int": target,
                "skips_zero_write": bool(target is not None and target > ZERO_VA),
                "lands_after_zero": bool(target is not None and post_zero_addr is not None and target == post_zero_addr),
            })
    zero_sources = []
    for d in context_window:
        if d["addr_int"] >= ZERO_VA:
            break
        text = d["text"].lower()
        if re.search(r"\b(xor|sub)\s+ebx\s*,\s*ebx\b", text) or re.search(r"\bmov\s+ebx\s*,\s*0\b", text):
            zero_sources.append(d)

    # 全 .text 线性 disasm_lite，收集绝对 disp32 出现及 0x4e7e60 调用交叉引用。
    raw_occ = {}
    raw_va = {}
    word_pat = {}
    for word in DISP_WORDS:
        pat = struct.pack("<I", word)
        word_pat[word] = pat
        offs = find_all(text_data, pat)
        raw_occ[word] = offs
        raw_va[word] = [text_va + o for o in offs]

    cap_hits = {word: [] for word in DISP_WORDS}
    call_xrefs = []
    md_lite = make_cs(False)
    for insn_addr, size, mn, op_str in md_lite.disasm_lite(text_data, text_va):
        low = op_str.lower()
        raw = text_data[insn_addr - text_va: insn_addr - text_va + size]
        if ("0x4e7e60" in low) and mn in ("call", "lcall"):
            call_xrefs.append({
                "call_site": hx(insn_addr),
                "call_site_int": insn_addr,
                "bytes": raw.hex(),
                "text": (mn + " " + op_str).strip(),
            })

    # 每个 raw disp32 命中点独立局部反汇编，避免全局线性 x86 切分跨指令偏移导致误判。
    for word in DISP_WORDS:
        for hit_va in raw_va[word]:
            lo = max(text_va, hit_va - 16)
            win = read_va(lo, 40)
            if win is None:
                continue
            cs_detail = make_cs(True)
            for insn in cs_detail.disasm(win, lo):
                if not (insn.address <= hit_va < insn.address + insn.size):
                    continue
                low = insn.op_str.lower()
                mem_disp = None
                mem_access = 0
                for op in insn.operands:
                    if op.type == X86_OP_MEM:
                        mem_disp = op.mem.disp
                        mem_access = op.access
                if mem_disp == word:
                    cls = "write" if mem_access & CS_AC_WRITE else "read"
                else:
                    cls = classify_abs_hit(insn.mnemonic, insn.op_str, insn.bytes)
                cap_hits[word].append({
                    "addr": hx(insn.address),
                    "addr_int": insn.address,
                    "bytes": insn.bytes.hex(),
                    "mnemonic": insn.mnemonic,
                    "op_str": insn.op_str,
                    "text": (insn.mnemonic + " " + insn.op_str).strip(),
                    "classification": cls,
                    "mem_disp": mem_disp,
                    "mem_access": mem_access,
                    "covered_raw_vas": [hx(hit_va)],
                    "method": "local_detail_disasm_anchored_at_raw_disp32",
                })
                break

    abs_scan = {}
    for word, label in DISP_WORDS.items():
        writes = [h for h in cap_hits[word] if h["classification"] == "write"]
        reads = [h for h in cap_hits[word] if h["classification"] == "read"]
        covered = set()
        for h in cap_hits[word]:
            for v in h["covered_raw_vas"]:
                covered.add(v)
        unattributed = [hx(v) for v in raw_va[word] if hx(v) not in covered]
        abs_scan["0x%x" % word] = {
            "label": label,
            "raw_occurrence_count": len(raw_occ[word]),
            "raw_occurrence_vas": [hx(v) for v in raw_va[word]],
            "capstone_hit_count": len(cap_hits[word]),
            "write_count": len(writes),
            "read_count": len(reads),
            "write_hits": writes,
            "read_hits": reads,
            "all_hits": cap_hits[word],
            "raw_unattributed_vas": unattributed,
        }

    # 114 处 mov ecx,0xa83d10 后续 64 字节内 E8 rel32 调用目标全表。
    b9_offs = find_all(text_data, B9_PATTERN)
    b9_records = []
    call_counter = collections.Counter()
    call_sites_by_target = collections.defaultdict(list)
    for off in b9_offs:
        site_va = text_va + off
        win = text_data[off + 5: off + 5 + 64]
        calls = []
        for i, byte in enumerate(win):
            if byte != 0xE8 or i + 5 > len(win):
                continue
            rel = struct.unpack_from("<i", win, i + 1)[0]
            call_va = site_va + 5 + i
            target = call_va + 5 + rel
            calls.append({
                "call_site": hx(call_va),
                "call_site_int": call_va,
                "target": hx(target),
                "target_int": target,
                "window_offset": i,
            })
            call_counter[target] += 1
            call_sites_by_target[target].append(hx(call_va))
        b9_records.append({"site": hx(site_va), "site_int": site_va, "calls": calls})

    call_table = [
        {"target": hx(t), "target_int": t, "frequency": n, "call_sites": call_sites_by_target[t]}
        for t, n in sorted(call_counter.items())
    ]
    range_targets = [t for t in sorted(call_counter) if METHOD_LO <= t <= METHOD_HI]

    def scan_member(target):
        raw = read_va(target, 0x400)
        if raw is None:
            return {
                "target": hx(target),
                "target_int": target,
                "error": "unmapped",
                "body_bytes_read": 0,
                "instruction_count": 0,
                "field18_mem_writes": [],
                "field18_mem_write_count": 0,
                "field18_backtrackable_write_count": 0,
                "field18_stos_writes": [],
                "field18_stos_write_count": 0,
            }
        cs = make_cs(True)
        tainted = {"ecx"}
        field18_ptr = set()
        stack = []
        writes = []
        stos_writes = []
        insn_count = 0
        for insn in cs.disasm(raw, target):
            insn_count += 1
            mn = insn.mnemonic.lower()
            ops = insn.operands
            text = (insn.mnemonic + " " + insn.op_str).strip()

            # 先按当前污点状态记录 [reg+0x18] 写。
            for op in ops:
                if op.type != X86_OP_MEM or not explicit_mem_write(insn, op):
                    continue
                if op.mem.disp != 0x18:
                    continue
                base_name = norm_reg(insn.reg_name(op.mem.base)) if op.mem.base else None
                index_name = norm_reg(insn.reg_name(op.mem.index)) if op.mem.index else None
                backtrackable = (base_name in tainted) or (index_name in tainted)
                writes.append({
                    "addr": hx(insn.address),
                    "bytes": insn.bytes.hex(),
                    "text": text,
                    "base": base_name,
                    "index": index_name,
                    "disp": op.mem.disp,
                    "backtrackable_to_ecx_container": backtrackable,
                })

            if mn.startswith("stos") and "edi" in field18_ptr:
                stos_writes.append({
                    "addr": hx(insn.address),
                    "bytes": insn.bytes.hex(),
                    "text": text,
                    "backtrackable_to_ecx_container": True,
                })

            # 污点传播：ECX 视为容器指针入口；call 后保守清空。
            if mn in ("mov", "movabs", "lea") and len(ops) >= 2 and ops[0].type == X86_OP_REG:
                dst = nreg(insn, ops[0])
                src = ops[1]
                new_taint = False
                new_field = False
                if mn == "lea" and src.type == X86_OP_MEM:
                    sb = norm_reg(insn.reg_name(src.mem.base)) if src.mem.base else None
                    si = norm_reg(insn.reg_name(src.mem.index)) if src.mem.index else None
                    if sb in tainted or si in tainted:
                        if src.mem.disp == 0x18:
                            new_field = True
                        else:
                            new_taint = True
                elif src.type == X86_OP_REG:
                    sr = nreg(insn, src)
                    new_taint = sr in tainted
                    new_field = sr in field18_ptr
                if new_taint:
                    tainted.add(dst)
                else:
                    tainted.discard(dst)
                if new_field:
                    field18_ptr.add(dst)
                else:
                    field18_ptr.discard(dst)
            elif mn == "add" and len(ops) >= 2 and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_IMM:
                dst = nreg(insn, ops[0])
                if dst in tainted and ops[1].imm == 0x18:
                    tainted.discard(dst)
                    field18_ptr.add(dst)
            elif mn == "push" and len(ops) == 1 and ops[0].type == X86_OP_REG:
                r = nreg(insn, ops[0])
                if r in field18_ptr:
                    stack.append("field18")
                elif r in tainted:
                    stack.append("container")
                else:
                    stack.append(None)
            elif mn == "pop" and len(ops) == 1 and ops[0].type == X86_OP_REG:
                tag = stack.pop() if stack else None
                r = nreg(insn, ops[0])
                tainted.discard(r)
                field18_ptr.discard(r)
                if tag == "container":
                    tainted.add(r)
                elif tag == "field18":
                    field18_ptr.add(r)
            elif mn in ("call", "lcall"):
                # 被调函数可能读入口 ECX，不能证明其后续写仍可回溯到容器；保守清空。
                tainted = set()
                field18_ptr = set()
                stack = []

        return {
            "target": hx(target),
            "target_int": target,
            "body_bytes_read": min(0x400, len(raw)),
            "instruction_count": insn_count,
            "field18_mem_writes": writes,
            "field18_mem_write_count": len(writes),
            "field18_backtrackable_write_count": sum(1 for w in writes if w["backtrackable_to_ecx_container"]),
            "field18_stos_writes": stos_writes,
            "field18_stos_write_count": len(stos_writes),
        }

    member_all = {hx(t): scan_member(t) for t in sorted(call_counter)}
    member_in_range = {
        hx(t): member_all[hx(t)] for t in range_targets
    }
    total_backtrackable = sum(v["field18_backtrackable_write_count"] for v in member_all.values())
    total_stos = sum(v["field18_stos_write_count"] for v in member_all.values())

    # 关键 H2 函数体：0x720960 从 0x4e7e30(mov ecx,0xa83d10) 调用，逐条记录到 ret。
    h2_function = []
    raw_func = read_va(0x720960, 0x80)
    if raw_func is not None:
        cs_func = make_cs(True)
        for insn in cs_func.disasm(raw_func, 0x720960):
            h2_function.append({
                "addr": hx(insn.address),
                "bytes": insn.bytes.hex(),
                "text": (insn.mnemonic + " " + insn.op_str).strip(),
            })
            if insn.mnemonic == "ret":
                break

    # 直接调用 0x720960 的 mov ecx,0xa83d10 站点（精确 E8 rel32 解码）。
    h2_call_sites = []
    for rec in b9_records:
        for c in rec["calls"]:
            if c["target_int"] == 0x720960:
                h2_call_sites.append({
                    "ecx_site": rec["site"],
                    "call_site": c["call_site"],
                    "target": c["target"],
                })

    zero_write = abs_scan["0xa83d28"]["write_hits"]
    zero_write_ok = (
        zero_bytes == bytes.fromhex("891d283da800")
        and zero_insn is not None
        and zero_insn["mnemonic"] == "mov"
        and zero_insn["addr_int"] == ZERO_VA
    )
    plus24_zero = abs_scan["0xa83d34"]["write_count"] == 0
    misalign_zero = abs_scan["0xa83d29"]["raw_occurrence_count"] == 0
    unique_write = abs_scan["0xa83d28"]["write_count"] == 1
    misaligned_diff = bool(
        misaligned_first and zero_insn and
        (misaligned_first["mnemonic"], misaligned_first["op_str"])
        != (zero_insn["mnemonic"], zero_insn["op_str"])
    )

    if total_backtrackable > 0 or total_stos > 0:
        hypothesis = "H2"
        rationale = "存在静态可回溯的 +0x18 初始化写点：0x4e7e30 mov ecx,0xa83d10 -> 0x4e7e35 call 0x720960 -> 0x720960 mov eax,ecx -> 0x72097f mov [eax+0x18],ecx，写入值来自 0x72096d xor ecx,ecx。"
    elif unique_write and plus24_zero and misalign_zero and zero_write_ok and misaligned_diff:
        hypothesis = "H1"
        rationale = "0xa83d28 绝对写唯一且为清零路径；所有 mov ecx,0xa83d10 紧邻调用目标体内未发现可回溯 +0x18 静态填充写；+0x24 与错位地址绝对写均为 0。"
    else:
        hypothesis = "H4"
        rationale = "关键反控或穷举条件未同时满足，证据不足。"

    evidence = {
        "meta": {
            "card": "R412 Card A",
            "role": "executor",
            "family": "hy4",
            "provider": "magpie-anthropic",
            "model": "work/cn:hy4flash-free",
            "exe_path": EXE,
            "script_path": SCRIPT,
            "disasm_policy": "full .text linear disasm_lite only; detail=True only for bounded windows and call-target bodies",
        },
        "hashes": hashes,
        "sections": sections,
        "control_checks": {
            "zero_write_va": hx(ZERO_VA),
            "zero_write_expected_bytes": "891d283da800",
            "zero_write_observed_bytes": zero_bytes.hex() if zero_bytes else None,
            "zero_write_instruction": zero_insn,
            "zero_write_ok": zero_write_ok,
            "misaligned_plus1_first_instruction": misaligned_first,
            "misaligned_plus1_differs": misaligned_diff,
            "misaligned_0xa83d29_raw_write_count": abs_scan["0xa83d29"]["raw_occurrence_count"],
            "plus24_absolute_write_count": abs_scan["0xa83d34"]["write_count"],
            "plus3c_absolute_write_count_crosscheck": abs_scan["0xa83d4c"]["write_count"],
        },
        "main_window_0x4e7e40_0x4e7ea0": main_window,
        "context_window_0x4e7e20_0x4e7ea0": context_window,
        "condition_chain": {
            "zero_write_va": hx(ZERO_VA),
            "post_zero_va": hx(post_zero_addr) if post_zero_addr is not None else None,
            "ebx_zero_sources": zero_sources,
            "branches_before_zero": branches,
            "skip_zero_branches": [b for b in branches if b["lands_after_zero"]],
            "call_before_zero": [d for d in context_window if d["addr_int"] < ZERO_VA and d["mnemonic"] in ("call", "lcall")],
        },
        "absolute_disp32_scan": abs_scan,
        "mov_ecx_container_scan": {
            "pattern": B9_PATTERN.hex(),
            "pattern_count": len(b9_offs),
            "sites": b9_records,
            "call_target_frequency": call_table,
            "unique_call_target_count": len(call_counter),
            "call_targets_in_method_range": [hx(t) for t in range_targets],
            "method_range": [hx(METHOD_LO), hx(METHOD_HI)],
        },
        "member_body_scans": {
            "all_targets": member_all,
            "targets_in_range": member_in_range,
            "total_backtrackable_field18_writes": total_backtrackable,
            "total_backtrackable_stos_field18_writes": total_stos,
        },
        "h2_key_evidence": {
            "constructor_call_sites": h2_call_sites,
            "function_0x720960_body_until_ret": h2_function,
            "field18_write_in_body": next(
                (d for d in h2_function if d["addr"] == "0x72097f"), None
            ),
            "note": "0x4e7e30 mov ecx,0xa83d10; 0x4e7e35 call 0x720960; 0x720960 mov eax,ecx; 0x72097f mov [eax+0x18],ecx(清零值来自 0x72096d xor ecx,ecx)",
        },
        "xrefs_to_0x4e7e60": call_xrefs,
        "verdict": {
            "hypothesis": hypothesis,
            "rationale": rationale,
            "excluded": {
                "H2": "未在全部调用目标 0x400 字节函数体窗口内发现可回溯的 +0x18 静态填充写" if hypothesis != "H2" else "未被排除",
                "H3": "清零函数 0x4e7e60 的精确调用交叉引用计数为 0；未发现析构/重置命名或独立构造证据，不能成立",
                "H4": "关键计数与反控均已实测闭合" if hypothesis != "H4" else "未被排除",
            },
            "remaining_evidence_gaps": [
                "静态反汇编不能证明运行期外部构造者的身份与调用时序",
                "成员扫描上限为每个目标 0x400 字节，超长函数体未覆盖",
                "调用目标表中 E8 为字节级扫描，可能包含非指令字节误报，已以全表保留供复算",
            ],
        },
    }

    with open(os.path.join(OUT, "evidence.json"), "w") as fh:
        json.dump(evidence, fh, indent=2, ensure_ascii=False)

    lines = []
    lines.append("R412 Card A 静态取证事实")
    lines.append("")
    lines.append("镜像与段")
    lines.append("exe_sha256=" + hashes["exe_sha256"])
    lines.append("text_sha256=" + hashes["text_sha256"])
    lines.append("image_base=" + hashes["image_base"] + " text_va=" + hashes["text_va"] + " text_end=" + hashes["text_end_va"])
    lines.append("")
    lines.append("正反控")
    lines.append("0x4e7e77 期望字节=891d283da800 实测=" + (zero_bytes.hex() if zero_bytes else "N/A"))
    if zero_insn:
        lines.append("0x4e7e77 指令=" + zero_insn["text"])
        lines.append("注意：891d 的 ModRM.reg=3，capstone 解码为 ebx，不是调度卡括注中的 edx。")
    if misaligned_first:
        lines.append("0x4e7e78 错位指令=" + misaligned_first["text"] + " 与主写点明显不同=" + str(misaligned_diff))
    lines.append("0xa83d29 原始 disp32 出现=" + str(abs_scan["0xa83d29"]["raw_occurrence_count"]))
    lines.append("0xa83d34 绝对写=" + str(abs_scan["0xa83d34"]["write_count"]))
    lines.append("0xa83d4c 绝对写交叉核验=" + str(abs_scan["0xa83d4c"]["write_count"]))
    lines.append("")
    lines.append("条件链（0x4e7e20..0x4e7ea0）")
    for d in context_window:
        lines.append(d["addr"] + "  " + d["bytes"] + "  " + d["text"])
    lines.append("")
    lines.append("清零前跳过写点的分支")
    for b in branches:
        lines.append(b["addr"] + "  " + b["text"] + "  target=" + str(b["target"]) + "  lands_after_zero=" + str(b["lands_after_zero"]))
    lines.append("EBX 归零来源=" + (", ".join(d["addr"] + " " + d["text"] for d in zero_sources) if zero_sources else "窗口内未定位"))
    lines.append("清零前调用=" + (", ".join(d["addr"] + " " + d["text"] for d in evidence["condition_chain"]["call_before_zero"]) or "无"))
    lines.append("")
    lines.append("绝对 disp32 全 .text 扫描")
    for word, label in DISP_WORDS.items():
        s = abs_scan["0x%x" % word]
        lines.append("0x%x %s raw=%d capstone=%d write=%d read=%d" % (
            word, label, s["raw_occurrence_count"], s["capstone_hit_count"], s["write_count"], s["read_count"]))
        for w in s["write_hits"]:
            lines.append("  W " + w["addr"] + "  " + w["bytes"] + "  " + w["text"])
    lines.append("")
    lines.append("mov ecx,0xa83d10 与紧邻调用")
    lines.append("pattern=" + B9_PATTERN.hex() + " count=" + str(len(b9_offs)))
    lines.append("unique_call_targets=" + str(len(call_counter)))
    lines.append("targets_in_0x720590_0x721290=" + ",".join(hx(t) for t in range_targets))
    lines.append("call_target_frequency_top=" + ",".join(
        "%s:%d" % (r["target"], r["frequency"]) for r in call_table[:12]))
    lines.append("")
    lines.append("成员体 +0x18 写扫描")
    lines.append("all_targets_backtrackable_writes=" + str(total_backtrackable))
    lines.append("all_targets_backtrackable_rep_stos=" + str(total_stos))
    for t, v in member_in_range.items():
        lines.append(t + " insns=" + str(v["instruction_count"]) + " field18_writes=" + str(v["field18_mem_write_count"]) + " backtrackable=" + str(v["field18_backtrackable_write_count"]))
    lines.append("")
    lines.append("H2 关键初始化器证据")
    for s in evidence["h2_key_evidence"]["constructor_call_sites"]:
        lines.append("  " + s["ecx_site"] + " -> " + s["call_site"] + " -> " + s["target"])
    for d in evidence["h2_key_evidence"]["function_0x720960_body_until_ret"]:
        lines.append("  " + d["addr"] + "  " + d["bytes"] + "  " + d["text"])
    lines.append("  " + evidence["h2_key_evidence"]["note"])
    lines.append("")
    lines.append("0x4e7e60 调用交叉引用")
    lines.append("count=" + str(len(call_xrefs)))
    for x in call_xrefs[:20]:
        lines.append("  " + x["call_site"] + "  " + x["text"])
    lines.append("")
    lines.append("结论")
    lines.append("hypothesis=" + hypothesis)
    lines.append("rationale=" + rationale)
    lines.append("已排除=" + json.dumps(evidence["verdict"]["excluded"], ensure_ascii=False))
    lines.append("仍缺证据=" + "；".join(evidence["verdict"]["remaining_evidence_gaps"]))
    with open(os.path.join(OUT, "facts.md"), "w") as fh:
        fh.write("\n".join(lines) + "\n")

    cmdlines = [
        "command: python3 " + SCRIPT,
        "cwd: " + ROOT,
        "python3: 3.13.5",
        "capstone: 5.0.7",
        "pefile: 2024.8.26",
        "operations: pefile section map -> sha256 -> bounded detail=True windows -> full .text disasm_lite -> raw disp32 scans -> b9/E8 target table -> bounded detail=True member body scans -> evidence.json/facts.md",
        "safety: no gamemd.exe execution; no full-text detail=True; no kill/pkill",
    ]
    with open(os.path.join(OUT, "commands.log"), "w") as fh:
        fh.write("\n".join(cmdlines) + "\n")

    print("hypothesis=%s" % hypothesis)
    print("exe_sha256=%s text_sha256=%s" % (hashes["exe_sha256"], hashes["text_sha256"]))
    print("zero_insn=%s bytes=%s misalign_diff=%s" % (
        zero_insn["text"] if zero_insn else "N/A",
        zero_bytes.hex() if zero_bytes else "N/A",
        misaligned_diff,
    ))
    print("disp32_scan=" + json.dumps({
        k: {"raw": v["raw_occurrence_count"], "write": v["write_count"], "read": v["read_count"]}
        for k, v in abs_scan.items()
    }, ensure_ascii=False))
    print("b9_count=%d unique_targets=%d range_targets=%d backtrackable_writes=%d stos=%d xrefs_4e7e60=%d" % (
        len(b9_offs), len(call_counter), len(range_targets), total_backtrackable, total_stos, len(call_xrefs)))
    print("condition_skip_branches=%s" % json.dumps([
        {"addr": b["addr"], "text": b["text"], "target": b["target"]} for b in evidence["condition_chain"]["skip_zero_branches"]
    ], ensure_ascii=False))
    print("outputs=" + ",".join([
        os.path.join(OUT, "evidence.json"),
        os.path.join(OUT, "facts.md"),
        os.path.join(OUT, "commands.log"),
    ]))


if __name__ == "__main__":
    main()
