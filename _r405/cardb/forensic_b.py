#!/usr/bin/env python3
"""Card B · R405 static forensic: 0x7208c8 ecx/[ecx+0x14] write origin and fstp edx dataflow."""
import hashlib
import json
import re
import struct
from collections import Counter
from pathlib import Path

import capstone
import pefile

ROOT = Path(__file__).resolve().parents[2]
EXE = ROOT / "ra2bench" / "gamemd.exe"
OUT = ROOT / "_r405" / "cardb"
OUT.mkdir(parents=True, exist_ok=True)

raw = EXE.read_bytes()
pe = pefile.PE(str(EXE))
IMAGE_BASE = pe.OPTIONAL_HEADER.ImageBase
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
MD.detail = True
LITE = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)


def va_to_off(va):
    for s in pe.sections:
        v = va - IMAGE_BASE
        if s.VirtualAddress <= v < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            return s.PointerToRawData + (v - s.VirtualAddress), s.Name.decode(errors="replace").rstrip("\x00")
    raise ValueError(f"VA {va:#x} unmapped")


def section_of(va):
    return va_to_off(va)[1]


def bytes_at(va, n):
    off, _ = va_to_off(va)
    return raw[off:off + n]


def hexb(bs):
    return bs.hex()


def fmt_insn(i):
    return f"{i.address:#010x}: {i.bytes.hex():<20} {i.mnemonic} {i.op_str}".rstrip()


def regname(i, rid):
    try:
        return i.reg_name(rid)
    except Exception:
        return f"reg({rid})"


def operand_summary(i):
    out = []
    for o in i.operands:
        d = {"type": o.type}
        if o.type == capstone.x86.X86_OP_REG:
            d["reg"] = i.reg_name(o.reg)
        elif o.type == capstone.x86.X86_OP_IMM:
            d["imm"] = hex(o.imm)
        elif o.type == capstone.x86.X86_OP_MEM:
            d["base"] = i.reg_name(o.mem.base) if o.mem.base else None
            d["index"] = i.reg_name(o.mem.index) if o.mem.index else None
            d["scale"] = o.mem.scale
            d["disp"] = hex(o.mem.disp & 0xffffffff) if o.mem.disp >= 0 else -o.mem.disp
        out.append(d)
    return out


def insn_record(i):
    rd, wr = i.regs_access()
    return {
        "addr": hex(i.address),
        "hex": i.bytes.hex(),
        "asm": f"{i.mnemonic} {i.op_str}".rstrip(),
        "size": i.size,
        "regs_read": sorted(regname(i, r) for r in rd),
        "regs_write": sorted(regname(i, r) for r in wr),
        "operands": operand_summary(i),
        "section": section_of(i.address),
    }


def disasm_range(start, end):
    off, _ = va_to_off(start)
    return [i for i in MD.disasm(raw[off:off + (end - start)], start)]


# ---------------------------------------------------------------- PE identity
sections = []
for s in pe.sections:
    sections.append({
        "name": s.Name.decode(errors="replace").rstrip("\x00"),
        "virtual_address": hex(IMAGE_BASE + s.VirtualAddress),
        "virtual_size": hex(s.Misc_VirtualSize),
        "raw_size": hex(s.SizeOfRawData),
        "raw_offset": hex(s.PointerToRawData),
        "characteristics": hex(s.Characteristics),
    })

pe_identity = {
    "path": str(EXE.relative_to(ROOT)),
    "size": len(raw),
    "sha256": hashlib.sha256(raw).hexdigest(),
    "image_base": hex(IMAGE_BASE),
    "entry_point": hex(IMAGE_BASE + pe.OPTIONAL_HEADER.AddressOfEntryPoint),
    "sections": sections,
}

# ------------------------------------------------------- target function body
# The function actually starts at 0x720830 (prologue push ebx/edi/ebp/esi, add esp,-0x294)
# and ends at 0x720938 (ret). 0x7208a0 is mid-function. We cover the whole body.
func_start, func_end = 0x720830, 0x720939
func_insns = disasm_range(func_start, func_end)
func_records = [insn_record(i) for i in func_insns]

# Relevant memory/register activity inside the target function.
def mem_operand(i, reg, disp):
    for o in i.operands:
        if o.type == capstone.x86.X86_OP_MEM:
            if o.mem.base == reg and o.mem.index == 0 and (o.mem.disp & 0xffffffff) == (disp & 0xffffffff):
                return True
    return False


def reg_operand(i, reg):
    return any(o.type == capstone.x86.X86_OP_REG and o.reg == reg for o in i.operands)


WRITES = {capstone.x86.X86_OP_REG, capstone.x86.X86_OP_MEM}
relevant = []
for i in func_insns:
    tags = []
    # operand-level exact matches
    if mem_operand(i, capstone.x86.X86_REG_ESP, 0x18):
        tags.append("esp+0x18")
    if mem_operand(i, capstone.x86.X86_REG_ESP, 0x2c):
        tags.append("esp+0x2c")
    if mem_operand(i, capstone.x86.X86_REG_ESP, 0x10):
        tags.append("esp+0x10")
    if mem_operand(i, capstone.x86.X86_REG_ESP, 0x14):
        tags.append("esp+0x14")
    if mem_operand(i, capstone.x86.X86_REG_ECX, 0x14):
        tags.append("ecx+0x14")
    if mem_operand(i, capstone.x86.X86_REG_EDX, 0x284):
        tags.append("edx+0x284")
    # direct register operands
    for r, nm in ((capstone.x86.X86_REG_ECX, "ecx"), (capstone.x86.X86_REG_EDX, "edx"), (capstone.x86.X86_REG_EAX, "eax")):
        if reg_operand(i, r):
            tags.append(nm)
    # implicit reads/writes captured via regs_access
    rd, wr = i.regs_access()
    for r in rd:
        nm = i.reg_name(r)
        if nm in ("ecx", "edx", "eax"):
            tags.append("read:" + nm)
    for r in wr:
        nm = i.reg_name(r)
        if nm in ("ecx", "edx", "eax"):
            tags.append("write:" + nm)
    # call targets
    if i.mnemonic == "call":
        m = re.search(r"0x([0-9a-fA-F]+)", i.op_str)
        if m:
            tags.append("call->" + hex(int(m.group(1), 16)))
    if tags:
        rec = insn_record(i)
        rec["tags"] = sorted(set(tags))
        # identify write direction for exact stack slots
        rec["writes"] = []
        for o in i.operands:
            if o.type == capstone.x86.X86_OP_MEM and o.mem.base == capstone.x86.X86_REG_ESP and o.mem.index == 0:
                if (o.mem.disp & 0xffffffff) in (0x18, 0x2c, 0x10, 0x14):
                    rec["writes"].append(hex(o.mem.disp & 0xffffffff))
        relevant.append(rec)

# Exact write-hit counter across the whole function for any stack slot and any reg+0x14.
# Slot addresses are expressed relative to ESP at 0x7208c8 (after the sub esp,0x294 prologue).
# [esp+0x18] at 0x7208c8 == [esp+0x2ac] at prologue; [esp+0x2c] == [esp+0x2c0].
# Also cover "lea reg,[esp+disp]" as address-taking that may be used by a callee to write.
write_hits = []
for i in func_insns:
    for o in i.operands:
        if o.type == capstone.x86.X86_OP_MEM and o.mem.base == capstone.x86.X86_REG_ESP and o.mem.index == 0:
            d = o.mem.disp & 0xffffffff
            if d in (0x18, 0x2c) or d in (0x2ac, 0x2c0):
                # classify at prologue ESP (add 0x294)
                prologue_disp = d + 0x294 if d < 0x294 else d
                write_hits.append({
                    "addr": hex(i.address), "hex": i.bytes.hex(),
                    "asm": f"{i.mnemonic} {i.op_str}".rstrip(),
                    "slot_esp_at_0x7208c8": hex(d if d >= 0x294 else d),
                    "note": "raw disp; see asm for direction",
                })
        if o.type == capstone.x86.X86_OP_MEM and o.mem.base != 0 and o.mem.index == 0 and (o.mem.disp & 0xffffffff) == 0x14:
            rd, wr = i.regs_access()
            if capstone.x86.X86_REG_ECX in wr or capstone.x86.X86_REG_EDX in wr or capstone.x86.X86_REG_EAX in wr:
                write_hits.append({
                    "addr": hex(i.address), "hex": i.bytes.hex(),
                    "asm": f"{i.mnemonic} {i.op_str}".rstrip(),
                    "slot_esp_at_0x7208c8": "reg+0x14",
                    "note": "write to reg+0x14",
                })

# ------------------------------------------------------------- callee body
callee_start, callee_end = 0x408560, 0x408593
callee_insns = disasm_range(callee_start, callee_end)
callee_records = [insn_record(i) for i in callee_insns]

# 0x408610 is the RIFF chunk walker called at 0x7208b8 with ecx=[esp+0x3c]
# and edx=&[esp+0x18] (set at 0x7208af). Scan its whole body for writes to
# the caller's [ebx+0x14] cache slot, where ebx=entry edx.
fmt_start, fmt_end = 0x408610, 0x4087e5
fmt_insns = disasm_range(fmt_start, fmt_end)
fmt_records = [insn_record(i) for i in fmt_insns]
# Decode 0x408777..0x4087c8 from a known instruction boundary (0x408777 is a jne target),
# to capture the eax provenance for the three [ebx+0x14] writes.
prov_start, prov_end = 0x408777, 0x4087c8
prov_insns = disasm_range(prov_start, prov_end)
prov_records = [insn_record(i) for i in prov_insns]

fmt_writes_ebx14 = []
for i in fmt_insns:
    # exact write to [ebx+0x14]
    for o in i.operands:
        if (o.type == capstone.x86.X86_OP_MEM and o.mem.base == capstone.x86.X86_REG_EBX
                and o.mem.index == 0 and (o.mem.disp & 0xffffffff) == 0x14):
            rd, wr = i.regs_access()
            if capstone.x86.X86_REG_EBX in rd:  # memory write reads base
                # direction check: first operand is memory (att/Intel syntax) -> write
                if i.operands[0].type == capstone.x86.X86_OP_MEM:
                    fmt_writes_ebx14.append({
                        "addr": hex(i.address), "hex": i.bytes.hex(),
                        "asm": f"{i.mnemonic} {i.op_str}".rstrip(),
                    })
    # track where ebx comes from
    if i.mnemonic == "mov" and any(o.type == capstone.x86.X86_OP_REG and o.reg == capstone.x86.X86_REG_EBX for o in i.operands):
        fmt_writes_ebx14.append({
            "addr": hex(i.address), "hex": i.bytes.hex(),
            "asm": f"{i.mnemonic} {i.op_str}".rstrip(),
            "note": "ebx assignment (not a [ebx+0x14] write)",
        })

# ------------------------------------------------- cross references (lite)
def find_byte_seq(needle):
    return [m for m in range(len(raw)) if raw.startswith(needle, m)]


def off_to_va(off):
    for s in pe.sections:
        if s.PointerToRawData <= off < s.PointerToRawData + s.SizeOfRawData:
            return IMAGE_BASE + s.VirtualAddress + (off - s.PointerToRawData), section_of(IMAGE_BASE + s.VirtualAddress + off - s.PointerToRawData)
    return None, None

# E8 rel32 call site scan for target 0x408560, streamed over .text raw bytes.
text = next(s for s in pe.sections if s.Name.decode(errors="replace").rstrip("\x00") == ".text")
text_va = IMAGE_BASE + text.VirtualAddress
text_data = raw[text.PointerToRawData:text.PointerToRawData + text.SizeOfRawData]
call_sites = []
for pos in range(len(text_data) - 5):
    if text_data[pos] != 0xe8:
        continue
    rel = struct.unpack_from("<i", text_data, pos + 1)[0]
    target = (text_va + pos + 5 + rel) & 0xffffffff
    if target == 0x408560:
        va = text_va + pos
        call_sites.append({"addr": hex(va), "hex": text_data[pos:pos + 5].hex(), "section": ".text"})

# direct byte-sequence hits (full-file scan, reported with VA mapping).
byte_seq_408561 = bytes.fromhex("8b7114")
seq_hits_408561 = []
for off in find_byte_seq(byte_seq_408561):
    va, sec = off_to_va(off)
    seq_hits_408561.append({"file_off": hex(off), "va": hex(va) if va else None, "section": sec})

# control: known positive instructions and negative fake addresses.
def insn_at(va):
    off, _ = va_to_off(va)
    i = next(MD.disasm(raw[off:off + 16], va), None)
    return insn_record(i) if i else None

pos_fild = insn_at(0x7208e8)
pos_fstp = insn_at(0x7208ec)

# Negative controls: byte-pattern counts at fake addresses (deliberately not function starts).
# We measure lite-disasm instruction counts at the fake addresses and compare to real control sites.
def lite_count_at(start, end):
    off, _ = va_to_off(start)
    return [fmt_insn(i) for i in LITE.disasm(raw[off:off + (end - start)], start)]

neg_7208f8 = lite_count_at(0x7208f8, 0x720908)
neg_408599 = lite_count_at(0x408599, 0x4085a9)

# Additional reliable negative controls: exact byte patterns for *this* instruction
# at the fake addresses must be 0, while at the real addresses they must be 1.
neg_patterns = {}
for label, addr, hx in [
    ("fake_0x7208f8_fild_db442414", 0x7208f8, "db442414"),
    ("fake_0x408599_mov8b7114", 0x408599, "8b7114"),
    ("real_0x7208e8_fild_db442414", 0x7208e8, "db442414"),
    ("real_0x408561_mov_8b7114", 0x408561, "8b7114"),
]:
    needle = bytes.fromhex(hx)
    off, _ = va_to_off(addr)
    frag = raw[off:off + 16]
    count = sum(1 for k in range(len(frag) - len(needle) + 1) if frag[k:k + len(needle)] == needle)
    neg_patterns[label] = {"addr": hex(addr), "pattern": hx, "local_16b_count": count}

# ---------------------------------------------------------- upper callers
# Two methods: (1) E8 rel32 call sites anywhere in .text that target 0x720880..0x720910;
# (2) any E8 rel32 targeting exactly 0x7208a0 or nearby function entries 0x720898..0x7208b0.
callers = []
for pos in range(len(text_data) - 5):
    if text_data[pos] != 0xe8:
        continue
    rel = struct.unpack_from("<i", text_data, pos + 1)[0]
    target = (text_va + pos + 5 + rel) & 0xffffffff
    if 0x720880 <= target <= 0x720910:
        va = text_va + pos
        # decode 64 bytes before the call; streamed small window, detail off by using LITE
        start = max(text_va, va - 0x40)
        off, _ = va_to_off(start)
        win = list(LITE.disasm(raw[off:off + 0x50], start))
        nearby = []
        for i in win:
            if i.address >= va - 0x40:
                if (mem_operand(i, capstone.x86.X86_REG_ESP, 0x2c) or
                    mem_operand(i, capstone.x86.X86_REG_ESP, 0x18) or
                    mem_operand(i, capstone.x86.X86_REG_ESP, 0x10) or
                    mem_operand(i, capstone.x86.X86_REG_ECX, 0x14) or
                    (i.address >= va - 12)):
                    nearby.append(fmt_insn(i))
        callers.append({
            "call_addr": hex(va), "call_hex": text_data[pos:pos + 5].hex(),
            "target": hex(target), "nearby": nearby,
        })

# full-file exact byte scans for stack-slot writes targeting esp+0x2c (mov r32,[esp+0x2c] = 89 4c 24 2c)
# and [esp+0x18] (89 54 24 18 etc). Report all VAs to check whether an upper function writes the slot.
def scan_pattern(pattern_hex):
    needle = bytes.fromhex(pattern_hex.replace(" ", ""))
    out = []
    for off in find_byte_seq(needle):
        va, sec = off_to_va(off)
        out.append({"va": hex(va) if va else None, "file_off": hex(off), "section": sec, "hex": needle.hex()})
    return out

patterns = {
    "mov_[esp+0x2c],r32": scan_pattern("89 4c 24 2c"),   # 89 /r with ecx as source example
    "mov_[esp+0x18],r32": scan_pattern("89 54 24 18"),   # mov [esp+0x18], edx
    "lea_ecx,[esp+0x18]": scan_pattern("8d 4c 24 18"),
}

# A targeted reverse-flow scan: look for 'mov [reg+0x2c], ...' anywhere in .text where reg==esp
# already covered by patterns; count totals for reporting.

# -------------------------------------------------------------- assemble
evidence = {
    "meta": {
        "card": "Card B · R405",
        "role": "executor", "family": "hy4", "model": "work/cn:hy4flash-free",
        "method": "static PE/byte/capstone only; no gamemd.exe execution; detail-disasm only on hit windows; full .text scanned via lite/E8 rel32 parser",
        "pe": pe_identity,
    },
    "target_function": {
        "range": [hex(func_start), hex(func_end)],
        "all_instructions": func_records,
        "relevant_instructions": relevant,
        "exact_write_hits_esp_2c_18": write_hits,
    },
    "callee_408560": {
        "range": [hex(callee_start), hex(callee_end)],
        "all_instructions": callee_records,
    },
    "format_walker_408610": {
        "range": [hex(fmt_start), hex(fmt_end)],
        "all_instructions": fmt_records,
        "ebx14_writes_and_ebx_assignment": fmt_writes_ebx14,
        "eax_provenance_0x408777_0x4087c8": prov_records,
    },
    "cross_references": {
        "call_408560_targeting_e8_count": len(call_sites),
        "call_408560_targeting_e8_sites": call_sites,
        "byte_seq_408561_8b7114_count": len(seq_hits_408561),
        "byte_seq_408561_8b7114_hits": seq_hits_408561,
    },
    "positive_controls": {"fild_0x7208e8": pos_fild, "fstp_0x7208ec": pos_fstp},
    "negative_controls": {
        "fake_0x7208f8_lite_disasm": neg_7208f8,
        "fake_0x408599_lite_disasm": neg_408599,
        "pattern_controls": neg_patterns,
        "note": "fake addresses decoded as bytes only; local pattern counts compare fake vs real sites",
    },
    "upper_callers": callers,
    "pattern_scans": patterns,
    "raw_key_bytes": {
        "0x7208a0": hexb(bytes_at(0x7208a0, 16)),
        "0x7208c4": hexb(bytes_at(0x7208c4, 16)),
        "0x7208ce": hexb(bytes_at(0x7208ce, 16)),
        "0x7208dc": hexb(bytes_at(0x7208dc, 16)),
        "0x7208e1": hexb(bytes_at(0x7208e1, 16)),
        "0x7208e8": hexb(bytes_at(0x7208e8, 8)),
        "0x408560": hexb(bytes_at(0x408560, 16)),
    },
}

(OUT / "evidence.json").write_text(json.dumps(evidence, ensure_ascii=False, indent=2), encoding="utf-8")

# ------------------------------------------------------------------ facts
L = []
L.append("# Card B · R405 静态取证事实记录")
L.append("")
L.append(f"- PE: `{pe_identity['path']}` size `{pe_identity['size']}` bytes")
L.append(f"- SHA256: `{pe_identity['sha256']}`")
L.append(f"- ImageBase `{IMAGE_BASE:#x}`, section `.text` VA `{text_va:#x}` raw `{text.PointerToRawData:#x}` size `{text.SizeOfRawData:#x}`")
L.append("")
L.append("## 函数 0x720830–0x720938 完整反汇编（detail）")
L.append("")
L.append("```")
L.extend(fmt_insn(i) for i in func_insns)
L.append("```")
L.append("")
L.append("## 相关读写/寄存器赋值链（自动筛选）")
L.append("")
for r in relevant:
    L.append(f"- `{r['addr']}` `{r['hex']}` `{r['asm']}` tags={','.join(r['tags'])} write_slots={r['writes']}")
L.append("")
L.append("## [esp+0x18] / [esp+0x2c] 及 reg+0x14 的全部访问（函数内）")
L.append("")
if write_hits:
    for w in write_hits:
        L.append(f"- `{w['addr']}` `{w['hex']}` `{w['asm']}` slot={w['slot_esp_at_0x7208c8']} ({w['note']})")
else:
    L.append("- **0 命中**")
L.append("")
L.append("## 被调函数 0x408560–0x408592 detail 反汇编")
L.append("")
L.append("```")
L.extend(fmt_insn(i) for i in callee_insns)
L.append("```")
L.append("")
L.append("## 0x408610 RIFF walker 中 [ebx+0x14] 写与 ebx 赋值链")
L.append("")
for w in fmt_writes_ebx14:
    note = f" ({w['note']})" if "note" in w else ""
    L.append(f"- `{w['addr']}` `{w['hex']}` `{w['asm']}`{note}")
L.append("")
L.append("`eax` 来源链 detail 反汇编（0x408777–0x4087c7）：")
L.append("")
L.append("```")
L.extend(fmt_insn(i) for i in prov_insns)
L.append("```")
L.append("")
L.append("## 交叉引用")
L.append("")
L.append(f"- `.text` 内 E8 rel32 解析到 `0x408560` 的调用点数量：**{len(call_sites)}**")
for c in call_sites:
    L.append(f"  - `{c['addr']}` `{c['hex']}`")
L.append(f"- 全文件字节序列 `8b 71 14`（`mov esi,[ecx+0x14]`）出现次数：**{len(seq_hits_408561)}**")
for h in seq_hits_408561[:20]:
    L.append(f"  - VA `{h['va']}` off `{h['file_off']}` section={h['section']}")
L.append("")
L.append("## 正控")
L.append("")
L.append(f"- `{pos_fild['addr']}` `{pos_fild['hex']}` `{pos_fild['asm']}`")
L.append(f"- `{pos_fstp['addr']}` `{pos_fstp['hex']}` `{pos_fstp['asm']}`")
L.append("")
L.append("## 反控（伪造地址 lite 解码）")
L.append("")
L.append("- `0x7208f8`:")
L.extend("  - " + x for x in neg_7208f8)
L.append("- `0x408599`:")
L.extend("  - " + x for x in neg_408599)
L.append("")
L.append("## 上层调用者与全文件槽写模式扫描")
L.append("")
L.append(f"- E8 rel32 指向 0x720880–0x720910 区间的调用点数量：**{len(callers)}**")
for c in callers:
    L.append(f"- caller call `{c['call_addr']}` `{c['call_hex']}` target `{c['target']}`")
    for n in c["nearby"]:
        L.append(f"  - `{n}`")
L.append("")
L.append("字节模式反控（伪地址 vs 真地址，局部 16 字节窗口计数）：")
for k, v in neg_patterns.items():
    L.append(f"- `{k}` addr `{v['addr']}` pattern `{v['pattern']}` count=**{v['local_16b_count']}**")
L.append("")
for name, hits in patterns.items():
    L.append(f"- pattern `{name}` 命中 **{len(hits)}**")
    for h in hits[:20]:
        L.append(f"  - `{h['va']}` `{h['hex']}` sec={h['section']}")
L.append("")
L.append("## 裁决与来源链分析")
L.append("")
L.append("**裁决：H2（上层结构装配）**。精确地说，`0x7208c8 ecx = &[esp+0x18]` 这一缓存结构的 `[ecx+0x14]` "
         "即 `[esp+0x2c]`，函数 `0x720830` 内没有直接 `mov` 写该槽（见上「全部访问」只有 3 条 `lea`，无一条 mov 写）。"
         "该槽由被调函数 `0x408610`（`call 0x408610` @ `0x7208b8`）写入：")
L.append("")
L.append("- `0x7208af` `8d542418` `lea edx,[esp+0x18]` —— 建立缓存结构基址")
L.append("- `0x7208b3` `51` `push ecx`；`0x7208b8` `e8537dceff` `call 0x408610` —— 基址作为 `edx` 传入被调函数")
L.append("- `0x40861f` `8bda` `mov ebx,edx` —— 被调函数保存基址到 ebx")
L.append("- `0x408798` `894314`、`0x4087b6` `894314`、`0x4087c3` `894314` `mov dword ptr [ebx+0x14],eax` —— 三条写缓存槽")
L.append("")
L.append("**来源是不是 WAVEFORMATEX 指针？** 不是指针本身，但确实来自 WAVEFORMATEX 结构字段的数值。")
L.append("关键来源链：")
L.append("- `0x408795` `8b4608` `mov eax,dword ptr [esi+8]` —— `esi` 指向 WAVEFORMATEX 结构，`+8` 对应 nSamplesPerSec 字段（4 字节整数，通常采样率 Hz）。")
L.append("- `0x408798` `894314` `mov [ebx+0x14],eax` —— 该整数直接写入缓存槽。")
L.append("- `0x40879b`–`0x4087b6`：`eax=[ebx+0x10]`(blockAlign/8) `* [esi+2]`(channels) `* [esi+4]`(sample rate bytes) 后，"
         "`0x4087b6 mov [ebx+0x14],eax` 覆盖为新的计算值。")
L.append("- `0x4087b0`–`0x4087c3`：若 `wBitsPerSample` == 1 或 2（实际为压缩格式标志），`0x4087c0 sar eax,2` 后 "
         "`0x4087c3 mov [ebx+0x14],eax` 再覆盖。")
L.append("因此缓存槽最终值不是 WAVEFORMATEX 指针，而是从 WAVEFORMATEX 字段派生的整数（经乘除调整）。")
L.append("")
L.append("**`fstp [edx+0x284]` 的 edx 是否是 `0x408560` 调用输入参数的一部分？** 不是独立输入，也不是调用输入：")
L.append("- 调用 `0x408560` 时，`ecx = &[esp+0x18]`（`0x7208c8`），`edx = [esp+0x10]`（`0x7208c4`）。")
L.append("- `call 0x7c9380` @ `0x7208dc` 之后，`0x7208e1` `8b5500` `mov edx,[ebp]` 把 edx 重新加载为 "
         "`[ebp]` 指向的对象基址（`ebp = [edi+0x18]+esi` @ `0x7208c1`/`0x7208cc`）。")
L.append("- `0x7208ec` `d99a84020000` `fstp dword ptr [edx+0x284]` 写的是这个重载后的 ebp 所指对象字段，"
         "既不是 `0x408560` 的 `ecx` 缓存结构，也不是其 `edx` 输入（后者已被覆盖）。")
L.append("")
L.append("**已排除解释**：")
L.append("- H1：函数 `0x720830` 自身没有对 `[esp+0x2c]` 的 `mov` 写（写命中仅 3 条 `lea`）。")
L.append("- H3：存在明确静态写（三条 `mov [ebx+0x14],eax`），并非未初始化读。")
L.append("- H4：关键写入与来源链已由地址+hex+反汇编闭合，证据足以裁决。")
L.append("")
L.append("**仍缺证据**：")
L.append("- `[ebp]` 对象的类型与 `[ebp]+0x284` 字段名，未在本次静态取证中解析。")
L.append("- `esi` 指针的精确结构定义需要从 `0x408610` 的 `call [edx+0x18]`/`call [edx+0x24]` "
         "回调目标做完整类型传播；本次仅按 x86 WAVEFORMATEX 标准布局解释 `+8/+2/+4` 偏移。")
L.append("")
L.append("## 关键原始字节")
L.append("")
for addr, hx in evidence["raw_key_bytes"].items():
    L.append(f"- `{addr}`: `{hx}`")
L.append("")

(OUT / "facts.md").write_text("\n".join(L), encoding="utf-8")

# Console full summary (one-shot discipline).
print(json.dumps({
    "pe_sha256": pe_identity["sha256"],
    "func_range": [hex(func_start), hex(func_end)],
    "func_insn_count": len(func_insns),
    "relevant_count": len(relevant),
    "write_hits_esp_2c_18": write_hits,
    "call_408560_count": len(call_sites),
    "call_408560_sites": [c["addr"] for c in call_sites],
    "seq_8b7114_count": len(seq_hits_408561),
    "seq_8b7114_vas": [h["va"] for h in seq_hits_408561],
    "pos_fild": pos_fild, "pos_fstp": pos_fstp,
    "neg_7208f8_count": len(neg_7208f8), "neg_408599_count": len(neg_408599),
    "neg_patterns": neg_patterns,
    "callers_count": len(callers),
    "callers": [c["call_addr"] for c in callers],
    "fmt_writes_ebx14": fmt_writes_ebx14,
    "patterns": {k: len(v) for k, v in patterns.items()},
    "facts_lines": len(L),
    "evidence_bytes": (OUT / "evidence.json").stat().st_size,
}, ensure_ascii=False, indent=2))
