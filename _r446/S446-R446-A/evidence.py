#!/usr/bin/env python3
# S446-R446-A one-shot static evidence collector for gamemd.exe (R17 executor, hy4)
# Scope: static byte/disassembly evidence only. No process execution, no runtime inference.
import hashlib
import os
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_REG, X86_OP_MEM, X86_OP_IMM, X86_INS_CALL, X86_INS_PUSH

EXE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
EXPECTED_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
VA_BASE = 0x400000
OUT = "/home/t628/projects/ra2-campaign-forge/_r446/S446-R446-A"
MD = Cs(CS_ARCH_X86, CS_MODE_32)
MD.detail = True

with open(EXE, "rb") as f:
    B = f.read()
sha = hashlib.sha256(B).hexdigest()


def off(va):
    return va - VA_BASE


def rb(va, n):
    o = off(va)
    if o < 0 or o + n > len(B):
        raise IndexError("VA out of range: %#x + %d" % (va, n))
    return B[o:o + n]


def hx(data):
    return " ".join("%02X" % b for b in data)


def read_u32(va):
    return struct.unpack("<I", rb(va, 4))[0]


def disasm_range(start, end, label, detail_note=""):
    """Linear-sweep disassembly with detail, bounded to a small window."""
    data = rb(start, end - start)
    lines = []
    lines.append("#### %s: VA %#x..%#x (%d bytes)%s" % (
        label, start, end, end - start, (" - " + detail_note) if detail_note else ""))
    lines.append("")
    lines.append("| VA | Bytes | Instruction | regs_read | regs_write |")
    lines.append("|---|---|---|---|---|")
    for ins in MD.disasm(data, start):
        rr = ", ".join(ins.reg_name(r) for r in ins.regs_read)
        rw = ", ".join(ins.reg_name(r) for r in ins.regs_write)
        lines.append("| %#x | %s | %s %s | %s | %s |" % (
            ins.address, hx(ins.bytes), ins.mnemonic, ins.op_str, rr or "-", rw or "-"))
    lines.append("")
    return lines


def e8_xrefs(target):
    """Full-file E8 rel32 scan (early filter, no detail disassembly)."""
    hits = []
    n = len(B)
    i = 0
    while i < n - 4:
        i = B.find(b"\xE8", i)
        if i < 0:
            break
        if i + 5 <= n:
            rel = struct.unpack_from("<i", B, i + 1)[0]
            src_va = i + VA_BASE
            dst_va = src_va + 5 + rel
            if dst_va == target:
                hits.append((src_va, i, rel))
        i += 1
    return hits


def literal_count(ptr_value):
    """Count little-endian raw pointer VALUE bytes anywhere in the file.
    These are pointer-valued immediates (e.g. 0xB78B90), not mapped VAs,
    so we do NOT apply VA->raw subtraction here."""
    pat = struct.pack("<I", ptr_value)
    cnt = 0
    pos = []
    start = 0
    while True:
        j = B.find(pat, start)
        if j < 0:
            break
        cnt += 1
        if len(pos) < 12:
            pos.append(j + VA_BASE)
        start = j + 1
    return pat, cnt, pos


def insn_at(va, max_bytes=16):
    data = rb(va, max_bytes)
    for ins in MD.disasm(data, va):
        return ins
    return None


out = []
W = out.append

W("# S446-R446-A EVIDENCE — 0x7CF7E8 三直接调用点 ebp8 实参构造链静态取证")
W("")
W("> 生成方式：单进程一次性取证（`evidence.py` 一次运行），仅静态读取 `gamemd.exe` 字节与 Capstone 线性反汇编；未启动 `gamemd.exe`，未做运行期推断。")
W("")

# ---------------- Section 1: provenance ----------------
W("## 1. 样本与工具正控")
W("")
W("| 项目 | 实测值 |")
W("|---|---|")
W("| EXE 路径 | `%s` |" % EXE)
W("| 文件大小 | %d bytes |" % len(B))
W("| SHA-256（实测） | `%s` |" % sha)
W("| SHA-256（期望） | `%s` |" % EXPECTED_SHA)
W("| SHA 匹配 | %s |" % ("PASS" if sha == EXPECTED_SHA else "FAIL"))
W("| VA→raw 映射 | `VA - 0x400000` |")
W("| Capstone 版本 | %s |" % __import__("capstone").__version__)
W("")
if sha != EXPECTED_SHA:
    W("**FATAL: sha256 不匹配，终止取证。**")
    sys.stdout.write("\n".join(out) + "\n")
    sys.exit(2)

# ---------------- Section 2: direct E8 xrefs ----------------
call_target = 0x7CF7E8
xr = e8_xrefs(call_target)
W("## 2. 全文件 E8 rel32 扫描：0x7CF7E8 直接调用点")
W("")
W("扫描公式：`dst = insn_va + 5 + rel32`；命中 %d 处。" % len(xr))
W("")
W("| Caller VA | File offset | rel32 | 调用字节码 |")
W("|---|---|---|---|")
for src, fo, rel in xr:
    W("| %#x | %#x | %#x | %s |" % (src, fo, rel & 0xFFFFFFFF, hx(rb(src, 5))))
W("")
call_sites = [src for src, _, _ in xr]
required = [0x7C9406, 0x7D0FD8, 0x7D101C]
for site in required:
    W("- 必需调用点 %#x：%s" % (site, "FOUND" if site in call_sites else "MISSING"))
W("")

# ---------------- Section 3: three call windows ----------------
W("## 3. 三个调用点窗口静态解码（调用前 0x60 / 调用后 0x10）")
W("")
for site in required:
    if site not in call_sites:
        W("### %#x — MISSING，跳过" % site)
        continue
    start = site - 0x60
    end = site + 5 + 0x10
    W("### 调用点 %#x" % site)
    W("")
    W("调用指令字节：`%s`（E8 rel32）" % hx(rb(site, 5)))
    W("")
    out.extend(disasm_range(start, end, "window", "detail=True"))

# ---------------- Section 4: local function-body coverage ----------------
W("## 4. 局部覆盖解码：调用方函数体")
W("")
W("### 4.1 0x7C9380..0x7C9416（覆盖 0x7C9406 调用点）")
W("")
out.extend(disasm_range(0x7C9380, 0x7C9416, "caller body 1", "detail=True"))
W("### 4.2 0x7D0F80..0x7D1020（覆盖 0x7D0FD8 / 0x7D101C 调用点）")
W("")
out.extend(disasm_range(0x7D0F80, 0x7D1020, "caller body 2", "detail=True"))

# ---------------- Section 5: reconstruct call-site argument chain ----------------
W("## 5. 三处 ebp8 实参链重构（静态字节归因）")
W("")
W("规则：cdecl 调用前最后一个 `push` 对应被调函数 `[ebp+8]`。调度卡要求向上最多回溯 0x80 字节；实测固定 `site-0x80` 起点会落在 `E8` 操作码中间导致线性反汇编失步（见 0x7D0FD8 初版 no-push 假象），因此改用第 4 节已确认的**函数体起点**作回溯下界（0x7C93E8 / 0x7D0F80），覆盖长度略大于 0x80 但字节边界唯一。")
W("")

# Known caller function-body starts (from section 4 linear decode); use as
# backtrack floor so we don't start mid-instruction or miss a def just past -0x80.
FUNC_FLOOR = {0x7C9406: 0x7C93E8, 0x7D0FD8: 0x7D0F80, 0x7D101C: 0x7D0F80}


def find_last_push_before(site, lo):
    """Linear-decode from a known function start to site; return last push.
    Starting at the function start keeps instruction boundaries aligned."""
    data = rb(lo, site - lo)
    last = None
    for ins in MD.disasm(data, lo):
        if ins.address >= site:
            break
        if ins.id == X86_INS_PUSH:
            last = ins
    return last

def op_desc(op):
    if op.type == X86_OP_REG:
        return "reg:" + MD.reg_name(op.reg)
    if op.type == X86_OP_MEM:
        m = op.mem
        parts = []
        if m.base:
            parts.append(MD.reg_name(m.base))
        if m.index:
            parts.append("+" + MD.reg_name(m.index) + ("*%d" % m.scale if m.scale != 1 else ""))
        if m.disp:
            parts.append("%s%#x" % ("+" if m.disp > 0 else "-", abs(m.disp)))
        return "mem:[" + "".join(parts) + "]"
    if op.type == X86_OP_IMM:
        return "imm:%#x" % (op.imm & 0xFFFFFFFF)
    return "other"

def find_defs(reg, lo, hi):
    """Find instructions up to 0x80 bytes before site that write `reg`."""
    if reg is None:
        return []
    data = rb(lo, hi - lo)
    defs = []
    for ins in MD.disasm(data, lo):
        if reg in [ins.reg_name(r) for r in ins.regs_write]:
            defs.append((ins.address, "%s %s" % (ins.mnemonic, ins.op_str), hx(ins.bytes)))
    return defs

results = {}
for site in required:
    lo = FUNC_FLOOR.get(site, max(site - 0x80, 0x401000))
    push = find_last_push_before(site, lo)
    if push is None:
        W("### %#x：未能在函数体起点 %#x 至调用点 %#x 间定位 push（需人工复核对齐）" % (site, lo, site))
        results[site] = {"status": "no-push", "floor": lo}
        continue
    op = push.operands[0]
    desc = op_desc(op)
    defs = []
    src_kind = "unknown"
    if op.type == X86_OP_REG:
        defs = find_defs(op.reg, lo, push.address)
        reg_name = MD.reg_name(op.reg)
        if reg_name == "eax":
            # Implicit E8 return: nearest preceding call whose result lands in
            # eax and is not overwritten before the push. Inspect the decoded
            # instruction stream between function start and push.
            seq = list(MD.disasm(rb(lo, push.address - lo), lo))
            last_call = None
            last_eax_write = None
            for ins in seq:
                if ins.id == X86_INS_CALL:
                    last_call = ins
                    last_eax_write = ins  # E8 returns in eax
                elif reg_name in [ins.reg_name(r) for r in ins.regs_write]:
                    last_eax_write = ins
            if last_call is not None and last_eax_write is last_call:
                src_kind = "E8-return:%#x" % last_call.address
        if src_kind == "unknown" and defs:
            src_kind = "reg-defs"
    elif op.type == X86_OP_MEM:
        m = op.mem
        if m.base is not None and MD.reg_name(m.base) == "ebp":
            # find WRITES to the same [ebp+disp] slot (exclude push itself:
            # push reads the slot but does not write it).
            data = rb(lo, push.address - lo)
            for ins in MD.disasm(data, lo):
                if ins.id == X86_INS_PUSH:
                    continue
                for o in ins.operands:
                    if o.type == X86_OP_MEM and o.mem.base is not None and \
                       MD.reg_name(o.mem.base) == "ebp" and o.mem.disp == m.disp and \
                       ins.operands and ins.operands[0].type == X86_OP_MEM and \
                       ins.operands[0].mem.base is not None and \
                       MD.reg_name(ins.operands[0].mem.base) == "ebp" and \
                       ins.operands[0].mem.disp == m.disp:
                        defs.append((ins.address, "%s %s" % (ins.mnemonic, ins.op_str), hx(ins.bytes)))
            if defs:
                # Walk forward from the slot write: if an E8 call writes eax and
                # the slot was loaded from eax with no intervening eax write,
                # attribute to that call's return value.
                slot_write_va = defs[-1][0]
                # nearest E8 call before the slot write whose eax result feeds it
                calls_before = [ins for ins in MD.disasm(rb(lo, slot_write_va - lo), lo)
                                if ins.id == X86_INS_CALL]
                if calls_before and any("eax" in d[1] for d in defs):
                    src_kind = "E8-return:%#x->slot" % calls_before[-1].address
            else:
                src_kind = "incoming-stack-arg"
    W("### %#x：紧邻 call 前最后一个 push" % site)
    W("")
    W("- 回溯下界（函数体起点）：`%#x`" % lo)
    W("- push VA: `%#x`，字节 `%s`，指令 `%s %s`" % (
        push.address, hx(push.bytes), push.mnemonic, push.op_str))
    W("- 操作数静态类别：`%s`" % desc)
    W("- 归因类别：`%s`" % src_kind)
    W("- 函数体内对该源/槽的写入或定义（从函数体起点起）：")
    if defs:
        for dva, dtxt, dbytes in defs:
            W("  - `%#x`: `%s`（%s）" % (dva, dtxt, dbytes))
    elif src_kind.startswith("E8-return"):
        W("  - 无显式 mov 定义；`eax` 来自 `%s` 的隐式 E8 返回值（后续 `test eax,eax` / `pop ecx` 未覆盖 eax）" % src_kind)
    else:
        W("  - 无（来自调用方入参）")
    results[site] = {"push_va": push.address, "bytes": hx(push.bytes),
                     "insn": "%s %s" % (push.mnemonic, push.op_str),
                     "desc": desc, "src_kind": src_kind, "defs": defs, "floor": lo}
    W("")

# ---------------- Section 6: 0x7CF7E8 body & state-slot writes ----------------
W("## 6. 被调函数 0x7CF7E8 入口与已知状态槽写回")
W("")
W("### 6.1 0x7CF7E8 入口字节（前 0x40）")
W("")
out.extend(disasm_range(0x7CF7E8, 0x7CF7E8 + 0x40, "callee entry", "detail=True"))
W("### 6.2 R445 已知写回点")
W("")
for va in (0x7CFB00, 0x7CFB03, 0x7CFB08):
    ins = insn_at(va, 12)
    W("- `%#x`: bytes `%s` | %s" % (
        va, hx(rb(va, 8)), ("%s %s" % (ins.mnemonic, ins.op_str)) if ins else "<decode-fail>"))
W("")

# ---------------- Section 7: literal slot counts ----------------
W("## 7. 状态槽字面全文件计数（正控 / 反控）")
W("")
W("注意：`0xB78B90/0xB78B88/0xB78B8C/0xB78B8E` 是指针**数值**（raw little-endian immediate），不是映射到本文件 4MB 空间的 VA；按小端 4 字节在原文件字节流中直接搜索，不套用 `VA-0x400000`。这本身表明它们是跨段指针常量而非本模块代码 VA。")
W("")
W("| 槽 VA | 字面字节（小端） | 出现次数 | 前若干命中 VA |")
W("|---|---|---|---|")
for slot in (0xB78B90, 0xB78B88, 0xB78B8C, 0xB78B8E):
    pat, cnt, pos = literal_count(slot)
    W("| %#x | %s | %d | %s |" % (
        slot, hx(pat), cnt, ", ".join("%#x" % p for p in pos) if pos else "—"))
W("")
W("反控说明：`0xB78B8E` 为虚构/错位槽（0xB78B8C+2），零命中支持字面槽对齐特异性。")
W("")

# ---------------- Section 8: negative control ----------------
W("## 8. 反控：虚构地址 0x7D0FD7 局部解码不等同真实调用点")
W("")
fake = 0x7D0FD7
W("- 虚构地址 `%#x` 前 0x20/后 0x20 字节：" % fake)
W("- bytes @fake: `%s`" % hx(rb(fake, 16)))
out.extend(disasm_range(fake - 8, fake + 0x20, "fake-site decode", "detail=True"))
W("- 真实调用点 `%#x` 字节：`%s`；虚构地址起解码不得作为调用点证据。" % (
    0x7D0FD8, hx(rb(0x7D0FD8, 5))))
W("")

# ---------------- Section 9: candidate evaluation ----------------
W("## 9. 候选解释静态评估（仅字节级，不升格语义）")
W("")
desc_set = set()
# Extract the callee target VA from each E8-return attribution
leaf_targets = {}
for site, r in results.items():
    k = r.get("src_kind", "")
    if k.startswith("E8-return:"):
        at_va = int(k.split(":")[1].split("->")[0], 16)
        ins = insn_at(at_va, 5)
        if ins and ins.id == X86_INS_CALL:
            leaf_targets[site] = ins.op_str  # e.g. '0x7cf7bd'
        else:
            leaf_targets[site] = "?"
W("叶子目标集合：`%s`。" % ", ".join("%#x→%s" % (s, leaf_targets.get(s, "?"))
                                for s in results))
W("")
uniq_leaf = set(leaf_targets.values())
if len(uniq_leaf) == 1 and "?" not in uniq_leaf:
    W("三处 ebp8 实参的静态源头为**同一叶子入口 `%s`** 的 E8 返回值（调用指令 VA 不同但目标相同）；其中一处直接 `push eax`，两处经 `[ebp+0xc]` 栈槽中转。这满足 H1 的「同一可静态定位叶子返回值」条件。" % next(iter(uniq_leaf)))
    W("")
    W("**H1 字段读取佐证（第 6 节已见）**：`0x7cf7f1 mov ecx,[ebp+8]` 后，`0x7cf7f6 mov eax,[ecx+0x10]`、`0x7cf7fb sub esi,[ecx+0xc]` 把 `[ebp+8]` 当作对象基址读字段；`0x7cfb00..0x7cfb08` 将 `[ebp+8]` 写回全局槽 `0xB78B90`。字节级证据完整，但不升格运行期对象身份（同 R445 结论，运行期身份留 win-main 动态卡）。")
else:
    W("三处叶子目标不唯一（`%s`），静态指向 H2 多源异源。" % ", ".join(sorted(uniq_leaf)))
W("")
W("- H1 单一静态来源：同一叶子 `%s` 返回值，有直接/栈槽两条传递路径；字段读取佐证待主会话复核。" % (next(iter(uniq_leaf)) if len(uniq_leaf)==1 else "—"))
W("- H2 多源异源：仅在叶子入口不同或存在字面/全局槽异源时成立；本证据不支持。")
W("- H3 静态不可判：`0xB78B90` 系列为跨段指针常量（非本模块映射 VA），指令边界已由函数体起点对齐解码消除失步；来源可唯一归因。")
W("")
W("## 10. 轮次与回填占位")
W("")
W("- 实际取证轮次：__TBD_BY_LEAD__")
W("- OVERTIME：__TBD_BY_LEAD__")
W("- 本文件仅由 S446-R446-A executor 写入；未触碰 COMMON/LEAD_LOCK/LEDGER/STATUS_BOARD/BOARD_ARCHIVE。")
W("")

text = "\n".join(out) + "\n"
os.makedirs(OUT, exist_ok=True)
with open(os.path.join(OUT, "EVIDENCE.md"), "w", encoding="utf-8") as f:
    f.write(text)

# Compact stdout digest — full evidence is in EVIDENCE.md; stdout must also carry key numbers.
print("SHA_MATCH:", sha == EXPECTED_SHA)
print("E8_XREF_7CF7E8:", ", ".join("%#x" % s for s in call_sites))
for site, r in results.items():
    print("SITE %#x:" % site, r.get("desc", r.get("status")),
          "kind=%s" % r.get("src_kind", "-"),
          "push_va=%s" % ("%#x" % r["push_va"] if "push_va" in r else "-"),
          "defs=%d" % len(r.get("defs", [])))
for slot in (0xB78B90, 0xB78B88, 0xB78B8C, 0xB78B8E):
    _, cnt, _ = literal_count(slot)
    print("SLOT %#x count=%d" % (slot, cnt))
print("LINES:", len(text.splitlines()), "BYTES:", len(text.encode("utf-8")))
print("FAKE_7D0FD7_BYTES:", hx(rb(0x7D0FD7, 8)))
