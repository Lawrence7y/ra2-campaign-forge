#!/usr/bin/env python3
"""S431-R431-B one-shot static forensics (strict E8 rel32 -> 0x431b80)."""
import os, sys, time, hashlib, struct, collections
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM

T0 = time.time()
EXE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT = "/home/t628/projects/ra2-campaign-forge/_r431/S431-R431-B/EVIDENCE.md"
TARGET = 0x431b80
MISALIGN = 0x431b7f
EXPECT_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
WIN = 0x40
os.makedirs(os.path.dirname(OUT), exist_ok=True)
log = []
def P(s=""):
    print(s)
    log.append(str(s))

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

sha = sha256_file(EXE)
P("## 0. 取证口径与环境")
P("")
P(f"- EXE：`{EXE}`")
P(f"- sha256 实测：`{sha}`；期望：`{EXPECT_SHA}`；匹配：`{sha == EXPECT_SHA}`")
P(f"- pefile {pefile.__version__} / capstone 5.0.7 / CS_MODE_32（静态，不启动 gamemd.exe）")
P(f"- 调用点定义：字节 `E8 rel32`，image base + 指令VA + 5 + signed(rel32) == 0x431b80；错锚 0x431b7f 独立复算计数。")
P("")
if sha != EXPECT_SHA:
    P("!! sha 失配，停止后续取证")
    open(OUT, "w").write("\n".join(log) + "\n")
    sys.exit(2)

pe = pefile.PE(EXE, fast_load=True)
pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
base = pe.OPTIONAL_HEADER.ImageBase
P("### 0.1 段表（pefile 实测）")
P("")
P("| 段名 | VirtualAddress | VirtualSize | RawSize | raw_ptr | chars |")
P("|---|---:|---:|---:|---:|---:|")
for s in pe.sections:
    P(f"| {s.Name.rstrip(b'\x00').decode('latin1')} | 0x{s.VirtualAddress:08x} | 0x{s.Misc_VirtualSize:x} | 0x{s.SizeOfRawData:x} | 0x{s.PointerToRawData:x} | 0x{s.Characteristics:08x} |")
P("")
text = None
for s in pe.sections:
    if s.Name.rstrip(b"\x00") == b".text":
        text = s
        break
if text is None:
    P("!! 无 .text 段，停止")
    open(OUT, "w").write("\n".join(log) + "\n")
    sys.exit(3)
text_rva = text.VirtualAddress
text_vsize = text.Misc_VirtualSize
text_rawsz = min(text.SizeOfRawData, text_vsize)
data = pe.get_data(text_rva, text_rawsz)   # .text 原始字节，一次性读入（<64KB? 若大于仅按块扫描）
P(f"- .text: VA 0x{base+text_rva:08x}..0x{base+text_rva+text_vsize:08x}, rawsz=0x{text_rawsz:x} ({text_rawsz} bytes)")
P("")

# ---- strict E8 rel32 scan via bytes.find (no disasm on full .text) ----
calls = []
misanchors = []
pos = 0
while True:
    i = data.find(b"\xe8", pos)
    if i < 0 or i + 5 > len(data):
        break
    rel = struct.unpack_from("<i", data, i + 1)[0]
    insn_va = base + text_rva + i
    tgt = (insn_va + 5 + rel) & 0xffffffff
    if tgt == TARGET:
        calls.append(insn_va)
    elif tgt == MISALIGN:
        misanchors.append(insn_va)
    pos = i + 1
P("## 1. 正反控：严格 E8 rel32 调用点")
P("")
P(f"- 正控：目标 **0x{TARGET:08x}** 的严格 E8 rel32 调用点数 = **{len(calls)}** (期望 251)")
P(f"- 反控：目标 **0x{MISALIGN:08x}** 的严格 E8 rel32 调用点数 = **{len(misanchors)}** (期望 0)")
# E8 off-by-one control: target 0x431b81 (rel32 改为 +1 的目标)
ctl_target = TARGET + 1
off_by_one = []
pos = 0
while True:
    i = data.find(b"\xe8", pos)
    if i < 0 or i + 5 > len(data):
        break
    rel = struct.unpack_from("<i", data, i + 1)[0]
    iv = base + text_rva + i
    if ((iv + 5 + rel) & 0xffffffff) == ctl_target:
        off_by_one.append(iv)
    pos = i + 1
P(f"- E8 错锚控制：若把 rel32 目标改为 **0x{ctl_target:08x}**（+1 错锚），命中数 = **{len(off_by_one)}**；“不应得到 251” → `{len(off_by_one) != 251}`")
P(f"- 是否恰好 251：`{len(calls) == 251}`；错锚是否 0：`{len(misanchors) == 0}`")
P("")
P("### 1.1 251 个调用点完整 VA 列表")
P("")
for k in range(0, len(calls), 6):
    P("  " + "  ".join(f"0x{v:08x}" for v in calls[k:k+6]))
P("")
if misanchors:
    P("反控命中 VA（非预期）：" + " ".join(f"0x{v:08x}" for v in misanchors))
    P("")

# ---- decode helper: linear disasm of a small window ending at call ----
md_detail = Cs(CS_ARCH_X86, CS_MODE_32)
md_detail.detail = True

def decode_window(va, size=WIN):
    """Window [va-size, va): returns list of (insn_va, bytes, mnemonic, op_str, regs_read, regs_write, mem_access info)."""
    off = va - (base + text_rva) - size
    if off < 0:
        off = 0
    raw = data[off:off + size]
    out = []
    for insn in md_detail.disasm(raw, base + text_rva + off):
        if insn.address >= va:
            break
        out.append(insn)
    return out

def reg_name(insn, rid):
    try:
        return insn.reg_name(rid)
    except Exception:
        return f"r{rid}"

def classify_ecx_def(insn):
    """Return (category, desc) if insn writes ecx, else None."""
    m = insn.mnemonic
    ops = insn.operands
    # read-only / stack-save instructions never define ecx
    if m in ("test", "cmp", "push", "bt", "nop", "prefetchnta"):
        return None
    # explicit destination operand writes ecx
    if ops and ops[0].type == X86_OP_REG and reg_name(insn, ops[0].reg) == "ecx":
        op = ops[0]
        if m == "lea" and op.type == X86_OP_REG and len(ops) >= 2 and ops[1].type == X86_OP_MEM:
            mm = ops[1].mem
            b = reg_name(insn, mm.base) if mm.base else "-"
            if b in ("esp", "ebp"):
                return ("LEA_STACK", f"lea ecx,[{b}+0x{mm.disp:x}]")
            return ("LEA_OTHER", f"lea ecx,[{b}+0x{mm.disp:x}]")
        if m == "mov":
            src = ops[1] if len(ops) >= 2 else None
            if src is None:
                return ("MOV_REG", "mov ecx,?")
            if src.type == X86_OP_REG:
                return ("MOV_REG", f"mov ecx,{reg_name(insn,src.reg)}")
            if src.type == X86_OP_IMM:
                return ("MOV_IMM", f"mov ecx,0x{src.imm:x}")
            if src.type == X86_OP_MEM:
                b = reg_name(insn, src.mem.base) if src.mem.base else "-"
                i = reg_name(insn, src.mem.index) if src.mem.index else "-"
                return ("MOV_MEM", f"mov ecx,[{b}+{i}*{src.mem.scale}+0x{src.mem.disp:x}]")
        if m == "pop":
            return ("POP", "pop ecx")
        if m == "movzx" or m == "movsx":
            src = ops[1] if len(ops) >= 2 else None
            if src is not None and src.type == X86_OP_MEM:
                return ("MOV_MEM", f"{m} ecx,[...]")
            return ("MOV_REG", f"{m} ecx,{src.type if src else '?'}")
        return ("OTHER", f"{m} ecx,{insn.op_str}")
    # implicit writes via regs_write
    wr = [reg_name(insn, r) for r in insn.regs_write]
    if "ecx" in wr:
        if m.startswith("call"):
            return ("CALLRET", m)
        if m == "pop":
            return ("POP", "pop ecx (implicit)")
        return ("OTHER", f"{m} (implicit ecx write)")
    return None

def fmt_insn(insn):
    return f"0x{insn.address:08x}  {insn.bytes.hex():<20} {insn.mnemonic:<8} {insn.op_str}"

P("## 2. 每调用点前 0x40 内 ecx 最后一次定义")
P("")
P("- 口径：对每个调用点 VA，线性反汇编 `[VA-0x40, VA)`，取 **最后一个写 ecx** 的指令（显式目标或 `regs_write` 含 ecx）。")
P("- 分类：`LEA_STACK / MOV_REG / MOV_MEM / MOV_GLOBAL / MOV_IMM / POP / CALLRET / NONE / OTHER`。")
P("- `MOV_MEM` 若基址为 `eip` 且 disp 指向全局 VA，改判 `MOV_GLOBAL`；`MOV_REG/MOV_MEM` 追一层基址（回溯同一窗口内最近一次写该源寄存器）。`test/cmp` 等只读指令不计入 ecx 定义。")
P("- push 数口径：仅统计最后一次 ecx 定义之后到 call 之前的 push，避免把前序调用的 push 误算进来。")
P("")
cat_count = collections.Counter()
rows = []
push_buckets = collections.Counter()
push_total = 0
all_push = 0
for cva in calls:
    insns = decode_window(cva)
    last_def = None
    last_def_insn = None
    for insn in insns:
        c = classify_ecx_def(insn)
        if c is not None:
            last_def, last_def_insn = c, insn
    if last_def is None:
        cat, desc = "NONE", "-"
        lastdef_va = "-"
        lastdef_hex = "-"
    else:
        cat, desc = last_def
        lastdef_va = f"0x{last_def_insn.address:08x}"
        lastdef_hex = last_def_insn.bytes.hex()
        # MOV_GLOBAL refinement: memory operand with eip base (capstone shows eip-relative)
        if cat == "MOV_MEM" and last_def_insn.operands and last_def_insn.operands[1].type == X86_OP_MEM:
            mem = last_def_insn.operands[1].mem
            if mem.base and reg_name(last_def_insn, mem.base) == "eip":
                cat = "MOV_GLOBAL"
                global_va = (last_def_insn.address + last_def_insn.size + mem.disp) & 0xffffffff
                desc = f"mov ecx,[eip+0x{mem.disp:x}] (VA 0x{global_va:08x})"
            elif not mem.base:   # 32 位绝对寻址 [disp32] -> 全局 VA
                cat = "MOV_GLOBAL"
                desc = f"mov ecx,[0x{mem.disp & 0xffffffff:08x}] (absolute disp32)"
        # MOV_IMM with absolute address-looking imm is still classified MOV_IMM (not upgraded to pointer)
    cat_count[cat] += 1
    # one-level source chase for MOV_REG / MOV_MEM
    chase = "-"
    if cat in ("MOV_REG", "MOV_MEM") and last_def_insn is not None and last_def_insn.operands and len(last_def_insn.operands) >= 2:
        src = last_def_insn.operands[1]
        if src.type == X86_OP_REG:
            sreg = reg_name(last_def_insn, src.reg)
            # find last write to sreg BEFORE the ecx def within window
            for insn2 in reversed(insns):
                if insn2.address >= last_def_insn.address:
                    continue
                wr = [reg_name(insn2, r) for r in insn2.regs_write]
                if sreg in wr:
                    chase = f"{sreg} ← {fmt_insn(insn2)}"
                    break
            if chase == "-":
                chase = f"{sreg} ← 窗口内无定义"
        elif src.type == X86_OP_MEM:
            mem = src.mem
            b = reg_name(last_def_insn, mem.base) if mem.base else "-"
            i = reg_name(last_def_insn, mem.index) if mem.index else "-"
            chase = f"[{b}+{i}*{mem.scale}+0x{mem.disp:x}]"
            if b != "-":
                for insn2 in reversed(insns):
                    if insn2.address >= last_def_insn.address:
                        continue
                    wr = [reg_name(insn2, r) for r in insn2.regs_write]
                    if b in wr:
                        chase += f"; {b} ← {fmt_insn(insn2)}"
                        break
    # push count & shallowest stack-slot disp in window
    lo_va = last_def_insn.address if last_def_insn is not None else (cva - WIN)
    scoped = [insn for insn in insns if insn.address >= lo_va]
    pushes = [insn for insn in scoped if insn.mnemonic == "push"]
    npush = len(pushes)
    push_total += npush
    all_push += npush
    disps = []
    for insn in scoped:
        for op in insn.operands:
            if op.type == X86_OP_MEM:
                mem = op.mem
                b = reg_name(insn, mem.base) if mem.base else "-"
                if b == "esp":
                    disps.append(mem.disp)
    shallow = min(disps) if disps else None
    push_buckets[npush] += 1
    rows.append((cva, lastdef_va, lastdef_hex, cat, desc, chase, npush, shallow, insns))

P("### 2.1 分类计数汇总")
P("")
P("| 分类 | 数量 | 占比 |")
P("|---|---:|---:|")
for cat, n in cat_count.most_common():
    P(f"| {cat} | {n} | {n/len(calls)*100:.1f}% |")
P(f"| **合计** | **{sum(cat_count.values())}** | 100% |")
P("")
P("### 2.2 逐调用点明细（251 行）")
P("")
P("| # | call VA | ecx 最后定义 VA | hex | 助记符/操作数 | 分类 | 一层追链 | push数 | 最浅esp disp |")
P("|---:|---|---|---|---|---|---|---:|---:|")
for idx, (cva, lva, lhex, cat, desc, chase, npush, shallow, _) in enumerate(rows, 1):
    d = "-" if shallow is None else f"0x{shallow & 0xffffffff:x}"
    P(f"| {idx} | 0x{cva:08x} | {lva} | {lhex} | {desc} | {cat} | {chase} | {npush} | {d} |")
P("")

P("## 3. push 数与栈槽准备分桶")
P("")
P(f"- 全样本 push 指令总数 = **{all_push}**，平均每调用点 {all_push/len(calls):.2f}")
P("")
P("| 窗口内 push 数 | 调用点数 | 占比 |")
P("|---:|---:|---:|")
for k in sorted(push_buckets):
    n = push_buckets[k]
    P(f"| {k} | {n} | {n/len(calls)*100:.1f}% |")
P("")
P("### 3.1 代表性窗口 hex 片段（每桶取首个调用点，列调用点前 0x40 原始字节）")
P("")
seen = set()
for cva, lva, lhex, cat, desc, chase, npush, shallow, insns in rows:
    if npush in seen:
        continue
    seen.add(npush)
    off = cva - (base + text_rva) - WIN
    raw = data[off:cva - (base + text_rva)]
    P(f"- push数={npush}，call 0x{cva:08x}，窗口 hex：`{raw.hex()}`")
P("")
P("- 口径说明：push 数仅统计从最后一次 ecx 定义到 call 之间的 push（避免把前序调用的 push 算入），为静态计数，不等于调用约定事实；禁止据此把 cdecl/thiscall 当事实。")
P("")

P("## 4. 结论表")
P("")
P("| 假设 | 判定 | 依据 |")
P("|---|---|---|")
top_cat, top_n = cat_count.most_common(1)[0]
h1_share = (cat_count["LEA_STACK"] + cat_count["MOV_REG"] + cat_count["MOV_MEM"]) / len(calls)
h2_share = (cat_count["MOV_GLOBAL"] + cat_count["MOV_IMM"]) / len(calls)
h3_share = (cat_count["NONE"] + cat_count["CALLRET"] + cat_count["OTHER"]) / len(calls)
P(f"| H1（同一 this 族：lea ecx,[esp+X] 或同源栈槽链） | {'支持' if h1_share >= 0.5 else '弱支持/不成立'} | LEA_STACK+MOV_REG+MOV_MEM 占比 {h1_share*100:.1f}%；主导类 {top_cat}={top_n} |")
P(f"| H2（不同对象/全局：mov ecx,[globalVA] 或 imm 分散） | {'支持' if h2_share >= 0.5 else '弱支持/不成立'} | MOV_GLOBAL+MOV_IMM 占比 {h2_share*100:.1f}% |")
P(f"| H3（跨块不可判/ecx 经 call 返回或 pop） | {'支持' if h3_share >= 0.5 else '部分保留'} | NONE+CALLRET+OTHER+POP 占比 {h3_share*100:.1f}% |")
P("")
P("### 4.1 分类计数（结论表引用）")
P("")
P("| 分类 | 数量 |")
P("|---|---:|")
for cat, n in cat_count.most_common():
    P(f"| {cat} | {n} |")
P("")
P("### 4.2 仍缺证据 / 边界")
P("")
P("- 仅做 0x40 字节线性反汇编，跨 basic block 的控制流合并（如 ecx 由前序跳转块定义）不能静态闭合；对应 NONE/OTHER/CALLRET 计入 H3。")
P("- `MOV_IMM` 即使立即数形似 VA，也不升级为“函数指针/全局符号”；`MOV_GLOBAL` 仅指 eip 相对 `[disp]` 的静态表示。")
P("- push 数与栈槽 disp 仅为静态准备统计，不足以判定调用约定；不得写成 cdecl/thiscall 事实。")
P("- 本轮不启动 `gamemd.exe`、不做运行期推断、不猜测符号名或类名。")
P("")

P("## 5. 正反控同命令汇总（再列一次）")
P("")
P(f"- 正控：`0x{TARGET:08x}` E8 rel32 直接命中 = {len(calls)}（期望 251，实际匹配 `{len(calls)==251}`）")
P(f"- 反控：`0x{MISALIGN:08x}` E8 rel32 直接命中 = {len(misanchors)}（期望 0，实际匹配 `{len(misanchors)==0}`）")
P(f"- E8 错锚控制：目标 `0x{ctl_target:08x}` 命中 = {len(off_by_one)}，不等于 251 → `{len(off_by_one)!=251}`")
P("")

P("## 6. 轮次与实际耗时（供主会话回填）")
P("")
P("- 实际轮次：_R17 主会话原地执行（executor 本轮共 1 次取证命令 + 1 次脚本写入；详细轮次由主会话回填）_")
P(f"- 脚本实测耗时：{time.time()-T0:.2f}s")
P("- OVERTIME：_待主会话回填_")
P("")

open(OUT, "w").write("\n".join(log) + "\n")
print(f"\n[OK] EVIDENCE.md written: {OUT}  ({len(log)} lines, {time.time()-T0:.2f}s)", file=sys.stderr)
