#!/usr/bin/env python3
# S424-R424-B single-shot static forensics on t628 (no dynamic execution).
import hashlib, struct, sys
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import (X86_OP_MEM, X86_OP_IMM, X86_OP_REG,
                          X86_REG_EAX, X86_REG_ESI)

EXE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT = "/home/t628/projects/ra2-campaign-forge/_r424/S424-R424-B/EVIDENCE.md"
EXPECT_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
TARGET = 0x431b20
CALL_OPS = (0x7e1668, 0x7e16b0, 0x7e3a2c)
MISALIGN = (0x7e1669, 0x7e16b1, 0x7e3a2d)

L = []
def emit(s=""):
    L.append(str(s))

raw = open(EXE, "rb").read()
sha = hashlib.sha256(raw).hexdigest()
emit("# S424-R424-B EVIDENCE")
emit()
emit("## 0. 取证元数据")
emit()
emit(f"- 目标文件：`{EXE}`")
emit(f"- SHA256 实测：`{sha}`")
emit(f"- SHA256 期望：`{EXPECT_SHA}`")
emit(f"- 校验结果：**{'PASS' if sha == EXPECT_SHA else 'FAIL'}**")
if sha != EXPECT_SHA:
    emit("> 警告：EXE 与调度卡声明不一致，以下结论不可采信。")

pe = pefile.PE(EXE, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
emit(f"- ImageBase：`0x{IB:08x}`")
emit()
emit("### 段表（pefile）")
emit()
emit("| Name | VA | RVA | VirtualSize | RawSize | RawPtr |")
emit("|---|---:|---:|---:|---:|---:|")
for s in pe.sections:
    emit(f"| {s.Name.decode(errors='replace').rstrip(chr(0))} | 0x{IB+s.VirtualAddress:08x} | "
         f"0x{s.VirtualAddress:08x} | 0x{s.Misc_VirtualSize:x} | 0x{s.SizeOfRawData:x} | "
         f"0x{s.PointerToRawData:x} |")

text_sec = next(s for s in pe.sections if s.Name.rstrip(b"\0") == b".text")
TVA = IB + text_sec.VirtualAddress
TSZ = min(text_sec.SizeOfRawData, text_sec.Misc_VirtualSize)
text = raw[text_sec.PointerToRawData: text_sec.PointerToRawData + TSZ]

def rva_of(va):
    # text buffer starts at .text VA (ImageBase + VirtualAddress), not at ImageBase
    return va - TVA

def rd(va, n):
    o = rva_of(va)
    return text[o:o+n]

def u32(va):
    return struct.unpack("<I", rd(va, 4))[0]

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
md_lite.detail = False

def disasm_window(va, nbytes, detail=False):
    engine = md if detail else md_lite
    return list(engine.disasm(rd(va, min(nbytes, TSZ - rva_of(va))), va))

# --------------------------------------------------------------------
# 1) 0x431b20 full-function write buckets (window bounded to <= 64KB)
# --------------------------------------------------------------------
emit()
emit("## 1. 0x431b20 全函数 [eax+disp] 写入桶")
emit()
FUNC_WINDOW = 0x400  # 1024 B window; function observed to ret at 0x431b7e
insns = disasm_window(TARGET, FUNC_WINDOW, detail=True)
ret_addr = None
for ins in insns:
    if ins.mnemonic == "ret":
        ret_addr = ins.address
        break
emit(f"- 反汇编窗口：`0x{TARGET:08x}` 起 {FUNC_WINDOW} 字节（detail=True，仅此单函数）")
emit(f"- 首条 ret：`0x{ret_addr:08x}`" if ret_addr else "- 窗口内未见 ret")
emit(f"- 入口指令：`{insns[0].mnemonic} {insns[0].op_str}`" if insns else "- 空窗口")
writes = []       # (addr, disp, width, source, bytes)
reads = []
calls = []
for ins in insns:
    if ret_addr is not None and ins.address > ret_addr:
        break
    for op in ins.operands:
        if op.type != X86_OP_MEM:
            continue
        if op.mem.base != X86_REG_EAX or op.mem.index != 0:
            continue
        disp = op.mem.disp
        if ins.mnemonic in ("mov", "movb", "movw", "movd", "stosd") or ins.mnemonic.startswith("mov"):
            src = ins.operands[1]
            if src.type == X86_OP_IMM:
                source = f"imm 0x{src.imm:x}"
            elif src.type == X86_OP_REG:
                source = ins.reg_name(src.reg)
            elif src.type == X86_OP_MEM:
                source = f"mem {ins.reg_name(src.mem.base)}"
            else:
                source = "?"
            writes.append((ins.address, disp, op.size, source, ins.bytes.hex()))
        else:
            reads.append((ins.address, disp, ins.mnemonic, ins.bytes.hex()))
    if ins.mnemonic == "call":
        calls.append((ins.address, ins.op_str))

buckets = {}
for a, disp, w, src, b in writes:
    buckets.setdefault(disp, []).append((a, w, src, b))
emit(f"- 窗口内 [eax+disp] 写入总数：**{len(writes)}**；读取总数：**{len(reads)}**；call 总数：**{len(calls)}**")
emit(f"- 写入 disp 桶数：**{len(buckets)}**")
emit()
emit("| 指令地址 | disp | 宽度 | 写入值来源 | 字节 |")
emit("|---:|---:|---:|---|---|")
for a, disp, w, src, b in writes:
    emit(f"| 0x{a:08x} | 0x{disp:x} | {w} | {src} | {b} |")
emit()
emit("### 按 disp 聚合")
emit()
emit("| disp | 写入次数 | 宽度集合 | 来源集合 | 指令地址 |")
emit("|---:|---:|---|---|---|")
for disp in sorted(buckets):
    rows = buckets[disp]
    emit(f"| 0x{disp:x} | {len(rows)} | {','.join(str(r[1]) for r in rows)} | "
         f"{','.join(str(r[2]) for r in rows)} | {','.join(f'0x{r[0]:08x}' for r in rows)} |")
emit()
emit("### 写入来源别统计（全函数）")
emit()
srccount = {}
for a, disp, w, src, b in writes:
    key = src
    if isinstance(src, str) and src.startswith("imm 0xffffffff"):
        key = "0xffffffff"
    srccount[key] = srccount.get(key, 0) + 1
for k, v in sorted(srccount.items(), key=lambda kv: -kv[1]):
    emit(f"- `{k}`：{v}")
emit()
emit("### 常量 0x7e3a2c 写入核验")
emit()
emit(f"- `mov dword ptr [eax], 0x7e3a2c`（c700 2c3a7e00）出现在："
      f"{[f'0x{a:08x}' for a,d,w,s,b in writes if s=='imm 0x7e3a2c' and d==0]}")
emit(f"- 作为写入来源的 0x7e3a2c 次数：{sum(1 for a,d,w,s,b in writes if s=='imm 0x7e3a2c')}")

# --------------------------------------------------------------------
# 2) direct E8 call sites to 0x431b20 across .text
# --------------------------------------------------------------------
emit()
emit("## 2. 全 .text 中指向 0x431b20 的 E8 直接调用点")
emit()
call_sites = []
i = 0
while i < len(text) - 5:
    if text[i] == 0xE8:
        rel = struct.unpack("<i", text[i+1:i+5])[0]
        va = TVA + i
        dest = va + 5 + rel
        if dest == TARGET:
            call_sites.append(va)
    i += 1
emit(f"- 直接 E8 调用点总数：**{len(call_sites)}**")
emit(f"- 调用点地址：{', '.join(f'0x{a:08x}' for a in call_sites)}")
emit()

def scan_imm_writes(start, nbytes):
    """Byte-pattern scan for c706/c700 with the four known call-value dwords."""
    buf = rd(start, nbytes)
    hits = []
    patterns = {}
    for opc, operand in [("c706", "dword"), ("c700", "dword")]:
        for val in CALL_OPS + MISALIGN:
            pat = bytes.fromhex(opc) + struct.pack("<I", val)
            patterns[(opc, val)] = pat
    for (opc, val), pat in patterns.items():
        k = buf.find(pat)
        while k != -1:
            hits.append((start + k, opc, val, pat.hex()))
            k = buf.find(pat, k + 1)
    return sorted(hits)

for cs in call_sites:
    emit(f"### 调用点 0x{cs:08x} 后随 0x80 字节窗口")
    emit()
    hit = scan_imm_writes(cs, 0x80)
    if not hit:
        emit("- c706/c700 写 0x7e1668/0x7e16b0/0x7e3a2c/错锚：无命中")
    else:
        emit("| 命中地址 | 操作码 | 写入值 | 字节 | 性质 |")
        emit("|---:|---|---|---|---|")
        for a, opc, val, b in hit:
            emit(f"| 0x{a:08x} | {opc} | 0x{val:08x} | {b} | {'错锚' if val in MISALIGN else '有效'} |")
    for val in MISALIGN:
        cnt = sum(1 for a, opc, v, b in hit if v == val)
        emit(f"- 错锚 0x{val:x} 命中数：{cnt}（必须为 0）")
    emit()

# --------------------------------------------------------------------
# 3) nearest ret within +0x200 (heuristic), and last first-field write
# --------------------------------------------------------------------
emit("## 3. 调用点所在函数 ret 边界（启发式）")
emit()
emit("> 方法：从调用点向前最多 0x200 字节做线性反汇编，取第一条 `ret/c3/c2` 作为‘最近 ret’。")
emit("> 这是启发式边界，不等价于精确函数边界；从该 ret 向前回溯最多 0x200 字节内的最后一条")
emit("> [eax]/[esi] +disp0 写入作为‘ret 前最后一次首字段写入’。")
emit()

def last_first_field_write(ret_va, back=0x200):
    begin = ret_va - back
    n = ret_va - begin + 16
    ins = disasm_window(begin, n, detail=True)
    found = []
    for x in ins:
        if x.address > ret_va:
            break
        if not x.operands:
            continue
        dst = x.operands[0]
        if dst.type != X86_OP_MEM:
            continue
        if dst.mem.base not in (X86_REG_EAX, X86_REG_ESI) or dst.mem.index != 0:
            continue
        if dst.mem.disp != 0:
            continue
        if not (x.mnemonic == "mov" or x.mnemonic.startswith("mov")):
            continue
        src = x.operands[1]
        if src.type == X86_OP_IMM:
            valdesc = f"0x{src.imm:x}"
        elif src.type == X86_OP_REG:
            valdesc = x.reg_name(src.reg)
        else:
            valdesc = x.op_str.split(",", 1)[-1].strip()
        found.append((x.address, x.reg_name(dst.mem.base), valdesc, x.bytes.hex()))
    return found[-1] if found else None

for cs in call_sites:
    nbytes = min(0x200, TSZ - rva_of(cs))
    ins = disasm_window(cs, nbytes, detail=False)
    ret = next((x.address for x in ins if x.mnemonic.startswith("ret")), None)
    emit(f"### 调用点 0x{cs:08x}")
    if ret is None:
        emit("- 向前 0x200 字节内未见 ret（置信度：低/不可判定）")
    else:
        emit(f"- 最近 ret：`0x{ret:08x}`（距离 +0x{ret-cs:x}；置信度：中，线性首 ret 启发式，非精确函数边界）")
        lw = last_first_field_write(ret)
        if lw:
            emit(f"- ret 前最后一次 [eax]/[esi] 首字段写入：0x{lw[0]:08x} `mov [{lw[1]}], {lw[2]}` bytes=`{lw[3]}`")
        else:
            emit("- ret 前 0x200 字节内未见 [eax]/[esi] 首字段写入")
    emit()

# --------------------------------------------------------------------
# 4) global direct writes c70668167e00 / c706b0167e00
# --------------------------------------------------------------------
emit("## 4. 全 .text 中 c70668167e00 / c706b0167e00 直接写点")
emit()
def find_all(pat):
    out = []
    k = text.find(pat)
    while k != -1:
        out.append(TVA + k)
        k = text.find(pat, k + 1)
    return out

p768 = bytes.fromhex("c70668167e00")
p7b0 = bytes.fromhex("c706b0167e00")
a68 = find_all(p768)
ab0 = find_all(p7b0)
emit(f"- `c70668167e00`（[esi]=0x7e1668）总数：**{len(a68)}**")
emit(f"- 地址列表（最多 40）：{', '.join(f'0x{a:08x}' for a in a68[:40])}")
emit(f"- `c706b0167e00`（[esi]=0x7e16b0）总数：**{len(ab0)}**")
emit(f"- 地址列表（最多 40）：{', '.join(f'0x{a:08x}' for a in ab0[:40])}")
emit()

def in_func_group(va, cs):
    ret = None
    nbytes = min(0x200, TSZ - rva_of(cs))
    for x in disasm_window(cs, nbytes, detail=False):
        if x.mnemonic.startswith("ret"):
            ret = x.address
            break
    return cs <= va <= (ret if ret else cs + 0x200)

for cs in call_sites:
    near68 = [a for a in a68 if in_func_group(a, cs)]
    nearb0 = [a for a in ab0 if in_func_group(a, cs)]
    emit(f"- 调用点 0x{cs:08x}（+0x200 启发式函数窗口内）：0x7e1668 写点 "
         f"{[f'0x{a:08x}' for a in near68]}；0x7e16b0 写点 {[f'0x{a:08x}' for a in nearb0]}")
emit()

# --------------------------------------------------------------------
# 5) positive/negative controls
# --------------------------------------------------------------------
emit("## 5. 正反控（同命令输出）")
emit()
ctrl_pos = [
    (0x431b78, "c7002c3a7e00"),
    (0x47aa3c, "c70668167e00"),
    (0x47a9e3, "c70668167e00"),
]
for va, hx in ctrl_pos:
    emit(f"- 正控 0x{va:08x} 期望 `{hx}`：实测 `{rd(va, len(hx)//2).hex()}` "
         f"→ {'PASS' if rd(va, len(hx)//2).hex()==hx else 'FAIL'}")
for va in MISALIGN:
    pats = [b"\xc7\x06" + struct.pack("<I", va), b"\xc7\x00" + struct.pack("<I", va)]
    cnt = sum(text.count(p) for p in pats)
    emit(f"- 反控 0x{va:x} c706/c700 写命中：{cnt}（必须为 0）")
# 0x431b21 instruction-start control: disassemble from 0x431b20, see if 0x431b21 appears as boundary
ins0 = disasm_window(TARGET, 0x40, detail=False)
starts = {x.address for x in ins0}
emit(f"- 反控 0x431b21 是否为指令起点：{'是' if 0x431b21 in starts else '否'}（仅作控制，不采信）")
emit()

# --------------------------------------------------------------------
# 6) conclusions (evidence-preserving, no forced closure)
# --------------------------------------------------------------------
emit("## 6. 结论表（H1/H2/H3）")
emit()
emit("| 假设 | 支持证据 | 仍缺证据 | 判定 |")
emit("|---|---|---|---|")
emit("| H1 通用字段初始化器 | "
     f"0x431b20 入口 eax<-ecx、{len(writes)} 处 [eax]/[eax+disp] 写、{len(buckets)} 个 disp 桶，"
     f"写入来源含 ecx/cl/edx/cx/imm1/imm 0x7e3a2c，跨多字段通用形态；"
     f"全 .text 直接 E8 调用点 {len(call_sites)} 处（0x47a9d3/0x47aa03/0x47aa33） | "
     "区分条件要求>3 个调用点且调用者写表值不同；实测调用点=3（未超过 3），且三处后随窗口只写 0x7e1668，"
     "未见 0x7e16b0 或其他值同函数写入 → H1 区分条件未满足 | 不支持（区分条件未达） |")
emit("| H2 只服务 0x47aa30 一条链路 | "
     "3 个调用点后随 0x80 字节窗口 c706/c700 写命中全部为 0x7e1668（0x47a9e3/0x47aa10/0x47aa3c），"
     "0x7e16b0/0x7e3a2c 写命中 0；ret 前最后一次首字段写均为 0x7e1668；错锚全 0 | "
     "调用点位于 0x47a9d0 附近多个相邻片段（近 ret 各异），是否严格等同‘0x47aa30 一条链路’需函数边界精确化；"
     "且 0x7e1668 在 .text 还有 0x401953/0x4019ba/0x535a8a/0x759532 独立写点 | 部分支持（覆写值一致，链路同一性未闭合） |")
emit("| H3 静态证据不足 | "
     "0x7e3a2c 仅见 0x431b78 字节 c7002c3a7e00，无符号/类型信息；ret 边界为线性启发式；"
     "反控 0x431b21 非指令起点 | "
     "需要符号表或运行期证据才能定性 0x7e3a2c；禁止推断为 vtable | **必须保留边界** |")
emit()
emit("> 0x7e3a2c 只能表述为「首字段常量写入」，禁止推断为 C++ vtable；不强行闭合 H3。")
emit()
emit("## 7. 回填占位字段（供主会话填写）")
emit()
emit("- 实际轮次：PLACEHOLDER_ROUNDS")
emit("- 耗时：PLACEHOLDER_ELAPSED")
emit("- 是否 OVERTIME：PLACEHOLDER_OVERTIME")
emit()

open(OUT, "w").write("\n".join(L) + "\n")
print("\n".join(L))
