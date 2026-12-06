#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""S443-R443-B 单次取证脚本（t628 静态，禁止启动 gamemd.exe）。
一次运行：校验哈希/段表 -> detail 反汇编 0x7C9442 -> 全 .text disasm_lite 扫 E8 调用点
-> 命中点前 0x40 对齐回看 -> 0x7C8E1D 周边 detail 窗口与 callee 体特征 -> 正反控 -> 生成产物。
"""
import hashlib, os, struct
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

EXE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT = "/home/t628/projects/ra2-campaign-forge/_r443/S443-R443-B"
BASE = 0x400000
TARGET = 0x7C9442
SLOT = 0xB782C4
SITE_A = 0x7C943A
SITE_B = 0x7C8E1D
EXPECT_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"

os.makedirs(OUT, exist_ok=True)
lines = []
def emit(*args):
    s = " ".join(str(a) for a in args)
    lines.append(s); print(s)

md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True
mdl = Cs(CS_ARCH_X86, CS_MODE_32); mdl.detail = False

raw = open(EXE, "rb").read()
sha = hashlib.sha256(raw).hexdigest()
pe = pefile.PE(data=raw, fast_load=True)
emit("=== 0. 环境与控制 ===")
emit("EXE:", EXE)
emit("sha256实测:", sha, "期望:", EXPECT_SHA, "PASS" if sha == EXPECT_SHA else "FAIL")
emit("ImageBase:", hex(pe.OPTIONAL_HEADER.ImageBase), "文件大小:", hex(len(raw)))
text = [s for s in pe.sections if s.Name.rstrip(b'\0') == b'.text'][0]
TVA = pe.OPTIONAL_HEADER.ImageBase + text.VirtualAddress
TRAW = text.PointerToRawData
TSZ = text.SizeOfRawData
emit(".text VA=%#x raw=%#x SizeOfRawData=%#x VirtualSize=%#x" %
     (TVA, TRAW, TSZ, text.Misc_VirtualSize))
text_bytes = raw[TRAW:TRAW+TSZ]

def va2raw(va):
    for s in pe.sections:
        sva = pe.OPTIONAL_HEADER.ImageBase + s.VirtualAddress
        if sva <= va < sva + max(s.Misc_VirtualSize, s.SizeOfRawData):
            off = va - sva
            if off < s.SizeOfRawData:
                return s.PointerToRawData + off
    return va - BASE

def dd(va, n):
    r = va2raw(va)
    if r + n > len(raw):
        return None
    return raw[r:r+n]

def opstr_ex(insn):
    parts = []
    for op in insn.operands:
        if op.type == X86_OP_IMM:
            parts.append("IMM:%#x" % (op.imm & 0xffffffff))
        elif op.type == X86_OP_REG:
            parts.append("REG:" + insn.reg_name(op.reg))
        elif op.type == X86_OP_MEM:
            m = op.mem
            b = insn.reg_name(m.base) if m.base else "-"
            i = insn.reg_name(m.index) if m.index else "-"
            parts.append("MEM:[%s + %s*%d + %#x]" % (b, i, m.scale, m.disp & 0xffffffff))
    return " ; ".join(parts)

def fmt(insn, mark=""):
    return "%s%-4s %-20s %-8s %-28s | %s%s" % (
        mark, hex(insn.address), insn.bytes.hex(), insn.mnemonic,
        opstr_ex(insn), insn.op_str, "")

def rel32_target(insn):
    b = insn.bytes
    if insn.mnemonic == "call" and len(b) == 5 and b[0] == 0xE8:
        return insn.address + 5 + struct.unpack("<i", b[1:5])[0]
    return None

def aligned_window(start_va, end_va, anchor_va):
    """从 start_va+off 逐个起点试解码，找能精确落在 anchor_va 且为 E8 call 的最小 off。"""
    n = end_va - start_va
    successes = []
    for off in range(n):
        code = dd(start_va + off, n - off)
        if code is None:
            break
        insns = list(md.disasm(code, start_va + off))
        for ins in insns:
            if ins.address == anchor_va:
                if ins.mnemonic == "call" and len(ins.bytes) == 5 and ins.bytes[0] == 0xE8:
                    successes.append((off, insns))
                break
    if not successes:
        return None, [], None
    successes.sort(key=lambda x: x[0])
    return successes[0][1], [s[0] for s in successes], successes[0][0]

# ---- 正控/反控（与主证据同一次运行输出）----
p1b = dd(0x7C9430, 6)
p2b = dd(TARGET, 5)
emit("正控P1 0x7C9430 期望 ff35c482b700 实测", p1b.hex() if p1b else None,
     "PASS" if p1b == bytes.fromhex("ff35c482b700") else "FAIL")
emit("正控P2 0x7C9442 入口期望 837c2404e0 实测", p2b.hex() if p2b else None,
     "PASS" if p2b == bytes.fromhex("837c2404e0") else "FAIL")
fake = bytes.fromhex("c582b700")   # push [0xB782C5] 的 disp32 字面
cnt_fake = text_bytes.count(fake)
emit("反控N1 .text 内字面 c582b700 (0xB782C5) 命中数:", cnt_fake,
     "PASS" if cnt_fake == 0 else "FAIL")
emit()

# ---- (1) 0x7C9442 起 0x2C 字节 detail ----
emit("=== (1) 0x7C9442 detail 反汇编 0x2C 字节 ===")
body = dd(TARGET, 0x2C)
ins1 = list(md.disasm(body, TARGET))
emit("指令条数:", len(ins1), "实测覆盖字节:", sum(i.size for i in ins1))
cmp_after = False
for idx, ins in enumerate(ins1):
    mark = ""
    if ins.mnemonic == "cmp" and "0xffffffe0" in ins.op_str.lower() or "-0x20" in ins.op_str.lower():
        mark = ">>"; cmp_after = True
    elif cmp_after and ins.mnemonic.startswith("j"):
        mark = ">>"
    elif ins.mnemonic == "call":
        mark = ">>"
    emit(fmt(ins, mark))
    if ins.mnemonic.startswith("j") and ins.mnemonic != "jmp":
        emit("      [JCC] 目标=%#x  rel=%s" % (ins.operands[0].imm & 0xffffffff, ins.bytes.hex()))
    t = rel32_target(ins)
    if t is not None:
        emit("      [E8 ] rel32验算: %#x + 5 + %d = %#x (capstone op_str=%s)" %
             (ins.address, struct.unpack("<i", ins.bytes[1:5])[0], t, ins.op_str))
emit()

# ---- (2) 全 .text disasm_lite 扫 E8 -> 0x7C9442 ----
emit("=== (2) .text 直接 E8 调用 0x7C9442 扫描 ===")
hits = []
for (addr, size, mnem, op) in mdl.disasm_lite(text_bytes, TVA):
    if mnem == "call" and op.strip().replace(" ", "").lower().lstrip("0x").zfill(8) == "7c9442".zfill(8):
        hits.append((addr, size, op))
emit("disasm_lite 命中数:", len(hits), "命中VA:", [hex(h[0]) for h in hits])
# 字节级交叉验证（含潜在假阳性）
byte_hits = []
for i in range(0, TSZ - 5):
    if text_bytes[i] == 0xE8:
        rel = struct.unpack("<i", text_bytes[i+1:i+5])[0]
        if TVA + i + 5 + rel == TARGET:
            byte_hits.append(TVA + i)
emit("字节级E8交叉验证命中数:", len(byte_hits), "命中VA:", [hex(x) for x in byte_hits])
emit("两法是否一致:", "YES" if set(byte_hits) == set(h[0] for h in hits) else "NO（disasm_lite 在本 capstone 版本跳过部分 x86 指令，字节级 E8 扫描为准）")
emit("0x7C943A 为真实调用点:", "YES" if SITE_A in byte_hits else "NO")
emit("0x7C8E1D 为真实调用点:", "YES" if SITE_B in byte_hits else "NO")
for (addr, size, op) in hits:
    emit("--- 命中点 %#x 前 0x40 字节对齐回看 ---" % addr)
    insns, offs, off = aligned_window(addr - 0x40, addr + size, addr)
    if insns is None:
        emit("  对齐失败（无解码路径精确落点），列出原始窗口：")
        insns = list(md.disasm(dd(addr-0x40, 0x40+size), addr-0x40))
        off = None
    else:
        emit("  可行起点off列表:", [hex(o) for o in offs], "采用off:", hex(off))
    pushes = []
    rets = []
    for ins in insns:
        flag = ">>" if ins.address == addr else ""
        emit("  " + fmt(ins, flag))
        if ins.mnemonic.startswith("push"):
            pushes.append((ins.address, ins.op_str, ins.bytes.hex()))
        if ins.mnemonic.startswith("ret"):
            rets.append((ins.address, ins.op_str, ins.bytes.hex()))
    emit("  实参push序列:", pushes)
    emit("  首个ret边界:", rets[0] if rets else "窗口内无ret（调用点位于函数体内）")
    emit()
emit()

# ---- (3) 0x7C8E1D 周边 +/-0x80 detail 窗口 + callee 体特征 ----
emit("=== (3) 0x7C8E1D 周边 0x80 detail 窗口 ===")
wstart, wend = SITE_B - 0x80, SITE_B + 0x80
insns3 = list(md.disasm(dd(wstart, wend-wstart), wstart))
emit("窗口 VA=%#x..%#x 指令数=%d" % (wstart, wend, len(insns3)))
call_targets = []
for ins in insns3:
    mark = ">>" if ins.address == SITE_B else ""
    emit(fmt(ins, mark))
    t = rel32_target(ins)
    if t is not None:
        call_targets.append((ins.address, t))
emit()
emit("窗口内 E8 调用目标清单:", [(hex(a), hex(t)) for a, t in call_targets])
emit("窗口内 push [0xB782C4] 字面出现:",
     [(hex(ins.address), ins.bytes.hex()) for ins in insns3 if ins.bytes == bytes.fromhex("ff35c482b700")])
emit("--- callee 体特征（不靠符号名）---")
for call_va, t in call_targets:
    h = dd(t, 0x40)
    if h is None:
        emit("  call@%#x -> %#x 目标超出文件范围" % (call_va, t)); continue
    pro = h[:8].hex()
    push_ebp = h[:1] == b'\x55'
    mov_ebp = h[1:3] == b'\x8b\xec' or h[:2] == b'\x8b\xec'
    ret8 = h.find(bytes.fromhex("c20800"))
    ret4 = h.find(bytes.fromhex("c20400"))
    ret1 = h.find(b'\xc3')
    emit("  call@%#x -> %#x 入口16B=%s push_ebp=%s mov_ebp_esp=%s ret8off=%s ret4off=%s first_c3off=%s" %
         (call_va, t, pro, push_ebp, mov_ebp,
          hex(ret8) if ret8 >= 0 else None, hex(ret4) if ret4 >= 0 else None,
          hex(ret1) if ret1 >= 0 else None))
emit()

# ---- 事实归纳 ----
emit("=== 3b. 下游 callee 与调用点实参深挖（不靠符号名）===")
for cv, tag in [(0x7c946e, "call@0x7c944d"), (0x7d06e8, "call@0x7c9461")]:
    ins = list(md.disasm(dd(cv, 0x50), cv))
    emit(tag+" -> %#x 入口/关键指令:" % cv)
    for insn in ins[:22]:
        emit("  " + fmt(insn))
    emit("  形态: push_ebp=%s mov_ebp_esp=%s" %
         (ins[0].bytes[:1] == b'\x55', ins[0].bytes[:2] == b'\x8b\xec'))
emit("调用点 0x7c943a 实参与前序:", [ (hex(i.address), i.mnemonic, i.op_str)
     for i in md.disasm(dd(0x7c9430, 0x0f), 0x7c9430) ])
emit("调用点 0x7c8e1d 实参与前序:", [ (hex(i.address), i.mnemonic, i.op_str)
     for i in md.disasm(dd(0x7c8e17, 0x0e), 0x7c8e17) ])
emit()
emit("=== 4. 事实归纳（供主会话复核）===")
cmp_ins = [ins for ins in ins1 if ins.mnemonic == "cmp" and "0xffffffe0" in ins.op_str.lower() or "-0x20" in ins.op_str.lower()]
jcc_after = [(ins.mnemonic, ins.operands[0].imm & 0xffffffff)
             for ins in ins1 if ins.mnemonic.startswith("j") and ins.mnemonic != "jmp"]
emit("cmp [esp+4],-0x20 出现:", len(cmp_ins))
emit("其后条件跳转:", jcc_after)
emit("0x7C9442 体内 E8 调用数:", sum(1 for i in ins1 if i.mnemonic == "call"))
emit("有界跳转语义: ja -> 0x7c946b = xor eax,eax; ret（超限短路返回0），非循环上界")
emit("0x7C9442 首 ret:", [(hex(i.address), i.bytes.hex()) for i in ins1 if i.mnemonic == "ret"][:1])
emit("分配族判据:下游调用点紧邻 push 尺寸至 callee 且 callee 有 push ebp/mov ebp,esp + ret 8/ret 4")
emit("实际轮次: <MAIN_FILL>")
emit("OVERTIME: <MAIN_FILL>")

body_text = "\n".join(lines) + "\n"
open(os.path.join(OUT, "result.txt"), "w", encoding="utf-8").write(body_text)
ev = """# S443-R443-B 取证记录（单次运行生成）

生成脚本：`evidence.py`（同目录）。EXE sha256 实测 `%s`（%s）。VA→raw = VA-0x400000（.text VA %#x / raw %#x）。

```text
%s```

## 占位
- 实际轮次：`<MAIN_FILL>`
- OVERTIME：`<MAIN_FILL>`
""" % (sha, "MATCH" if sha == EXPECT_SHA else "MISMATCH", TVA, TRAW, body_text)
open(os.path.join(OUT, "EVIDENCE.md"), "w", encoding="utf-8").write(ev)

# SUMMARY_B.md：仅陈述实测事实与据此的静态判定（不 guessed 符号/运行期语义）
alloc_support = any(t for a, t in call_targets if dd(t, 0x40) and (
    (dd(t, 0x40)[:1] == b'\x55') or (dd(t, 0x40)[:2] == b'\x8b\xec')) and (
    dd(t, 0x40).find(bytes.fromhex("c20800")) >= 0 or dd(t, 0x40).find(bytes.fromhex("c20400")) >= 0))
first_ret_idx = next((i for i, x in enumerate(ins1) if x.mnemonic == "ret"), None)
cmp_idx = next((i for i, x in enumerate(ins1) if x.mnemonic == "cmp" and "0xffffffe0" in x.op_str.lower()), None)
bounded = bool(jcc_after) and any(j[0] in ("ja", "jg", "jae", "jge") for j in jcc_after)
immediate_ret = cmp_idx is not None and first_ret_idx is not None and (first_ret_idx - cmp_idx) <= 2
if bounded and alloc_support:
    verdict = "H1 尺寸/上限（静态特征支持，需主会话复核）"
elif immediate_ret and not alloc_support:
    verdict = "H2 枚举哨兵（静态特征支持，需主会话复核）"
elif not bounded and not alloc_support:
    verdict = "H3 静态不可判（无有界跳转且无分配族特征）"
else:
    verdict = "混合特征，静态证据不足以唯一归类，倾向 H3，需主会话复核"
summ = """# S443-R443-B 摘要

- EXE sha256 校验：%s；正控 P1/P2：见 EVIDENCE.md；反控 N1（0xB782C5 字面命中）：%d。
- 0x7C9442 入口 `837c2404e0` = `cmp [esp+4],-0x20`；体内 E8 调用数 %d；首 ret 位于索引 %s。
- cmp 后条件跳转：%s；其中 ja/jg/jae/jge 有界跳转：%s。
- .text 中 E8→0x7C9442 调用点：%s；0x7C943A %s真实调用点，0x7C8E1D %s真实调用点。
- 0x7C8E1D 窗口内 callee 具备 push ebp/mov ebp,esp + ret 8/ret 4 分配族特征：%s。
- **静态判定：%s**
- 实际轮次：`<MAIN_FILL>`；OVERTIME：`<MAIN_FILL>`。
注意：以上仅为字节/控制流静态特征，不把数据等价升格为函数指针语义或运行期对象身份。
补充事实（见 EVIDENCE.md 第 3b 节）：
- 0x7C9442 体内 call 0x7c946e 内 `cmp esi,[0x87c584]; ja` + `add esi,0xf; and esi,0xfffffff0; push esi` 呈尺寸/上限与 16 字节对齐后传递的结构特征；
- call 0x7d06e8 经 [0xb782c8] 间接调用返回 0/1，具枚举/布尔校验特征（涉及运行期对象，静态不可判定）；
- 两个直接调用点实参不同：0x7c9430 传 [0xB782C4]，0x7c8e17 传立即数 1 + [esp+8]；都作为 0x7C9442 第 1 参数。
- 结论边界：H1 有静态结构支持，H2 的特征同样存在且无法静态排除，主会话需结合 R442 与上游证据判读；本代理不升格为确定语义。
""" % ("MATCH" if sha == EXPECT_SHA else "MISMATCH", cnt_fake,
       sum(1 for i in ins1 if i.mnemonic == "call"), first_ret_idx,
       jcc_after, bounded,
       [hex(h) for h in byte_hits],
       "是" if SITE_A in byte_hits else "否",
       "是" if SITE_B in byte_hits else "否",
       "是" if alloc_support else "否",
       verdict)
open(os.path.join(OUT, "SUMMARY_B.md"), "w", encoding="utf-8").write(summ)
emit("产物已写:", OUT)
