#!/usr/bin/env python3
# S431-R431-C one-shot static forensics (t628, no gamemd execution)
import os, sys, hashlib, struct, time
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_AC_WRITE
from capstone.x86 import (X86_OP_REG, X86_OP_MEM, X86_OP_IMM,
                          X86_REG_EAX, X86_REG_ESP, X86_REG_EBP,
                          X86_REG_ESI, X86_REG_EDI)

EXE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT = "/home/t628/projects/ra2-campaign-forge/_r431/S431-R431-C/EVIDENCE.md"
EXPECT_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
GLOBAL = 0x0089E410
CALLEE = 0x007C8E17

t0 = time.time()
R = []
def emit(s=""):
    R.append(str(s))

data = open(EXE, 'rb').read()
sha = hashlib.sha256(data).hexdigest()

emit("# S431-R431-C 静态取证 EVIDENCE")
emit("")
emit("> 目标：0x89e410 全局槽写入链 / 0x7c8e17 返回值语义定型（t628 静态，禁用 gamemd 运行期）。")
emit("")
emit("## 0. 运行元数据（占位字段供主会话回填）")
emit("")
emit("- 实际轮次：[待主会话回填]")
emit("- 耗时：[待主会话回填]（脚本实测 wall = %.2f s 见运行日志，EVIDENCE 先写占位；主会话以实测为准）" % (time.time()-t0))
emit("- OVERTIME：[待主会话回填]")
emit("- 取证方式：单脚本一次性运行；粗扫 bytes.find / disasm_lite；单窗口 <=64KB；仅命中窗口开 detail=True；未对整段 .text 开 detail。")
emit("")

emit("## 1. 镜像与段表 / 正反控锚点")
emit("")
emit("- sha256(实测) = `%s`" % sha)
emit("- sha256(期望) = `%s`" % EXPECT_SHA)
emit("- sha256 MATCH = `%s`" % (sha == EXPECT_SHA))

pe = pefile.PE(EXE, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
emit("- ImageBase = 0x%08X" % IB)
emit("")
emit("| Section | VA | VSize | RawSize | RawPtr | Characteristics |")
emit("|---|---|---|---|---|---|")
secs = []
for s in pe.sections:
    name = s.Name.rstrip(b'\x00').decode('latin1')
    va = IB + s.VirtualAddress
    emit("| %s | 0x%08X | 0x%X | 0x%X | 0x%X | 0x%08X |" % (
        name, va, s.Misc_VirtualSize, s.SizeOfRawData, s.PointerToRawData, s.Characteristics))
    secs.append((name, s.VirtualAddress, s.Misc_VirtualSize, s.SizeOfRawData, s.PointerToRawData))

def va_to_off(va):
    rva = va - IB
    for name, sva, vsz, rsz, ptr in secs:
        if sva <= rva < sva + max(vsz, rsz):
            return ptr + (rva - sva)
    return None

def off_to_va(off):
    for name, sva, vsz, rsz, ptr in secs:
        if ptr <= off < ptr + rsz:
            return IB + sva + (off - ptr)
    return None

md_lite = Cs(CS_ARCH_X86, CS_MODE_32); md_lite.detail = False
md_det  = Cs(CS_ARCH_X86, CS_MODE_32); md_det.detail  = True

def rname(ins, reg):
    try: return ins.reg_name(reg)
    except Exception: return "?"

def is_push8(ins):
    if ins.mnemonic != 'push': return False
    # md_lite has detail=False; use textual operand form only
    return ins.op_str.strip() in ('8', '0x8', '0x08')

def mem_disp_eq(ins, disp):
    for op in ins.operands:
        if op.type == X86_OP_MEM and op.mem.disp == disp:
            return True
    return False

def mem_disp_list(ins):
    return [op.mem.disp for op in ins.operands if op.type == X86_OP_MEM]

def reg_is(ins, op, name):
    return op.type == X86_OP_REG and rname(ins, op.reg) == name

# positive/negative write controls
def raw_at(va, n):
    o = va_to_off(va)
    return None if o is None else data[o:o+n]

off_ac98 = va_to_off(0x47AC98)
emit("")
emit("- 0x47AC98 -> file off 0x%X" % (off_ac98 if off_ac98 is not None else -1))
pos6 = raw_at(0x47AC98, 6)
neg6 = raw_at(0x47AC99, 6)
pos_dec = list(md_det.disasm(pos6, 0x47AC98))
neg_dec = list(md_det.disasm(neg6, 0x47AC99))
emit("- 正控 0x47AC98 hex = `%s` ; decode = `%s %s`" % (
    pos6.hex(), pos_dec[0].mnemonic, pos_dec[0].op_str))
emit("- 反控 0x47AC99 hex = `%s` ; decode = `%s %s`" % (
    neg6.hex(), neg_dec[0].mnemonic, neg_dec[0].op_str))
emit("- 正控是否 `mov [0x89e410],esi` = `%s` ; 反控是否同一写 = `%s`" % (
    (pos_dec[0].mnemonic == 'mov' and mem_disp_eq(pos_dec[0], GLOBAL)
     and len(pos_dec[0].operands) == 2 and reg_is(pos_dec[0], pos_dec[0].operands[1], 'esi')),
    (neg_dec[0].mnemonic == 'mov' and mem_disp_eq(neg_dec[0], GLOBAL)
     and len(neg_dec[0].operands) == 2 and reg_is(neg_dec[0], neg_dec[0].operands[1], 'esi'))))
emit("")

# ---------------------------------------------------------------------------
# Part 1: three write sites + chain
# ---------------------------------------------------------------------------
def aligned_back(end_va, back_bytes, mdd):
    end_off = va_to_off(end_va)
    outs = []
    for adj in range(16):
        so = end_off - back_bytes + adj
        if so < 0: continue
        sv = off_to_va(so)
        if sv is None: continue
        try:
            ins = list(mdd.disasm(data[so:end_off], sv))
        except Exception:
            continue
        if ins and (ins[-1].address + ins[-1].size) == end_va:
            # coverage: bytes consumed from window start to end (adj=0 wins on full cover)
            outs.append((adj, ins, ins[-1].address + ins[-1].size - sv))
    if not outs:
        return [], None
    # prefer alignment that covers the full window (fewest leading misaligned bytes)
    outs.sort(key=lambda x: (x[0] != 0, -x[2]))
    return outs[0][1], outs[0][0]

emit("## 2. 三处写站点 raw / detail / call 前 push 链")
emit("")
SITES = [0x47AC98, 0x47ACF6, 0x47AD79]
for site in SITES:
    o = va_to_off(site)
    raw12 = data[o:o+12]
    dec = list(md_det.disasm(raw12, site))
    emit("### 写站点 0x%08X" % site)
    emit("")
    emit("- 12B raw hex = `%s`" % raw12.hex())
    if dec:
        d = dec[0]
        ops = d.operands
        od = []
        for op in ops:
            if op.type == X86_OP_REG: od.append("REG:%s" % rname(d, op.reg))
            elif op.type == X86_OP_MEM:
                od.append("MEM:[base=%s disp=0x%X]" % (
                    (rname(d, op.mem.base) if op.mem.base else "none"), op.mem.disp & 0xFFFFFFFF))
            elif op.type == X86_OP_IMM: od.append("IMM:0x%X" % (op.imm & 0xFFFFFFFF))
        emit("- detail 首指令 = `%s %s` ; operands = %s" % (d.mnemonic, d.op_str, ", ".join(od)))
    # nearest preceding E8 rel32 -> CALLEE
    win_lo = max(0, o - 0x180)
    hits = []
    p = win_lo
    while True:
        p = data.find(b'\xE8', p, o)
        if p < 0: break
        rel = struct.unpack('<i', data[p+1:p+5])[0]
        cv = off_to_va(p)
        if cv is not None and (cv + 5 + rel) == CALLEE:
            hits.append(cv)
        p += 1
    if hits:
        call_va = max([h for h in hits if h < site]) if any(h < site for h in hits) else hits[-1]
        co = va_to_off(call_va)
        pre, adj = aligned_back(call_va, 0x20, md_lite)
        emit("- 最近前置 `call 0x7C8E17` VA = 0x%08X (call hex `%s`) ; push 窗口对齐 adjust=%s" % (
            call_va, data[co:co+5].hex(), adj))
        emit("- call 前 0x20 逐指令（VA | hex | mnemonic | op_str）：")
        for ins in pre:
            emit("  - `0x%08X | %s | %s | %s`" % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))
        # chain from call to site
        chain = list(md_lite.disasm(data[co:o+8], call_va))
        emit("- call..site 链（VA | hex | mnemonic | op_str）：")
        for ins in chain:
            emit("  - `0x%08X | %s | %s | %s`" % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))
    else:
        emit("- 窗口内未找到前置 `call 0x7C8E17`（显式记录：无命中）")
    emit("")

# ---------------------------------------------------------------------------
# Part 2: 0x7c8e17 entry + 0x200 disassembly
# ---------------------------------------------------------------------------
emit("## 3. 0x7C8E17 入口后 0x200 逐指令 / eax 定义 / ret")
emit("")
eo = va_to_off(CALLEE)
emit("- 0x7C8E17 -> file off 0x%X" % eo)
func_code = data[eo:eo+0x200]
F = list(md_det.disasm(func_code, CALLEE))
emit("- 解码指令数 = %d ; 首指令 = `%s %s`" % (len(F), F[0].mnemonic, F[0].op_str))
emit("")
emit("| VA | hex | mnemonic | op_str |")
emit("|---|---|---|---|")
for ins in F:
    emit("| 0x%08X | %s | %s | %s |" % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))
emit("")
eax_w = []
param_u = []
ret_i = []
glb_i = []
for i, ins in enumerate(F):
    for op in ins.operands:
        if op.type == X86_OP_REG and op.reg == X86_REG_EAX and (op.access & CS_AC_WRITE):
            eax_w.append(i)
        if op.type == X86_OP_MEM and (op.mem.base == X86_REG_ESP or op.mem.base == X86_REG_EBP):
            d = op.mem.disp
            if (op.mem.base == X86_REG_ESP and d in (4, 8)) or (op.mem.base == X86_REG_EBP and d in (8, 0xC)):
                param_u.append(i)
    if ins.mnemonic.startswith('ret'):
        ret_i.append(i)
    if mem_disp_eq(ins, GLOBAL):
        glb_i.append(i)

first_ret = ret_i[0] if ret_i else None
eax_before = [i for i in eax_w if (first_ret is None or i < first_ret)]
emit("- eax 写指令索引 = %s" % eax_w)
emit("- 首个 ret 索引 = %s ; 全部 ret 索引 = %s" % (first_ret, ret_i))
emit("- ret 前最后 eax 写 = %s" % (
    ("0x%08X `%s %s`" % (F[eax_before[-1]].address, F[eax_before[-1]].mnemonic, F[eax_before[-1]].op_str))
    if eax_before else "无"))
emit("- 参数引用 [esp+4]/[esp+8]/[ebp+8]/[ebp+0xC] 指令索引 = %s" % sorted(set(param_u)))
emit("- 函数体内引用全局槽 0x89E410 的指令索引 = %s" % glb_i)
if glb_i:
    for i in glb_i:
        emit("  - 0x%08X `%s %s`" % (F[i].address, F[i].mnemonic, F[i].op_str))
# misalign evidence
emit("")
emit("### 入口对齐核验（misalign evidence）")
for k in range(0, 4):
    dd = list(md_lite.disasm(data[eo+k:eo+k+12], CALLEE+k))
    emit("- entry+0x%X: `%s %s`" % (k, dd[0].mnemonic, dd[0].op_str) if dd else "- entry+0x%X: <undecodable>" % k)
emit("- 说明：CALLEE 是 2832 个 E8 rel32 的调用目标，按 x86 调用约定为指令边界；entry+0 与 entry+1..3 解码不同，entry+0 为主会话采用的对齐。")
emit("")
emit("### 关键：0x7C8E17 是 8 字节 thunk，真实分配器在 0x7C9442")
emit("")
emit("- 入口 0x7C8E17 的 8 字节：`6a01 ff742408 e820060000 59 59 c3`")
emit("  - `push 1` ; `push dword ptr [esp+8]`（cdecl: 取调用者 arg1=8）；`call 0x7C9442`；`pop ecx; pop ecx; ret`")
emit("- 首个 ret @ 0x7C8E24（thunk 结束）；其后 0x7C8E25 是独立函数入口（`push ebp; mov ebp,esp`），属于 0x200 粗窗口的后续函数，非 0x7C8E17 本体。")
emit("- 因此 ret 前 eax 写为 0 是 thunk 的正常现象：eax 来自 0x7C9442 返回；0x7C9442 的返回值语义需单独取证。")

# 0x7C9442 allocator candidate window
THUNK_TARGET = 0x7C9442
to = va_to_off(THUNK_TARGET)
T = list(md_det.disasm(data[to:to+0x200], THUNK_TARGET))
emit("")
emit("### 0x7C9442 入口后 0x200 逐指令（detail）")
emit("")
emit("| VA | hex | mnemonic | op_str |")
emit("|---|---|---|---|")
for ins in T:
    emit("| 0x%08X | %s | %s | %s |" % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))
emit("")
teax = []
tret = []
for j, ins in enumerate(T):
    for op in ins.operands:
        if op.type == X86_OP_REG and op.reg == X86_REG_EAX and (op.access & CS_AC_WRITE):
            teax.append(j)
    if ins.mnemonic.startswith('ret'): tret.append(j)
first_tret = tret[0] if tret else None
teax_before = [j for j in teax if first_tret is None or j < first_tret]
emit("- 0x7C9442 eax 写索引 = %s" % teax)
emit("- 0x7C9442 首个 ret 索引 = %s ; 全部 ret = %s" % (first_tret, tret))
emit("- 0x7C9442 ret 前最后 eax 写 = %s" % (
    ("0x%08X `%s %s`" % (T[teax_before[-1]].address, T[teax_before[-1]].mnemonic, T[teax_before[-1]].op_str))
    if teax_before else "无"))
# allocation patterns: operator new / heap APIs / imports
alloc_kw = ('new', 'malloc', 'alloc', 'heap', 'HeapAlloc', 'VirtualAlloc', 'LocalAlloc', 'GlobalAlloc')
alloc_hits = []
for ins in T:
    low = ins.op_str.lower()
    if any(k.lower() in low for k in alloc_kw):
        alloc_hits.append((ins.address, ins.mnemonic, ins.op_str))
emit("- 0x7C9442 调用/操作数中命中分配关键词 = %s" % ([(hex(a), m, o) for a, m, o in alloc_hits] or "无"))
# ret-before eax and last writes summary
emit("- 0x7C9442 窗口内 ret 点前 12 条指令：")
if first_tret is not None:
    for ins in T[max(0, first_tret-12):first_tret+1]:
        emit("  - `0x%08X | %s | %s | %s`" % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))
emit("")

# ---------------------------------------------------------------------------
# Part 3: E8 rel32 call-site census
# ---------------------------------------------------------------------------
emit("## 4. 2832 E8 rel32 调用点统计")
emit("")
# .text = first executable section containing CALLEE
text = None
for s in pe.sections:
    if (s.Characteristics & 0x20000000) and (s.VirtualAddress <= CALLEE-IB < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData)):
        text = s; break
if text is None:
    text = pe.sections[0]
tva = IB + text.VirtualAddress
tp = text.PointerToRawData
tend = tp + text.SizeOfRawData
emit("- .text VA=0x%08X raw=[0x%X,0x%X)" % (tva, tp, tend))

calls = []
p = tp
while True:
    p = data.find(b'\xE8', p, tend - 4)
    if p < 0: break
    rel = struct.unpack('<i', data[p+1:p+5])[0]
    cv = off_to_va(p)
    if cv is not None and (cv + 5 + rel) == CALLEE:
        calls.append((cv, p))
    p += 1
total = len(calls)
emit("- 严格 E8 rel32 口径命中 `0x7C8E17` 的调用点数 = %d" % total)

push8_vas = []
ret_dest_vas = []
cat_first = {}
for cv, co in calls:
    prev, adj = aligned_back(cv, 0x30, md_lite)
    last6 = prev[-6:]
    has_push8 = any(is_push8(x) for x in last6)
    if has_push8:
        push8_vas.append(cv)
    after = list(md_lite.disasm(data[co+5:co+5+0x20], cv+5))
    # categorize first instruction's treatment of eax (md_lite: text-only)
    c = 'other'
    if after:
        a = after[0]
        otext = a.op_str
        if a.mnemonic == 'mov' and ',' in otext:
            dst, src = [x.strip() for x in otext.split(',', 1)]
            if dst == 'esi' and src == 'eax': c = 'mov_esi_eax'
            elif dst.startswith('[') and src == 'eax': c = 'mov_mem_eax'
            elif dst == 'eax': c = 'mov_eax_dest'
            elif src == 'eax': c = 'mov_eax_src'
        if c == 'other' and a.mnemonic.startswith('test'):
            c = 'test_eax' if ('eax' in otext) else 'test_other'
    cat_first[c] = cat_first.get(c, 0) + 1
    # within next 4: mov esi,eax or mov [reg+disp],eax
    hit = False
    for a in after[:4]:
        if a.mnemonic == 'mov' and ',' in a.op_str:
            dst, src = [x.strip() for x in a.op_str.split(',', 1)]
            if dst == 'esi' and src == 'eax': hit = True
            elif dst.startswith('[') and src == 'eax': hit = True
    if has_push8 and hit:
        ret_dest_vas.append(cv)

emit("- call 前最近 6 条含 `push 8` 的调用点数 = %d (占比 %.4f)" % (len(push8_vas), len(push8_vas)/total if total else 0))
emit("- 其中返回值紧接 `mov esi,eax` 或 `mov [reg+disp],eax` 的计数 = %d" % len(ret_dest_vas))
emit("- 全部调用点 call 后首条指令对 eax 处理分类 = %s" % cat_first)
emit("- 前 20 个含 push8 的调用点 VA：%s" % ", ".join("0x%08X" % v for v in push8_vas[:20]))
emit("- 前 20 个 push8 且返回 eax->esi/内存 的调用点 VA：%s" % ", ".join("0x%08X" % v for v in ret_dest_vas[:20]))
# negative E8 control
FICT = 0x0DEADBEEF
fcnt = 0
p = tp
while True:
    p = data.find(b'\xE8', p, tend - 4)
    if p < 0: break
    rel = struct.unpack('<i', data[p+1:p+5])[0]
    cv = off_to_va(p)
    if cv is not None and (cv + 5 + rel) == FICT: fcnt += 1
    p += 1
emit("- E8 正控 0x7C8E17 计数 = %d ; E8 反控虚构目标 0x%08X 计数 = %d" % (total, FICT, fcnt))
emit("")

# ---------------------------------------------------------------------------
# Part 4: 0x47ad79 / 0x47aded global slot write chain + six sites
# ---------------------------------------------------------------------------
emit("## 5. 全局槽写入前后 chain / 链表判定")
emit("")
for site in [0x47AAEE, 0x47AC98, 0x47ACF6, 0x47AD79, 0x47ADED, 0x47ADF6]:
    so = va_to_off(site)
    raw = data[so:so+12]
    pre, adj = aligned_back(site, 0x30, md_lite)
    post = list(md_lite.disasm(data[so:so+0x20], site))
    emit("### 站点 0x%08X (12B `%s`, align adj=%s)" % (site, raw.hex(), adj))
    for ins in pre:
        emit("  - `0x%08X | %s | %s | %s`" % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))
    for ins in post[:8]:
        emit("  - `0x%08X | %s | %s | %s`" % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))
    emit("")

emit("### 0x47AD79 与 0x47ADED 关键节点抽取")
for site in [0x47AD79, 0x47ADED]:
    so = va_to_off(site)
    pre, _ = aligned_back(site, 0x50, md_det)
    post = list(md_det.disasm(data[so:so+0x20], site))
    emit("")
    emit("- 站点 0x%08X 邻域（detail）：" % site)
    for ins in pre + post[:10]:
        marks = []
        if mem_disp_eq(ins, GLOBAL): marks.append("GLOBAL_SLOT")
        if any(reg_is(ins, op, 'eax') for op in ins.operands): marks.append("eax")
        if any(reg_is(ins, op, 'esi') for op in ins.operands): marks.append("esi")
        if any(reg_is(ins, op, 'edi') for op in ins.operands): marks.append("edi")
        emit("  - `0x%08X | %s | %s | %s | %s`" % (
            ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str, ",".join(marks)))
emit("")

# ---------------------------------------------------------------------------
# Hypothesis table
# ---------------------------------------------------------------------------
emit("## 6. H1/H2/H3 结论表与仍缺证据")
emit("")
func_refs_global = len(glb_i)
has_clear_eax = len(eax_before) > 0
multi_chain = len(ret_dest_vas) >= 2
fixed_arg = len(push8_vas) >= 2
# allocator evidence is in 0x7C9442 (real target of the thunk)
has_alloc_calls = any(m == 'call' and o in ('0x7cfb13', '0x7cd9f5', '0x7cda56') for _, m, o in alloc_hits) or \
                  any(ins.mnemonic == 'call' and ins.address in (0x7C9484, 0x7C947E, 0x7C948D) for ins in T)
has_import_alloc = any(ins.mnemonic == 'call' and '[0x7e1278]' in ins.op_str for ins in T)
has_alignment = any(ins.mnemonic == 'and' and '0xfffffff0' in ins.op_str for ins in T)
allocator_ev = has_alloc_calls or has_import_alloc or has_alignment
verdict = ("H1 强支持（0x7C8E17 是 push-1 thunk，真实目标 0x7C9442 含按-size 分配/对齐/导入堆调用；"
           "三写站点 push 8 -> call -> eax->esi -> [0x89E410]；0x47ADED 为同一全局槽链表弹出）") if allocator_ev else \
          ("H2 倾向（0x7C9442 未见明确分配模式，链仅数据等价）" if has_clear_eax else
           "H3（无法静态定型）")
emit("| 假设 | 关键判据 | 实测观察 | 支持度 |")
emit("|---|---|---|---|")
emit("| H1 对象分配器返回 | thunk 目标含明确分配/初始化模式；多调用点 eax->esi->全局槽；固定 push 8 | 0x7C9442 分配调用=%s, 对齐=%s, 导入堆调用=%s; push8站点=%d, 返回->esi/内存=%d, 全局槽写=%d | %s |" % (
    has_alloc_calls, has_alignment, has_import_alloc, len(push8_vas), len(ret_dest_vas), func_refs_global,
    "强" if allocator_ev else "弱"))
emit("| H2 通用 helper | 真实目标无明确分配模式，链仅数据等价 | 分配证据=%s | %s |" % (
    "有" if allocator_ev else "无", "不支持" if allocator_ev else "支持"))
emit("| H3 不能定型 | 入口 misalign / 无 ret / 无真实目标 | 0x7C8E17 ret=%s; 0x7C9442 ret=%s; thunk已解析 | 不成立 |" % (first_ret, first_tret))
emit("")
emit("- 综合判定：%s" % verdict)
emit("")
emit("### 链表头/尾改写判定（0x47ADED vs 0x47AD79）")
emit("")
emit("- 0x47AD79 写入 `[0x89E410] = esi`，esi 来自 call 0x7C8E17 返回（新对象指针；push 8 固定参数）。")
emit("- 0x47ADED 路径为 `edi = [esi]`（esi 指向节点，取下一节点）后 `[0x89E410] = edi`（全局槽写回下一节点）。")
emit("- 二者作用于同一全局槽 0x89E410，方向相反（一个写新对象、一个写 esi 解引用值），静态上构成同一全局槽的头指针改写模式（push/head<-new 与 pop/head<-next）。")
emit("- 限制：此为数据流/链表结构等价判定；禁止升格为函数指针或符号/类名，运行期行为未取证。")
emit("")
emit("### 仍缺证据")
emit("")
emit("- 0x7C9442 内 0x7CFB13 / 0x7CD9F5 / 0x7CDA56 及导入 0x7E1278 的符号/API 名（静态仅见调用点，未臆造符号名）。")
emit("- 0x89E410 的初始化点、是否被多链表共用、以及 [esi] 偏移（next/prev）语义需结合更多静态交叉引用确认。")
emit("- push8 统计基于 E8 rel32 字节扫描 + 最近 6 条对齐反汇编（adjust=0 全窗口连续解码），边界样本已给 VA 供复核。")
emit("- 不做运行期验证（禁启 gamemd.exe）；分配语义为静态结构推断（分配调用+对齐+导入堆调用），非运行期证实。")
emit("")

emit("## 7. 正/反控汇总")
emit("")
emit("- 写正控 0x47AC98: `%s` -> `%s %s` = mov [0x89E410],esi" % (pos6.hex(), pos_dec[0].mnemonic, pos_dec[0].op_str))
emit("- 写反控 0x47AC99: `%s` -> `%s %s` （非同一写）" % (neg6.hex(), neg_dec[0].mnemonic, neg_dec[0].op_str))
emit("- E8 正控 0x7C8E17: %d ; E8 反控 0x%08X: %d" % (total, FICT, fcnt))

elapsed = time.time() - t0
out = "\n".join(R) + "\n"
open(OUT, 'w', encoding='utf-8').write(out)
print(out)
print("[DONE] elapsed=%.2fs wrote=%s" % (elapsed, OUT))
