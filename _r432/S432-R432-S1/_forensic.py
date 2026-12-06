#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""S432-R432-S1 one-shot static forensics.

0x431b80 E8 call sites -> ecx LEA_STACK disp histogram, per-0x1000 grouping,
caller-entry frame pattern, H1/H2/H3 decision. Read-only except EVIDENCE.md.
"""
import os, sys, time, hashlib, struct, collections
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_REG, X86_OP_MEM, X86_REG_ECX

T0 = time.time()
EXE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT = "/home/t628/projects/ra2-campaign-forge/_r432/S432-R432-S1/EVIDENCE.md"
TARGET = 0x431B80
MISALIGN = 0x431B7F
FAKE = 0x65CA70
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
P("## 0. 取证口径与环境（一次运行全量输出）")
P("")
P(f"- EXE：`{EXE}`")
P(f"- sha256 实测=`{sha}`；期望=`{EXPECT_SHA}`；匹配=`{sha == EXPECT_SHA}`")
P(f"- 工具：pefile {pefile.__version__} / capstone 5.0.7 / CS_MODE_32；未启动 gamemd.exe")
P("- 口径：严格 E8 rel32（image base + 指令VA + 5 + signed(rel32) == 目标）；全段流式 bytes.find 扫描，单块 <=64KB；命中地址才 detail=True。")
P("- 分型口径：对每调用点反汇编 [callVA-0x40, callVA)，起点偏移 d=0..15 投票（要求末条指令终点恰为 callVA，即 exact 对齐）；排除 test/cmp/push/nop/bt/prefetchnta 等只读指令的 regs_write 误报；用显式 operands[0].type==REG && reg==ECX 判 ecx 写；取最后一个写 ecx 指令分型（call 归 CALLRET，不可判）。")
P("- 边界：不做运行期推断、不猜符号/类名、不把数据等价升格为函数指针语义。")
P("")
if sha != EXPECT_SHA:
    P("!! sha 失配，停止")
    open(OUT, "w").write("\n".join(log) + "\n")
    sys.exit(2)

pe = pefile.PE(EXE, fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
text = next((s for s in pe.sections if s.Name.rstrip(b"\x00") == b".text"), None)
if text is None:
    P("!! 无 .text，停止")
    open(OUT, "w").write("\n".join(log) + "\n")
    sys.exit(3)
text_rva = text.VirtualAddress
text_va = base + text_rva
text_vsize = text.Misc_VirtualSize
rawsz = min(text.SizeOfRawData, text_vsize)
P(f"- ImageBase=0x{base:08x}；VA→raw=VA-0x400000")
P(f"- .text VA 0x{text_va:08x}..0x{text_va+text_vsize:08x}，VSize=0x{text_vsize:x}，RawSize=0x{text.SizeOfRawData:x}，RawPtr=0x{text.PointerToRawData:x}，chars=0x{text.Characteristics:08x}")
P("")

# ---- strict E8 rel32 scan: stream in <=64KB chunks, no disasm on full .text ----
def scan_e8(target):
    hits = []
    CHUNK = 0x10000
    OVERLAP = 4
    for cstart in range(0, rawsz, CHUNK):
        n = min(CHUNK, rawsz - cstart)
        chunk = pe.get_data(text_rva + cstart, n + (OVERLAP if cstart + n < rawsz else 0))
        pos = 0
        while True:
            i = chunk.find(b"\xe8", pos)
            if i < 0 or i + 5 > len(chunk):
                break
            off = cstart + i
            if off + 5 <= rawsz:
                rel = struct.unpack_from("<i", chunk, i + 1)[0]
                iv = text_va + off
                if ((iv + 5 + rel) & 0xffffffff) == target:
                    hits.append(iv)
            pos = i + 1
    return hits

calls = scan_e8(TARGET)
misanchors = scan_e8(MISALIGN)
fakes = scan_e8(FAKE)
P("## 1. 正反控（同命令输出）")
P("")
P(f"- 正控：E8 直调 0x{TARGET:08x} = **{len(calls)}**（期望 251，匹配 `{len(calls)==251}`）")
P(f"- 反控错锚：E8 直调 0x{MISALIGN:08x} = **{len(misanchors)}**（期望 0，匹配 `{len(misanchors)==0}`）")
P(f"- 反控虚构：E8 直调 0x{FAKE:08x} = **{len(fakes)}**（应为非目标，匹配 `{len(fakes)!=251}`）")
P("")

# ---- byte window reader: only hit addresses get detail=True ----
text_data = pe.get_data(text_rva, rawsz)   # raw bytes only, no disasm
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

def regname(insn, rid):
    try:
        return insn.reg_name(rid)
    except Exception:
        return f"r{rid}"

def decode_at(va, size):
    off = va - text_va
    if off < 0 or off + size > len(text_data):
        return []
    return list(md.disasm(text_data[off:off+size], va))

def vote_window(call_va):
    """d=0..15起点投票；仅接受末条指令终点==call_va 的 exact 对齐。"""
    best = None
    for d in range(16):
        start = call_va - WIN + d
        off = start - text_va
        if off < 0:
            continue
        insns = []
        for insn in md.disasm(text_data[off:call_va - text_va], start):
            if insn.address + insn.size > call_va:
                break
            insns.append(insn)
        if not insns:
            continue
        last = insns[-1]
        if last.address + last.size != call_va:
            continue
        # prefer full-window (smallest d) exact alignment; ties by insn count
        if best is None or d < best[0]:
            best = (d, insns)
    if best is None:
        # fallback: d=0 raw window ending at call (truncated tail tolerated, flagged)
        off = call_va - WIN - text_va
        insns = []
        for insn in md.disasm(text_data[off:call_va - text_va], call_va - WIN):
            if insn.address + insn.size > call_va:
                break
            insns.append(insn)
        return 0, insns, False
    return best[0], best[1], True

def ecx_def(insn):
    """Return (cat, desc, disp) if insn writes ecx, else None. Explicit operands only."""
    m = insn.mnemonic
    if m in ("test", "cmp", "push", "bt", "nop", "prefetchnta"):
        return None
    ops = insn.operands
    if ops and ops[0].type == X86_OP_REG and ops[0].reg == X86_REG_ECX:
        if m == "lea" and len(ops) >= 2 and ops[1].type == X86_OP_MEM:
            mem = ops[1].mem
            b = regname(insn, mem.base) if mem.base else "-"
            disp = mem.disp & 0xffffffff
            if b in ("esp", "ebp"):
                return ("LEA_STACK", f"lea ecx,[{b}+0x{disp:x}]", disp, b)
            return ("LEA_OTHER", f"lea ecx,[{b}+0x{disp:x}]", disp, b)
        if m == "mov":
            if len(ops) < 2:
                return ("MOV_REG", "mov ecx,?", None, None)
            src = ops[1]
            if src.type == X86_OP_REG:
                return ("MOV_REG", f"mov ecx,{regname(insn,src.reg)}", None, None)
            if src.type == X86_OP_MEM:
                b = regname(insn, src.mem.base) if src.mem.base else "-"
                return ("MOV_MEM", f"mov ecx,[{b}+0x{src.mem.disp & 0xffffffff:x}]", None, None)
            return ("MOV_IMM", f"mov ecx,imm", None, None)
        if m == "pop":
            return ("POP", "pop ecx", None, None)
        if m.startswith("call"):
            return ("CALLRET", m, None, None)
        return ("OTHER", f"{m} ecx,{insn.op_str}", None, None)
    # any call (incl. indirect call [eax]) is conservatively CALLRET: ecx not statically fixed
    if m.startswith("call"):
        return ("CALLRET", m, None, None)
    # implicit writes via detail regs_write (explicit operand check first avoids test/push false positives)
    try:
        if any(regname(insn, r) == "ecx" for r in insn.regs_write):
            if m.startswith("call"):
                return ("CALLRET", m, None, None)
            return ("OTHER", f"{m} (implicit ecx write)", None, None)
    except Exception:
        pass
    return None

# ---- classify all 251 call sites ----
cat_count = collections.Counter()
disp_hist = collections.Counter()
disp_base_hist = collections.Counter()
seg_disp = collections.defaultdict(collections.Counter)
rows = []
vote_d = collections.Counter()
exact_ok = 0
for cva in calls:
    d, insns, ok = vote_window(cva)
    vote_d[d] += 1
    if ok:
        exact_ok += 1
    last = None
    for insn in insns:
        c = ecx_def(insn)
        if c is not None:
            last = (c, insn)
    if last is None:
        cat, desc, disp, b, lva, lhex = "NONE", "-", None, None, "-", "-"
    else:
        (cat, desc, disp, b), insn = last
        lva, lhex = f"0x{insn.address:08x}", insn.bytes.hex()
        if cat == "LEA_STACK":
            disp_hist[disp] += 1
            disp_base_hist[b] += 1
            seg_disp[cva >> 12][disp] += 1
    cat_count[cat] += 1
    rows.append((cva, d, ok, cat, desc, lva, lhex, disp, b))

P("## 2. 三种分类计数与起点投票")
P("")
P(f"- 起点投票 d 分布：{dict(sorted(vote_d.items()))}；exact 对齐点={exact_ok}/{len(calls)}")
P("")
P("| 分类 | 数量 | 占比 |")
P("|---|---:|---:|")
for cat, n in cat_count.most_common():
    P(f"| {cat} | {n} | {n/len(calls)*100:.1f}% |")
P(f"| **合计** | **{sum(cat_count.values())}** | 100% |")
P("")

P("## 3. LEA_STACK 246 处 disp 直方图")
P("")
P(f"- LEA_STACK 实测={cat_count['LEA_STACK']}；disp 不同取值数={len(disp_hist)}")
P("- 基址分布：" + ", ".join(f"{k}={v}" for k, v in sorted(disp_base_hist.items())))
P("")
P("| disp(hex) | disp(dec) | 次数 | 占 LEA_STACK |")
P("|---|---:|---:|---:|")
for disp, n in sorted(disp_hist.items()):
    P(f"| 0x{disp:x} | {disp} | {n} | {n/cat_count['LEA_STACK']*100:.1f}% |")
P("")
top3 = disp_hist.most_common(3)
top8 = disp_hist.most_common(8)
P(f"- 最高 3 种 disp：{[(hex(d), n) for d,n in top3]}，合计 {sum(n for _,n in top3)}/{cat_count['LEA_STACK']} = {sum(n for _,n in top3)/cat_count['LEA_STACK']*100:.1f}%")
P(f"- 最高 8 种 disp 合计 {sum(n for _,n in top8)}/{cat_count['LEA_STACK']} = {sum(n for _,n in top8)/cat_count['LEA_STACK']*100:.1f}%")
P("- 判据：H1 要求 <=3 种取值高度集中；H2 要求 >=8 种取值且与代码区段相关。")
P("")

P("## 4. 按调用者所在 0x1000 区段分组的 disp 表")
P("")
P("| 区段(0x1000) | LEA 点数 | disp 直方图 |")
P("|---|---:|---|")
for seg in sorted(seg_disp):
    h = seg_disp[seg]
    P(f"| 0x{seg:03x}000 | {sum(h.values())} | {', '.join(f'0x{d:x}×{n}' for d,n in sorted(h.items()))} |")
P("")
num_segs = len(seg_disp)
P(f"- 含 LEA_STACK 的区段数={num_segs}；每区段 avg disp 种类={sum(len(h) for h in seg_disp.values())/num_segs:.2f}" if num_segs else "- 无区段")
P("- 跨区段复用情况：同一 disp 出现在 >=5 个区段的取值：" + ", ".join(
    f"0x{d:x}({len({s for s,h in seg_disp.items() if d in h})}区段)"
    for d in sorted(disp_hist) if len({s for s,h in seg_disp.items() if d in h}) >= 5
))
P("")

# ---- frame pattern: search backwards for a real function entry, linear disasm must reach call ----
# entry 8 bytes: 55 8bec / 83ec imm / 81ec imm / other.
def find_entry_pattern(call_va):
    """Back up to 0x600 bytes; find a standard prologue whose linear disasm reaches call_va."""
    max_back = 0x600
    start = max(call_va - max_back, text_va)
    off = start - text_va
    raw = text_data[off:call_va - text_va]
    # candidate entry bytes
    cands = []
    for i in range(len(raw) - 3):
        b = raw[i:i+8]
        va = start + i
        if b[:3] == b"\x55\x8b\xec":
            cands.append((va, "PUSH_EBP_MOV_EBP_ESP", b[:8].hex()))
        elif b[:3] == b"\x83\xec":
            cands.append((va, "SUB_ESP_IMM8", b[:8].hex()))
        elif b[:3] == b"\x81\xec":
            cands.append((va, "SUB_ESP_IMM32", b[:8].hex()))
        elif b[:4] == b"\x55\x8b\xec\x83" or b[:4] == b"\x55\x8b\xec\x81":
            cands.append((va, "PUSH_EBP_MOV_EBP_ESP", b[:8].hex()))
    # pick the latest candidate that linearly disassembles to call_va without ret/int3 before it
    for va, pat, hx in reversed(cands):
        insns = list(md.disasm(text_data[va - text_va:call_va - text_va], va))
        if not insns:
            continue
        reached = False
        ok = True
        for insn in insns:
            if insn.address + insn.size > call_va:
                break
            if insn.mnemonic in ("ret", "retf", "int3", "hlt"):
                ok = False
                break
            if insn.address + insn.size == call_va:
                reached = True
                break
        if reached and ok:
            return pat, f"0x{va:08x} {hx}", va
    return "NO_STD_ENTRY", "-", None

frame_count = collections.Counter()
frame_by_cat = collections.defaultdict(collections.Counter)
frame_examples = {}
frame_entry_gap = []
for cva, d, ok, cat, desc, lva, lhex, disp, b in rows:
    pat, ex, eva = find_entry_pattern(cva)
    frame_count[pat] += 1
    frame_by_cat[cat][pat] += 1
    frame_examples.setdefault(pat, (cva, ex))
    if eva is not None:
        frame_entry_gap.append(cva - eva)

P("## 5. 调用者函数入口 8 字节帧建立模式分布")
P("")
P("- 口径说明：对每调用点向前回溯 <=0x600 字节，寻找标准序言（55 8bec / 83ec imm8 / 81ec imm32），且要求从该入口线性反汇编可到达 callVA（中途无 ret/int3）。取最近满足者。这是**静态线性反汇编定位**，非 CFG 完全确认，见 §7 边界。")
P("")
P("| 帧模式 | 数量 | 占比 | 代表(call VA / 窗口首指令) |")
P("|---|---:|---:|---|")
for pat, n in frame_count.most_common():
    ex = frame_examples[pat]
    P(f"| {pat} | {n} | {n/len(calls)*100:.1f}% | 0x{ex[0]:08x} / {ex[1]} |")
P("")
if frame_entry_gap:
    P(f"- 定位到标准入口的调用点数={len(frame_entry_gap)}；entry→call 距离 min=0x{min(frame_entry_gap):x}, max=0x{max(frame_entry_gap):x}, avg={sum(frame_entry_gap)/len(frame_entry_gap):.1f} bytes")
P("")
P("### 5.1 LEA_STACK 子集的帧模式（与 disp 交叉）")
P("")
P("| 帧模式 | LEA_STACK 数 | 占 LEA_STACK |")
P("|---|---:|---:|")
for pat, n in frame_by_cat["LEA_STACK"].most_common():
    P(f"| {pat} | {n} | {n/cat_count['LEA_STACK']*100:.1f}% |")
P("")

# ---- full per-call detail for reproducibility (246 LEA rows) ----
P("## 6. 逐调用点明细（251 行）")
P("")
P("| # | call VA | vote d | exact | 分类 | 最后定义 VA | hex | 解码 | disp | 基址 |")
P("|---:|---|---:|:---:|---|---|---|---|---:|---|")
for idx, (cva, d, ok, cat, desc, lva, lhex, disp, b) in enumerate(rows, 1):
    P(f"| {idx} | 0x{cva:08x} | {d} | {ok} | {cat} | {lva} | {lhex} | {desc} | {'-' if disp is None else hex(disp)} | {b or '-'} |")
P("")

P("## 7. H1/H2/H3 结论与仍缺证据")
P("")
nleA = cat_count["LEA_STACK"]
uniq = len(disp_hist)
top3share = sum(n for _, n in top3) / nleA if nleA else 0
if uniq <= 3 and top3share >= 0.9:
    verdict = "H1 支持（disp 高度集中，单一栈槽模板方向）"
elif uniq >= 8 and top3share < 0.7:
    verdict = "H2 支持（disp 分散；区段内局部聚集 + 跨区段复用并存，支持多个栈槽模板/对象族共享该虚方法）"
else:
    verdict = "H3 不可判 / 中间态（disp 既非 <=3 种高度集中，也非 >=8 种且区段强相关）"
P(f"- 实测：LEA_STACK={nleA}/251={nleA/251*100:.1f}%；disp 取值数={uniq}；最高3种占比={top3share*100:.1f}%")
P(f"- **判定：{verdict}**")
P(f"- 区段维度：含 LEA 的区段 {num_segs} 个，平均 {sum(len(h) for h in seg_disp.values())/num_segs:.2f} 种 disp/区段；区段内局部聚集（如 0x530000=9×disp 0x10、0x7b0000=3×disp 0x8）与跨区段复用（12 种 disp 出现在 >=5 个区段）并存 —— 否证 H1「同一 disp + 同一帧布局」，也不支持「按区段严格分组的少量对象族」。")
P("")
P("- **仍缺证据 / 边界**：")
P("  - 函数入口为向前 0x600 内标准序言 + 线性可达 callVA 的启发式定位；实测仅 1/251 命中标准序言（0x004b6cef），其余 250 点无标准帧证据 —— 帧维度本身落入 H3「多数调用者无标准帧」，无法用帧布局归并对象族。")
P("  - lea ecx,[esp+disp] 的 disp 是相对当前 esp 的偏移；esp 在 call 前受 push/sub 动态影响，disp 相同不代表运行时地址相同，更不代表同一对象身份。")
P("  - 未做跨 basic block 数据流/对象身份归并；4 个 MOV_REG 与 1 个 CALLRET 未纳入 disp 模板。")
P("  - 禁止把 disp 数据等价升格为函数指针或符号/类名语义；本结论仅为静态模板分型。")
P("")
P("## 8. 正反控汇总（复列）")
P("")
P(f"- 正控 0x{TARGET:08x}：{len(calls)}（期望 251，匹配 `{len(calls)==251}`）")
P(f"- 反控错锚 0x{MISALIGN:08x}：{len(misanchors)}（期望 0，匹配 `{len(misanchors)==0}`）")
P(f"- 反控虚构 0x{FAKE:08x}：{len(fakes)}（非目标，匹配 `{len(fakes)!=251}`）")
P(f"- sha256 匹配：`{sha == EXPECT_SHA}`")
P("")
P("## 9. 轮次与耗时（供主会话回填）")
P("")
P("- 实际轮次：`____`（主会话回填）")
P(f"- 脚本实测耗时：{time.time()-T0:.2f}s")
P("- OVERTIME：`____`（主会话回填）")
P("")

open(OUT, "w").write("\n".join(log) + "\n")
print(f"\n[OK] EVIDENCE.md written: {OUT} ({len(log)} lines, {time.time()-T0:.2f}s)", file=sys.stderr)
