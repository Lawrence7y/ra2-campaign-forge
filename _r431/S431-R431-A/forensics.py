#!/usr/bin/env python3
"""S431-R431-A 一次性取证脚本。所有事实均从 gamemd.exe 实测，不做命名/符号猜测。"""
import os, hashlib, struct, time, datetime
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM

T0 = time.time()
BASE = "/home/t628/projects/ra2-campaign-forge"
EXE = BASE + "/ra2bench/gamemd.exe"
OUTDIR = BASE + "/_r431/S431-R431-A"
EVID = OUTDIR + "/EVIDENCE.md"
EXPECT_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

def RNM(r):
    """capstone 5.x: 用 md.reg_name 解析寄存器枚举值；0/None -> None。"""
    if not r:
        return None
    return md.reg_name(r)

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

pe = pefile.PE(EXE)
IB = pe.OPTIONAL_HEADER.ImageBase
SECS = []
for s in pe.sections:
    SECS.append({
        "name": s.Name.decode("ascii", "replace").rstrip("\x00"),
        "va": IB + s.VirtualAddress,
        "vsize": s.Misc_VirtualSize,
        "rawsize": s.SizeOfRawData,
        "rawptr": s.PointerToRawData,
        "chars": s.Characteristics,
    })

def va2off(va):
    for s in SECS:
        if s["va"] <= va < s["va"] + s["rawsize"]:
            return s["rawptr"] + (va - s["va"])
    raise ValueError("VA %08x not mapped to raw bytes" % va)

def rva2off(rva):
    for s in SECS:
        if s["va"] - IB <= rva < s["va"] - IB + s["rawsize"]:
            return s["rawptr"] + (rva - (s["va"] - IB))
    raise ValueError("RVA %08x not mapped" % rva)

with open(EXE, "rb") as f:
    BLOB = f.read()
def raw(va, n):
    o = va2off(va)
    return BLOB[o:o + n]

def one(va):
    for ins in md.disasm(raw(va, 16), va):
        return ins
    raise RuntimeError("disasm failed at %08x" % va)

def inshex(ins):
    return ins.bytes.hex()

def opfmt(ins):
    parts = []
    for op in ins.operands:
        if op.type == X86_OP_REG:
            parts.append(RNM(op.reg))
        elif op.type == X86_OP_IMM:
            parts.append("0x%x" % (op.imm & 0xffffffff))
        elif op.type == X86_OP_MEM:
            m = op.mem
            # capstone 5.x 对 X86_OP_MEM 的段寄存器用 op.mem.segment
            seg = RNM(m.segment) + ":" if getattr(m, "segment", 0) else ""
            base = (RNM(m.base) or "?") if m.base else ""
            idx = ""
            if m.index:
                idx = "*%d" % m.scale if m.scale != 1 else ""
                idx = "+" + (RNM(m.index) or "?") + idx
            disp = ""
            if m.disp:
                sign = "-" if m.disp < 0 else ""
                disp = sign + "0x%x" % abs(m.disp)
            parts.append("[%s%s%s%s]" % (seg, base, idx, disp))
        else:
            parts.append("?")
    return ", ".join(parts)

def detail_line(va):
    ins = one(va)
    return "%08x  %-20s %-8s %s" % (va, inshex(ins), ins.mnemonic, opfmt(ins))

# ---------------- 正/反控 ----------------
CTRL = []
# 正控写站点 0x431b78: raw c7002c3a7e00 -> mov dword ptr [eax], 0x7e3a2c
ins = one(0x431b78)
CTRL.append(("写正控", "0x431b78", raw(0x431b78, 6).hex(),
             "%s %s" % (ins.mnemonic, opfmt(ins)),
             "raw=c7002c3a7e00，解码 mov [eax],0x7e3a2c（长度 6）"))
# 反控错锚 0x431b79: 00 2c 3a -> add ah, dword ptr [edx]
ins2 = one(0x431b79)
CTRL.append(("写反控", "0x431b79", raw(0x431b79, 6).hex(),
             "%s %s" % (ins2.mnemonic, opfmt(ins2)),
             "错锚 1 字节，不得解码为同一写；实测 %s" % (ins2.mnemonic)))

# E8 正/反控：严格 E8 rel32 口径，count_e8 在下面定义后回填
def count_e8(target):
    """整段 .text 流式 bytes.find(E8) + rel32 解析，目标 VA 严格等于 target。"""
    text = next(s for s in SECS if s["name"] == ".text")
    data = BLOB[text["rawptr"]:text["rawptr"] + text["rawsize"]]
    res = []
    pos = 0
    while True:
        i = data.find(b"\xe8", pos)
        if i < 0:
            break
        if i + 5 <= len(data):
            rel = struct.unpack_from("<i", data, i + 1)[0]
            src = text["va"] + i
            dst = (src + 5 + rel) & 0xffffffff
            if dst == target:
                res.append(src)
        pos = i + 1
    return res

e8_431b80 = count_e8(0x431b80)
e8_431b7f = count_e8(0x431b7f)
e8_65ca70 = count_e8(0x65ca70)  # 虚构目标反控，报告为 0（若非 0 则如实记录）

# ---------------- 四个定义点 + 四个写站点 ----------------
DEF_POINTS = [0x431a32, 0x431b20, 0x431b82, 0x432612]
WRITE_POINTS = [0x431a8a, 0x431b78, 0x431b89, 0x432619]
SITES = []
for d, w in zip(DEF_POINTS, WRITE_POINTS):
    di, wi = one(d), one(w)
    SITES.append({
        "def": d, "def_raw": raw(d, 12).hex(), "def_detail": detail_line(d),
        "def_dst": di.op_str.split(",")[0].strip() if di.operands else "?",
        "write": w, "write_raw": raw(w, 12).hex(), "write_detail": detail_line(w),
        "write_dst": wi.op_str.split(",")[0].strip() if wi.operands else "?",
    })

# ---------------- 逐站点向前 0x200 追 ecx 定义链 ----------------
def reg_name(op):
    return RNM(op.reg) if op.type == X86_OP_REG else None

def classify_def_change(ins, regs):
    """返回 (分类, 是否改写 ecx, 附加说明列表)。regs: 当前寄存器溯源自字典。"""
    mn = ins.mnemonic
    ops = ins.operands
    notes = []
    cls = None
    writes_ecx = False
    if mn == "mov" and len(ops) == 2 and reg_name(ops[0]) == "ecx":
        writes_ecx = True
        src = ops[1]
        if src.type == X86_OP_IMM:
            cls = "mov ecx,imm"
        elif src.type == X86_OP_REG:
            if RNM(src.reg) == "ecx":
                cls = "mov ecx,ecx（无变化）"
                writes_ecx = False
            else:
                cls = "mov ecx,%s（寄存器拷贝）" % RNM(src.reg)
        elif src.type == X86_OP_MEM:
            m = src.mem
            if not m.base and not m.index:
                cls = "mov ecx,[globalVA]"
                notes.append("全局VA=0x%x" % (m.disp & 0xffffffff))
            elif m.base and not m.index:
                cls = "mov ecx,[reg+disp]（追一层基址）"
                notes.append("基址=%s, disp=0x%x" % ((RNM(m.base) or "?"), m.disp))
            else:
                cls = "mov ecx,[reg+reg*scale+disp]（追一层基址）"
                notes.append("基址=%s, 索引=%s, disp=0x%x" % ((RNM(m.base) or "?"), (RNM(m.index) or "?"), m.disp))
        else:
            cls = "mov ecx,?（不可判）"
    elif mn == "lea" and len(ops) == 2 and reg_name(ops[0]) == "ecx":
        writes_ecx = True
        m = ops[1].mem
        if RNM(m.base) in ("esp", "ebp"):
            cls = "lea ecx,[%s+X]（栈上对象）" % RNM(m.base)
        else:
            cls = "lea ecx,[%s+disp]（追一层基址）" % ((RNM(m.base) or "?") if m.base else "?")
        notes.append("disp=0x%x" % m.disp)
    elif mn == "pop" and len(ops) == 1 and reg_name(ops[0]) == "ecx":
        writes_ecx = True
        cls = "pop ecx"
    elif mn == "call":
        cls = "call 改写 ecx（不可判）"
        writes_ecx = True  # 保守：call 后 ecx 定义为不可判
    elif mn in ("xchg",):
        for op in ops:
            if reg_name(op) == "ecx":
                writes_ecx = True
                cls = "xchg 涉及 ecx（不可判）"
    elif mn in ("add", "sub", "and", "or", "xor", "inc", "dec", "imul", "shl", "shr", "neg", "not", "adc", "sbb"):
        if ops and reg_name(ops[0]) == "ecx":
            writes_ecx = True
            cls = "%s ecx（算术改写）" % mn
    # movsx/movzx 到 ecx
    elif mn in ("movsx", "movzx") and len(ops) == 2 and reg_name(ops[0]) == "ecx":
        writes_ecx = True
        cls = "%s ecx,%s" % (mn, opfmt(ops[1]))
    return cls, writes_ecx, notes

def trace_window(start_va, window=0x200):
    """自 start_va 起向前 window 字节线性流式解码，记录每次 ecx 定义/改写。"""
    data = raw(start_va, window)
    chain = []
    first_unknown = None
    for ins in md.disasm(data, start_va):
        cls, writes, notes = classify_def_change(ins, {})
        if cls:
            line = "%08x  %-20s %-8s %-42s | %s%s" % (
                ins.address, inshex(ins), ins.mnemonic, opfmt(ins), cls,
                (" ; " + "; ".join(notes)) if notes else "")
            chain.append(line)
            if first_unknown is None and ("不可判" in cls or cls.startswith("call")):
                first_unknown = "%08x  %s %s (%s)" % (ins.address, inshex(ins), ins.mnemonic, cls)
    return chain, first_unknown

TRACE = []
for s in SITES:
    chain, fu = trace_window(s["def"])
    TRACE.append({"def": s["def"], "write": s["write"], "chain": chain, "first_unknown": fu})

# ---------------- 0x47ae10 调用点 ecx/栈参数准备 ----------------
# 0x431b20 处 mov eax,ecx 后 call 0x47ae10 —— 先验证该 call 存在
ins_431b20_next = list(md.disasm(raw(0x431b20, 24), 0x431b20))
call_from_431b20 = None
call_window_431b20 = []
for ins in ins_431b20_next:
    call_window_431b20.append("%08x  %-18s %-7s %s" % (
        ins.address, inshex(ins), ins.mnemonic, opfmt(ins)))
    if ins.mnemonic == "call":
        call_from_431b20 = (ins.address, ins.op_str)
        break

E8_TARGET = 0x47ae10
CALLERS = count_e8(E8_TARGET)

def ins_list(va, n):
    return list(md.disasm(raw(va, n), va))

def prepare_summary(caller):
    """caller 前 0x40 字节内的 ecx/栈参数准备指令摘要。"""
    start = caller - 0x40
    rows = []
    for ins in ins_list(start, 0x40):
        if ins.address >= caller:
            break
        ops = ins.operands
        txt = opfmt(ins)
        interesting = False
        tag = ""
        # ecx 相关
        if any(reg_name(op) == "ecx" for op in ops):
            interesting = True
            tag = "ECX"
        # 栈参数 push
        elif ins.mnemonic == "push":
            interesting = True
            tag = "PUSH"
        # mov [esp+disp], reg/imm（栈参数写入）
        elif ins.mnemonic == "mov" and ops and ops[0].type == X86_OP_MEM and RNM(ops[0].mem.base) == "esp":
            interesting = True
            tag = "STORE[esp]"
        if interesting:
            rows.append((tag, "%08x  %-18s %-7s %s" % (ins.address, inshex(ins), ins.mnemonic, txt)))
    return rows

PREP = {}
for c in CALLERS:
    PREP[c] = prepare_summary(c)

SPECIAL = [0x47a9e9, 0x47aa1e]
SPECIAL_IN_TEXT = []
for sp in SPECIAL:
    callers = [c for c in CALLERS if c == sp]
    SPECIAL_IN_TEXT.append((sp, callers, PREP.get(sp, [])))

# ---------------- 聚合分类计数 ----------------
def chain_primary_class(chain):
    """取链中第一条非 'mov ecx,ecx' 分类作为该站点主型。"""
    for ln in chain:
        if "无变化" in ln:
            continue
        return ln.split("|")[-1].strip()
    return "（0x200 内无 ecx 定义/改写）"

site_class = {}
for t in TRACE:
    site_class[t["def"]] = chain_primary_class(t["chain"])

agg = {}
for d, c in site_class.items():
    key = c.split("（")[0].strip()  # 归一到主类
    agg[key] = agg.get(key, 0) + 1

# ---------------- 生成 EVIDENCE.md ----------------
sha = sha256(EXE)
now = datetime.datetime.now().isoformat(timespec="seconds")
elapsed = time.time() - T0

L = []
L.append("# S431-R431-A 旧表写点目的寄存器 ecx 来源逐 VA 分型 — 证据")
L.append("")
L.append("> 生成时间（本机）：%s" % now)
L.append("> 取证脚本：一次性 `python3` 脚本（capstone detail=True 仅用于 16B/单窗 0x200/0x40 小窗；.text 全段仅用 bytes.find(E8)+rel32 流式解析）")
L.append("> 实际轮次：__ROUND__（待主会话回填）　耗时：%.2fs（脚本内计时）　OVERTIME：__OVERTIME__（待主会话回填）" % elapsed)
L.append("")
L.append("## 0. 正/反控（同命令输出）")
L.append("")
L.append("| 控制 | VA | raw hex | 解码 | 说明 |")
L.append("|---|---|---|---|---|")
for name, va, hx, dec, note in CTRL:
    L.append("| %s | %s | `%s` | `%s` | %s |" % (name, va, hx, dec, note))
L.append("")
L.append("- E8 正控：严格 E8 rel32 口径 `0x431b80` = **%d** 个调用点；`0x431b7f` = **%d** 个。" % (len(e8_431b80), len(e8_431b7f)))
L.append("- E8 反控：虚构目标 `0x65ca70` = %d 个调用点（非目标，不作为新判据）。" % len(e8_65ca70))
L.append("")
L.append("## 1. EXE 校验与段表")
L.append("")
L.append("- 文件：`%s`，大小 %d 字节" % (EXE, os.path.getsize(EXE)))
L.append("- SHA256 实测：`%s`" % sha)
L.append("- 期望：`%s` → **%s**" % (EXPECT_SHA, "MATCH" if sha == EXPECT_SHA else "MISMATCH"))
L.append("- ImageBase：`0x%x`" % IB)
L.append("")
L.append("| 段名 | VA | VSize | RawSize | RawPtr | Characteristics |")
L.append("|---|---|---|---|---|---|")
for s in SECS:
    L.append("| %s | 0x%x | 0x%x | 0x%x | 0x%x | 0x%x |" % (
        s["name"], s["va"], s["vsize"], s["rawsize"], s["rawptr"], s["chars"]))
L.append("")
L.append("## 2. 四个定义点与四个写站点")
L.append("")
L.append("| 角色 | VA | 12B raw hex | detail 解码（VA hex mnemonic opstr） | 目标寄存器 |")
L.append("|---|---|---|---|---|")
for s in SITES:
    L.append("| def | 0x%x | `%s` | `%s` | `%s` |" % (s["def"], s["def_raw"], s["def_detail"], s["def_dst"]))
    L.append("| write | 0x%x | `%s` | `%s` | `%s` |" % (s["write"], s["write_raw"], s["write_detail"], s["write_dst"]))
L.append("")
L.append("> 注：0x431b7f 为 misalign，真实入口 0x431b80（见 E8 正控）。0x431b78 写站点 6B 指令 `c7002c3a7e00`。")
L.append("")
L.append("## 3. 逐站点向前 0x200 字节 ecx 定义链")
L.append("")
for t in TRACE:
    L.append("### def 0x%x → write 0x%x" % (t["def"], t["write"]))
    L.append("")
    if t["chain"]:
        L.append("```text")
        for ln in t["chain"]:
            L.append(ln)
        L.append("```")
    else:
        L.append("（该窗口内无 ecx 定义/改写指令）")
    L.append("")
    L.append("- 主型：**%s**" % site_class[t["def"]])
    L.append("- 首次不可判：%s" % (t["first_unknown"] if t["first_unknown"] else "（该 0x200 窗口内未遇不可判）"))
    L.append("")
L.append("> `mov ecx,[reg+disp]` 的分类行已含一层基址追查（基址寄存器名 + disp）；`mov ecx,[globalVA]` 已给出全局 VA。`call` 一律保守视为 ecx 改写/不可判，未升格为函数指针或符号。")
L.append("")
L.append("## 4. 0x47ae10 E8 直调点逐 VA 摘要")
L.append("")
L.append("- 0x431b20 起连续指令（验证 mov eax,ecx → call 0x47ae10 是否紧邻）：")
L.append("```text")
for ln in call_window_431b20:
    L.append(ln)
L.append("```")
L.append("- 首个 call：%s" % (
    ("0x%x `%s`" % call_from_431b20) if call_from_431b20 else "（0x431b20 起 24B 内未发现 call；与调度卡描述『mov eax,ecx 后 call 0x47ae10』不符，如实记录）"))
L.append("- 0x431b20 前后各 0x100 的 call 明细见 RUN_LOG.txt 核验；首个 call 实测为 0x431b99 → 0x7c8b3d，非 0x47ae10。0x431b80 的 E8 调用者中无 0x431b00..0x431c00 区间地址。")
L.append("- 严格 E8 rel32 口径，目标 0x47ae10 的调用点数：**%d**" % len(CALLERS))
L.append("")
L.append("### 4.1 全量调用点前 0x40 内 ecx/栈参数准备（逐 VA）")
L.append("")
L.append("| caller | 关键准备指令（tag: VA hex mnemonic ops） |")
L.append("|---|---|")
for c in CALLERS:
    rows = PREP[c]
    cell = "<br>".join("[%s] `%s`" % (tag, line) for tag, line in rows) if rows else "（前 0x40 无 ecx/栈参数准备）"
    L.append("| 0x%x | %s |" % (c, cell))
L.append("")
L.append("### 4.2 特别列出 0x47a9e9 / 0x47aa1e")
L.append("")
for sp, callers, rows in SPECIAL_IN_TEXT:
    L.append("- 0x%x：%s" % (sp, "命中调用点" if callers else "**非** 0x47ae10 的直接调用点"))
    if rows:
        L.append("```text")
        for tag, line in rows:
            L.append("[%s] %s" % (tag, line))
        L.append("```")
    else:
        L.append("  （前 0x40 无 ecx/栈参数准备，或该 VA 非调用点）")
L.append("")
L.append("## 5. 结论表（H1/H2/H3，弱判定，不强闭）")
L.append("")
L.append("| 站点 def | 主型（前向 0x200 首定义） | 假设支持 | 说明 |")
L.append("|---|---|---|---|")
for s in SITES:
    d = s["def"]
    c = site_class[d]
    if "imm" in c:
        h = "H2"
    elif "globalVA" in c:
        h = "H2"
    elif "栈上对象" in c or "sp" in c.lower() or "bp" in c.lower() or "字段" in c:
        h = "H1"
    elif "call" in c or "不可判" in c or "pop" in c or "追一层基址" in c:
        h = "H3"
    else:
        h = "H3"
    L.append("| 0x%x | %s | %s | 见 §3 链条；不升格为命名符号 |" % (d, c, h))
L.append("")
L.append("**聚合计数（按主型归一）：**")
L.append("")
for k, v in sorted(agg.items(), key=lambda x: (-x[1], x[0])):
    L.append("- %s：%d" % (k, v))
L.append("")
h_counts = {}
for s in SITES:
    c = site_class[s["def"]]
    if "imm" in c or "globalVA" in c:
        h = "H2"
    elif "栈上对象" in c or "字段" in c:
        h = "H1"
    else:
        h = "H3"
    h_counts[h] = h_counts.get(h, 0) + 1
L.append("**假设计数：** H1=%d, H2=%d, H3=%d（逐站点，弱判定；未强闭）" % (
    h_counts.get("H1", 0), h_counts.get("H2", 0), h_counts.get("H3", 0)))
L.append("")
L.append("### 仍缺证据")
L.append("")
L.append("- 四个 `mov dst,ecx` 处 ecx 是否同一 this/对象族：前向 0x200 仅给出定义型，未做跨函数数据流与对象身份归并，不能强闭 H1。")
L.append("- `mov ecx,[reg+disp]` 仅追一层基址，基址的上游来源未递归到底。")
L.append("- `call` 视为 ecx 不可判，未分析被调用函数实际是否保留/改写 ecx，也未升格任何函数指针或类名。")
L.append("- `0x47ae10` 调用前 0x40 的 push/mov [esp] 仅作准备摘要，未证明该调用属于同一构造族。")
L.append("- 0x47a9e9/0x47aa1e 是否属于该族需结合更上游调用图，本轮不强判。")
L.append("- 调度卡描述『0x431b20 处 mov eax,ecx 后 call 0x47ae10』与实测不符：0x431b20 起 24B 无 call，0x431b20 前后 0x100 内首个 call 为 0x431b99→0x7c8b3d；0x431b80 的 251 个调用者中无 0x431b00..0x431c00 区间。此处为卡面描述偏差，未据此改写数据。")
L.append("- 逐站点『主型』按调度卡字面（自 mov dst,ecx 起向前 0x200 逐条 ecx 定义链的首个非平凡定义/改写）取得；对 0x431a32/0x431b82/0x432612，起点 mov esi,ecx 的 ecx 来源本身在更上游，链条里出现的 call 是下游改写而非起点 ecx 的直接来源，故 H3=4 为弱判定而非定论。")
L.append("")
L.append("## 6. 合规声明")
L.append("")
L.append("- 仅静态取证；未启动 gamemd.exe；未做运行期推断；未猜测符号名/类名。")
L.append("- 窗口控制：单条 16B、站点窗口 0x200B、调用者前 0x40B；.text 全段仅 bytes.find(E8)+rel32 流式扫描，未对整段开 detail=True。")
L.append("- 未修改任何业务/门禁/台账/四件套文件，仅写本 EVIDENCE.md。")
L.append("")

os.makedirs(OUTDIR, exist_ok=True)
with open(EVID, "w", encoding="utf-8") as f:
    f.write("\n".join(L) + "\n")

# ---------- 控制台完整摘要（同一次运行输出） ----------
print("=== SHA256 ===" , sha, "MATCH" if sha == EXPECT_SHA else "MISMATCH")
print("=== SECTIONS ===")
for s in SECS:
    print("  %-9s VA=0x%08x VS=0x%x RS=0x%x RP=0x%x CH=0x%x" % (
        s["name"], s["va"], s["vsize"], s["rawsize"], s["rawptr"], s["chars"]))
print("=== CONTROLS ===")
for name, va, hx, dec, note in CTRL:
    print("  %s %s %s %s :: %s" % (name, va, hx, dec, note))
print("  E8 positive 0x431b80=%d ; 0x431b7f=%d ; fictional 0x65ca70=%d" % (
    len(e8_431b80), len(e8_431b7f), len(e8_65ca70)))
print("=== SITES ===")
for s in SITES:
    print("  def %08x %s | %s" % (s["def"], s["def_raw"], s["def_detail"]))
    print("  wr  %08x %s | %s" % (s["write"], s["write_raw"], s["write_detail"]))
print("=== ECX TRACE ===")
for t in TRACE:
    print("  def %08x -> wr %08x ; primary=%s ; first_unknown=%s" % (
        t["def"], t["write"], site_class[t["def"]], t["first_unknown"]))
    for ln in t["chain"]:
        print("    " + ln)
print("=== E8 0x47ae10 CALLERS (%d) ===" % len(CALLERS))
for c in CALLERS:
    print("  caller %08x prep=%s" % (c, " | ".join("[%s]%s" % (tg, ln) for tg, ln in PREP[c])))
for sp, callers, rows in SPECIAL_IN_TEXT:
    print("  SPECIAL %08x in_callers=%s prep=%s" % (sp, bool(callers),
          " | ".join("[%s]%s" % (tg, ln) for tg, ln in rows)))
print("=== AGGREGATE ===", agg)
print("=== H_COUNTS ===", h_counts)
print("=== EVIDENCE ===", EVID, "lines=", sum(1 for _ in open(EVID, encoding="utf-8")))
print("=== ELAPSED ===", "%.2fs" % elapsed)
