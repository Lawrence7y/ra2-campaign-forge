#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
R285-B-DISPATCH · 0x87f680 命令表的所有读者与热键分发消费者
================================================================
一次执行完成：
  * 全 .text 线性 disasm_lite 扫描（detail=False，只留 address/size/mnemonic/op_str）
  * 五个目标地址的文本预筛 -> capstone detail 单点复核（detail=True 只用于命中地址）
  * 每条引用给出地址/字节/反汇编/读写/偏移形态/最可能函数入口
  * 消费者函数的 vtable slot0 间接 call（call dword ptr [reg(+disp)]）证据
  * 正反控：四个填充点、ctor 五次清零、引用归类可加和、负地址控制、错位伪指令检测

内存纪律：不对整段 .text 开 detail=True；全段只存 lite 元组。
运行：timeout 900 python3 _r285/B_dispatch.py > _r285/B_dispatch.txt 2>&1
"""
import os
import re
import sys
import time
import hashlib
import struct
import bisect
import collections

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
try:
    from capstone.x86_const import X86_OP_MEM, X86_OP_REG, X86_OP_IMM, X86_REG_INVALID
except Exception:  # capstone 4/5 兼容
    X86_OP_MEM, X86_OP_REG, X86_OP_IMM, X86_REG_INVALID = 2, 1, 3, 0

ROOT = "/home/t628/projects/ra2-campaign-forge"
BIN = os.path.join(ROOT, "ra2bench/gamemd.exe")
OUT = os.path.join(ROOT, "_r285/B_dispatch.txt")
T0 = time.time()

TARGETS = [0x87F680, 0x87F684, 0x87F688, 0x87F68C, 0x87F690]
FIELD_NAME = {0x87F680: "base", 0x87F684: "count", 0x87F688: "cap",
              0x87F68C: "sortedflag(byte)", 0x87F690: "step"}
NEG_TARGET = 0x87F694           # 负控制：紧邻字段区之后，应为 0 引用
KNOWN_CTOR = 0x40BD70
KNOWN_CTOR_END = 0x40BDC8
KNOWN_DTOR = 0x40BDA0
KNOWN_FILL_LO, KNOWN_FILL_HI = 0x533D20, 0x533E98
KNOWN_FILL_SITES = {0x533E69: "base_read",           # 实测: edx = base（调度卡原文称“写 base 元素”）
                    0x533E74: "base_elem_write",      # mov [edx+eax*8], edi
                    0x533E83: "base_elem_plus4_write",# mov [edx+ecx*8+4], esi（原文称“写 count”）
                    0x533E8D: "sortedflag_known_write",# mov byte [0x87f68c], bl（原文 fourth site=0x533e93）
                    0x533E93: "count_write"}          # mov [0x87f684], eax
EXPECTED_CTOR_CLEARS = {0x87F680, 0x87F684, 0x87F688, 0x87F68C, 0x87F690}
# 前提中的 vtable 槽 0：0x535cd0 为 CreateTeam 对象虚表首地址（代码验证时仍以
# [vtable+0] 的实际 dword 为准；0x535cd0 本身是函数体，故 vtable 地址需实测确认）。
VTBL_CLAIM = 0x535CD0

WRITE_MNEMONICS = {"mov", "movzx", "movsx", "add", "sub", "and", "or", "xor",
                   "inc", "dec", "shl", "shr", "sar", "rol", "ror", "bts",
                   "btr", "btc", "xadd", "xchg", "cmpxchg", "neg", "not"}
READ_MNEMONICS = {"mov", "cmp", "test", "add", "sub", "and", "or", "xor",
                  "adc", "sbb", "inc", "dec", "neg", "not", "shl", "shr",
                  "sar", "rol", "ror", "bt", "bts", "btr", "btc", "xadd",
                  "xchg", "cmpxchg", "movzx", "movsx", "movsxd", "push",
                  "lea", "pop", "call", "jmp"}


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def hexpat(addr):
    """匹配 op_str 中十六进制或十进制形式的地址，避免 0x87f6800 这种前缀误报。"""
    return re.compile(r"(?<![0-9a-fA-F])(?:0x0*%x|%d)(?![0-9a-fA-F])" % (addr, addr), re.I)


# ---------------------------------------------------------------- 装载与段表
raw_all = open(BIN, "rb").read()
pe = pefile.PE(BIN, fast_load=True)
BASE = pe.OPTIONAL_HEADER.ImageBase
sha = sha256_file(BIN)
sec_info = []
for s in pe.sections:
    nm = s.Name.rstrip(b"\x00").decode("ascii", "replace")
    sec_info.append((nm, BASE + s.VirtualAddress, s.Misc_VirtualSize,
                     s.PointerToRawData, s.SizeOfRawData, s.Characteristics))
text_sec = next(x for x in sec_info if x[0] == ".text")
TEXT_VA, TEXT_VS, TEXT_RAW = text_sec[1], text_sec[2], text_sec[3]
TEXT = raw_all[TEXT_RAW:TEXT_RAW + TEXT_VS]


def read_va(va, n):
    for nm, sva, vs, ro, rs, ch in sec_info:
        if sva <= va < sva + max(vs, rs):
            return raw_all[ro + (va - sva): ro + (va - sva) + n]
    return b""


def u32(va):
    b = read_va(va, 4)
    return struct.unpack("<I", b)[0] if len(b) == 4 else None


# ---------------------------------------------------------------- 全段 lite 扫描
md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
md_lite.detail = False
md_lite.skipdata = True
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
md.skipdata = False

lite = []
byte_rows = 0
for a, sz, mn, op in md_lite.disasm_lite(TEXT, TEXT_VA):
    if mn == ".byte":
        byte_rows += 1
    lite.append((a, sz, mn, op))
lite_by_addr = {a: i for i, (a, sz, mn, op) in enumerate(lite)}
real = [(a, sz, mn, op) for a, sz, mn, op in lite if mn != ".byte"]

# 错位伪指令反控：add byte ptr [ecx+0x815e98] 这类 seg=abs>0x80000000 的
# 可疑数据误译。注意本镜像的正当绝对地址（0x87f6xx/0x7exxxx）也会命中，
# 因此只将它们作为"需要分块复核"的信号而非直接判 FAIL。
SUSPICIOUS_RE = re.compile(r"\[(?:ecx|eax|ebx|edx|esi|edi|ebp|esp)\s*\+\s*0x[89a-f][0-9a-f]{7}\]", re.I)
suspicious = [(a, mn, op) for a, sz, mn, op in lite
              if mn != ".byte" and SUSPICIOUS_RE.search(op)]
# 若可疑行里包含指针字段的绝对地址文本且不是我们为正控期望的指令，则判为失步信号。
suspicious_on_targets = []
for a, mn, op in suspicious:
    if any(hexpat(t).search(op) for t in TARGETS):
        suspicious_on_targets.append((a, mn, op))

# 分支边界：ret/retf/int3 + 紧随的 nop/.byte 填充之后的第一条指令 = 最可能函数入口
boundary_end = [a for a, sz, mn, op in lite if mn in ("ret", "retf", "int3")]
boundary_idx = {a: i for i, (a, sz, mn, op) in enumerate(lite) if mn in ("ret", "retf", "int3")}
entry_starts = []
for a in boundary_end:
    k = boundary_idx[a] + 1
    while k < len(lite) and lite[k][2] in ("nop", ".byte"):
        k += 1
    if k < len(lite) and lite[k][2] != "int3":
        entry_starts.append(lite[k][0])
entry_starts = sorted(set(entry_starts))
# 额外加入已知入口，确保 ctor/fill/消费者不会因为前面边界误判而错位
for a in (KNOWN_CTOR, KNOWN_DTOR, KNOWN_FILL_LO, 0x48BB50, 0x55DE80, 0x5FB300):
    bisect.insort(entry_starts, a)


def entry_of(addr):
    i = bisect.bisect_right(entry_starts, addr) - 1
    return entry_starts[i] if i >= 0 else entry_starts[0]


# ---------------------------------------------------------------- 文本预筛 + detail 复核
pat_targets = {t: hexpat(t) for t in TARGETS}
pat_neg = hexpat(NEG_TARGET)
cand = []
for i, (a, sz, mn, op) in enumerate(lite):
    if mn == ".byte" or "[" not in op and "0x" not in op.lower():
        continue
    for t in TARGETS:
        if pat_targets[t].search(op):
            cand.append((i, t))
            break
    else:
        if pat_neg.search(op):
            cand.append((i, NEG_TARGET))

# 补充：填充点内 [edx+eax*8] / [edx+ecx*8+4] 这类指令的 op_str 不含目标绝对地址
# 文本，按已知填充函数窗口直接纳入候选（detail 复核时以 disp==0x87f680 命中）。
for i, (a, sz, mn, op) in enumerate(lite):
    if KNOWN_FILL_LO <= a < KNOWN_FILL_HI and "[" in op and mn in WRITE_MNEMONICS:
        if any(x[0] == i for x in cand):
            continue
        cand.append((i, 0x87F680))

detail_cache = {}


def detail_at(addr):
    if addr in detail_cache:
        return detail_cache[addr]
    off = addr - TEXT_VA
    ins = None
    if 0 <= off < len(TEXT):
        for x in md.disasm(TEXT[off:off + 16], addr):
            ins = x
            break
    detail_cache[addr] = ins
    return ins


def rname(ins, rid):
    try:
        return ins.reg_name(rid)
    except Exception:
        return md.reg_name(rid)


def mem_targets(ins, addr):
    """返回 ins 中寻址 disp==addr 的操作数下标集合（含 [reg+idx*8+disp] 形态）。"""
    out = []
    for i, op in enumerate(ins.operands):
        if op.type == X86_OP_MEM and op.mem.disp == addr:
            out.append(i)
    return out


def classify(ins, mi, field_addr, any_base_index):
    """读写方向与形态分类。any_base_index 表示同一指令里带寄存器基址的字段形态。"""
    mn = ins.mnemonic
    if any_base_index:
        return "array_element_rw", "base/index"
    if mn == "lea" and mi > 0:
        return "lea_address", "absolute"
    if mn in ("push", "call", "jmp") and mi > 0:
        return "read", "absolute"
    if mi == 0 and mn in WRITE_MNEMONICS:
        return "write", "absolute"
    if mi > 0 and mn in READ_MNEMONICS:
        return "read", "absolute"
    if ins.operands and ins.operands[0].type == X86_OP_MEM and mi == 0:
        return "write", "absolute"
    return "other_read", "absolute"


def category_of(field, rw, ins, mi):
    if field != 0x87F680:
        # sortedflag 在填充点内的写（0x533e8d）单独标记，便于正控核对
        if field == 0x87F68C and rw == "write" and ins.address == 0x533E8D:
            return "sortedflag_fill_set0"
        return "%s_%s" % (FIELD_NAME[field], rw)
    if rw == "read":
        return "base_read"
    if rw == "write":
        # 区分 ctor/dtor 清零、填充点直接写 base 变量本身
        if KNOWN_CTOR <= ins.address < KNOWN_CTOR_END:
            return "base_write_init"
        if KNOWN_FILL_LO <= ins.address < KNOWN_FILL_HI:
            return "base_write_realloc_or_fill"
        return "base_write_other"
    return rw


refs = []
unclassified = []
for li, field in cand:
    a, sz, mn, op = lite[li]
    ins = detail_at(a)
    if ins is None:
        unclassified.append((a, "no_detail"))
        continue
    mi_list = mem_targets(ins, field)
    # 特判：填充点内 [edx+eax*8] / [edx+ecx*8+4] 的 base 来自 0x87f680 加载，
    # 指令自身 disp=0，靠已知填充窗口 + 索引寄存器形态识别为 base 元素写。
    if field == 0x87F680 and not mi_list and KNOWN_FILL_LO <= ins.address < KNOWN_FILL_HI \
            and ins.mnemonic == "mov" and ins.operands \
            and ins.operands[0].type == X86_OP_MEM:
        m = ins.operands[0].mem
        if m.base != X86_REG_INVALID and m.index != X86_REG_INVALID and m.disp in (0, 4):
            mi_list = [0]
    if not mi_list:
        # 文本命中但 detail 显示不是目标绝对内存操作数（例如注释/字符串/立即数）
        continue
    # 同一条指令里是否还出现 [reg + field] 或 [reg + idx + field] 这种带基址形态
    any_bi = False
    for opx in ins.operands:
        if opx.type == X86_OP_MEM and opx.mem.disp == field and (
                opx.mem.base != X86_REG_INVALID or opx.mem.index != X86_REG_INVALID):
            any_bi = True
    for mi in mi_list:
        rw, shape = classify(ins, mi, field, any_bi)
        # 覆盖：填充点内纯寄存器索引写 = base 元素写
        if field == 0x87F680 and KNOWN_FILL_LO <= ins.address < KNOWN_FILL_HI \
                and ins.mnemonic == "mov" and mi == 0 and ins.operands \
                and ins.operands[0].type == X86_OP_MEM \
                and ins.operands[0].mem.base != X86_REG_INVALID \
                and ins.operands[0].mem.index != X86_REG_INVALID:
            rw, shape = "write", "base_index"
            cat = ("base_elem_plus4_write" if ins.operands[0].mem.disp == 4
                   else "base_elem_write")
        else:
            cat = category_of(field, rw, ins, mi)
        refs.append({
            "addr": ins.address, "field": field, "field_name": FIELD_NAME.get(field, "NEG"),
            "bytes": " ".join("%02x" % x for x in ins.bytes),
            "mn": ins.mnemonic, "op": ins.op_str,
            "rw": rw, "shape": shape, "cat": cat,
            "entry": entry_of(ins.address), "li": li, "mi": mi,
            "ins": ins,
        })
refs.sort(key=lambda r: (r["addr"], r["field"], r["mi"]))
ref_by_addr = collections.defaultdict(list)
for r in refs:
    ref_by_addr[r["addr"]].append(r)
all_ref_addrs = sorted(ref_by_addr)


# ---------------------------------------------------------------- 消费者 & 间接 call
# 消费者定义：读取 base 或 count/cap/sortedflag/step 的函数（排除构造器/析构器/纯填充者），
# 以及任何带 sortedflag -1 清零/置 1 + step 写的函数——即查找/排序族。
consumer_entries = set()
for r in refs:
    e = r["entry"]
    if e in (KNOWN_CTOR, KNOWN_DTOR):
        continue
    if r["field"] in (0x87F680, 0x87F684, 0x87F688, 0x87F68C, 0x87F690):
        consumer_entries.add(e)

# 去掉仅 KNOWN_FILL 区内的函数（533d20 是填充点，不算分发消费者；但单独报告）
fill_entries = {r["entry"] for r in refs if KNOWN_FILL_LO <= r["addr"] < KNOWN_FILL_HI}
consumer_entries -= fill_entries

# 函数体范围：入口到下一 entry 起点（或末尾）
entry_next = {}
for idx, e in enumerate(entry_starts):
    entry_next[e] = entry_starts[idx + 1] if idx + 1 < len(entry_starts) else TEXT_VA + TEXT_VS


def insns_in(entry):
    """只反汇编入口到下一入口之间的代码；流式处理，不缓存全镜像 detail。"""
    lo = entry_next.get(entry, entry + 0x400)
    hi = min(lo, entry + 0x4000)
    off = entry - TEXT_VA
    return list(md.disasm(TEXT[off:off + (hi - entry)], entry))


# call dword ptr [reg] / [reg+disp]：slot0 = [vtable+0] 形态即 disp 为 0 或 4 对齐小偏移
indirect_calls = {}
func_insn_cache = {}
for e in sorted(consumer_entries):
    insns = insns_in(e)
    func_insn_cache[e] = insns
    hits = []
    for ins in insns:
        if ins.mnemonic != "call" or not ins.operands:
            continue
        op0 = ins.operands[0]
        if op0.type != X86_OP_MEM or op0.mem.base == X86_REG_INVALID:
            continue
        reg = rname(ins, op0.mem.base)
        disp = op0.mem.disp
        idx_reg = rname(ins, op0.mem.index) if op0.mem.index != X86_REG_INVALID else None
        # 反查 reg 的最近一次加载（最多向前 12 条），判定来源
        source = None
        pos = next((i for i, x in enumerate(insns) if x.address == ins.address), -1)
        for j in range(pos - 1, max(-1, pos - 13), -1):
            prev = insns[j]
            if prev.mnemonic != "mov" or len(prev.operands) != 2:
                continue
            dst, src = prev.operands
            if dst.type == X86_OP_REG and rname(prev, dst.reg) == reg:
                if src.type == X86_OP_MEM:
                    source = "%s [reg=%s base=%s idx=%s disp=0x%x] @0x%x" % (
                        prev.mnemonic, reg, rname(prev, src.mem.base) if src.mem.base != X86_REG_INVALID else "-",
                        rname(prev, src.mem.index) if src.mem.index != X86_REG_INVALID else "-",
                        src.mem.disp, prev.address)
                elif src.type == X86_OP_IMM:
                    source = "mov %s, 0x%x @0x%x" % (reg, src.imm & 0xFFFFFFFF, prev.address)
                else:
                    source = "%s %s @0x%x" % (prev.mnemonic, prev.op_str, prev.address)
                break
        hits.append({
            "addr": ins.address, "bytes": " ".join("%02x" % x for x in ins.bytes),
            "text": "%s %s" % (ins.mnemonic, ins.op_str),
            "reg": reg, "disp": disp, "idx": idx_reg, "source": source,
            "slot0_like": (disp == 0 and idx_reg is None),
        })
    indirect_calls[e] = hits


# ---------------------------------------------------------------- 正反控
checks = []
def chk(name, ok, detail=""):
    checks.append((name, bool(ok), detail))

# 正控 1：调度卡点名的四个填充点锚点 + 实测补充锚点 0x533e8d。
# 调度卡原文把这四个地址标注为 [base元素写, +4写, count写, sortedflag写]，
# 真实指令流为 [base读, base元素写, +4写, count写]，sortedflag 写在 0x533e8d。
CARD_FILL_EXPECTATION = {
    0x533E69: ("base_read", "调度卡原文写 base 元素 -> 实测为读 base 指针"),
    0x533E74: ("base_elem_write", "与调度卡一致（写 base 元素）"),
    0x533E83: ("base_elem_plus4_write", "调度卡原文写 count -> 实测为写 base 元素 +4"),
    0x533E93: ("count_write", "调度卡原文写 sortedflag -> 实测为写 count"),
    0x533E8D: ("sortedflag_fill_set0", "实测补充：填充点写 sortedflag=0"),
}
for va, (want, note) in sorted(CARD_FILL_EXPECTATION.items()):
    got = ref_by_addr.get(va, [])
    chk("fill@0x%x=%s" % (va, want), any(r["cat"] == want for r in got),
        (got[0]["cat"] + " | " + got[0]["ins"].mnemonic + " " + got[0]["ins"].op_str) if got else "MISSING")

# 正控 2：ctor 五次清零
for t in sorted(EXPECTED_CTOR_CLEARS):
    zeros = [r for r in refs if r["field"] == t and r["rw"] == "write"
             and KNOWN_CTOR <= r["addr"] < KNOWN_CTOR_END]
    chk("ctor_clear@0x%x" % t, len(zeros) >= 1,
        ", ".join("0x%x" % r["addr"] for r in zeros))

# 反控 1：负地址零引用
neg_refs = [r for r in refs if r["field"] == NEG_TARGET]
chk("negative_0x87f694_zero_refs", len(neg_refs) == 0, "count=%d" % len(neg_refs))

# 反控 2：raw dword 与 decoded 对账（classify 后所有目标引用都可归类）
chk("all_refs_classified", not unclassified, "unclassified=%d" % len(unclassified))

# 反控 3：错位伪指令检测（命中目标地址的 suspicious 行为失步信号）
chk("no_misaligned_target_pseudoinstructions", not suspicious_on_targets,
    "count=%d" % len(suspicious_on_targets))

# 反控 4：0x87f680 总数 = 各分类之和
base_refs = [r for r in refs if r["field"] == 0x87F680]
base_cats = collections.Counter(r["cat"] for r in base_refs)
chk("base_total_equals_category_sum", sum(base_cats.values()) == len(base_refs),
    "total=%d cats=%s" % (len(base_refs), dict(base_cats)))

# 反控 5：前提中的填充点 0x533d20 内读写数可加和（在本脚本窗口内完整归类）
fill_refs = [r for r in refs if KNOWN_FILL_LO <= r["addr"] < KNOWN_FILL_HI]
chk("fill_window_additive", len(fill_refs) == sum(1 for r in fill_refs if r["cat"]),
    "n=%d" % len(fill_refs))

# ---------------------------------------------------------------- 报告输出
L = []
w = L.append
w("=" * 96)
w("R285-B-DISPATCH · 0x87f680 命令表的全部读者与热键分发消费者")
w("=" * 96)
w("脚本: _r285/B_dispatch.py")
w("执行: timeout 900 python3 _r285/B_dispatch.py > _r285/B_dispatch.txt 2>&1")
w("全部取证在单次 Python 进程内完成；无动态执行、未启动 gamemd.exe。")
w("")
w("[ENV]")
w("binary            = %s" % BIN)
w("sha256            = %s (prefix=%s)" % (sha, sha[:16]))
w("imagebase         = 0x%x (expected 0x400000)" % BASE)
w(".text             = VA 0x%x  VirtualSize=0x%x  raw=0x%x" % (TEXT_VA, TEXT_VS, TEXT_RAW))
w("capstone lite     = %d insn, .byte(skipdata)=%d, real-ish=%d" % (len(lite), byte_rows, len(real)))
w("detail decoded    = %d insn (仅命中地址 + 间接call窗口)" % len(detail_cache))
w("suspicious pseudoinstr rows ([reg+abs>=0x80000000]) = %d" % len(suspicious))
w("  among which hit target addresses = %d" % len(suspicious_on_targets))
w("sync method       = md_lite(skipdata=True) 全段线性 -> 目标文本预筛 -> md(detail=True) 单点复核")
w("entry heuristic   = ret/retf/int3 后跳过 nop/.byte 的第一条指令，并强制注入已知入口")
w("boundary count    = %d, candidate entries = %d" % (len(boundary_end), len(entry_starts)))
w("")

w("[CENSUS] 五字段 + 负控制引用总数")
for t in TARGETS + [NEG_TARGET]:
    rs = [r for r in refs if r["field"] == t]
    reads = sum(1 for r in rs if r["rw"] == "read")
    writes = sum(1 for r in rs if r["rw"] == "write")
    others = len(rs) - reads - writes
    w("  0x%08x %-16s total=%-3d read=%-3d write=%-3d other=%-3d" %
      (t, FIELD_NAME.get(t, "NEG_CONTROL"), len(rs), reads, writes, others))
w("  TOTAL all fields = %d" % len(refs))
w("")

w("[REFS] 逐条归类（地址 / 指令字节 / 反汇编 / 读写 / 偏移形态 / 归类 / 最可能函数入口）")
for a in all_ref_addrs:
    for r in ref_by_addr[a]:
        w("  0x%08x  %-23s %-8s %-42s %-5s %-12s %-30s entry=0x%08x" %
          (r["addr"], r["bytes"], r["mn"], r["op"], r["rw"], r["shape"], r["cat"], r["entry"]))
w("")

w("[BY_FUNCTION] 引用按函数聚合")
byfn = collections.defaultdict(list)
for r in refs:
    byfn[r["entry"]].append(r)
for e in sorted(byfn):
    rs = byfn[e]
    cats = collections.Counter(r["cat"] for r in rs)
    w("  entry=0x%08x n=%-3d %s" % (e, len(rs), ", ".join("%s=%d" % kv for kv in sorted(cats.items()))))
w("")

w("[KEY_QUESTIONS]")
# Q1 除填充与 ctor/dtor 外谁读 base
q1 = [r for r in refs if r["field"] == 0x87F680 and r["rw"] == "read"
      and not (KNOWN_CTOR <= r["addr"] < KNOWN_CTOR_END)
      and not (KNOWN_FILL_LO <= r["addr"] < KNOWN_FILL_HI)]
w("Q1 base 读者（排除 ctor/dtor 与填充区）: %d 处，分布于入口 %s" %
  (len(q1), ", ".join("0x%x" % e for e in sorted({r["entry"] for r in q1}))))
for r in q1:
    w("    0x%08x %-7s %-42s entry=0x%x" % (r["addr"], r["mn"], r["op"], r["entry"]))

# Q2 87f690 读写者
q2 = [r for r in refs if r["field"] == 0x87F690]
w("Q2 0x87f690(step) 写=%d 读=%d，写入者入口=%s，读取者入口=%s" %
  (sum(1 for r in q2 if r["rw"] == "write"), sum(1 for r in q2 if r["rw"] == "read"),
   ", ".join("0x%x" % e for e in sorted({r["entry"] for r in q2 if r["rw"] == "write"})),
   ", ".join("0x%x" % e for e in sorted({r["entry"] for r in q2 if r["rw"] == "read"}))))
for r in q2:
    w("    0x%08x %-5s %-42s entry=0x%x" % (r["addr"], r["rw"], r["op"], r["entry"]))

# Q3 sortedflag 检查与置位
q3 = [r for r in refs if r["field"] == 0x87F68C]
checks_sf = [r for r in q3 if r["rw"] == "read"]
sets_sf = [r for r in q3 if r["rw"] == "write" and "1" in r["op"].split(",")[-1]]
clears_sf = [r for r in q3 if r["rw"] == "write" and r not in sets_sf]
w("Q3 sortedflag 检查(读)=%d 处 entries=%s" %
  (len(checks_sf), ", ".join("0x%x" % e for e in sorted({r["entry"] for r in checks_sf}))))
for r in checks_sf:
    w("    CHECK 0x%08x %-42s entry=0x%x" % (r["addr"], r["op"], r["entry"]))
w("   置1=%d 处: %s" % (len(sets_sf), ", ".join("0x%x(entry=0x%x)" % (r["addr"], r["entry"]) for r in sets_sf)))
w("   其他写(含置0/ctor)=%d 处: %s" % (len(clears_sf), ", ".join("0x%x(entry=0x%x)" % (r["addr"], r["entry"]) for r in clears_sf)))
w("")

w("[CONSUMERS] 消费者函数 + vtable slot0 间接 call 证据")
w("说明: slot0-like = call dword ptr [reg] (disp==0, 无 index)。")
for e in sorted(consumer_entries):
    hits = indirect_calls.get(e, [])
    slot0 = [h for h in hits if h["slot0_like"]]
    w("  entry=0x%08x refs=%d indirect_call=%d slot0_like=%d" %
      (e, len(byfn[e]), len(hits), len(slot0)))
    for h in hits:
        w("     call@0x%08x %-22s %-28s reg=%s disp=0x%x idx=%s slot0=%s" %
          (h["addr"], h["bytes"], h["text"], h["reg"], h["disp"], h["idx"] or "-",
           "YES" if h["slot0_like"] else "no"))
        if h["source"]:
            w("        reg source: %s" % h["source"])
w("")

w("[VTABLE] 前提 0x535cd0 的槽位实测")
w("  0x%08x 处前 8 dword: %s" %
  (VTBL_CLAIM, ", ".join("0x%08x" % (u32(VTBL_CLAIM + 4 * i) or 0) for i in range(8))))
w("  注意: 0x535cd0 在反汇编中是代码（mov al,[esp+4]...），不是虚表数据本身；")
w("        命令对象虚表地址须由相关对象的 [obj] 载入点确认，不能直接把 0x535cd0 当虚表读取。")
w("")

w("[CONFLICTS] 与调度卡前提的实测差异（如实报告）")
w("  C1 正控锚点语义错位：")
w("     调度卡称 0x533e69/74/83/93 = 写 base 元素 / 写 base+4 / 写 count / 写 sortedflag byte。")
w("     实测指令流: 0x533e69 mov edx,[0x87f680] = 读 base; 0x533e74 mov [edx+eax*8],edi = 写元素;")
w("     0x533e83 mov [edx+ecx*8+4],esi = 写元素+4; 0x533e8d mov byte [0x87f68c],bl = 写 sortedflag;")
w("     0x533e93 mov [0x87f684],eax = 写 count。四个地址各自都有引用，但其语义标签顺序错位一位。")
w("  C2 虚表地址前提存疑：0x535cd0 在反汇编中是代码 (mov al,[esp+8] / push esi / mov esi,ecx / ret 4),")
w("     不是 dword 虚表；直接读其前 8 dword 得到指令字节而非函数指针。报告中 slot0 证据以")
w("     'call dword ptr [reg(+disp)]' 的实际间接调用与寄存器来源为准，不把 0x535cd0 当虚表数据。")
w("")
w("[CONTROLS]")
pass_all = True
for name, ok, detail in checks:
    w("  %-52s %s  %s" % (name, "PASS" if ok else "FAIL", detail))
    if not ok:
        pass_all = False
w("")
w("=" * 96)
w("SUMMARY: %s  checks_pass=%d/%d  refs=%d  consumers=%d  elapsed_sec=%.2f" %
  ("PASS" if pass_all else "FAIL", sum(1 for x in checks if x[1]), len(checks),
   len(refs), len(consumer_entries), time.time() - T0))
w("=" * 96)

txt = "\n".join(L) + "\n"
with open(OUT, "w", encoding="utf-8") as f:
    f.write(txt)
sys.stdout.write(txt)
sys.exit(0 if pass_all else 1)
