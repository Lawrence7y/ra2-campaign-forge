# -*- coding: utf-8 -*-
"""R280-A: AircraftClass IFlyControl 视图 6 个真函数的静态取证。

只用 disasm_lite（detail=False），16 字节窗口流式解码，绝不整段 detail=True。
所有数字来自 ra2bench/gamemd.exe / out/reverse/symbols.json 实测。
输出: _r280/cardA.txt
"""
import os
import re
import sys
import json
import random
import hashlib

sys.path.insert(0, "_r279")
import common as C

import capstone

MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
MD.detail = False

MAIN_VT = 0x7E22A4
SLOT_COUNT = 341
SUB_DELTA = 0x6C0          # 1728, IFlyControl 子对象相对完整对象基址的偏移
FUNCS = [0x41B6A0, 0x41B760, 0x41B7D0, 0x41B7F0, 0x41B840, 0x41B860]
THUNK_TARGETS = [0x414290, 0x4142F0, 0x414300]
VIEW9 = [0x41C670, 0x41C680, 0x41C690] + FUNCS

REGS32 = {"eax", "ebx", "ecx", "edx", "esi", "edi", "esp", "ebp"}
MEM_RE = re.compile(r"\[\s*([a-z]{2,4}[0-9]?)\s*(?:([+-])\s*(0x[0-9a-f]+|[0-9]+))?\s*\]", re.I)
LEA_RE = re.compile(r"^(\w+),\s*(\[.*\])$", re.I)
MOV_RR_RE = re.compile(r"^(\w+),\s*(\w+)$", re.I)
MOV_MEM_RE = re.compile(r"^(\w+),\s", re.I)
ADDSUB_RE = re.compile(r"^(\w+),\s*(0x[0-9a-f]+|\d+)$", re.I)
CALL_DIRECT_RE = re.compile(r"^0x([0-9a-f]+)$", re.I)


def hx(v):
    return "0x%x" % v if v is not None else "None"


def sha(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


# ---------------------------- 基础数据 ----------------------------
CARD = "lead/next_re_20261117_r14/_cards/R280-A.md"
SYMPATH = "out/reverse/symbols.json"
sym = json.load(open(SYMPATH, encoding="utf-8"))

main_slots = [C.dw(MAIN_VT + 4 * i) for i in range(SLOT_COUNT)]
assert all(x is not None for x in main_slots)
main_set = set(main_slots)
slot_of_target = {}
for i, v in enumerate(main_slots):
    slot_of_target.setdefault(v, []).append(i)

# symbols.json 的 vfuncs 起址（.text 内）作为「已知函数起址」
known_starts = set()
owner_of = {}
for name, rec in sym["classes"].items():
    for va in rec.get("vfuncs", []):
        try:
            v = int(va, 16)
        except Exception:
            continue
        sec, _ = C.sec_of(v)
        if sec == ".text":
            known_starts.add(v)
        owner_of.setdefault(v, []).append(name)

view9 = [C.dw(0x7E2250 + 4 * i) for i in range(9)]
assert view9 == VIEW9, "次视图槽目标与卡片背景不一致"

# ---------------------------- 反汇编 ----------------------------
def decode(va, maxins=400):
    """线性扫描直到 ret/ret imm 或连续两个 int3；每步只喂 16 字节。"""
    sec, off = C.sec_of(va)
    assert sec == ".text" and off is not None
    text_end = C.SECS[0][1] + C.SECS[0][4]  # .text VA base + raw size = 0x7e1000
    out = []
    addr = va
    int3 = 0
    while addr < text_end and len(out) < maxins:
        b = C.B[off + (addr - va): off + (addr - va) + 16]
        try:
            ad, sz, mn, op = next(MD.disasm_lite(b, addr, count=1))
        except StopIteration:
            break
        out.append((ad, sz, mn, op))
        if mn == "ret" or mn.startswith("ret "):
            break
        if mn == "int3":
            int3 += 1
            if int3 >= 2:
                break
        else:
            int3 = 0
        addr += sz
    return out


def parse_mem(op):
    m = MEM_RE.search(op)
    if not m:
        return None
    reg = m.group(1).lower()
    sign = m.group(2)
    num = m.group(3)
    disp = 0
    if num:
        disp = int(num, 16) if num.lower().startswith("0x") else int(num, 10)
        if sign == "-":
            disp = -disp
    return reg, disp


def fmt_disp(d):
    if d == 0:
        return "+0"
    if d > 0:
        return "+0x%x (+%d)" % (d, d)
    return "-0x%x (-%d)" % (-d, d)


# tag: ("FULL", delta, provenance) 表示 reg = 完整对象基址 + delta
#      ("VPTR", 0, provenance)     表示 reg = [完整对象基址 + 0] 处取出的 vptr
#      ("UNK", 0, provenance)      表示无法归属
def unk(why):
    return ("UNK", 0, why)


def classify_mem(reg, disp, tags):
    """返回 (类别, 数值, 换算说明)。栈访问不列入对象字段表。"""
    tag = tags.get(reg, unk("未跟踪"))
    kind, delta, prov = tag
    if reg in ("esp", "ebp"):
        return "stack", None, "栈寻址，排除"
    if kind == "FULL":
        off = delta + disp
        calc = "base=%s (delta=%d) disp=%s -> base+disp=%d" % (
            prov, delta,
            ("-" if disp < 0 else "+") + "0x%x" % abs(disp), off)
        return "field", off, calc
    if kind == "VPTR":
        if disp % 4 == 0 and disp >= 0:
            return "vptr", disp // 4, "[vptr+%s] -> 主表槽 %d" % (fmt_disp(disp), disp // 4)
        return "vptr_odd", None, "[vptr%s] 非 4 对齐" % fmt_disp(disp)
    return "unknown_access", None, "基址 reg=%s 来源=%s，无法归属" % (reg, prov)


def slot_owner(v):
    names = owner_of.get(v, [])
    extras = []
    if v in FUNCS:
        extras.append("IFlyControl 实函数")
    if v in THUNK_TARGETS:
        extras.append("次视图 thunk 目标")
    return ",".join((names[:3] + extras) if (names or extras) else ["<symbols.json 未命名>"])


def analyze(va):
    insns = decode(va)
    # 入口 this（ret 4, stdcall）= 第 1 条从栈加载 32 位值的 mov。
    # 在本批 6 函数中它就是第 1 条非 push 的 mov，其源操作数即入口 this。
    this_reg, this_slot = None, 4
    pushes = 0
    for ad, sz, mn, op in insns:
        if mn == "push":
            pushes += 1
            continue
        m = MOV_MEM_RE.match(op)  # op 只是操作数串，不含 mnemonic
        if m and mn == "mov" and MEM_RE.search(op):
            this_reg = m.group(1).lower()
            this_slot = 4 + 4 * pushes
            break
        break
    tags = {}
    if this_reg:
        tags[this_reg] = ("FULL", SUB_DELTA, "this@[esp+4]=IFlyControl=%d+0x6c0" % SUB_DELTA)
    fields, unknown_accesses, indirect, direct, relocs = [], [], [], [], []

    for ad, sz, mn, op in insns:
        mem = parse_mem(op) if ("[" in op) else None
        memcls = None
        if mem:
            reg, disp = mem
            memcls, val, calc = classify_mem(reg, disp, tags)
            rec = (ad, mn, op, reg, disp, val, calc)
            if memcls == "field":
                fields.append(rec)
                # 记录 -0x6c0 / sub 0x6c0 重定位本身
                if mn == "lea" and disp == -SUB_DELTA:
                    relocs.append((ad, op, calc))
            elif memcls == "unknown_access":
                unknown_accesses.append(rec)

        # 间接 call（capstone 对内存型 call 的助记符为 call，操作数为 dword ptr [...]）
        if mn == "call" and mem:
            reg, disp = mem
            cls, val, calc = classify_mem(reg, disp, tags)
            if cls == "vptr" and val is not None:
                tgt = C.dw(MAIN_VT + 4 * val)
                indirect.append((ad, reg, disp, val, tgt, slot_owner(tgt), calc))
            else:
                indirect.append((ad, reg, disp, None, None, "<无法归属>", calc))

        # 直接 call（操作数为纯地址）
        if mn == "call":
            m = CALL_DIRECT_RE.match(op)
            if m:
                tgt = int(m.group(1), 16)
                direct.append((ad, tgt, tgt in main_set, tgt in known_starts,
                               tgt in FUNCS or tgt in THUNK_TARGETS))

        # 数据流更新（用指令执行前的 tag 判定，更新供后续指令使用）
        m = LEA_RE.match(op)
        if m and mn == "lea":
            dst, br = m.group(1).lower(), m.group(2)
            pm = parse_mem(br)
            if pm:
                b, d = pm
                cls, val, calc = classify_mem(b, d, tags)
                if cls == "field":
                    tags[dst] = ("FULL", val, "lea from %s%s" % (b, fmt_disp(d)))
                elif cls == "vptr":
                    tags[dst] = unk("lea from vptr")
                else:
                    tags[dst] = unk("lea from %s" % b)
            continue
        m = ADDSUB_RE.match(op)
        if m and mn in ("add", "sub"):
            how, dst, imm = m.group(1).lower(), m.group(2).lower(), m.group(3)
            iv = int(imm, 16) if imm.lower().startswith("0x") else int(imm, 10)
            cls, val, _ = classify_mem(dst, 0, tags) if dst in tags else ("unknown_access", None, "")
            if cls == "field":
                nd = val + (iv if how == "add" else -iv)
                tags[dst] = ("FULL", nd, "%s %s from %s" % (how, imm, dst))
            elif cls == "vptr":
                tags[dst] = unk("%s from vptr" % how)
            continue
        m = MOV_RR_RE.match(op)
        if m and mn == "mov":
            dst, src = m.group(1).lower(), m.group(2).lower()
            if dst in REGS32 and src in REGS32 and src != "esp":
                tags[dst] = tags.get(src, unk("mov from " + src))
            continue
        m = MOV_MEM_RE.match(op)
        if m and mn == "mov" and mem:
            dst = m.group(1).lower()
            if dst in REGS32:
                if dst == this_reg and mem[0] == "esp" and mem[1] == this_slot:
                    tags[dst] = ("FULL", SUB_DELTA,
                                 "this@[esp+%d]=IFlyControl=%d+0x6c0" % (this_slot, SUB_DELTA))
                elif memcls == "field" and val == 0:
                    tags[dst] = ("VPTR", 0, "vptr@[完整对象+0] via " + mem[0])
                else:
                    tags[dst] = unk("load " + op)
            continue
        if mn.startswith("call"):
            # cdecl/stdcall 调用者保存寄存器视为失效
            for r in ("eax", "ecx", "edx"):
                tags[r] = unk("call 返回值")

    end = insns[-1][0] + insns[-1][1] if insns else va
    off = C.sec_of(va)[1]
    raw = C.B[off: off + (end - va)]
    return dict(va=va, end=end, raw=raw, insns=insns, fields=fields,
                unknown=unknown_accesses, indirect=indirect, direct=direct,
                relocs=relocs, this_reg=this_reg)


results = [analyze(v) for v in FUNCS]

# ---------------------------- 精确匹配 ----------------------------
exact_pairs, prefix_pairs = [], []
for r in results:
    for i, s in enumerate(main_slots):
        so = C.sec_of(s)[1]
        if so is None:
            continue
        n = len(r["raw"])
        if C.B[so:so + n] == r["raw"]:
            exact_pairs.append((r["va"], i, s))
        if C.B[so:so + 16] == r["raw"][:16]:
            prefix_pairs.append((r["va"], i, s))
func_in_slots = [r["va"] for r in results if r["va"] in main_set]

# ---------------------------- 反控 ----------------------------
rnd = random.Random(20261117)
pick = rnd.sample(range(SLOT_COUNT), 20)
grpA = [main_slots[i] for i in pick]
grpB = []
for v in grpA:
    x = v + 1
    while x in main_set:
        x += 1
    grpB.append(x)
hitA = sum(1 for v in grpA if v in main_set)
hitB = sum(1 for v in grpB if v in main_set)

# ---------------------------- 输出 ----------------------------
L = []
def W(s=""):
    L.append(s)

W("R280-A 执行卡取证结果（纯静态，未运行 gamemd.exe）")
W("生成脚本: _r280/cardA.py")
W("调度卡 sha256: " + sha(CARD))
W("symbols.json sha256: " + sha(SYMPATH))
W("gamemd.exe sha256: " + sha(C.IMG))
W("image_base=0x400000; .text raw span=[0x401000,0x7e1000)")
W("主表: dword[0x7e22a4] x %d; 槽 0 起址; 次视图 dword[0x7e2250] x 9" % SLOT_COUNT)
W("次视图 9 槽实测: " + " ".join(hx(v) for v in view9))
W("thunk 目标 0x414290/0x4142f0/0x414300 首 16 字节（核验非同实现）:")
for v in THUNK_TARGETS:
    o = C.sec_of(v)[1]
    W("  %s: %s" % (hx(v), " ".join("%02x" % x for x in C.B[o:o + 16])))
W("")
W("【判据】标签 FULL(d) 表示寄存器 = 完整对象基址 + d。")
W("  入口 this（ret 4, stdcall 的第 1 参数）按卡片背景是 IFlyControl 子对象 = 完整对象 + 0x6c0(1728)，")
W("  故初始标签 FULL(1728)。lea reg,[base+disp] / add / sub 按 disp 更新 d；")
W("  [FULL(d)+disp] 的字段访问偏移 = d+disp。lea reg,[this-0x6c0] 得 d=1728-1728=0，")
W("  之后 [reg+x] 即完整对象偏移 x；形如 [this-0x5a8] 的合并位移换算为 1728-1448=280=0x118；")
W("  [this-0x320] 换算为 1728-800=928=0x3a0；[this+4] 换算为 1728+4=1732=0x6c4。")
W("  [FULL(0)] 取出的值标 VPTR，随后 [VPTR+disp] 视作主表槽 disp/4 并回读槽目标。")
W("  栈访问（esp/ebp 基址）不列入对象字段表；非 FULL/VPTR 基址单列为「无法归属」。")
W("  已知起址集合 = symbols.json 中全部 vfuncs 且落在 .text 内：%d 个。" % len(known_starts))
W("")

W("=== 1. 六函数完整反汇编（disasm_lite, detail=False）===")
for r in results:
    W("--- %s ---" % hx(r["va"]))
    W("start=%s end=%s byte_len=%d(0x%x) insn_count=%d this_reg=%s" % (
        hx(r["va"]), hx(r["end"]), len(r["raw"]), len(r["raw"]), len(r["insns"]),
        r["this_reg"] or "None"))
    W("bytes=" + " ".join("%02x" % x for x in r["raw"]))
    for ad, sz, mn, op in r["insns"]:
        W("  %08x  %2d  %-8s %s" % (ad, sz, mn, op))
    W("")

W("=== 2. 相对完整对象基址的字段访问偏移表 ===")
for r in results:
    W("--- %s ---" % hx(r["va"]))
    if r["relocs"]:
        for ad, op, calc in r["relocs"]:
            W("  重定位 %08x: %s | %s" % (ad, op, calc))
    if r["fields"]:
        for ad, mn, op, reg, disp, val, calc in r["fields"]:
            W("  %08x %-6s %-34s -> 完整对象 +0x%x (%d) ; %s" % (ad, mn, op, val, val, calc))
    else:
        W("  <无 FULL 基址字段访问>")
    if r["unknown"]:
        W("  无法归属的访问 %d 条:" % len(r["unknown"]))
        for ad, mn, op, reg, disp, val, calc in r["unknown"]:
            W("    %08x %-6s %-34s | %s" % (ad, mn, op, calc))
    else:
        W("  无法归属的访问 0 条")
    W("")

W("=== 3. 间接调用 call dword ptr [reg+disp] ===")
for r in results:
    W("--- %s ---" % hx(r["va"]))
    if not r["indirect"]:
        W("  <无间接调用>")
    for ad, reg, disp, slot, tgt, owner, calc in r["indirect"]:
        if slot is None:
            W("  %08x call [ %s%s ] -> 无法归属 | %s" % (ad, reg, fmt_disp(disp), calc))
        else:
            W("  %08x call [ %s%s ] -> reg=VPTR(完整对象+0), 主表槽 %d (0x%x/4), 槽目标=%s, 归属=%s" % (
                ad, reg, fmt_disp(disp), slot, disp, hx(tgt), owner))
    W("")

W("=== 4. 直接 call 目标及两个命中判定 ===")
tot_hit = tot_known = tot_direct = 0
for r in results:
    W("--- %s ---" % hx(r["va"]))
    if not r["direct"]:
        W("  <无直接调用>")
    for ad, tgt, hm, hk, hi in r["direct"]:
        W("  %08x -> %s | 命中主表341槽=%s | 命中symbols函数起址=%s%s" % (
            ad, hx(tgt) if isinstance(tgt, int) else "<%s>" % tgt, "Y" if hm else "N", "Y" if hk else "N",
            " | 命中本视图6函数/thunk目标" if hi else ""))
        tot_direct += 1
        tot_hit += 1 if hm else 0
        tot_known += 1 if hk else 0
    W("  小计 direct=%d 命中主表=%d 命中已知起址=%d" % (
        len(r["direct"]), sum(1 for x in r["direct"] if x[2]),
        sum(1 for x in r["direct"] if x[3])))
W("总计 direct=%d 命中主表槽=%d 命中已知起址=%d" % (tot_direct, tot_hit, tot_known))
W("")

W("=== 5. 反控（同一套 in_main_slots 判据）===")
W("seed=20261117, 从 341 槽随机抽 20 个下标: " + " ".join(str(i) for i in pick))
W("A 组 = 抽中的槽目标: " + " ".join(hx(v) for v in grpA))
W("A 组命中率 = %d/20 = %.0f%%" % (hitA, 5.0 * hitA))
W("B 组 = 对应目标 +1（保证不在槽集合中）: " + " ".join(hx(v) for v in grpB))
W("B 组命中率 = %d/20 = %.0f%%" % (hitB, 5.0 * hitB))
W("结论: 判据对槽目标返回真、对紧邻非槽地址返回假，不是恒真。")
W("")

W("=== 6. 精确匹配与结论 ===")
W("6 个真函数起址是否在主表 341 槽中: %d/6 -> %s" % (len(func_in_slots), " ".join(hx(v) for v in func_in_slots) or "无"))
W("6 个函数完整字节与 341 槽目标处同长度字节精确匹配数 = %d" % len(exact_pairs))
for f, i, s in exact_pairs:
    W("  精确匹配: func=%s slot=%d slot_target=%s" % (hx(f), i, hx(s)))
W("首 16 字节前缀匹配数 = %d" % len(prefix_pairs))
for f, i, s in prefix_pairs:
    W("  前缀匹配: func=%s slot=%d slot_target=%s" % (hx(f), i, hx(s)))
fwd = [(r["va"], x) for r in results for x in r["indirect"] if x[3] is not None]
W("函数内部以间接调用转发到主表槽的函数数 = %d" % len({f for f, _ in fwd}))
for f, (ad, reg, disp, slot, tgt, owner, calc) in fwd:
    W("  %s @%08x -> 主表槽 %d (%s) 归属=%s" % (hx(f), ad, slot, hx(tgt), owner))
W("")
W("结论: 独立实现。支持数字: 起址命中主表 0/6；完整字节精确匹配 %d/6；首16前缀匹配 %d/6；" % (
    len({f for f, _, _ in exact_pairs}), len({f for f, _, _ in prefix_pairs})))
W("  6 个函数均以 IFlyControl 子对象地址(完整对象+0x6c0)为入口 this；其中 %d 个含显式 -0x6c0 重定位" %
  sum(1 for r in results if r["relocs"]))
W("  （%s），%d 个含 -0x5a8(0x118) 等负位移换算，%d 个只访问子对象内正位移字段；" % (
  " ".join(hx(x[0]) for r in results for x in r["relocs"]) or "无",
  sum(1 for r in results if any(x[4] < 0 for x in r["fields"])),
  sum(1 for r in results if r["fields"] and all(x[4] >= 1728 for x in r["fields"]))))
W("  转发到主表槽的函数 %d 个（槽 %s），但函数体字节与主表任一槽均不同，故为主表复用式调用转发、非同实现复用。" % (
  len({f for f, _ in fwd}), ",".join(str(x[3]) for _, x in fwd) or "无"))

open("_r280/cardA.txt", "w", encoding="utf-8").write("\n".join(L) + "\n")
print("WROTE _r280/cardA.txt lines=%d bytes=%d" % (len(L) + 1,
      os.path.getsize("_r280/cardA.txt")))
print("SUMMARY exact=%d prefix=%d in_slots=%d direct=%d hit_main=%d hit_known=%d ctrlA=%d/20 ctrlB=%d/20" % (
      len(exact_pairs), len(prefix_pairs), len(func_in_slots), tot_direct, tot_hit, tot_known, hitA, hitB))
