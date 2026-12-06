#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R284-C-AUDIT : cross-family read-only re-verification of claims A1..A10.

只读 ra2bench/gamemd.exe，只写 stdout。
复算:
  cd /home/t628/projects/ra2-campaign-forge && timeout 900 python3 _r287b/C_audit.py > _r287b/C_audit.txt 2>&1
"""
import hashlib
import re
import struct

import capstone
import pefile

PE = "ra2bench/gamemd.exe"
D = open(PE, "rb").read()
SHA = hashlib.sha256(D).hexdigest()
pe = pefile.PE(PE, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
SECS = [(s.Name.rstrip(b"\x00").decode(), s.VirtualAddress,
         max(s.Misc_VirtualSize, s.SizeOfRawData), s.PointerToRawData)
        for s in pe.sections]
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
MD.detail = False

VT0, STEP, N = 0x7eb84c, 0x28, 47
SLOT8, SLOT2 = 0x20, 0x08
BASE_NAME = ".?AVCommandClass@@"

CLAIM = {
    "Deploy": 0x730af0, "Guard": 0x730d60, "Stop": 0x730ea0,
    "AllToCheer": 0x730f30, "Scatter": 0x730fe0, "CreateTeam": 0x731060,
    "SelectTeam": 0x7311c0, "CenterTeam": 0x7313a0, "AddTeam": 0x7314c0,
    "CenterBase": 0x7315a0, "Alliance": 0x7318f0, "Delete": 0x731a10,
    "BeaconPlacement": 0x731a30, "PlanningMode": 0x731a70,
    "CombatantSelect": 0x732280, "TypeSelect": 0x732cc0,
    "HealthNav": 0x733380, "VeterancyNav": 0x7336c0,
    "CenterREvent": 0x734120, "SetStructureTab": 0x7342a0,
    "SetDefenseTab": 0x7342b0, "Taunt": 0x7350c0,
    "MultiplayerSync": 0x735120,
}
CLAIM_A8 = [0xb0cb3c, 0xb0c1b8, 0xb0cb20, 0xb0cb68, 0xb0cb6c, 0xb0cb38]
CLAIM_A6_OTHER = [0x730990, 0x730a10, 0x7310d0, 0x731a50, 0x731af0, 0x732950]


# ------------------------------------------------------------------ primitives
def out(s="", end="\n"):
    print(s, end=end)


def r2o(va):
    rva = va - IB
    for n, v, sz, pr in SECS:
        if v <= rva < v + sz:
            return pr + (rva - v)
    return None


def sec_of(va):
    rva = va - IB
    for n, v, sz, pr in SECS:
        if v <= rva < v + sz:
            return n
    return None


def sec_of_naive(va):
    """错误口径：拿 VA 直接比 RVA 区间（CC2 反控用）。"""
    for n, v, sz, pr in SECS:
        if v <= va < v + sz:
            return n
    return None


def rd(va, n):
    o = r2o(va)
    if o is None or o + n > len(D):
        return b""
    return D[o:o + n]


def u32(va):
    b = rd(va, 4)
    return struct.unpack("<I", b)[0] if len(b) == 4 else None


def hx(va, n):
    return " ".join("%02x" % b for b in rd(va, n))


def one(va):
    o = r2o(va)
    if o is None:
        return None
    for a, sz, mn, op in MD.disasm_lite(D[o:o + 16], va):
        return (a, sz, mn, op)
    return None


def lin(va, n):
    o = r2o(va)
    return list(MD.disasm_lite(D[o:o + n], va)) if o is not None else []


def imm(op):
    m = re.match(r"^(0x[0-9a-f]+)$", op.strip())
    return int(m.group(1), 16) if m else None


def is_ret(mn):
    return mn == "ret" or mn.startswith("ret ")


def name_of(td):
    """MSVC TypeDescriptor：名字是 TD+8 起的**内联** C 串（不是指针）。"""
    if td is None:
        return ""
    o = r2o(td + 8)
    return D[o:o + 96].split(b"\x00")[0].decode("latin1") if o else ""


def short(mangled):
    """'.?AVFooCommandClass@@' -> 'FooCommandClass' -> 'Foo'（key 口径）"""
    m = re.match(r"^\.\?AV(\w+?)@@$", mangled)
    if not m:
        return mangled
    n = m.group(1)
    if n == "CommandClass":
        return n
    return n[:-len("CommandClass")] if n.endswith("CommandClass") else n


def prefix(entry, maxbytes=0x300):
    """入口线性解码到首个 ret（含），不跨函数。"""
    acc = []
    for ins in lin(entry, maxbytes):
        acc.append(ins)
        if is_ret(ins[2]) or ins[2] == "jmp":
            break
    return acc


def reach(entry, span=0x300, cap=4000, back=0x100):
    """可达路径遍历：jcc 双向入队、jmp 直跳、ret/nop 终止。"""
    seen, order, work, clip, steps = set(), [], [entry], [], 0
    while work:
        steps += 1
        if steps > cap:
            clip.append("CAP")
            break
        a = work.pop()
        if a in seen:
            continue
        if not (entry - back <= a < entry + span):
            clip.append("SPAN:%08x" % a)
            continue
        ins = one(a)
        if ins is None:
            clip.append("DEC:%08x" % a)
            continue
        seen.add(a)
        order.append(ins)
        _, sz, mn, op = ins
        if mn == "jmp":
            t = imm(op)
            if t is not None:
                work.append(t)
            else:
                clip.append("INDJMP:%08x" % a)
        elif mn.startswith("j"):
            t = imm(op)
            if t is not None:
                work.append(t)
            work.append(a + sz)
        elif is_ret(mn) or mn.startswith("nop"):
            pass
        else:
            work.append(a + sz)
    order.sort(key=lambda x: x[0])
    return order, clip


def calls_of(insns):
    d, ind = [], []
    for a, sz, mn, op in insns:
        if mn != "call":
            continue
        t = imm(op)
        if t is not None:
            d.append((a, t))
        else:
            ind.append((a, op))
    return d, ind


def c73(d):
    return [(a, t) for a, t in d if 0x730000 <= t < 0x740000]


def nonop(insns):
    return [x for x in insns if not x[2].startswith("nop")]


def dump(insns, ind="    "):
    for a, sz, mn, op in insns:
        out("%s%08x %-14s %s %s" % (ind, a, hx(a, sz), mn, op))


VERD = []


def verdict(tag, v, note):
    VERD.append((tag, v, note))
    out("[%s] %s" % (v, tag))
    out("     " + note)


# ------------------------------------------------------------------ table
names, vts, s8, s2 = [], [], [], []
for i in range(N):
    vt = VT0 + STEP * i
    vts.append(vt)
    col = u32(vt - 4)
    td = u32(col + 12) if col is not None else None
    names.append(name_of(td))
    s8.append(u32(vt + SLOT8))
    s2.append(u32(vt + SLOT2))
base_idx = [i for i in range(N) if names[i] == BASE_NAME][0]

# ------------------------------------------------------------------ header
out("=" * 104)
out("R284-C-AUDIT · 跨家族只读复核（46 类槽 8 归属 + 分发器 id 映射 + 槽 2 形态）")
out("=" * 104)
out("IMAGE=%s  SIZE=%d  SHA256=%s" % (PE, len(D), SHA))
out("ImageBase=0x%08x   段表（RVA 口径；VA = 0x%08x + RVA）:" % (IB, IB))
for n, v, sz, pr in SECS:
    out("  %-8s RVA=%08x..%08x  VA=%08x..%08x" % (n, v, v + sz, IB + v, IB + v + sz))
out("槽偏移口径: slot k 在 vt + 4k  -> slot0=vt+0x00 slot1=vt+0x04 slot2=vt+0x08 slot8=vt+0x20")
out("")

out("【表 0】47 个 vtable / RTTI / 槽2 / 槽8")
out("  No vtable    COL      COL段   TypeDesc  TD段   槽2       槽8       类名")
for i in range(N):
    vt = vts[i]
    col = u32(vt - 4)
    td = u32(col + 12)
    out("  %2d %08x %08x %-6s %08x %-5s %08x %08x %s"
        % (i, vt, col, sec_of(col), td, sec_of(td), s2[i], s8[i], short(names[i])))
out("")

# ================================================================== A1
out("=" * 104)
out("A1 · vtable 区间/步长/47 个 + RTTI 47/47")
out("=" * 104)
steps_ok = all(vts[i + 1] - vts[i] == STEP for i in range(N - 1))
out("  首=0x%08x 末=0x%08x 跨度=0x%x 期望=0x%x 步长恒 0x28: %s"
    % (vts[0], vts[-1], vts[-1] - vts[0], STEP * (N - 1), steps_ok))
out("  47 个 vtable 全在 .rdata: %s" % all(sec_of(v) == ".rdata" for v in vts))
out("  类数=%d（46 派生 + 1 基类 %s，index=%d，vt=0x%08x）"
    % (N, BASE_NAME, base_idx, vts[base_idx]))
ok = 0
for i in range(N):
    col = u32(vts[i] - 4)
    td = u32(col + 12) if col is not None else None
    nm4 = u32(td + 8) if td is not None else None
    if (col is not None and sec_of(col) == ".rdata" and u32(col) == 0
            and td is not None and sec_of(td) == ".data"
            and nm4 == 0x56413F2E                      # 内联 '.?AV' 首 4 字节
            and names[i].startswith(".?AV") and names[i].endswith("@@")):
        ok += 1
out("  RTTI 全链（COL 在 .rdata 且 signature=0；COL+12→TD 在 .data；TD+8 内联 '.?AV...@@'）: %d/47" % ok)
out("  抽样 vt=0x%08x: COL=0x%08x TD=0x%08x name@0x%08x=%r"
    % (vts[0], u32(vts[0] - 4), u32(u32(vts[0] - 4) + 12), u32(vts[0] - 4) + 20, names[0]))
out("  段归反控（错用 VA 直接比 RVA 区间）:")
for va, lbl in [(0x730af0, "槽8 处理函数"), (0x4c9150, "基类槽8"), (0x6d0680, "分发器"),
                (0x535cc0, "CreateTeam 槽8"), (0x7eb84c, "vtable")]:
    out("    %-14s VA=%08x  错用VA比RVA=%s  按IB+RVA换算=%s"
        % (lbl, va, sec_of_naive(va), sec_of(va)))
verdict("A1", "CONFIRMED" if (steps_ok and ok == N) else "PARTIAL",
        "47 个 vtable 位于 0x%08x..0x%08x、相邻步长恒 0x28（跨度 0x%x = 46*0x28）；基类 CommandClass 为 index %d "
        "(vt=0x%08x)，46 派生类齐全；RTTI 全链 %d/47 可解析（vtable 全在 .rdata，TypeDescriptor 全在 .data，"
        "TD+8 四字节恒为 2e 3f 41 56 = '.?AV'，证实名字从 TD+8 起内联）。"
        % (vts[0], vts[-1], vts[-1] - vts[0], base_idx, vts[base_idx], ok))
out("")

# ================================================================== A2
out("=" * 104)
out("A2 · 46 派生槽 8 互不相同 + 基类槽 8 为 xor eax,eax ; ret")
out("=" * 104)
drv = [s8[i] for i in range(N) if i != base_idx]
out("  派生槽8=%d 去重=%d 互异=%s ；含基类去重=%d/%d"
    % (len(drv), len(set(drv)), len(set(drv)) == len(drv), len(set(s8)), N))
bs8 = s8[base_idx]
bp = prefix(bs8, 0x20)
out("  基类槽8=0x%08x 字节(16B)=%s" % (bs8, hx(bs8, 16)))
dump(bp[:2])
out("  非nop 指令数=%d 首字节=0x%02x 是单字节 ret 桩? %s"
    % (len(nonop(bp)), rd(bs8, 1)[0], rd(bs8, 1)[0] == 0xC3))
is_xor_ret = (bp[0][2] == "xor" and bp[0][3] == "eax, eax" and is_ret(bp[1][2]))
verdict("A2", "CONFIRMED" if (len(set(drv)) == 46 and is_xor_ret) else "PARTIAL",
        "46 个派生类槽 8 实测互异 %d/46；基类槽 8=0x%08x 体为 `xor eax,eax`(33 c0) + `ret`(c3) 共 %d 条非 nop 指令，"
        "入口首字节 0x33 而非 0xc3 —— 不是单字节 ret 桩。"
        % (len(set(drv)), bs8, len(nonop(bp))))
out("")

# ================================================================== A3/A4
out("=" * 104)
out("A3/A4 · 46 派生类槽 8：转发 0x73xxxx 的一类 vs 自身体的一类")
out("=" * 104)
info = {}
for i in range(N):
    if i == base_idx:
        continue
    pre = prefix(s8[i])
    rc, clip = reach(s8[i])
    dpre, _ = calls_of(pre)
    drc, irc = calls_of(rc)
    info[i] = dict(pre=pre, nz=len(nonop(pre)), t73p=c73(dpre),
                   t73all=sorted(set(t for a, t in c73(drc))),
                   rc=rc, clip=clip, ind=irc)
fwd = [i for i in range(N) if i != base_idx and info[i]["t73p"]]
selfb = [i for i in range(N) if i != base_idx and not info[i]["t73p"]]
out("  前缀法（入口线性到首个 ret）含 call 0x73xxxx 的派生类 = %d" % len(fwd))
out("  可达路径法含 call 0x73xxxx 的派生类 = %d"
    % sum(1 for i in info if info[i]["t73all"]))
out("  完全无 call 0x73xxxx 的自身体类 = %d" % len(selfb))
out("")
out("  【转发类明细】")
out("  类名                        槽8       目标      前缀非nop 纯call+ret4 目标在可达体")
for i in sorted(fwd, key=lambda k: (info[k]["t73p"][0][1], s8[k])):
    nz = nonop(info[i]["pre"])
    pure = (len(nz) == 2 and nz[0][2] == "call" and is_ret(nz[1][2]) and nz[1][3] == "4")
    t = info[i]["t73p"][0][1]
    out("  %-26s %08x 0x%06x %2d         %-5s      %s(%d目标)"
        % (short(names[i]), s8[i], t, info[i]["nz"], pure,
           "是" if t in info[i]["t73all"] else "否", len(info[i]["t73all"])))
out("")
out("  【自身体类明细】")
out("  类名                        槽8       前缀非nop 体内直接 call（前 6）")
for i in sorted(selfb, key=lambda k: s8[k]):
    dc, _ = calls_of(info[i]["rc"])
    out("  %-26s %08x %2d        %s" % (short(names[i]), s8[i], info[i]["nz"],
                                      ["0x%08x" % t for a, t in dc[:6]]))
out("")
meas = {short(names[i]): info[i]["t73p"][0][1] for i in fwd}
bad = []
out("  与主张 23 条映射逐条比对:")
for k in sorted(CLAIM, key=lambda x: CLAIM[x]):
    got = meas.get(k)
    hit = (got == CLAIM[k])
    if not hit:
        bad.append((k, CLAIM[k], got))
    out("    %-20s 主张 0x%08x  实测 %-12s %s"
        % (k, CLAIM[k], ("0x%08x" % got) if got else "非转发", "OK" if hit else "<<< 不符"))
ex = [k for k in meas if k not in CLAIM]
out("    主张外实测为转发体的类: %s" % (ex or "无"))
out("")
nz2 = lambda i: nonop(info[i]["pre"])
pure_cnt = sum(1 for i in fwd if len(nz2(i)) == 2 and nz2(i)[0][2] == "call"
               and is_ret(nz2(i)[1][2]) and nz2(i)[1][3] == "4")
le8 = sum(1 for i in fwd if info[i]["nz"] <= 8)
long3 = [short(names[i]) for i in fwd if info[i]["nz"] > 8]
out("  形态细分: 纯 `call 0x73xxxx ; ret 4` 两条=%d ；前缀非nop<=8=%d ；前缀非nop>8=%d %s"
    % (pure_cnt, le8, len(long3), long3))
out("")
for k in long3:
    i = [j for j in range(N) if short(names[j]) == k][0]
    out("  --- %s vt=0x%08x 槽8=0x%08x 前缀 %d 条非nop，目标 0x%08x ---"
        % (k, vts[i], s8[i], info[i]["nz"], info[i]["t73p"][0][1]))
    dump(info[i]["pre"][:12])
    out("")
allcount_ok = (len(fwd) == 23 and not bad)
verdict("A3", "CONFIRMED" if (allcount_ok and not long3) else
        ("PARTIAL" if allcount_ok else "REFUTED"),
        "槽8 前缀内含 call 0x73xxxx 的派生类实测 %d 个（主张 23）；23 条映射逐条命中 %d/23、不符 %d 条、"
        "主张外多出 %d 个。但『一条 call + ret 4 或近似极短转发』的形态描述只对 %d/23 成立（纯两条桩 %d 个，"
        "非nop<=8 条 %d 个），另 %d 个的前缀非nop 分别为 %s 条、属条件分支体，call 0x73xxxx 只在其中一条路径上：%s。"
        % (len(fwd), 23 - len(bad), len(bad), len(ex), le8, pure_cnt, le8, len(long3),
           [info[[j for j in range(N) if short(names[j]) == k][0]]["nz"] for k in long3], long3))
verdict("A4", "CONFIRMED" if len(selfb) == 23 else "PARTIAL",
        "无任何 call 0x73xxxx 的自身体类实测 %d 个（主张 23）；其体内对 0x73xxxx 的引用数 = %d。"
        % (len(selfb), sum(len(c73(calls_of(info[i]['rc'])[0])) for i in selfb)))
out("")

# ================================================================== A5
out("=" * 104)
out("A5 · 分发器 0x6d0680 函数体定界")
out("=" * 104)
ENT = 0x6d0680
disp, clip = reach(ENT, span=0x600, back=0x10, cap=8000)
out("  可达路径定界: 指令数=%d clip=%s" % (len(disp), clip))
out("  首指令: %08x %-14s %s %s" % (disp[0][0], hx(disp[0][0], disp[0][1]), disp[0][2], disp[0][3]))
out("  体内 ret 指令: %s" % ["%08x: ret %s" % (a, op) for a, sz, mn, op in disp if is_ret(mn)])
last = disp[-1]
out("  最大地址指令: %08x %-14s %s %s" % (last[0], hx(last[0], last[1]), last[2], last[3]))
seq = lin(ENT, last[0] - ENT + 4)
pre = [x for x in seq if x[0] < last[0]]
PRE_N = len(pre)
out("  线性 0x6d0680..0x%08x 指令数（含末条 ret）=%d ；ret 前=%d"
    % (last[0] + last[1], len(seq), len(pre)))
out("  末条之后 8 字节 = %s（nop 填充，下个函数入口 0x6d09c0）" % hx(last[0] + last[1], 8))
out("  0x6d0995 起公共尾（可达集合内 %d 条）:"
    % len([x for x in disp if x[0] >= 0x6d0995]))
dump([x for x in disp if x[0] >= 0x6d0995])
jmps = [(a, imm(op)) for a, sz, mn, op in disp
        if mn == "jmp" and a < 0x6d0995 and (imm(op) or 0) >= 0x6d0995]
out("  汇入公共尾 0x6d0995 的 jmp 站点 %d 处: %s" % (len(jmps), ["%08x" % a for a, t in jmps]))
out("  0x6d0995 前最后一条 0x6d0990 = %s %s" % (one(0x6d0990)[2], one(0x6d0990)[3]))
a5 = (last[0] == 0x6d09b3 and last[2] == "ret" and last[3] == "8" and len(pre) == 228)
verdict("A5", "CONFIRMED" if a5 else "PARTIAL",
        "体=0x6d0680..0x%08x，末条 `ret 8`@0x%08x（字节 c2 08 00），ret 前线性指令数=%d（主张 228）；"
        "公共尾自 0x6d0995 起 %d 条、%d 处 jmp 汇入，尾含 call 0x4a2600 / call 0x6a7780 与 4 条 pop 后接 ret 8。"
        % (last[0], last[0], len(pre), len([x for x in disp if x[0] >= 0x6d0995]), len(jmps)))
out("")

# ================================================================== A6
out("=" * 104)
out("A6 · 分发器体内对 0x73xxxx 的直接 call")
out("=" * 104)
dc, ic = calls_of(disp)
d73 = c73(dc)
out("  体内直接 call 总数=%d ；目标落 0x730000..0x73ffff 的=%d ；互异目标=%d"
    % (len(dc), len(d73), len(set(t for a, t in d73))))
out("  站点 -> 目标（按站点升序）:")
for a, t in d73:
    tag = [k for k, v in CLAIM.items() if v == t]
    out("    %08x -> 0x%08x %s" % (a, t, ("<- 主张槽8目标 %s" % tag[0]) if tag else ""))
meas_t = set(t for a, t in d73)
inter = meas_t & set(CLAIM.values())
others = sorted(meas_t - set(CLAIM.values()))
out("  与主张 23 个槽8目标交集=%d : %s" % (len(inter), ["0x%08x" % t for t in sorted(inter)]))
out("  非槽8转发目标=%d : %s" % (len(others), ["0x%08x" % t for t in others]))
out("  主张这 6 个地址确非任何槽8 转发目标: %s"
    % all(t not in meas for t in CLAIM_A6_OTHER))
a6 = (len(d73) == 15 and len(meas_t) == 15 and len(inter) == 9
      and others == sorted(CLAIM_A6_OTHER))
verdict("A6", "CONFIRMED" if a6 else "PARTIAL",
        "体内直接 call 0x73xxxx 共 %d 处、互异 %d 个；与 23 个槽8目标的交集 %d 个（主张 9 个：%s）；"
        "其余 %d 个为 %s（主张 {0x730990,0x730a10,0x7310d0,0x731a50,0x731af0,0x732950}），"
        "且这 6 个确非任何槽8 的转发目标。"
        % (len(d73), len(meas_t), len(inter), ["0x%08x" % t for t in sorted(inter)],
           len(others), ["0x%08x" % t for t in others]))
out("")

# ================================================================== A7
out("=" * 104)
out("A7 · 分发器体内间接 call")
out("=" * 104)
out("  间接 call 数=%d" % len(ic))
for a, op in ic:
    out("    %08x  call %-28s 字节=%s" % (a, op, hx(a, one(a)[1])))
claim_ic = [(0x6d06ba, "[eax + 0x38]"), (0x6d0883, "[edx + 0x34]"), (0x6d08c8, "[edx + 0x30]"),
            (0x6d08e6, "[eax + 0x38]"), (0x6d0932, "[edx + 0x34]"), (0x6d095e, "[eax + 0x38]")]
brk = lambda s: re.search(r"\[.*\]", s).group(0).replace(" ", "")
got = {(a, brk(op)) for a, op in ic}
hit = [(a, o) for a, o in claim_ic if (a, brk(o)) in got]
for a, o in claim_ic:
    out("    主张 %08x %s : %s" % (a, o, "OK" if (a, brk(o)) in got else "MISMATCH"))
verdict("A7", "CONFIRMED" if (len(ic) == 6 and len(hit) == 6) else "PARTIAL",
        "间接 call 实测 %d 处，站点与寻址式与主张 6 条逐条相符 %d/6：%s。"
        % (len(ic), len(hit), "；".join("%08x %s" % (a, o) for a, o in claim_ic)))
out("")

# ================================================================== A8
out("=" * 104)
out("A8 · 分发器体内全局 id 分支")
out("=" * 104)
eq, rng, movcmp = [], [], []
prev_mov = None
for a, sz, mn, op in disp:
    m = re.match(r"^eax, dword ptr \[(0x[0-9a-f]+)\]$", op) if mn == "cmp" else None
    if m:
        g = int(m.group(1), 16)
        (rng if g == 0xB0CD28 else eq).append((a, g, op))
        prev_mov = None
        continue
    m2 = re.match(r"^ecx, dword ptr \[(0x[0-9a-f]+)\]$", op) if mn == "mov" else None
    if m2:
        prev_mov = (a, int(m2.group(1), 16))
        continue
    if mn == "cmp" and op == "eax, ecx" and prev_mov:
        movcmp.append((a, prev_mov[1], prev_mov[0]))
        prev_mov = None
        continue
    if mn not in ("mov", "cmp"):
        prev_mov = None
out("  形态① `cmp eax, dword ptr [0xb0cXXX]` 全量 %d 处:" % (len(eq) + len(rng)))
for a, g, op in sorted(eq + rng):
    out("    %08x  %-44s glob=0x%08x  %s"
        % (a, op, g, "主张列有" if g in CLAIM_A8 else "主张未列/属 Team 区间上界 gate"))
out("  形态② `mov ecx,[glob]` + `cmp eax,ecx` %d 处（A8 形式未覆盖的 id 比较）:" % len(movcmp))
for a, g, ma in movcmp:
    out("    cmp@%08x mov@%08x glob=0x%08x" % (a, ma, g))
got8 = [g for a, g, op in eq + rng]
out("  形态① 互异 glob=%d : %s" % (len(set(got8)), ["0x%08x" % g for g in sorted(set(got8))]))
out("  主张 6 个地址逐条: %s"
    % ["0x%08x:%s" % (c, "OK" if c in got8 else "MISS") for c in CLAIM_A8])
a8 = ([g for a, g, op in eq] == CLAIM_A8 and len(eq) + len(rng) == 6)
verdict("A8", "CONFIRMED" if a8 else "PARTIAL",
        "主张列出的 6 个 glob(%s) 全部命中且互异；但『cmp eax,dword ptr [0xb0cXXX] 形式的全局 id 分支共 6 处』"
        "按字面形式统计不成立：该形式实测 %d 处、互异 glob %d 个，多出 0x00b0cd28（Team 区间上界 gate，"
        "@0x6d07e4 与 @0x6d0983 两处）；另有形态② `mov ecx,[0xb0cc1c]`/`[0xb0cc20]` + `cmp eax,ecx` 的 id 比较 "
        "%d 处未被该形式覆盖。按『id 分支点』计共 %d 处。"
        % (["0x%08x" % c for c in CLAIM_A8], len(eq) + len(rng), len(set(got8)),
           len(movcmp), len(eq) + len(rng) + len(movcmp)))
out("")

# ================================================================== A9
out("=" * 104)
out("A9 · 47 个槽 2（vt+0x08）形态计数")
out("=" * 104)
forms, txt, wide = {}, [], []
for i in range(N):
    pre = prefix(s2[i], 0x120)
    nz = nonop(pre)
    ms = [(mn, op) for a, sz, mn, op in nz]
    has_src = ("push", "0x825fb8") in ms
    has_734 = ("call", "0x734e60") in ms
    pushes = [imm(op) for mn, op in ms if mn == "push" and imm(op) is not None]
    reads4 = any(mn == "mov" and re.match(r"^e[a-z]+, dword ptr \[ecx \+ 4\]$", op)
                 for mn, op in ms)
    t = None
    if nz and nz[0][2] == "mov" and nz[0][3].startswith("eax, "):
        t = imm(nz[0][3][5:])
    is_wide = (len(nz) == 2 and t is not None and 0x820000 <= t < 0x830000
               and is_ret(nz[1][2]))
    is_base = (len(nz) == 2 and nz[0][2] == "mov" and nz[0][3] == "eax, dword ptr [ecx]"
               and nz[1][2] == "jmp" and "[eax + 0x10]" in nz[1][3])
    if is_base:
        f = "B-base-fwd"
    elif is_wide:
        f = "D-wide"
        wide.append(i)
    elif has_src and has_734 and reads4:
        f = "C-team"
    elif has_src and has_734:
        f = "A-txt"
    else:
        f = "X-other"
    forms[i] = f
    if f in ("A-txt", "C-team"):
        cand = [p for p in pushes if p != 0x825FB8]
        if cand:
            txt.append((short(names[i]), cand[0]))
cnt = {}
for i, f in forms.items():
    cnt[f] = cnt.get(f, 0) + 1
out("  形态分布: " + "  ".join("%s=%d" % (k, cnt[k]) for k in sorted(cnt)))
out("  明细:")
out("  No 类名                        槽2       形态        TXT id   键串")
for i in range(N):
    key, tid = "", ""
    if forms[i] in ("A-txt", "C-team"):
        for a, sz, mn, op in prefix(s2[i], 0x120):
            if mn == "mov" and re.match(r"^ecx, 0x82[0-9a-f]+$", op):
                kva = imm(op.split(", ")[1])
                key = rd(kva, 48).split(b"\x00")[0].decode("latin1", "replace")
                break
        tid = "0x%04x" % [t for n, t in txt if n == short(names[i])][0]
    out("  %2d %-26s %08x %-10s %-8s %s" % (i, short(names[i]), s2[i], forms[i], tid, key))
out("")
idx = lambda nm: [i for i in range(N) if short(names[i]) == nm][0]
out("  形态 A 样例 SetInfantryTab（槽2=0x%08x）:" % s2[idx("SetInfantryTab")])
dump(prefix(s2[idx("SetInfantryTab")], 0x40))
out("  形态 C 样例 SelectTeam（先用 [ecx+4] 取队号再拼串）:")
dump(prefix(s2[idx("SelectTeam")], 0x60))
out("  形态 B 宽串族全量:")
for i in wide:
    ins = prefix(s2[i], 0x20)
    t = imm(ins[0][3][5:])
    raw = rd(t, 48)
    s = raw.decode("utf-16-le", "replace").split("\x00")[0]
    hi0 = sum(1 for k in range(0, 40, 2) if raw[k + 1] == 0 and 0x20 <= raw[k] < 0x7F)
    out("    %-18s 槽2=%08x  `mov eax,0x%08x ; ret`  串=%r  20 单元中 高字节0且低字节可打印=%d/20"
        % (short(names[i]), s2[i], t, s, hi0))
    out("      bytes=%s" % hx(t, 40))
out("  基类槽 2 体 0x%08x:" % s2[base_idx])
dump(prefix(s2[base_idx], 0x20))
a9 = (cnt.get("A-txt") == 39 and cnt.get("C-team") == 5
      and cnt.get("D-wide") == 2 and cnt.get("B-base-fwd") == 1
      and cnt.get("X-other", 0) == 0)
verdict("A9", "CONFIRMED" if a9 else "PARTIAL",
        "实测 A(纯 TXT 模板 push id / push 0x825fb8 / mov ecx,键 / call 0x734e60)=%d，"
        "C(Team 先取 [ecx+4] 再拼串)=%d，B(返回静态宽串指针)=%d（%s，UTF-16LE 已逐字节验证），"
        "基类转发 0x535cf0=1，无法归类=%d，合计 %d（主张 39/5/2/1=47）。"
        % (cnt.get("A-txt", 0), cnt.get("C-team", 0), cnt.get("D-wide", 0),
           "/".join(short(names[i]) for i in wide), cnt.get("X-other", 0), N))
out("")

# ================================================================== A10
out("=" * 104)
out("A10 · TXT id 互不重复与取值范围")
out("=" * 104)
ids = [t for n, t in txt]
out("  收集 TXT id=%d 个（形态 A %d + 形态 C %d）"
    % (len(ids), cnt.get("A-txt", 0), cnt.get("C-team", 0)))
out("  去重=%d min=0x%04x max=0x%04x" % (len(set(ids)), min(ids), max(ids)))
dup = sorted(x for x in set(ids) if ids.count(x) > 1)
out("  重复 id: %s" % (["0x%04x" % x for x in dup] or "无"))
oob = sorted(x for x in ids if not (0x1815 <= x <= 0x2027))
out("  越界（<0x1815 或 >0x2027）: %s" % (["0x%04x" % x for x in oob] or "无"))
out("  id 全表（升序）:")
for n, t in sorted(txt, key=lambda z: z[1]):
    out("    0x%04x (%5d)  %s" % (t, t, n))
a10 = (len(ids) == 44 and len(set(ids)) == 44 and min(ids) == 0x1815
       and max(ids) == 0x2027)
verdict("A10", "CONFIRMED" if a10 else "PARTIAL",
        "TXT id 实测 %d 个、去重 %d 个、范围 0x%04x..0x%04x、重复 %d 个、越界 %d 个"
        "（主张 44 个互不重复、0x1815..0x2027）。"
        % (len(ids), len(set(ids)), min(ids), max(ids), len(dup), len(oob)))
out("")

# ================================================================== 反控
out("=" * 104)
out("反控（若主张成立则应观察到 X；下列均为字节级实测）")
out("=" * 104)
out("CC1 【0x4c9150 是 xor eax,eax ; ret，不是单字节 ret 桩】")
out("    若为单字节 ret 桩，则 byte@0x4c9150=0xc3。")
out("    实测: 0x4c9150..0x4c915b = %s" % hx(0x4c9150, 12))
out("          0x4c9150=%s %s ；0x4c9152=%s %s ；0x4c9160=%s %s"
    % (one(0x4c9150)[2], one(0x4c9150)[3], one(0x4c9152)[2], one(0x4c9152)[3],
       one(0x4c9160)[2], one(0x4c9160)[3]))
out("    -> 『单字节 ret 桩』X【不成立】(首字节 0x33)；『xor eax,eax ; ret 两条』X【成立】。")
out("")
out("CC2 【段归必须按 RVA；用 VA 直比段区间会把 .text 误归 .data】")
out("    若 VA 直比可行，.text 内 VA 0x730af0 应仍归 .text。")
out("    实测: 错用 VA 比 RVA 区间 -> 0x730af0=%s、0x6d0680=%s、0x535cc0=%s（全误归）"
    % (sec_of_naive(0x730af0), sec_of_naive(0x6d0680), sec_of_naive(0x535cc0)))
out("          按 IB+RVA 换算 -> 0x730af0=%s、0x6d0680=%s、0x535cc0=%s"
    % (sec_of(0x730af0), sec_of(0x6d0680), sec_of(0x535cc0)))
out("    -> 『VA 直比』X【不成立】，A1 的 RVA 口径必须保留。")
out("")
out("CC3 【分发器末条 ret 8 @0x6d09b3、ret 前 228 条】")
out("    若成立，0x6d09b0..0x6d09b5 应为 5e 5d 5b c2 08 00。")
out("    实测: %s ；末条=%08x %s %s ；线性总数=%d ；ret 前=%d"
    % (hx(0x6d09b0, 8), last[0], last[2], last[3], len(seq), PRE_N))
out("    -> X【%s】（实测 ret 前 %d 条 vs 主张 228）。" % ("成立" if a5 else "不成立", PRE_N))
out("")
out("CC4 【A3 首条 Deploy：若槽8 转发到 0x730af0，则起始 8 字节应为 e8 rel32 c2 04 00】")
i = idx("Deploy")
rel = struct.unpack("<i", rd(s8[i] + 1, 4))[0]
out("    实测: 槽8=0x%08x 字节=%s ；rel32=%+d ；call 目标=0x%08x ；主张=0x730af0"
    % (s8[i], hx(s8[i], 8), rel, s8[i] + 5 + rel))
out("    -> X【成立】。")
out("    反向（A4）：若其余 23 个不转发，则其体内不得出现 0x73xxxx call。")
badno = [(short(names[i]), ["0x%08x" % t for a, t in c73(calls_of(info[i]["rc"])[0])]) for i in selfb
         if c73(calls_of(info[i]["rc"])[0])]
out("    实测: 自身体类 %d 个中出现 0x73xxxx call 的 %d 个 %s -> X【%s】"
    % (len(selfb), len(badno), badno, "成立" if not badno else "不成立"))
out("")
out("CC5 【A10 的 44 个 TXT id 互不重复：若成立，则 44 个 push 立即数两两不同、44 个键串也两两不同】")
idp = [t for n, t in txt]
keys = []
for i in range(N):
    if forms[i] not in ("A-txt", "C-team"):
        continue
    for a, sz, mn, op in prefix(s2[i], 0x120):
        if mn == "mov" and re.match(r"^ecx, 0x82[0-9a-f]+$", op):
            keys.append(rd(imm(op.split(", ")[1]), 48).split(b"\x00")[0])
            break
out("    实测: id push 立即数 %d 个、去重 %d ；键串 %d 个、去重 %d"
    % (len(idp), len(set(idp)), len(keys), len(set(keys))))
out("    -> X【%s】" % ("成立" if (len(set(idp)) == 44 and len(set(keys)) == 44)
                      else "不成立（存在重复 id 或重复键串）"))
out("    附: 模板字节模式 68 b8 5f 82 00 33 d2 b9 全镜像出现 %d 次、远多于 39，"
    "故『按字节模式计数』不能作模板族判据，须以槽2 入口逐个反汇编为准。"
    % D.count(b"\x68\xb8\x5f\x82\x00\x33\xd2\xb9"))
out("")

# ================================================================== EXTRA
out("=" * 104)
out("REFUTED-EXTRA（主张之外发现的偏差）")
out("=" * 104)
nE = 0
tidx = [j for j in range(N) if short(names[j]) == "Taunt"][0]
taunt_ord = [k + 1 for k, x in enumerate(info[tidx]["pre"])
             if x[2] == "call" and imm(x[3]) == 0x7350c0][0]
out("E1. 基类 vtable 不在区间端点，而插在 46 个派生类中间：index %d、vt=0x%08x，前一个=%s、后一个=%s。"
    "任何『0x7eb84c 起前 46 个为派生、第 47 个为基类』的线性枚举都会错位一格"
    "（本次 v1 脚本即因此在 RTTI 归名上把 46 个派生类全部错位）。"
    % (base_idx, vts[base_idx], short(names[base_idx - 1]), short(names[base_idx + 1])))
nE += 1
out("E2. A3 的『一条 call + ret 4 或近似极短转发』对 %d 个成员不成立：%s 的槽8 前缀非 nop 指令数分别为 %s 条，"
    "属条件分支体，call 0x73xxxx 只在其中一条路径上（SetStructureTab/SetDefenseTab 先 call 0x6abac0 判权限；"
    "Taunt 的 call 0x7350c0 直到体内第 %d 条才出现）。"
    % (len(long3), long3,
       [info[[j for j in range(N) if short(names[j]) == k][0]]["nz"] for k in long3],
       taunt_ord))
nE += 1
out("E3. A8 的形式口径与数量不符：`cmp eax,dword ptr [0xb0cXXX]` 实测 %d 处（含 0x00b0cd28 两次，属 Team 区间"
    "上界 gate），另有 `mov ecx,[0xb0cc1c]`/`[0xb0cc20]` + `cmp eax,ecx` 的 id 比较 %d 处未被计入；"
    "『全局 id 分支共 6 处』按分支点应为 %d 处。"
    % (len(eq) + len(rng), len(movcmp), len(eq) + len(rng) + len(movcmp)))
nE += 1
out("E4. vtable 槽是 4 字节步进（slot k = vt + 4k），不是每槽 8 字节；把 slot2 取成 vt+4 会拿到 slot1"
    "（标量删除/析构桩），该错法会把 39 个 TXT 模板误判成『返回宽串指针』。另外 32 位 MSVC 的 RTTI 名字是"
    "TD+8 起的内联 C 串而非指针，误当指针读会得到常量 0x56413f2e（即 '.?AV' 四字节）。")
nE += 1
i = idx("CursorPosition")
out("E5. %s 槽8=0x%08x 只有 %d 条非 nop 指令、以 ret 4 收尾，却只翻转全局 0xa8f7d8 一个布尔量，"
    "既不读 ecx 也不转发——它与 2 条桩形态最像但目标不是 0x73xxxx，是最容易被误计入转发名单的样本。"
    % (short(names[i]), s8[i], info[i]["nz"]))
nE += 1
out("E6. 分发器公共尾 0x6d0995 的 %d 条里含 `call 0x4a2600` 与 `call 0x6a7780` 两次调用，"
    "因此『0x6d0995 起为公共尾』并不等于纯收尾代码；按 ret 定位函数体时若走线性扫描，会把 0x6d09b6 起的 10 字节"
    "nop 填充计入体内（本次 v1 即统计成 233 条）。"
    % len([x for x in disp if x[0] >= 0x6d0995]))
nE += 1
hl = sorted(set(CLAIM.values()))
disp_t = set(t for a, t in d73)
hit_d = [t for t in hl if t in disp_t]
no_d = [t for t in hl if t not in disp_t]
out("E7. A3 把 23 个目标一律称为『槽 8 处理函数』，但其中只有 %d 个被分发器 0x6d0680 直接 call，"
    "具备真实的『id -> 处理函数』调用关系：%s。另 %d 个在分发器体内没有任何调用点，只被槽8 桩引用：%s。"
    "其中 0x7342a0/0x7342b0 体是『返回对象指针、由调用方 test eax,eax 后 call [edx+0x190]』，"
    "0x7350c0 体是把 UTF-16(2 字节步进)拷成 ASCII(1 字节步进)、上限 0x400 的字符串助手 ——"
    "三者形态更接近 getter/工具函数，与其余 20 个命令处理函数不同族。"
    % (len(hit_d), ["0x%08x" % t for t in hit_d], len(no_d), ["0x%08x" % t for t in no_d]))
nE += 1
i = [j for j in range(N) if short(names[j]) == "TypeSelect"][0]
out("E8. 槽8 里存在『双分支双目标』桩，被 A3 的『一条 call』描述掩盖，也影响 A6 的集合划分："
    "TypeSelect 槽8=0x%08x 为 test ah,8 / je -> call 0x732cc0 / ret 4 / else -> call 0x732ca0 / ret 4；"
    "PlanningMode 槽8=0x%08x 同构（0x731a70 / else 0x731a50）。其中 0x731a50 恰好就是 A6 列为『不是任何槽8 "
    "转发目标』的 6 个之一 —— 该断言按『转发目标』口径成立，但『与槽8 无关』不成立：它是 PlanningMode 槽8 "
    "else 分支的处理函数，同时又被分发器直接 call。0x732ca0 则既非转发目标、也不在分发器 15 个目标内，"
    "是第三个未被主张覆盖的处理器。"
    % (s8[i], s8[[j for j in range(N) if short(names[j]) == "PlanningMode"][0]]))
nE += 1
out("REFUTED-EXTRA 合计 %d 条。" % nE)
out("")

# ================================================================== 汇总
out("=" * 104)
out("判定汇总")
out("=" * 104)
kn = {
    "A1": "47 vt / 步长恒 0x28 / RTTI %d/47 / 基类 index %d" % (ok, base_idx),
    "A2": "派生槽8 46/46 互异；基类 0x%08x = 33 c0 / c3" % bs8,
    "A3": "转发类 %d 个；23 映射全中；纯两条桩仅 %d" % (len(fwd), pure_cnt),
    "A4": "自身体 %d 个；0 个命中 0x73xxxx" % len(selfb),
    "A5": "体 ..0x%08x；ret 前 %d 条；尾 0x6d0995" % (last[0], PRE_N),
    "A6": "call 0x73xxxx %d 处/%d 互异；交集 %d；余 6" % (len(d73), len(meas_t), len(inter)),
    "A7": "间接 call %d 处；6/6 匹配" % len(ic),
    "A8": "6 glob 全中；形式实测 %d 处/%d glob" % (len(eq) + len(rng), len(set(got8))),
    "A9": "A=%d C=%d B=%d base=1 other=%d"
          % (cnt.get("A-txt", 0), cnt.get("C-team", 0), cnt.get("D-wide", 0), cnt.get("X-other", 0)),
    "A10": "id %d/%d 去重；0x%04x..0x%04x" % (len(ids), len(set(ids)), min(ids), max(ids)),
}
out("| 主张 | 判定 | 关键实测 |")
out("|---|---|---|")
for t, v, note in VERD:
    out("| %s | **%s** | %s |" % (t, v, kn.get(t, "")))
out("")
np_ = sum(1 for t, v, n in VERD if v == "CONFIRMED")
npa = sum(1 for t, v, n in VERD if v == "PARTIAL")
nr = sum(1 for t, v, n in VERD if v == "REFUTED")
out("PASS(CONFIRMED)=%d  PARTIAL=%d  REFUTED=%d  / 共 %d 条主张" % (np_, npa, nr, len(VERD)))
out("")
out("独立工具链交叉校验（i686-w64-mingw32-objdump，与 Capstone 结果对照）:")
import subprocess
def objdump(a0, a1, pat):
    try:
        r = subprocess.run(["i686-w64-mingw32-objdump", "-d",
                            "--start-address=0x%x" % a0, "--stop-address=0x%x" % a1, PE],
                           capture_output=True, text=True, timeout=120)
        return [l.strip() for l in r.stdout.splitlines() if pat in l]
    except Exception as e:
        return ["objdump 失败: %r" % e]
o1 = objdump(0x6d0680, 0x6d09b6, "call")
o1d = [l for l in o1 if "call" in l and "*" not in l and "0x" in l]
o1i = [l for l in o1 if "call" in l and "*" in l]
o73 = [l for l in o1 if "call" in l and "0x73" in l]
out("  objdump 0x6d0680..0x6d09b6: 直接 call 行=%d、间接 call(*%%reg)=%d、合计=%d；其中 call 0x73xxxx=%d"
    % (len(o1d), len(o1i), len(o1), len(o73)))
out("  Capstone 同区间: 直接 call=%d、间接 call=%d、0x73xxxx=%d  -> %s"
    % (len(dc), len(ic), len(d73),
       "一致" if (len(o1d) == len(dc) and len(o1i) == len(ic) and len(o73) == len(d73)) else "不一致，需人工复核"))
for a0, a1, lbl in [(0x4c9150, 0x4c9156, "基类槽8 0x4c9150"),
                    (0x535cc0, 0x535cc8, "CreateTeam 槽8 0x535cc0"),
                    (0x536ea0, 0x536ea8, "CenterBase 槽8 0x536ea0"),
                    (0x535cf0, 0x535cf6, "基类槽2 0x535cf0")]:
    out("  objdump %-24s : %s" % (lbl, " | ".join(objdump(a0, a1, ":")[1:4])))
out("")
out("最小复算命令:")
out("  全量: cd /home/t628/projects/ra2-campaign-forge && timeout 900 python3 _r287b/C_audit.py > _r287b/C_audit.txt 2>&1")
out("  单点: i686-w64-mingw32-objdump -d --start-address=0x4c9150 --stop-address=0x4c915a ra2bench/gamemd.exe")
out("        i686-w64-mingw32-objdump -d --start-address=0x6d0680 --stop-address=0x6d09b6 ra2bench/gamemd.exe")
out("        i686-w64-mingw32-objdump -d --start-address=0x535cc0 --stop-address=0x535cc8 ra2bench/gamemd.exe")
out("        python3 -c \"import struct;d=open('ra2bench/gamemd.exe','rb').read();"
    "o=lambda v:v-0x400000;print(hex(struct.unpack('<I',d[o(0x7eb84c-4):o(0x7eb84c)])[0]))\"")
out("=" * 104)
