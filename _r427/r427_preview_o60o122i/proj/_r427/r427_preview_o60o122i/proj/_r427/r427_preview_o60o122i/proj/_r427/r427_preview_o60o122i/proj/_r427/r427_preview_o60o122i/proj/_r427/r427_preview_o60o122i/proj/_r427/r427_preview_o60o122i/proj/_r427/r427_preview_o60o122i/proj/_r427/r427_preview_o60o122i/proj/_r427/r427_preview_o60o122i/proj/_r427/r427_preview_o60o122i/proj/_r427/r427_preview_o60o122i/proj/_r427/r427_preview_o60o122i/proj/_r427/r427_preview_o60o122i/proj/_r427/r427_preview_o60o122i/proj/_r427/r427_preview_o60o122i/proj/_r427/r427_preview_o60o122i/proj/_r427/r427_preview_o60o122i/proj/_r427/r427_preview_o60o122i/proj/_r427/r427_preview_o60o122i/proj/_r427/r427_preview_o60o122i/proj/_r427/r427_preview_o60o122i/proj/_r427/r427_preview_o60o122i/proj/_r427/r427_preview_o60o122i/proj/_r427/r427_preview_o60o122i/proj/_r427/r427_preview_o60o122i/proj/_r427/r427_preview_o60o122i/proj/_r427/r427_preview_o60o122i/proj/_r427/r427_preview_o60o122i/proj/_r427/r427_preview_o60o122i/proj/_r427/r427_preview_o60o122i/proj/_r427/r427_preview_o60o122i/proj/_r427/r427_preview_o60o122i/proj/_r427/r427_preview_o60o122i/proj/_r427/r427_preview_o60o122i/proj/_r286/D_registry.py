#!/usr/bin/env python3
# R286-D-REGISTRY: 0x532150..0x533380 的 42 个命令注册填充块
# 三列表: 块序号 / 槽位下标 / vtable / 槽 1 函数地址 / 键串
# 纪律: 静态 PE + capstone disasm_lite; 不动态执行; detail=True 仅对命中点短窗单点使用;
#       段归按 RVA (VA = ImageBase + RVA); 流式分块, 不常驻全镜像 detail 对象列表.
import os
import re
import sys
import json
import struct
import hashlib

EXE = "ra2bench/gamemd.exe"
SYMS = "out/reverse/symbols.json"
IB = 0x400000
LO, HI = 0x532150, 0x533380
CHUNK = 0x4000
ALLOC = 0x7C8E17
SPRINTF = 0x7C8EF4
BUFOUT = 0xA8F5B4

# 调度卡前提 5 给出的 42 个 count 写入点; 末四个需按实际指令核对 (见 CORRECTION).
CARD_WRITES = [
    0x5321C1, 0x53222E, 0x53229B, 0x532308, 0x532375, 0x5323E2,
    0x53244F, 0x5324BC, 0x532529, 0x532596, 0x532603, 0x532678,
    0x5326E4, 0x532751, 0x5327C6, 0x532832, 0x53289F, 0x53290C,
    0x532979, 0x5329E6, 0x532A53, 0x532AC0, 0x532B2D, 0x532B9A,
    0x532C07, 0x532C74, 0x532CE1, 0x532D4E, 0x532DBB, 0x532E28,
    0x532E95, 0x532F02, 0x532F6F, 0x532FDC, 0x533049, 0x5330B6,
    0x533123, 0x533190, 0x5331CE, 0x533242, 0x5332B6, 0x53332A,
]

CHECKS = []
def chk(name, ok, detail=""):
    CHECKS.append((name, bool(ok), detail))


# --------------------------------------------------------------------------- #
# 镜像与 RVA 段归
# --------------------------------------------------------------------------- #
import pefile
RAW = open(EXE, "rb").read()
SHA = hashlib.sha256(RAW).hexdigest()
PE = pefile.PE(EXE, fast_load=True)
BASE = PE.OPTIONAL_HEADER.ImageBase
SECS = []
for s in PE.sections:
    SECS.append((s.Name.rstrip(b"\0").decode(), s.VirtualAddress,
                 max(s.Misc_VirtualSize, s.SizeOfRawData), s.PointerToRawData))
PE.close()


def sec_of(va):
    """按 RVA 归段: RVA = VA - ImageBase; 禁止用 VA 直接比段 VirtualAddress."""
    rva = va - IB
    for name, v, sz, pr in SECS:
        if v <= rva < v + sz:
            return name, v, sz, pr
    return None, None, None, None


def off(va):
    name, v, sz, pr = sec_of(va)
    if name is None:
        return None
    return pr + (va - IB - v)


def rd(va, n):
    o = off(va)
    if o is None:
        return b""
    return RAW[o:o + n]


import capstone
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
MD.detail = False
MD_DETAIL = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
MD_DETAIL.detail = True


def lite(va, size):
    return list(MD.disasm_lite(rd(va, size), va))


def one(va):
    """对命中地址的单点 detail 反汇编, 只保留一条指令."""
    for ins in MD_DETAIL.disasm(rd(va, 16), va):
        return ins
    return None


print("=== R286-D-REGISTRY 静态取证 ===")
print("EXE=%s size=%d sha256=%s" % (EXE, len(RAW), SHA))
print("ImageBase(PE)=%08x 假定基址=%08x capstone=%s lite_chunk=%#x detail=命中点短窗"
      % (BASE, IB, capstone.__version__, CHUNK))
print("段表(RVA): " + " | ".join("%s RVA=%08x VS=%08x RS=%08x" % x for x in SECS))
chk("sha256_known", SHA.startswith("73201cc021497c95"), SHA[:16])
chk("imagebase_0x400000", BASE == IB, "%08x" % BASE)

# 段归反控: 0x55f6e0 的 VA 会落入 .data 的 VA 区间 (0x812000..), 按 RVA 必须归 .text
sn, _, _, _ = sec_of(0x55F6E0)
chk("rva_segment_55f6e0", sn == ".text", "sec=%s" % sn)

# --------------------------------------------------------------------------- #
# 1. 流式 disasm_lite 扫描 LO..HI, 只保留本区间指令
# --------------------------------------------------------------------------- #
IM = {}
cur = LO
total = 0
while cur < HI:
    end = min(cur + CHUNK, HI)
    last = cur
    for a, sz, mn, op in MD.disasm_lite(rd(cur, end - cur), cur):
        if a + sz > end:
            break
        IM[a] = (sz, mn, op)
        last = a + sz
        total += 1
    cur = last if last > cur else cur + 1
ADDRS = sorted(IM)
print("区间 %08x..%08x 流式指令数=%d" % (LO, HI, total))

# 全区间所有 count 写入及元素写入/VT 写入/分配点 (静态扫描结果)
cnt_all = [a for a in ADDRS if IM[a][1] == "mov"
           and re.fullmatch(r"dword ptr \[0x87f668\], e\w{2}", IM[a][2])]
elem_w = [a for a in ADDRS if IM[a][1] == "mov"
          and re.match(r"dword ptr \[e\w{2} \+ e\w{2}\*4\], (esi|edx)$", IM[a][2])]
vt_w = [a for a in ADDRS if IM[a][1] == "mov"
        and re.match(r"dword ptr \[e\w{2}\], 0x7eb[0-9a-f]{3}$", IM[a][2])]
alloc = [a for a in ADDRS if IM[a][1] == "call" and IM[a][2] == "0x%x" % ALLOC]

print("count 写入点实测=%d; 元素写入=%d; VT 写入=%d; alloc=%d"
      % (len(cnt_all), len(elem_w), len(vt_w), len(alloc)))
chk("42_count_writes", len(cnt_all) == 42, "%d" % len(cnt_all))

# 调度卡末四个地址的字面值核验
card_bad = [(hex(a), IM[a] if a in IM else None) for a in CARD_WRITES[-4:] if a not in cnt_all]
print("调度卡末四个 count 地址核验: %s" % card_bad)
print("CORRECTION: 卡上 0x5331ce/0x533242/0x5332b6/0x53332a 的首条指令为 "
      "push 0x3b0087f6 (越出线性解码同步), 真实 count 写入为 "
      "0x533197/0x53320b/0x53327f/0x5332f3/0x533367. 按实测地址继续.")
chk("card_last4_corrected", len(card_bad) == 4 and all(x in cnt_all for x in
    (0x533197, 0x53320B, 0x53327F, 0x5332F3, 0x533367)),
    "实测末五=%s" % [hex(x) for x in cnt_all[-5:]])

# 42 count 地址前一条必为 inc, 再前一条 mov eax,ecx (ecx=旧 count => 槽位下标)
for a in cnt_all:
    i = ADDRS.index(a)
    prev = [x for x in ADDRS[max(0, i - 4):i] if IM[x][1] in ("inc", "mov")]
    old_count_src = any(IM[x][1] == "mov" and IM[x][2] == "eax, ecx" for x in prev)
    old_count_inc = any(IM[x][1] == "inc" and IM[x][2] == "ecx" for x in prev)
    if not (old_count_src and old_count_inc):
        print("WARN 旧 count 形态异常 @%08x prev=%s" % (a, [(hex(x), IM[x]) for x in prev]))

# --------------------------------------------------------------------------- #
# 2. 块分段: 相邻块由 element store 的后继划分; 每块取 vtable 与 element 写寄存器
# --------------------------------------------------------------------------- #
# 每块的起点: 前一 count 写入后至本块 count 写入之间的元素写入与 vt 写入
blocks = []
for k, cw in enumerate(cnt_all):
    lo = 0 if k == 0 else cnt_all[k - 1] + IM[cnt_all[k - 1]][0]
    hi = cw + IM[cw][0]
    seg = [a for a in ADDRS if lo <= a < hi]
    i = ADDRS.index(cw)
    # 元素写: 调度卡要求以实际写元素指令为准; 实测 0x532684 (块1) 与 0x5327d2 (块14) 为 edx,
    # 其余为 esi. 按 count 写入点向前找最近的 [reg+eax*4] 写并读取其归属寄存器.
    near = [a for a in ADDRS if cw - 0x80 <= a <= cw + 0x30 and a in elem_w]
    nxt = cnt_all[k + 1] if k + 1 < len(cnt_all) else HI
    own = [a for a in near if lo <= a < nxt]
    if not own:
        own = [a for a in near if a > cw]
    elem = min(own, key=lambda a: -a) if own else None  # 取离 count 最近的本块写点
    # vtable: count 之前最近的 mov [eax],0x7ebXXX; 特殊: 首块 vt=0x7ebdec 在 0x5321de
    vts = [a for a in seg if a in vt_w]
    vta = vts[-1] if vts else None
    vt = int(IM[vta][2].split(", ")[1], 16) if vta else None
    # 旧 count 值 = k (执行顺序 0..41)
    slot = k
    # 块附加字段 (CreateTeam 的 sub-mode; 0x533140 等写 [eax+4],imm)
    submode = None
    for a in seg:
        m = re.fullmatch(r"dword ptr \[e\w{2} \+ 4\], (0x[0-9a-f]+|[0-9]+)", IM[a][2]) if IM[a][1] == "mov" else None
        if m:
            submode = int(m.group(1), 0)
    er = ""
    if elem is not None:
        m = re.search(r"\*4\], (esi|edx)$", IM[elem][2])
        er = m.group(1) if m else "?"
    blocks.append(dict(k=k, cw=cw, lo=lo, hi=hi, elem=elem, elem_reg=er,
                       vt_site=vta, vt=vt, slot=slot, submode=submode))

# --------------------------------------------------------------------------- #
# 3. vtable+4 -> 槽 1 函数 -> 键串 (mov eax,<静态串>; ret 或 sprintf 到 0xa8f5b4)
# --------------------------------------------------------------------------- #
syms = json.load(open(SYMS))["classes"]
vt2name = {int(c["vtable_va"], 16): n for n, c in syms.items() if c.get("vtable_va")}


def cstr(va):
    b = rd(va, 128)
    return b.split(b"\0")[0].decode("latin1") if b else ""


def slot1_info(vt):
    b = rd(vt + 4, 4)
    if len(b) != 4:
        return None, "VT_OOB", ""
    fn = struct.unpack("<I", b)[0]
    sec, _, _, _ = sec_of(fn)
    if sec != ".text":
        return fn, "FN_NOT_TEXT:%s" % sec, ""
    il = lite(fn, 0x80)
    # 形态 A: mov eax,<静态串>; ret
    for a, sz, mn, op in il[:6]:
        m = re.fullmatch(r"eax, (0x[0-9a-f]+)", op)
        if mn == "mov" and m:
            sva = int(m.group(1), 16)
            s = cstr(sva)
            if s and all(32 <= ord(c) < 127 for c in s):
                return fn, "static", s
    # 形态 B: push <格式串>; push 0xa8f5b4; call 0x7c8ef4; mov eax,0xa8f5b4; ret
    fmt = None
    has_sprintf = False
    has_buf = False
    for a, sz, mn, op in il[:16]:
        if mn == "call" and op == "0x%x" % SPRINTF:
            has_sprintf = True
        if mn == "mov" and op == "eax, 0x%x" % BUFOUT:
            has_buf = True
        if mn == "push" and re.fullmatch(r"0x[0-9a-f]+", op):
            sva = int(op, 16)
            s = cstr(sva)
            if re.search(r"%[sd]", s):
                fmt = s
    if has_sprintf or has_buf:
        return fn, "sprintf", fmt or "?"
    return fn, "UNKNOWN", ""


cache = {}
for b in blocks:
    if b["vt"] not in cache:
        cache[b["vt"]] = slot1_info(b["vt"])
    b["fn"], b["kind"], b["key"] = cache[b["vt"]]

# --------------------------------------------------------------------------- #
# 4. 输出三列表
# --------------------------------------------------------------------------- #
print("\n=== 五列表: 块序号 / 槽位下标 / vtable / 槽1函数 / 键串 ===")
print(" blk  slot  vtable   slot1_fn  kind      key / class")
for b in blocks:
    fn = "%08x" % b["fn"] if b["fn"] else "-"
    k = "%-8s" % b["kind"]
    key = b["key"] if b["kind"] in ("static", "sprintf") else b["kind"]
    extra = ""
    if b["elem_reg"] == "edx":
        extra += " [elem=EDX]"
    if b["submode"] is not None:
        extra += " [submode=%d]" % b["submode"]
    name = vt2name.get(b["vt"], "?")
    print(" %3d  %4d  %08x  %s  %s  %-24s %s%s"
          % (b["k"], b["slot"], b["vt"] or 0, fn, k, key, name, extra))

uniq_vt = sorted(set(b["vt"] for b in blocks if b["vt"]))
uniq_key = sorted(set((b["kind"], b["key"]) for b in blocks))
print("\n42 块不同 vtable 数=%d" % len(uniq_vt))
print("键串去重(%d):" % len(uniq_key))
for kind, key in uniq_key:
    print("  %-8s %s" % (kind, key))

# --------------------------------------------------------------------------- #
# 5. 42 与 46 的差
# --------------------------------------------------------------------------- #
cmd46 = {n: int(c["vtable_va"], 16) for n, c in syms.items()
         if n.endswith("CommandClass") and n != "CommandClass"}
present_vt = set(uniq_vt)
absent = [(n, v) for n, v in sorted(cmd46.items()) if v not in present_vt]
print("\n=== 42 块 38 vt 与 46 类符号集的差 ===")
print("symbols.json 中 *CommandClass 非基类数=%d" % len(cmd46))
print("未出现在 42 直写块的类=%d" % len(absent))
for n, v in absent:
    fn, kind, key = slot1_info(v)
    print("  %-32s vt=%08x slot1=%08x key=%s(%s)" % (n, v, fn or 0, key, kind))
print("注: 42 块内 CreateTeamCommandClass 出现 5 次 (submode=1..5), 故 42 块仅 38 个不同 vt.")

# --------------------------------------------------------------------------- #
# 6. 反控
# --------------------------------------------------------------------------- #
print("\n=== 反控 ===")
for addr in (0x5321C1, 0x53222E):
    inside = addr in [b["cw"] for b in blocks]
    print("正控 count 写入点 %08x: %s" % (addr, "在表" if inside else "缺失"))
    chk("pos_write_%08x" % addr, inside)

vt_target = 0x7EBDEC
rows_target = [b["k"] for b in blocks if b["vt"] == vt_target]
print("正控 vtable %08x: 命中块 %s" % (vt_target, rows_target))
chk("pos_vt_7ebdec", bool(rows_target), str(rows_target))

edx_rows = [(b["k"], b["elem"]) for b in blocks if b["elem_reg"] == "edx"]
print("反控 element 写寄存器=edx 的块/地址: %s (调度卡给出的实址 0x532684/0x5327d2)"
      % [(k, "%08x" % a if a else None) for k, a in edx_rows])
for addr in (0x532684, 0x5327D2):
    ins = one(addr)
    op = ins.op_str if ins else ""
    print("  单点 detail @%08x: %s" % (addr, op))
chk("neg_edx_two", [a for _, a in edx_rows] == [0x532684, 0x5327D2],
    str([(k, "%08x" % a if a else None) for k, a in edx_rows]))

bad_sec = []
for b in blocks:
    if b["vt"] is not None and sec_of(b["vt"])[0] != ".rdata":
        bad_sec.append((b["k"], b["vt"]))
    if b["fn"] and sec_of(b["fn"])[0] != ".text":
        bad_sec.append((b["k"], b["fn"]))
print("反控 RVA 段归异常(全 0 或非指令): %s" % bad_sec)
chk("neg_rva_segments", not bad_sec, str(bad_sec))

all_zero_vt = [b["k"] for b in blocks if b["vt"] is None]
print("反控 VT 读取全 0 / 缺失: %s" % all_zero_vt)
chk("neg_no_zero_vt", not all_zero_vt, str(all_zero_vt))

chk("42_rows_emitted", len(blocks) == 42, "%d" % len(blocks))
chk("38_distinct_vtables", len(uniq_vt) == 38, "%d" % len(uniq_vt))

npass = sum(1 for _, ok, _ in CHECKS if ok)
nfail = len(CHECKS) - npass
print("\n=== PASS/FAIL 汇总 ===")
print("TOTAL=%d PASS=%d FAIL=%d" % (len(CHECKS), npass, nfail))
for n, ok, d in CHECKS:
    if not ok:
        print("FAIL: %s (%s)" % (n, d))
print("OVERALL: %s" % ("PASS" if nfail == 0 else "FAIL"))
sys.exit(0 if nfail == 0 else 1)
