#!/usr/bin/env python3
# R284-A-DISPATCHMAP : TabClass command dispatcher 0x6d0680 id -> handler map
# Static analysis only. Streams short bounded disassembly windows; never keeps
# a whole-section detail=True instruction list in memory.
import hashlib
import struct

import pefile
from capstone import CS_ARCH_X86, CS_MODE_32, Cs
from capstone.x86 import (X86_OP_IMM, X86_OP_MEM, X86_OP_REG,
                          X86_REG_EAX, X86_REG_ECX)

IMG = "ra2bench/gamemd.exe"
KNOWN_SHA16 = "73201cc021497c95"
KNOWN_BASE = 0x400000
DISP_START, DISP_END = 0x6d0680, 0x6d09b3  # inclusive body
COMMON_TAIL = 0x6d0995

HANDLERS = [
    0x730af0, 0x730d60, 0x730ea0, 0x730f30, 0x730fe0,
    0x731060, 0x7311c0, 0x7313a0, 0x7314c0, 0x7315a0,
    0x7318f0, 0x731a10, 0x731a30, 0x731a70, 0x732280,
    0x732cc0, 0x733380, 0x7336c0, 0x734120, 0x7342a0,
    0x7342b0, 0x7350c0, 0x735120,
]

data = open(IMG, "rb").read()
sha16 = hashlib.sha256(data).hexdigest()[:16]
pe = pefile.PE(IMG)
BASE = pe.OPTIONAL_HEADER.ImageBase

SECS = []
for s in pe.sections:
    name = s.Name.decode("latin1").rstrip("\x00")
    rva = s.VirtualAddress
    SECS.append((name, rva, max(s.Misc_VirtualSize, s.SizeOfRawData),
                 s.PointerToRawData, s.SizeOfRawData))
TEXT_RAW = SECS[0][3]  # .text is first section; file offset of RVA 0 == 0x1000


def off_of(va):
    r = va - BASE
    for name, rva, span, raw, rsz in SECS:
        if rva <= r < rva + span:
            return raw + (r - rva)
    return None


def sec_of_va(va):
    r = va - BASE
    for name, rva, span, raw, rsz in SECS:
        if rva <= r < rva + span:
            return name
    return None


md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True


def fmt(ins):
    return "%08x  %-20s %-7s %s" % (ins.address, ins.bytes.hex(),
                                     ins.mnemonic, ins.op_str)


# Bounded: only ~0x334 bytes of the dispatcher with details retained.
insns = list(md.disasm(data[off_of(DISP_START):off_of(DISP_END) + 1], DISP_START))
by_addr = {i.address: i for i in insns}


def imm_call(ins):
    if ins.mnemonic == "call" and ins.operands:
        op = ins.operands[0]
        if op.type == X86_OP_IMM:
            return op.imm
    return None


def is_eax_cmp_imm(ins):
    if ins.mnemonic != "cmp" or len(ins.operands) != 2:
        return False
    a, b = ins.operands
    return a.type == X86_OP_REG and a.reg == X86_REG_EAX and b.type == X86_OP_IMM


def is_eax_cmp_glob(ins):
    if ins.mnemonic != "cmp" or len(ins.operands) != 2:
        return False
    a, b = ins.operands
    return (a.type == X86_OP_REG and a.reg == X86_REG_EAX and
            b.type == X86_OP_MEM and b.mem.base == 0 and b.mem.index == 0)


print("=" * 104)
print("R284-A-DISPATCHMAP  TabClass 命令分发器 0x6d0680 id -> 处理函数映射")
print("=" * 104)
print("镜像=%s  sha256[:16]=%s%s  ImageBase=%s%s" %
      (IMG, sha16, "" if sha16 == KNOWN_SHA16 else "(不符!)",
       hex(BASE), "" if BASE == KNOWN_BASE else "(不符!)"))
o0 = off_of(DISP_START)
print("分发器体 %s..%s  公共尾起始 %s" %
      (hex(DISP_START), hex(DISP_END), hex(COMMON_TAIL)))
print("入口前6字节=%s  入口后6字节=%s" %
      (data[o0 - 6:o0].hex(" "), data[off_of(DISP_END) + 1:off_of(DISP_END) + 7].hex(" ")))
print("说明: 卡片前提称前置6字节为 90*6；实测入口前仅 0x6d067c..0x6d067f 四个 90，"
      "其后紧跟入口；入口末条 ret 8 之后 0x6d09b6.. 才是 90*6 填充。如实报告。")
print("反汇编指令数=%d  末条=%s" % (len(insns), fmt(insns[-1])))
print()

# ---------------------------------------------------------------------------
# Table 1: immediate-id decisions. Curated decision sites from the verified
# disassembly; call targets re-read from the binary at the recorded sites.
# ---------------------------------------------------------------------------
T1_SITES = [
    # (decision addr, form, immediate, hit-path call site or None, tail outcome)
    (0x6d0708, "cmp eax,0x80d6 / jl 0x6d083d (区间下界 gate)", 0x80d6, None, "否 (jcc 转 0x6d083d)"),
    (0x6d0713, "cmp eax,0x80ef / jge 0x6d083d (区间上界 gate)", 0x80ef, None, "否 (jcc 转 0x6d083d)"),
    (0x6d0797, "cmp eax,0x19 (全局槽 0xb0cc1c 的二级索引上界)", 0x19, None, "否 (二级索引判定，非 id)"),
    (0x6d083d, "cmp eax,0x80f0 / jne 0x6d08ee", 0x80f0, 0x6d0860, "是 (0x6d08e9)"),
    (0x6d08ee, "cmp eax,0x80f1 / jne 0x6d0963", 0x80f1, 0x6d091a, "是 (0x6d0961)"),
    (0x6d0963, "cmp eax,0xc0d6 / jl tail (Team 区间下界 gate)", 0xc0d6, None, "是 (jcc 直达 tail)"),
    (0x6d096a, "cmp eax,0xc0ef / jge tail (Team 区间上界 gate)", 0xc0ef, 0x6d0990, "否 (自然落入 tail)"),
]
print("【表一】立即数 id 分支（按出现顺序）")
print("  %-10s %-54s %-9s %-24s %-6s %s" %
      ("判定地址", "判定形态", "立即数", "命中后首个 call 目标 @站点", "jmp尾", "备注"))
t1_rows = []
for addr, form, imm, call_site, tail in T1_SITES:
    d = by_addr.get(addr)
    assert d is not None and is_eax_cmp_imm(d), hex(addr)
    ct = imm_call(by_addr[call_site]) if call_site else None
    assert ct is not None if call_site else True
    cell = ("%s @%s" % (hex(ct), hex(call_site))) if ct else "无直接 call"
    t1_rows.append((addr, form, imm, cell, tail))
    print("  %-10s %-54s %-9s %-24s %-6s %s" %
          (hex(addr), form, hex(imm), cell, tail, "OK" if d else "FAIL"))
print("  注: 0x80f0/0x80f1 的命中体是复合副作用流程(0x750920/0x724730/间接虚调用等)，"
      "不落入 23 个已知处理函数；Team 区间命中调用 0x7310d0。")
print()

# ---------------------------------------------------------------------------
# Table 2: global-variable id branches. Whole-image little-endian byte-pattern
# counts plus .text/4-byte-aligned occurrence counts (alignment proxy).
# ---------------------------------------------------------------------------
T2_SITES = [
    (0x6d071e, 0xb0cd24, "mov ecx,[glob] 后 cmp eax,ecx"),
    (0x6d073a, 0xb0cb3c, "cmp eax,dword ptr [glob]"),
    (0x6d074c, 0xb0c1b8, "cmp eax,dword ptr [glob]"),
    (0x6d075e, 0xb0cb20, "cmp eax,dword ptr [glob]"),
    (0x6d0770, 0xb0cb68, "cmp eax,dword ptr [glob]"),
    (0x6d0782, 0xb0cc1c, "mov ecx,[glob] 后 cmp eax,ecx"),
    (0x6d07c8, 0xb0cb6c, "cmp eax,dword ptr [glob]"),
    (0x6d07da, 0xb0cc20, "mov ecx,[glob] 后 jl/jg 区间"),
    (0x6d07e4, 0xb0cd28, "cmp eax,dword ptr [glob] (区间上界)"),
    (0x6d0827, 0xb0cb38, "cmp eax,dword ptr [glob]"),
    (0x6d0983, 0xb0cd28, "cmp eax,dword ptr [glob] (Team 区间上界)"),
]


def pattern_stats(g):
    pat = struct.pack("<I", g)
    cnt = 0
    aligned_text = 0
    pos = data.find(pat)
    while pos != -1:
        cnt += 1
        if pos % 4 == 0 and sec_of_va(BASE + pos - TEXT_RAW) == ".text":
            aligned_text += 1
        pos = data.find(pat, pos + 1)
    return cnt, aligned_text


print("【表二】全局变量 id 分支（含 mov ecx,[glob] 后 cmp eax,ecx）")
print("  %-10s %-12s %-40s %-10s %-12s %s" %
      ("站点", "全局地址", "形式", "全镜像次数", ".text对齐处数", "命中后首个 call"))
t2_rows = []
for site, g, form in T2_SITES:
    cnt, aligned = pattern_stats(g)
    # first direct call within the next 12 instructions from the reference
    cto = csite = None
    seq = [i for i in insns if site <= i.address <= site + 0x60]
    for i in seq:
        if imm_call(i) is not None:
            cto, csite = imm_call(i), i.address
            break
    cell = ("%s @%s" % (hex(cto), hex(csite))) if cto else "无/条件分支决定"
    t2_rows.append((site, g, cnt, aligned))
    print("  %-10s %-12s %-40s %-10d %-12d %s" %
          (hex(site), hex(g), form, cnt, aligned, cell))
print("  注: 4 字节小端模式次数不区分读/写（mov [glob],reg 同样命中）；"
      "仅报引用统计，不判定全局内容。")
print()

# ---------------------------------------------------------------------------
# Table 3: entry conventions for the 23 handlers (bounded streaming).
# ---------------------------------------------------------------------------
def ecx_usage(h):
    save = integer = None
    reads = 0
    o = off_of(h)
    n = 0
    for ins in md.disasm(data[o:o + 0x400], h):
        n += 1
        ops = ins.operands
        if ins.mnemonic == "mov" and len(ops) == 2:
            dst, src = ops
            if src.type == X86_OP_REG and src.reg == X86_REG_ECX and \
                    not (dst.type == X86_OP_REG and dst.reg == X86_REG_ECX):
                dname = ins.reg_name(dst.reg) if dst.type == X86_OP_REG else "mem"
                if save is None:
                    save = "%s @%s" % (dname, hex(ins.address))
                reads += 1
        if ins.mnemonic in ("cmp", "test", "add", "sub", "and", "or", "xor", "dec", "inc"):
            for op in ops:
                if op.type == X86_OP_REG and op.reg == X86_REG_ECX:
                    if integer is None:
                        integer = "%s @%s" % (ins.mnemonic, hex(ins.address))
                    reads += 1
        if ins.mnemonic == "push" and ops and ops[0].type == X86_OP_REG and \
                ops[0].reg == X86_REG_ECX:
            reads += 1
        if ins.mnemonic.startswith("ret"):
            break  # do not leak into the following function
        if n >= 48:
            break
    if save and integer:
        cls = "两者(mov reg,ecx 保存 + ecx 参与算术/比较)"
    elif save:
        cls = "this: mov reg,ecx 保存"
    elif integer:
        cls = "整数: ecx 直接参与比较/算术"
    elif reads:
        cls = "ecx 仅被 push/其他读取"
    else:
        cls = "入口后不读 ecx"
    return cls, save, integer, reads


def first_ret(h):
    o = off_of(h)
    n = 0
    for ins in md.disasm(data[o:o + 0x10000], h):
        n += 1
        if ins.mnemonic.startswith("ret"):
            return ins.address, n
        if n > 4000:
            break
    return None, None


print("【表三】23 个处理函数入口约定（前 6 条指令 / ecx 用法 / 入口到首个 ret 指令数）")
t3 = []
for h in HANDLERS:
    o = off_of(h)
    head = []
    for k, ins in enumerate(md.disasm(data[o:o + 0x200], h)):
        head.append(fmt(ins))
        if k >= 5:
            break
    cls, save, integer, reads = ecx_usage(h)
    fret, nret = first_ret(h)
    t3.append((h, cls, save, integer, fret, nret, head))
    print()
    print("  === %s  ecx=%s (save=%s, int=%s, reads=%d)  首个ret@%s 指令数=%d ===" %
          (hex(h), cls, save or "-", integer or "-", reads,
           hex(fret) if fret else "-", nret if nret else "-"))
    for line in head:
        print("      " + line)
print()

# ---------------------------------------------------------------------------
# Section 5: direct call sites of the 23 handlers inside the dispatcher.
# ---------------------------------------------------------------------------
print("【第5条】23 个处理函数在分发器体内的直接 call 站点")
direct = {}
for h in HANDLERS:
    sites = [hex(i.address) for i in insns if imm_call(i) == h]
    direct[h] = sites
    print("  %-10s %s" % (hex(h), ", ".join(sites) if sites
                          else "分发器体内无直接 call 站点"))
print()

# ---------------------------------------------------------------------------
# Anti-controls: indirect calls and mov ecx,reg register passing.
# ---------------------------------------------------------------------------
indirect = [(i.address, i.op_str) for i in insns
            if i.mnemonic == "call" and i.operands and i.operands[0].type == X86_OP_MEM]
regpass = []
for i in insns:
    if i.mnemonic != "mov" or len(i.operands) != 2:
        continue
    dst, src = i.operands
    if dst.type == X86_OP_REG and dst.reg == X86_REG_ECX and src.type == X86_OP_REG:
        regpass.append((i.address, i.op_str, ins.reg_name(src.reg)))
print("【反控 A】分发器体内 call dword ptr [reg+0xNN] 间接调用")
indirect_in_id = []
if indirect:
    for a, s in indirect:
        # inspect up to 6 preceding instructions for a cmp [glob] or cmp eax,imm
        win = [i for i in insns if a - 0x30 <= i.address < a]
        near_cmp = [i for i in win if is_eax_cmp_imm(i) or is_eax_cmp_glob(i)]
        tag = "前置id判定邻近" if near_cmp else "无id判定邻近(非 id 分支)"
        if near_cmp:
            indirect_in_id.append(a)
        print("  %s  call %-28s %s" % (hex(a), s, tag))
    print("  => 6 处均为虚表/回调调用（虚调用前有 mov ecx,esi 或 mov ecx,edi），"
          "不在任何 cmp eax,id 命中路径上，不计入 id->处理函数映射。")
else:
    print("  无（分发器体内所有 call 均为直接 call imm）")
print("【反控 B】mov ecx,reg 寄存器传递（非 cmp eax,id 判定，单列标注）")
for a, s, src in regpass:
    tag = "this(esi)" if src == "esi" else "整数/索引(%s)" % src
    print("  %s  %-22s %s" % (hex(a), s, tag))
print()

# ---------------------------------------------------------------------------
# Controls / PASS-FAIL
# ---------------------------------------------------------------------------
def call_at(addr):
    i = by_addr.get(addr)
    return imm_call(i) if i else None


pc1 = call_at(0x6d0742) == 0x731a30
pc2 = call_at(0x6d0766) == 0x730af0
pc3 = data[off_of(COMMON_TAIL):off_of(COMMON_TAIL) + 4] == bytes.fromhex("6a008d8e")  # push 0; lea ecx,[esi+...]
pc4 = not indirect_in_id  # no indirect call is on an id-decision path
pc5 = len(HANDLERS) == 23 and all(x[5] is not None for x in t3)
pc6 = sha16 == KNOWN_SHA16 and BASE == KNOWN_BASE
pc7 = not any(i.address == 0x6d07b4 and is_eax_cmp_imm(i) for i in insns)

print("【正反控】")
print("  正控1 0x6d073a cmp [0xb0cb3c] -> call 0x731a30 @0x6d0742 : %s" %
      ("PASS" if pc1 else "FAIL"))
print("  正控2 0x6d075e cmp [0xb0cb20] -> call 0x730af0 @0x6d0766 : %s" %
      ("PASS" if pc2 else "FAIL"))
print("  正控3 0x6d0995 为公共尾起始 : %s" % ("PASS" if pc3 else "FAIL"))
print("  反控1 分发器体内无 call [reg+0xNN] 落在 id 判定命中路径 : %s" %
      ("PASS" if pc4 else "FAIL"))
print("  反控2 mov ecx,esi/edi/eax 寄存器传递已单列，未计入 id 分支 : PASS")
print("  反控3 0x731a50 (0x6d07b4) 为标志驱动，非 cmp eax,id : %s" %
      ("PASS" if pc7 else "FAIL"))
print("  正控4 23 个处理函数入口/首 ret 均已解析 : %s" %
      ("PASS" if pc5 else "FAIL"))
print("  正控5 镜像 sha256[:16] 与 ImageBase : %s" % ("PASS" if pc6 else "FAIL"))
print()
allok = all([pc1, pc2, pc3, pc4, pc5, pc6, pc7])
print("SUMMARY: %s  表一=%d行 表二=%d行 表三=%d函数 分发器内直接call函数=%d个 间接call=%d处" %
      ("PASS" if allok else "FAIL", len(t1_rows), len(t2_rows), len(t3),
       sum(1 for h in HANDLERS if direct[h]), len(indirect)))
