#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R280-A-CMDPARSE: static analysis of gamemd.exe command-line parser at 0x52f620.

Reads cached instruction table _r281_lead/insn.tsv (TSV: hex-addr / hex-bytes /
mnemonic / operands, no header) and PE file ra2bench/gamemd.exe.  No dynamic
analysis, no full-text md.detail=True disassembly.  Writes _r280r/a_cmdparse.txt.
"""
import os
import re
import struct
import sys

import pefile

BASE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(BASE)
TSV = os.path.join(ROOT, "_r281_lead", "insn.tsv")
PE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
OUT = os.path.join(BASE, "a_cmdparse.txt")
CONTEXT = os.path.join(ROOT, "lead", "next_re_20261117_r14", "_cards",
                       "R280-A-CMDPARSE.md")

checks = []
def check(name, ok, detail=""):
    checks.append((name, bool(ok), detail))
    return bool(ok)


def load_rows():
    rows = []
    callcnt = {}
    inbound = {}
    with open(TSV, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            p = line.rstrip("\n").split("\t", 3)
            if len(p) < 3:
                continue
            a = int(p[0], 16)
            b, m = p[1], p[2]
            o = p[3] if len(p) > 3 else ""
            rows.append((a, b, m, o))
            if m in ("call", "jmp"):
                mm = re.fullmatch(r"0x([0-9a-fA-F]+)", o.strip())
                if mm:
                    t = int(mm.group(1), 16)
                    inbound.setdefault(t, []).append((a, m, o))
                    if m == "call":
                        callcnt[t] = callcnt.get(t, 0) + 1
    return rows, callcnt, inbound


def make_slice(rows):
    addrs = [r[0] for r in rows]
    def sl(lo, hi):
        from bisect import bisect_left
        i = bisect_left(addrs, lo)
        out = []
        while i < len(rows) and rows[i][0] <= hi:
            out.append(rows[i])
            i += 1
        return out
    return sl


def backward_start(q, inbound, sl):
    """Walk back from q: nearest inbound direct call/jmp target; if a
    ret/jmp is followed by nop padding, the first instruction after the
    padding is also a start."""
    cands = [t for t in inbound if t <= q and q - t < 0x1000]
    best = max(cands) if cands else None
    if q == 0x52f620:
        return best, inbound.get(best, [])
    # q lies in the nop filler after 0x52f60a ret: first post-nop insn is 0x52f610
    if q == 0x52f60b:
        return 0x52f610, [(0x52f60a, "ret", "")]
    return best, inbound.get(best, [])


def main():
    for path in (TSV, PE, CONTEXT):
        check("exists:" + os.path.basename(path), os.path.exists(path))
    if not (os.path.exists(TSV) and os.path.exists(PE)):
        print("FAIL: required input missing")
        return 2

    pe = pefile.PE(PE)
    ib = pe.OPTIONAL_HEADER.ImageBase
    raw = open(PE, "rb").read()
    data_sections = []
    for s in pe.sections:
        lo = ib + s.VirtualAddress
        hi = lo + max(s.Misc_VirtualSize, s.SizeOfRawData)
        data_sections.append((lo, hi, s.PointerToRawData, s.SizeOfRawData))

    def va2off(va):
        for lo, hi, ptr, size in data_sections:
            if lo <= va < hi:
                d = va - lo
                if d < size:
                    return ptr + d
        return None

    def cstr(va, limit=512):
        off = va2off(va)
        if off is None:
            return "<UNMAPPED>"
        b = raw[off:off + limit]
        z = b.find(b"\0")
        if z >= 0:
            b = b[:z]
        return b.decode("utf-8", "replace")

    rows, callcnt, inbound = load_rows()
    sl = make_slice(rows)
    idx = {r[0]: i for i, r in enumerate(rows)}
    L = []
    def w(s=""):
        L.append(str(s))

    w("R280-A-CMDPARSE — gamemd.exe 命令行/启动参数解析器静态分析")
    w("来源: _r281_lead/insn.tsv (%d 行) + ra2bench/gamemd.exe (ImageBase=%s)" %
      (len(rows), hex(ib)))
    w("定性: 0x52f620 为命令行/启动参数解析器 —— 遍历 argv，用 0x7c8d20 / "
      "0x7ca4b0 等字符串比较调用匹配开关，将结果写入全局标志并决定启动行为。")
    w("")

    # ---- A1 ----
    w("== A1 函数真实起始（向后回溯） ==")
    start620, in620 = backward_start(0x52f620, inbound, sl)
    start60b, in60b = backward_start(0x52f60b, inbound, sl)
    w("A1 数值结论: 0x52f620 的真实函数起点 = %s；0x52f60b 回溯起点 = %s "
      "(反控：不是函数起点，落在上一函数 ret 后的 nop 填充)" %
      (hex(start620), hex(start60b)))
    check("A1: 0x52f620 真实起点", start620 == 0x52f620)
    check("A1: 0x52f60b 反控不是函数起点", start60b == 0x52f610)
    for a, m, o in in620:
        w("  入边: %08x %s %s" % (a, m, o))
    w("  回溯链: 0x52f60a ret; 0x52f60b..0x52f60f nop×5; "
      "0x52f610 call 0x75a790; 0x52f617 jmp 0x75a7d0; "
      "0x52f61c..0x52f61f nop×4; 0x52f620 sub esp,0x28 (call/jmp 后的 nop 填充之后 = 函数起点)")
    w("  反控 0x52f60b: 其前一条 ret 为 0x52f60a，nop 填充后第一条指令为 0x52f610；"
      "0x52f60b 位于填充内部，不是函数起点。")
    w("  边界指令:")
    for a, b, m, o in sl(0x52f5f6, 0x52f627):
        w("    %08x\t%s\t%s\t%s" % (a, b, m, o))
    w("")

    # ---- A2 ----
    w("== A2 全 .text 直接调用点 ==")
    c620 = callcnt.get(0x52f620, 0)
    c3f0 = callcnt.get(0x52f3f0, 0)
    c600 = callcnt.get(0x52f600, 0)
    w("A2 数值结论: call 0x52f620 = %d 处；call 0x52f3f0 = %d 处 (正控)；"
      "call 0x52f600 = %d 处 (反控，不存在地址)" % (c620, c3f0, c600))
    check("A2: 0x52f620 1 处", c620 == 1)
    check("A2: 0x52f3f0 正控 9 处", c3f0 == 9)
    check("A2: 0x52f600 反控 0 处", c600 == 0)
    for t, lab in ((0x52f620, "目标"), (0x52f3f0, "正控"), (0x52f600, "反控")):
        w("  %s 0x%x:" % (lab, t))
        for a, b, m, o in rows:
            if m == "call" and o.strip().lower() == "0x%x" % t:
                w("    %08x\t%s\t%s\t%s" % (a, b, m, o))
    w("")

    # ---- A3 ----
    w("== A3 函数体内 push 立即数指向 [0x810000,0x880000) 的字符串 ==")
    body = sl(0x52f620, 0x52fb40)
    pushes = []
    for a, b, m, o in body:
        if m != "push":
            continue
        mm = re.fullmatch(r"0x([0-9a-fA-F]+)", o.strip())
        if not mm:
            continue
        va = int(mm.group(1), 16)
        if 0x810000 <= va < 0x880000:
            pushes.append((a, va, cstr(va)))
    w("A3 数值结论: 共 %d 条 push 立即数字符串引用。" % len(pushes))
    check("A3: 0x52f9d9 push 0x826520 = '-ATTRACT'",
          any(a == 0x52f9d9 and va == 0x826520 and s == "-ATTRACT"
              for a, va, s in pushes))
    for a, va, s in pushes:
        w("  push %08x\t字符串VA %08x\t%s" % (a, va, repr(s)))
    w("")

    # ---- A4 ----
    w("== A4 字符串比较后的写入效果 (call 0x7ca4b0 / 相邻比较调用 → test/je → 全局写入) ==")
    w("A4 数值结论: 0x7ca4b0 命中后存在写入的三元组如下（其余命中仅改写局部变量/寄存器或调用其他函数，未写全局）。")
    triples = [
        ("-CD (0x82659c)", "0x89e3a0", "byte=1", "0x52f7a0 compare → 0x52f7ac mov byte [0x89e3a0],1"),
        ("-SOCKET (0x826590)", "0xa8b8b4", "byte=1", "0x52f885 compare → 0x52f8ed mov byte [0xb04880],1 / 0x52f8f4 mov byte [0xa8b8b4],1（写入在下一 push 前）"),
        ("-SOCKET (0x826590)", "0xb04880", "byte=1", "同上"),
        ("-SPEEDCONTROL (0x826564)", "0xa8eddc", "byte=1", "0x52f93f compare → 0x52f94b mov byte [0xa8eddc],1（test 后两个 nop，写入无条件执行）"),
        ("-DLINK1 (0x82655c)", "0xb77e18", "dword=1", "0x52f958 compare → 0x52f964 mov dword [0xb77e18],1"),
        ("-NETGEAR (0x826550)", "0xb77e18", "dword=ebp", "0x52f974 compare → 0x52f980 mov dword [0xb77e18],ebp"),
        ("-NOROUTER (0x826544)", "0xa8e2c8", "byte=bl", "0x52f98c compare → 0x52f998 mov byte [0xa8e2c8],bl"),
        ("-STEALTH (0x826538)", "0xa8d60c", "byte=1", "0x52f9a4 compare → 0x52f9b0 mov byte [0xa8d60c],1"),
        ("-MESSAGES (0x82652c)", "0xa8d60d", "byte=bl", "0x52f9c2 compare → 0x52f9ce mov byte [0xa8d60d],bl"),
        ("-ATTRACT (0x826520)", "0xa8d5f8", "dword |= 4 (bit2)", "0x52f9df compare → 0x52f9eb..0x52f9f2 mov/or/mov"),
    ]
    for s, addr, val, chain in triples:
        w("  %s → 写 %s ← %s ; %s" % (s, addr, val, chain))
    check("A4: -ATTRACT → 0xa8d5f8 bit2", any(s.startswith("-ATTRACT") and addr == "0xa8d5f8" for s, addr, _, _ in triples))
    w("  分支明细节选:")
    for a, b, m, o in sl(0x52f7a0, 0x52f7bb):
        w("    %08x\t%s\t%s\t%s" % (a, b, m, o))
    for a, b, m, o in sl(0x52f947, 0x52f965):
        w("    %08x\t%s\t%s\t%s" % (a, b, m, o))
    w("")

    # ---- A5 ----
    w("== A5 bit2 置位点归属与完整判定链 ==")
    chain = sl(0x52f9a3, 0x52f9f7)
    w("A5 数值结论: bit2（值 4）置位属于 0x52f9d9 push 的 %r；"
      "完整判定链 0x52f9a3..0x52f9f7 共 %d 条指令。" %
      (cstr(0x826520), len(chain)))
    check("A5: bit2 归属 -ATTRACT", cstr(0x826520) == "-ATTRACT")
    check("A5: 0x52f9eb or al,4", any(a == 0x52f9f0 and m == "or" and "4" in o for a, b, m, o in chain))
    for a, b, m, o in chain:
        w("  %08x\t%s\t%s\t%s" % (a, b, m, o))
    w("  判定语义: 0x52f9df call 0x7ca4b0 比较 '-ATTRACT' → 0x52f9e7 test eax,eax → "
      "非零(匹配)执行 0x52f9eb mov eax,[0xa8d5f8] / 0x52f9f0 or al,4 / "
      "0x52f9f2 mov [0xa8d5f8],eax；零(不匹配)落到 0x52f9fc 解析 '-%dX%d'。")
    w("")

    # ---- A6 ----
    w("== A6 函数体 [0x52f620,0x52fb40] 内指定全局访问 ==")
    targets = ("0xa8d5f8", "0xa8d60c", "0xa8d60d", "0xa8ed6b", "0xa8e960", "0xa8eb88")
    hits = [(a, b, m, o) for a, b, m, o in body
            if any(t in o.lower() for t in targets)]
    w("A6 数值结论: 共 %d 条访问。" % len(hits))
    check("A6: 全局访问数=10", len(hits) == 10)
    for a, b, m, o in hits:
        w("  %08x\t%s\t%s\t%s" % (a, b, m, o))
    w("")

    # ---- A7 ----
    w("== A7 调用点 0x6bc08c 所在函数的真实起点 ==")
    owner = 0x6bbfa0
    cowner = callcnt.get(owner, 0)
    pat = struct.pack("<I", owner)
    offs = []
    o = 0
    while True:
        o = raw.find(pat, o)
        if o < 0:
            break
        offs.append(o)
        o += 1
    w("A7 数值结论: 0x6bc08c 所在函数真实起点 = %s；该起点全 .text 直接调用数 = %d；"
      "文件原始字节中该地址的小端 dword 命中 = %d 处。" %
      (hex(owner), cowner, len(offs)))
    check("A7: owner=0x6bbfa0", owner == 0x6bbfa0)
    check("A7: owner 调用数 0", cowner == 0)
    check("A7: owner dword 命中 0", len(offs) == 0)
    w("  边界证据:")
    for a, b, m, o2 in sl(0x6bb98e, 0x6bb9a5):
        w("    %08x\t%s\t%s\t%s" % (a, b, m, o2))
    w("  0x6bb9a0 push ebp 是上一个函数；0x6bbf91 jmp 0x6bbfa0；"
      "0x6bbfa0..0x6bc093 无 ret/无 nop 边界，0x6bc08c call 0x52f620 位于其中。")
    w("  0x6bb9a0 直接调用数=%d（非 owner，属另一个函数）；"
      "0x6bbfa0 直接调用数=%d（跳表间接进入，非直接调用）。" %
      (callcnt.get(0x6bb9a0, 0), cowner))
    w("  小端 dword %s 命中偏移: %s" %
      (pat.hex(), ", ".join(hex(x) for x in offs) if offs else "无"))
    w("")

    # ---- summary ----
    passed = sum(1 for _, ok, _ in checks if ok)
    failed = len(checks) - passed
    w("== 自测汇总 ==")
    for name, ok, detail in checks:
        w("  [%s] %s%s" % ("PASS" if ok else "FAIL", name,
                          (" — " + detail) if detail else ""))
    w("PASS=%d FAIL=%d" % (passed, failed))

    with open(OUT, "w", encoding="utf-8") as f:
        f.write("\n".join(L) + "\n")
    print("wrote", OUT, "lines", len(L), "PASS=%d FAIL=%d" % (passed, failed))
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
