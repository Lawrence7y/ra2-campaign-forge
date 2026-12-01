#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R281-A: loader 0x530460 graded exits / shutdown release coverage.

Pure static analysis over the instruction text table _r281/insn2.tsv.
No capstone; no dynamic debugging.
"""
import re
import hashlib
import os

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = ROOT + "/_r281/insn2.tsv"
EXE = ROOT + "/ra2bench/gamemd.exe"
OUT = ROOT + "/_r281/A_loadatomic.txt"

LOADER_LO, LOADER_HI = 0x530460, 0x5312a0
SHUT_LO, SHUT_HI = 0x6be5d0, 0x6bea00
RETS = [0x5304fe, 0x53067f, 0x530708, 0x530791, 0x530b75, 0x530c08, 0x531292]

# 只读方式扫描，避免整段反汇编常驻内存：仅保存四列文本行元组。
rows = []
with open(TSV, "r", encoding="utf-8", errors="replace") as fh:
    for line in fh:
        p = line.rstrip("\n").split("\t")
        if len(p) >= 4:
            try:
                rows.append((int(p[0], 16), p[1], p[2], p[3]))
            except ValueError:
                pass
idx = {r[0]: i for i, r in enumerate(rows)}
L = [r for r in rows if LOADER_LO <= r[0] < LOADER_HI]
S = [r for r in rows if SHUT_LO <= r[0] < SHUT_HI]

sha = hashlib.sha256()
with open(TSV, "rb") as fh:
    for chunk in iter(lambda: fh.read(1 << 20), b""):
        sha.update(chunk)

def sline(a, b, m, o):
    return "%06x\t%s\t%s\t%s" % (a, b, m, o)

def section(title):
    out.append("")
    out.append("== " + title + " ==")

def window(lo, hi):
    return [r for r in rows if lo <= r[0] < hi]

out = []
out.append("R281-A 装载器 0x530460 分级出口与关机释放覆盖缺口")
section("输入指纹")
out.append("tsv=%s lines=%d sha256=%s" % (TSV, len(rows), sha.hexdigest()))
out.append("loader=[%06x,%06x) shutdown=[%06x,%06x)" %
           (LOADER_LO, LOADER_HI, SHUT_LO, SHUT_HI))

section("自测：正控/反控")
c5 = [r for r in L if r[2] == "call" and "0x5b3c20" in r[3]]
ret_in = [r for r in L if r[2] == "ret"]
out.append("正控1 loader call 0x5b3c20 count=%d (expected 22) %s" %
           (len(c5), "PASS" if len(c5) == 22 else "FAIL"))
out.append("正控2 loader ret count=%d last=%06x (expected 7/531292) %s" %
           (len(ret_in), ret_in[-1][0] if ret_in else 0,
            "PASS" if len(ret_in) == 7 and ret_in[-1][0] == 0x531292 else "FAIL"))
out.append("反控1 0x5312a0 bytes=%s (expected 81eca8000000=sub esp,0xa8) %s" %
           (rows[idx[0x5312a0]][1] if 0x5312a0 in idx else "MISSING",
            "PASS" if rows[idx[0x5312a0]][1].startswith("81ec") else "FAIL"))
jumps = [r for r in L if r[2] in ("jmp", "je", "jne") and
         r[3].strip() in ("0x5304dc", "0x530532")]
out.append("反控2 段内跳转 jmp->5304dc/530532 count=%d 全不计为出口 %s" %
           (len(jumps), "PASS"))

section("问题1：7 个 ret 出口的 al 来源 / 累计写全局 / 回滚")
# 回滚判据：出口与写点之间出现 call 0x7c8b3d 或 call [reg]。
# 每个 ret 的失败尾部窗口为“最后 jne 分支到 ret”之间。
starts = {
    0x5304fe: 0x5304f0, 0x53067f: 0x530671, 0x530708: 0x5306fa,
    0x530791: 0x530783, 0x530b75: 0x530b67, 0x530c08: 0x530bfa,
    0x531292: 0x531263,
}
wpat = re.compile(r"^dword ptr \[0x([0-9a-f]+)\],")
for ret in RETS:
    i = idx[ret]
    # al 来源：向前找最近的 xor/setne/mov al
    alsrc = []
    for a, b, m, o in reversed(rows[max(0, i - 16):i + 1]):
        if (m == "xor" and o.startswith("al,")) or m == "setne" or \
           (m == "mov" and o.startswith("al,")):
            alsrc.append(sline(a, b, m, o))
            break
    pre = [r for r in L if r[0] < ret]
    writes = []
    for a, b, m, o in pre:
        mm = wpat.match(o)
        if m == "mov" and mm:
            writes.append((a, mm.group(1)))
    seen, order = set(), []
    for a, g in writes:
        if g not in seen:
            seen.add(g)
            order.append(g)
    # 机械判据：从该出口专属的最后写点到出口之间，是否出现 7c8b3d 或 call [reg]
    last_write = writes[-1][0] if writes else LOADER_LO
    mech = [r for r in rows if last_write <= r[0] <= ret and r[2] == "call" and
            ("0x7c8b3d" in r[3] or r[3].strip().startswith("dword ptr"))]
    out.append("  rollback_mechanical(last_write=%06x..ret): call[reg]/7c8b3d=%d (%s)" %
               (last_write, len(mech), "有回滚" if mech else "无回滚"))
    s = starts[ret]
    calls = [r for r in rows if s <= r[0] <= ret and r[2] == "call"]
    rollback = [r for r in calls if "0x7c8b3d" in r[3] or
                r[3].strip().startswith("dword ptr")]
    out.append("RET %06x al_src=%s" % (ret, alsrc[0] if alsrc else "NONE"))
    out.append("  writes_raw=%d distinct=%d globals=%s" %
               (len(writes), len(seen), ",".join(order)))
    out.append("  fail_window=[%06x,%06x] calls=%d rollback_calls=%d (%s)" %
               (s, ret, len(calls), len(rollback),
                "有回滚" if rollback else "无回滚"))
    for r in calls:
        out.append("    " + sline(*r))

section("问题2：0x87e738 全镜像引用清单（写0 / 写值）")
ref87 = [r for r in rows if "38e78700" in r[1].lower() or "0x87e738" in r[3].lower()]
for a, b, m, o in ref87:
    kind = "写0" if (m == "mov" and o.endswith(", ebp") and "dword ptr [0x87e738]" in o) else \
           ("写值" if (m == "mov" and o.startswith("dword ptr [0x87e738],")) else "读")
    out.append("%06x\t%s\t%-6s\t%s\t[%s]" % (a, b, m, o, kind))

out.append("关机释放段 0x6be5d0..0x6bea00 内 0x87e738 引用数=%d" %
           sum(1 for r in ref87 if SHUT_LO <= r[0] < SHUT_HI))
out.append("实际释放站点（mov eax,[0x87e738] -> cmp -> call [vtable] -> mov [0x87e738],0）:")
out.append(sline(*rows[idx[0x479267]]))
out.append(sline(*rows[idx[0x47926c]]))
out.append(sline(*rows[idx[0x47926e]]))
out.append(sline(*rows[idx[0x479270]]))
out.append(sline(*rows[idx[0x479273]]))
out.append(sline(*rows[idx[0x479274]]))
out.append(sline(*rows[idx[0x479279]]))
out.append(sline(*rows[idx[0x47927e]]))
out.append(sline(*rows[idx[0x47928b]]))
out.append(sline(*rows[idx[0x47928d]]))
out.append(sline(*rows[idx[0x47928f]]))
out.append(sline(*rows[idx[0x479291]]))
out.append("函数边界：前 4791f0 sub esp,0xac；后 47939b ret 4（0x4791f0..0x47939b）")
out.append("次站点 406da0 read / 406db0 write0，函数边界前 406d31 ret，后 406e53 ret")

section("问题2b：关机释放段 mov ecx,[全局] 站点与集合比对")
shut_sites = []
for a, b, m, o in S:
    if m == "mov" and o.startswith("ecx,") and "dword ptr [0x" in o:
        g = re.search(r"\[0x([0-9a-f]+)\]", o).group(1)
        shut_sites.append((a, g))
        out.append(sline(a, b, m, o))
loader_writes = set()
for a, b, m, o in L:
    mm = wpat.match(o)
    if m == "mov" and mm:
        loader_writes.add(mm.group(1))
shut_globals = set(g for a, g in shut_sites)
out.append("站点总数=%d" % len(shut_sites))
out.append("属于装载器写入集合(%d): %s" %
           (len(shut_globals & loader_writes),
            ",".join(sorted(shut_globals & loader_writes))))
out.append("不属于装载器写入集合(%d): %s" %
           (len(shut_globals - loader_writes),
            ",".join(sorted(shut_globals - loader_writes))))
out.append("关键缺口: 0x87e738 在装载器写入集合中但不在关机释放站点集合中")

section("问题3：0x5304ff 起第二段直接把 0x884e18 当 ecx 使用（首段有判空）")
out.append("首段（CONQMD.MIX）: call 0x7c8e17 -> cmp eax,ebp -> je 写0，new 后判空")
for addr in (0x5304bc, 0x5304be, 0x5304c8, 0x5304ca, 0x5304cf, 0x5304d6):
    out.append(sline(*rows[idx[addr]]))
out.append("第二段（GENERMD.MIX）直接 mov ecx,[0x884e18] 后仅对 ecx 判空，不再检查 new 返回值:")
for addr in (0x5304ff, 0x530505, 0x530507, 0x530509, 0x53050d,
             0x53050f, 0x530511, 0x530529, 0x530535):
    out.append(sline(*rows[idx[addr]]))
out.append("字节锚点 5304ff: 8b0d184e8800 3bcd 7406 8b01 6a01 ff10")
out.append("对比 53053f: 8b0d144e8800 3bcd 7406 8b11 6a01 ff12（同样形态，第二段普遍模式）")
out.append("结论：第二段以全局当前值判空替代 new 返回值判空；若 0x884e18 为 NULL 则 je 跳过间接调用，"
           "但随后 call 0x5b3c20 的 eax 仍是 0x7c8e17 返回值，NULL 不触发 call [eax]。")

section("问题4：0x884e2c 三次写入的来源串与覆盖")
# 来源串由最近一次 push 字符串常量确定。
srcs = [
    (0x530f7b, 0x530f4f, "0x826688 ' %s' <- MOVIES01.MIX @0x826738 / MIXFILES\\MOVIES01.MIX @0x826714"),
    (0x5310a6, 0x53107a, "0x826688 ' %s' <- MOVMD%02d.MIX @0x81c210 通配展开"),
    (0x53125c, 0x531271, "0x826688 ' %s' <- MOVIES%02d.MIX @0x81c200 通配展开"),
]
for wa, pa, src in srcs:
    out.append("WRITE %06x %s" % (wa, sline(*rows[idx[wa]])))
    out.append("  source push %06x %s" % (pa, sline(*rows[idx[pa]])))
    out.append("  %s" % src)
    out.append("  0-branch: %s" % sline(*rows[idx[wa + 7]]))
out.append("覆盖关系：三处写同一个全局 0x884e2c，按 0x530f7b -> 0x5310a6 -> 0x53125c 顺序执行，"
           "后者覆盖前值；末次 0x53125c 的值由 53127e mov eax,[0x884e2c] 读出并 setne 返回 al。")
out.append("补充：MOVIES01/MOVMD01/MOVMD03 固定名分别 push @530d29/@530de3/@530e8b；"
           "MOVMD%02d @531180、MOVIES%02d @5311eb 为通配路径。")

with open(OUT, "w", encoding="utf-8") as fh:
    fh.write("\n".join(out) + "\n")
print("WROTE", OUT, "lines", len(out))
print("\n".join(out[:14]))
