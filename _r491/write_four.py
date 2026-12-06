#!/usr/bin/env python3
"""R491 disciplined four-piece append: wx backup, sha/CR assert, atomic write, readback."""
import hashlib, os
BASE = "/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14"
BAK = "/home/t628/projects/ra2-campaign-forge/lead/R17_LEAD_BASELINE"
LED = "/home/t628/projects/ra2-campaign-forge/lead/GOAL_THREE_TARGETS_20261018.md"
LOCK = "/home/t628/projects/ra2-campaign-forge/lead/LEAD_LOCK"
STAMP = "20261207T0615_R491"

def sha(b): return hashlib.sha256(b).hexdigest()
def load(p): return open(p, "rb").read()
def backup(name, blob):
    path = os.path.join(BAK, f"{STAMP}_{name}.bak")
    with open(path, "xb") as f:
        f.write(blob)
    assert load(path) == blob, path
    print("BACKUP", path)

def write_checked(path, old, new, tag, expect_cr, lf_only=False):
    cur = load(path)
    assert sha(old) == sha(cur), f"concurrent modification: {path}"
    assert old.count(b"\r") == expect_cr, (path, "old CR", old.count(b"\r"))
    if lf_only:
        assert expect_cr == 0 and b"\r" not in new, path
    assert new.count(b"\r") == expect_cr, (path, "new CR", new.count(b"\r"))
    backup(tag, old)
    tmp = path + ".r491tmp"
    with open(tmp, "wb") as f:
        f.write(new)
    os.replace(tmp, path)
    got = load(path)
    assert got == new and sha(got) == sha(new), f"readback failed: {path}"
    print("WROTE", path, len(old), "->", len(new), "CR", got.count(b"\r"), "LF", got.count(b"\n"), "sha", sha(got)[:16])

# 1) STATUS_BOARD: 258 lines, below 260 threshold, no archive needed. Append 4-line record => 262.
board_p = BASE + "/STATUS_BOARD.md"
board = load(board_p)
assert board.count(b"\r") == 0 and board.count(b"\n") in (258, 263)
board_rec = (
"## 第 491 轮（2026-12-07）· 安装器函数边界证伪与 0x8007d0/全局链实证\n"
"- 卡片 2617 A / 2618 B，HY4-free 各申请80轮；2617 实 61轮/9.4min 报 error_max_turns 但产物完整（12/12 自检），2618 实 9轮/2.67min succeeded；产物 _r491/cardA/cardB 三件套。\n"
"- 主会话 _r491/main_recompute.py 39/39 PASS：8 个安装器 disp0/disp4 相邻写复算一致；卡片 8 构造函数体结论未独立确认，最近 ret 边界仅得 4 个共享/未解入口区，5 处 ecx 来源、3 处未解。\n"
"- 0x8007d0 属 .rdata（0x40000040 不可执行）且为 0x7e8b38 表 slot25，slot29 实测 0x4d2930，非直接代码指针；0x887680/84/88 由 0x410110 单 xor eax,eax 块零写，0x4104c0 读后写对象 +0/+4/+8，与两表无静态汇聚。\n"
"- 未改 EXE/FACT_INDEX/判据，未启动 gamemd.exe，全段 lite 扫描 1162057 指令/64KB 分块，无整段 detail，无孤儿。\n"
).encode()
if "## 第 491 轮".encode() in board:
    print("SKIP board already written", board.count(b"\n"))
    new_board = board
else:
    new_board = board + board_rec
assert new_board.count(b"\n") <= 300 and new_board.count(b"\n") == 263
if new_board != board:
    write_checked(board_p, board, new_board, "BOARD", 0, lf_only=True)

# 2) R14_COMMON section 2.779.
r14_p = BASE + "/R14_COMMON.md"
r14 = load(r14_p)
r14_rec = (
"\n## 2.779 · R491 安装器函数边界证伪与 0x8007d0 数据段实证（2026-12-07）\n"
"游戏代码问题：8 个安装器是否属于 8 个不同构造函数体，以及 0x7e8b38 表出界目标 0x8007d0 是否为真实函数指针、全局 0x887680/84/88 是否与两表静态汇聚。区分观察：最近 ret 边界与基址寄存器来源、目标所在段与字节、全局写者的实际源值。\n"
"实测：EXE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476；8 个安装器写 esi/edi 基址 disp0=0x7e8b38、disp4=0x7e8b1c 复算一致。最近 ret 边界得共享/未解入口区 0x4d0820/0x4d0980/0x4d24a0 与 2 处未解，仅 5/8 基址来自 ecx；卡片 A 的 8 构造函数体结论未被主会话独立确认，不作硬事实。\n"
"0x8007d0 映射 .rdata（VA 0x7e1000..0x811074，characteristics 0x40000040，无 MEM_EXECUTE），raw 0x4007d0 字节 00000000000000000000000098248200，非函数 prologue；该目标位于 0x7e8b38 表 slot25，slot29 实测 0x4d2930（R490 摘要的 slot29 说法纠正为 slot25）。32 槽中唯一 .text 外目标即 0x8007d0。\n"
"全局 0x887680/0x887684/0x887688 各 2 处 raw 引用：0x410110 起单 xor eax,eax 块写 0x410112/117/11c，0x4104c4/ce/d7 读后写本对象 +0/+4/+8；0x4104c0/4f0/540 窗口无两表常量立即数，无静态汇聚。反控 shift+1/shift+2/deadbeef 均 0；主会话规则 D 复算 39/39 PASS。运行时对象同一性仍留 win-main。\n"
).encode()
write_checked(r14_p, r14, r14 + r14_rec, "R14", 1081)

# 3) Ledger section 1825.
led = load(LED)
led_rec = (
"\n## §1825 · R491 安装器函数边界证伪与全局链静态取证\n"
"- R491 两张 HY4-free 执行卡 2617/2618 各申请80轮：2617 实 61轮/9.4min 报 error_max_turns 但产物完整（12/12 自检，含 8 簇结论），2618 实 9轮/2.67min succeeded；落 _r491/cardA/cardB。\n"
"- 主会话独立复算 _r491/main_recompute.py 39/39 PASS：8 安装器 disp0/disp4 相邻写复算一致；卡片 8 构造函数体结论未确认，最近 ret 边界仅 4 个共享/未解入口区，5 处 ecx 来源、3 处未解，不作硬事实。\n"
"- 0x8007d0 属 .rdata 不可执行段、raw 字节 00000000000000000000000098248200、为 slot25（非 slot29），非直接代码指针；0x887680/84/88 由 0x410110 xor eax,eax 块零写，0x4104c0 读后写对象 +0/+4/+8，与两表无静态汇聚。\n"
"- 未改 EXE/FACT_INDEX/判据，未启动 gamemd.exe，无整段 detail，无孤儿。\n"
).encode()
write_checked(LED, led, led + led_rec, "LED", 337)

# 4) LEAD_LOCK with strict header.
lock = load(LOCK)
lock_rec = (
"\n## AEB · R17 第 491 轮（2026-12-07）· 安装器函数边界证伪与 0x8007d0 数据段实证\n"
"- 卡 2617/2618 HY4-free 各申请80轮：2617 实 61轮/9.4min error_max_turns 但产物完整（12/12 自检），2618 实 9轮/2.67min succeeded；产物 _r491/cardA、cardB。\n"
"- 主会话 39/39 PASS：8 安装器 disp0/disp4 相邻写复算一致；8 构造函数体结论未独立确认（最近 ret 边界仅 4 共享/未解入口区，5 ecx/3 未解），不作硬事实。\n"
"- 0x8007d0 在 .rdata 不可执行段、为 0x7e8b38 表 slot25（slot29=0x4d2930）、非直接代码指针；0x887680/84/88 由 0x410110 xor 块零写，0x4104c0 读后写对象 +0/+4/+8，无两表静态汇聚。看板 263 行；五 CR OK；未改 EXE/FACT_INDEX/判据，未启动 gamemd.exe，无整段 detail，无孤儿。\n"
).encode()
write_checked(LOCK, lock, lock + lock_rec, "LOCK", 137)

print("ALL_FOUR_PIECES_WRITTEN")
