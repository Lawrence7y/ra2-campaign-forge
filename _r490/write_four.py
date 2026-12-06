#!/usr/bin/env python3
"""R490 disciplined four-piece append + board archive. wx backup, sha/CR assert, atomic write, readback."""
import hashlib, os, sys, time
BASE = "/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14"
BAK = BASE + "/R17_LEAD_BASELINE"
LED = "/home/t628/projects/ra2-campaign-forge/lead/GOAL_THREE_TARGETS_20261018.md"
STAMP = "20261207T0545_R490"

def sha(b): return hashlib.sha256(b).hexdigest()
def load(p): return open(p, "rb").read()
def backup(name, blob):
    path = os.path.join(BAK, f"{STAMP}_{name}.bak")
    with open(path, "xb") as f:
        f.write(blob)
    assert load(path) == blob
    return path

def write_checked(path, old, new, tag, expect_cr, lf_only=False):
    assert sha(old) == sha(load(path)), f"concurrent modification: {path}"
    assert old.count(b"\r") == expect_cr, (path, old.count(b"\r"), expect_cr)
    if lf_only and expect_cr == 0: assert b"\r" not in new, path
    assert new.count(b"\r") == expect_cr, (path, new.count(b"\r"), expect_cr)
    backup(tag, old)
    tmp = path + ".r490tmp"
    with open(tmp, "wb") as f: f.write(new)
    os.replace(tmp, path)
    got = load(path)
    assert got == new and sha(got) == sha(new), f"readback failed: {path}"
    print(f"WROTE {path} {len(old)}->{len(new)} bytes CR={got.count(chr(13).encode())} lines={got.count(bytes([10]))} sha={sha(got)[:16]}")

if os.environ.get("R490_SKIP_BOARD") != "1":
 # 1) Board archive: move first two segments (R433,R434) to archive tail.
board_p = BASE + "/STATUS_BOARD.md"
arch_p = BASE + "/BOARD_ARCHIVE.md"
board = load(board_p); arch = load(arch_p)
assert board.count(b"\r") == 0 and arch.count(b"\r") == 2952
lines = board.splitlines(keepends=True)
# First two segments end before the third '## ' header (line index 14, 0-based).
hdr = [i for i, l in enumerate(lines) if l.startswith(b"## ")]
assert len(hdr) >= 3 and hdr[0] == 0 and hdr[1] == 4 and hdr[2] == 9, hdr[:3]
archived = b"".join(lines[:hdr[2]])
rest = b"".join(lines[hdr[2]:])
new_arch = arch + archived
assert new_arch.count(b"\r") == 2952
write_checked(arch_p, arch, new_arch, "ARCHIVE", 2952)

# 2) Append R490 board record (LF only).
board_rec = (
"## 第 490 轮（2026-12-07）· 安装器第二写者排除与 32 槽字节实证\n"
"- 卡片：2614 A / 2615 B，HY4-free 各申请80轮，实 30轮/15.13min 与 44轮/9.37min，均 succeeded 但有 OVERTIME；产物 _r490/cardA/cardB 的 forensic.py/evidence.json/summary.md。\n"
"- 主会话 _r490/main_recompute.py 30/30 PASS：全文件 dword 扫描 8+8 处，逐址反汇编确认 8 个物理安装器把 0x7e8b38/0x7e8b1c 写入 esi/edi 的 disp0/4，第二写者 0；0x7e8b38 32 槽 31 在 .text、1 出界 0x8007d0，与 0x7e8b1c 共享 18 目标且逐位置相等 0；0x887680/84/88 各 2 命中，0x4104c0 读三全局写本对象 +0/+4/+8，未见跨表消费者。\n"
"- 分类标签（const-stub/method/reset/thunk）为启发式，主会话独立解码得 20/5/6/1+1 与卡片 16/10/4/1+1 不一致，不作硬事实；客观字节、首个 ret、共享目标与全局引用均复算一致。\n"
"- 看板归档 R433/R434 两段后 254 行追加本段 259 行；未改 EXE/FACT_INDEX/判据，未启动 gamemd.exe，无整段 detail，无孤儿。\n"
).encode()
new_board = rest + board_rec
assert new_board.count(b"\r") == 0
write_checked(board_p, board, new_board, "BOARD", 0, lf_only=True)
assert new_board.count(b"\n") <= 300

# 3) R14_COMMON section 2.778 (LF only).
r14_p = BASE + "/R14_COMMON.md"
r14 = load(r14_p)
r14_rec = (
"\n## 2.778 · R490 安装器第二写者排除与 0x7e8b38 32 槽字节实证（2026-12-07）\n"
"游戏代码问题：两张函数表 0x7e8b38/0x7e8b1c 的相邻 disp0/4 写入是否只在 R489 的 8 个安装器，以及 32 槽能否与 25 槽按客观字节事实比较。区分观察：全文件 dword 原始出现次数、逐址反汇编写者、表槽目标集合与全局三重态引用。\n"
"实测：EXE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，size 4825360，ImageBase 0x400000；两常量各 8 处原始 dword，逐址反汇编得 8 个物理安装器（0x4d088d/0x4d0909/0x4d0a06/0x4d0cb2/0x4d0fa5/0x4d140e/0x4d1663/0x4d255c）写 esi/edi 的 disp0=0x7e8b38、disp4=0x7e8b1c，第二写者 0。\n"
"0x7e8b38 32 槽：31 目标在 .text、1 出界 0x8007d0；与 0x7e8b1c 25 槽共享 18 个精确目标 VA、逐位置相等 0；25 槽 24 在 .text。首字节 32 槽 600241000003410010034100d0274d00，25 槽 e0054100f00541000006410010024100。\n"
"全局三重态 0x887680/0x887684/0x887688 各 2 命中：0x410112/117/11c 写、0x4104c4/ce/d7 在 0x4104c0 读并写本对象 +0/+4/+8；0x4104f0/0x410540 无全局引用，未见读一表写另一表的消费者。\n"
"结论：安装器是静态可辨的唯一两表相邻写入族；两接口是否属于同一运行时对象、后续 mov reg,[base+0/4] 是否消费这些精确对象静态不可判，留 win-main。槽家族标签为启发式，不同脚本得 20/5/6/1+1 与 16/10/4/1+1，不作硬事实。反控：shift+1/shift+2/deadbeef 全 0；主会话规则 D 复算 30/30 PASS。\n"
).encode()
write_checked(r14_p, r14, r14 + r14_rec, "R14", 1081, lf_only=True)

# 4) Ledger section §1824.
led = load(LED)
led_rec = (
"\n## §1824 · R490 安装器第二写者排除与 0x7e8b38 槽体字节实证\n"
"- R490 两张 HY4-free 执行卡 2614/2615（各申请80轮，实 30/44 轮，均 OVERTIME）落 _r490/cardA/cardB；主会话独立复算 _r490/main_recompute.py 30/30 PASS。\n"
"- 全文件 dword 原始扫描：0x7e8b38 与 0x7e8b1c 各 8 处，逐址反汇编确认 8 个物理安装器写相同 esi/edi 基址 disp0/disp4，无第二写者、无其它基址寄存器。\n"
"- 0x7e8b38 32 槽 31 在 .text（slot25=0x8007d0 出界），与 0x7e8b1c 共享 18 目标、逐位置相等 0；全局 0x887680/84/88 各 2 命中，0x4104c0 读三全局写本对象 +0/+4/+8，未见跨表消费者。\n"
"- 槽家族标签依脚本而异（20/5/6/1+1 对 16/10/4/1+1），仅作参考；两表是否同一运行时对象静态不可判。未改 EXE/FACT_INDEX/判据，未启动 gamemd.exe，无整段 detail，无孤儿。\n"
).encode()
write_checked(LED, led, led + led_rec, "LED", 337, lf_only=True)

# 5) LEAD_LOCK with strict header.
lock_p = "/home/t628/projects/ra2-campaign-forge/lead/LEAD_LOCK"
lock = load(lock_p)
lock_rec = (
"\n## AEA · R17 第 490 轮（2026-12-07）· 安装器第二写者排除与 32 槽字节实证\n"
"- 卡 2614/2615 HY4-free 各申请80轮，实 30轮/15.13分与 44轮/9.37分，均 succeeded 带 OVERTIME；产物 _r490/cardA、cardB。\n"
"- 主会话复算 30/30 PASS：8 个物理安装器写 esi/edi 基址 disp0=0x7e8b38/disp4=0x7e8b1c，第二写者 0；32 槽 31 在 .text、1 出界，与 25 槽共享 18 目标、逐位置 0；0x887680/84/88 各 2 命中且仅 0x4104c0 读三全局，无跨表消费者。\n"
"- 启发式槽分类不作硬事实；两接口运行时同一性仍留 win-main。四件套 wx 备份+sha/CR 断言追加；看板归档 2 段后 259 行；未改 EXE/FACT_INDEX/判据，未启动 gamemd.exe，无整段 detail，无孤儿。\n"
).encode()
write_checked(lock_p, lock, lock + lock_rec, "LOCK", 137, lf_only=True)

print("ALL_FOUR_PIECES_WRITTEN")
