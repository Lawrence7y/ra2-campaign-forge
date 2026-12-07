#!/usr/bin/env python3
"""R494 disciplined four-piece append with wx backups, sha/CR asserts and readback."""
import hashlib, os
from pathlib import Path

BASE = Path('/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14')
BAK = Path('/home/t628/projects/ra2-campaign-forge/lead/R17_LEAD_BASELINE')
STAMP = '20261207_R494_FINAL'

def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()

def load(p: Path) -> bytes:
    return p.read_bytes()

def backup(name: str, blob: bytes):
    path = BAK / f'{STAMP}_{name}.bak'
    with path.open('xb') as f:
        f.write(blob)
    assert load(path) == blob
    print('BACKUP', path)

def write_checked(path: Path, old: bytes, new: bytes, tag: str, expect_cr: int, lf_only=False):
    cur = load(path)
    assert sha(old) == sha(cur), f'concurrent modification: {path}'
    assert old.count(b'\r') == expect_cr, (path, 'old CR', old.count(b'\r'))
    if lf_only:
        assert expect_cr == 0 and b'\r' not in new
    assert new.count(b'\r') == expect_cr, (path, 'new CR', new.count(b'\r'))
    backup(tag, old)
    tmp = path.with_suffix(path.suffix + '.r494tmp')
    with tmp.open('wb') as f:
        f.write(new)
    os.replace(tmp, path)
    got = load(path)
    assert got == new and sha(got) == sha(new)
    print('WROTE', path, len(old), '->', len(new), 'CR', got.count(b'\r'), 'LF', got.count(b'\n'), 'sha', sha(got)[:16])

# 1) STATUS_BOARD: current 257 lines, append 5 lines -> 262, no archive needed.
bp = BASE / 'STATUS_BOARD.md'
board = load(bp)
assert board.count(b'\r') == 0 and board.count(b'\n') == 257, (board.count(b'\r'), board.count(b'\n'))
board_rec = (
"## 第 494 轮（2026-12-07）· 无直接边安装器段与 0x7e8bc0 第二虚表、0x6c5fcc 上层 ecx 链\n"
"- 卡 2626 HY4-free 请80/实46轮8.05分（轻微 OVERTIME），succeeded，_r494/cardA 三件套自带 18/18；卡 2627 请80/实32轮7.53分，succeeded，_r494/cardB 三件套自带 18/18。\n"
"- 主会话 _r494/main_recompute.py 40/40 PASS：0x4d1855 写 mov [edi+0x5c],0x7e8bc0（c7475cc08b7e00），仅区间 [6] 有到第二 vtable 的静态边；[0]/[1] 无 E8/字面边到 0x4d2db0。\n"
"- 0x7e8bc0 16 槽前 7 个 .text 地址、后 9 个数据，与两表 39 目标并集交集仅 0x4d29b0，三表槽范围不重叠；0x7e8bc0 E8 入站 0，绝对 dword 引用 4。\n"
"- 0x4d08b0 唯一直接调用者 0x6c5fcc，0x6c5fcc E8 入站 0；严格体 19 字节透传入参 ecx，上层 0x6c5f90 在 call 前 14 字节 push 0x78/call 0x7c8e17/mov ecx,eax，H2 部分支持、H3 优先。\n"
"- 判定 A：H1_STATIC_REACHABLE（仅 [6] 支撑，H3 残差）；B：H1 未证、H2 部分支持、H3 优先。未改 EXE/FACT_INDEX/check_disc.py/判据，未启动 gamemd.exe，无整段 detail，无孤儿。\n"
).encode()
new_board = board + board_rec
assert new_board.count(b'\n') <= 300 and new_board.count(b'\r') == 0
write_checked(bp, board, new_board, 'BOARD', 0, lf_only=True)

# 2) R14_COMMON section 2.782.
r14p = BASE / 'R14_COMMON.md'
r14 = load(r14p)
assert r14.count(b'\r') == 1081
assert b'## 2.782' not in r14
r14rec = (
"\n## 2.782 · R494 无直接边安装器段与 vtable/ecx 链取证（2026-12-07）\n"
"游戏代码问题：R493 证 0x4d2db0 五个 E8 调用者分布安装器区间 [2,3,4,5,7]，区间 [0,1,6] 无直接边且函数写 0x7e8bc0；这些无直接边段是否经静态间接边接入第二 vtable，0x4d08b0 唯一直接调用者 0x6c5fcc 的上层 ecx 对象从何而来。区分观察：三区间 FF /2 /4 与写表常量、0x4d2db0 字面引用；0x7e8bc0 槽 E8 入站与两表并集交集；0x6c5fcc 严格体 ecx 写与上层分配链。\n"
"实测：EXE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476；三区间解码 22/65/1164 条，E8→0x4d2db0 全 0，字面引用全 0；仅 [6] 在 0x4d1855 有 c7 47 5c c0 8b 7e 00 写 [edi+0x5c]=0x7e8bc0，[1] 有 1 个 FF /2、[6] 有 10 个 FF /2 与 1 个 FF /4 跳转表，目标均为寄存器/内存不能静态解析。\n"
"0x7e8bc0 E8 入站 0、绝对 dword 引用 4（0x4d1858/0x4d2d18/0x4d2d68/0x4d2dcc）；16 槽前 7 个 .text 地址、后 9 个零/数据，与两表 39 目标并集交集仅 0x4d29b0，槽范围晚于两表末槽 34/41 dword，非平移视图。\n"
"0x4d08b0 唯一 E8 调用者 0x6c5fcc，0x6c5fcc E8 入站 0；严格体 19 字节、首 ret 0x6c5fde、call 前无 ecx 写，透传入参 ecx；上层 0x6c5f90 在 call 前 14 字节 push 0x78/call 0x7c8e17/mov ecx,eax，构成一个分配实例证据。0x4d08b0 体中 mov [esi]=0x7e8b38 @0x4d0909、mov [esi+4]=0x7e8b1c @0x4d090f，无 0x7e8bc0。\n"
"判定：A H1_STATIC_REACHABLE 仅由 [6] 支撑、跨八站共享不成立、H3 残差；B H1 未证、H2 部分支持、H3 优先。正反控与错锚全过，主会话复算 40/40 PASS；运行期对象身份与间接边留 win-main。\n"
).encode()
new_r14 = r14 + r14rec
write_checked(r14p, r14, new_r14, 'R14_COMMON', 1081)

# 3) GOAL ledger section 1828.
ledp = Path('/home/t628/projects/ra2-campaign-forge/lead/GOAL_THREE_TARGETS_20261018.md')
led = load(ledp)
assert led.count(b'\r') == 337
assert b'## \xc2\xa71828' not in led
ledrec = (
"\n## §1828 · R494 第二 vtable 静态边与 0x6c5fcc 上层 ecx 链\n"
"- 任务 2626（HY4-free，请80/实46轮8.05分，轻微 OVERTIME）交付 _r494/cardA 三件套，自检 18/18；任务 2627（请80/实32轮7.53分）交付 _r494/cardB 三件套，自检 18/18。\n"
"- 主会话 _r494/main_recompute.py 40/40 PASS：区间 [6] 在 0x4d1855 写 0x7e8bc0；0x7e8bc0 E8 入站 0，与两表 39 目标并集交集仅 0x4d29b0，三表槽范围不重叠。\n"
"- 0x4d08b0 唯一直接调用者 0x6c5fcc 且 E8 入站 0；0x6c5fcc 严格体 19 字节透传 ecx，上层 0x6c5f90 经 0x7c8e17 分配后 mov ecx,eax 传入，H2 部分支持、H3 优先。\n"
"- 未改 EXE/FACT_INDEX/check_disc.py/判据，未启动 gamemd.exe，无整段 detail，无孤儿。\n"
).encode()
new_led = led + ledrec
write_checked(ledp, led, new_led, 'LEDGER', 337)

# 4) LEAD_LOCK AEE section for R494.
lockp = Path('/home/t628/projects/ra2-campaign-forge/lead/LEAD_LOCK')
lock = load(lockp)
assert lock.count(b'\r') == 137
assert b'## AEE \xc2\xb7 R17 \xe7\xac\xac 494 \xe8\xbd\xae' not in lock
lockrec = (
"\n## AEE · R17 第 494 轮（2026-12-07）· 无直接边安装器段与第二 vtable 静态边\n"
"- 卡 2626 HY4-free 请80/实46轮8.05分（轻微 OVERTIME）交付 _r494/cardA，卡内 18/18；卡 2627 请80/实32轮7.53分交付 _r494/cardB，卡内 18/18。\n"
"- 主会话 _r494/main_recompute.py 40/40 PASS：区间 [6] 在 0x4d1855 写 0x7e8bc0；0x7e8bc0 E8 入站 0、绝对引用 4、16 槽与两表并集仅交 0x4d29b0。\n"
"- 0x4d08b0 唯一直接调用者 0x6c5fcc 且入站 0，严格体透传 ecx；上层 0x6c5f90 经 0x7c8e17 分配后传入。A 判 H1 仅 [6] 支撑、H3 残差；B 判 H2 部分支持、H3 优先。\n"
"- 看板追加后 262 行；未改 EXE/FACT_INDEX/判据，未启动 gamemd.exe，无整段 detail，无孤儿。\n"
).encode()
new_lock = lock + lockrec
write_checked(lockp, lock, new_lock, 'LEAD_LOCK', 137)
print('FOUR_PIECE_R494_DONE')
