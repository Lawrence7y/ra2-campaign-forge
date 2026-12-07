#!/usr/bin/env python3
"""R495 disciplined four-piece append with wx backups, sha/CR asserts and readback.
Board is at 263 lines, so archive earliest two segments (R439/R440) first.
"""
import hashlib, os
from pathlib import Path

BASE = Path('/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14')
BAK = Path('/home/t628/projects/ra2-campaign-forge/lead/R17_LEAD_BASELINE')
STAMP = '20261207_R495_FINAL'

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
    tmp = path.with_suffix(path.suffix + '.r495tmp')
    with tmp.open('wb') as f:
        f.write(new)
    os.replace(tmp, path)
    got = load(path)
    assert got == new and sha(got) == sha(new)
    print('WROTE', path, len(old), '->', len(new), 'CR', got.count(b'\r'), 'LF', got.count(b'\n'), 'sha', sha(got)[:16])

# 1) STATUS_BOARD: archive R439/R440 if still present (263 lines), then append R495.
bp = BASE / 'STATUS_BOARD.md'
ap = BASE / 'BOARD_ARCHIVE.md'
board = load(bp)
archive = load(ap)
assert board.count(b'\r') == 0 and board.count(b'\n') in (255, 263), (board.count(b'\r'), board.count(b'\n'))
assert archive.count(b'\r') == 2952, archive.count(b'\r')
if b'## R439' in board and b'## R440' in board:
    lines = board.splitlines(keepends=True)
    start = next(i for i, l in enumerate(lines) if l.startswith(b'## R439'))
    end = next(i for i, l in enumerate(lines) if l.startswith(b'## R441'))
    arch_seg = b''.join(lines[start:end])
    assert arch_seg.count(b'\n') == 8, arch_seg.count(b'\n')
    new_board_pre = b''.join(lines[:start]) + b''.join(lines[end:])
    assert new_board_pre.count(b'\n') == 255 and new_board_pre.count(b'\r') == 0
    new_archive = archive + arch_seg
    assert new_archive.count(b'\r') == 2952
    write_checked(ap, archive, new_archive, 'ARCHIVE', 2952)
    write_checked(bp, board, new_board_pre, 'BOARD_ARCHIVE_PRUNE', 0, lf_only=True)
else:
    assert b'## R439' not in board and b'## R440' not in board and board.count(b'\n') == 255
    new_board_pre = board
    print('SKIP archive/prune already done')

board_rec = (
"## 第 495 轮（2026-12-07）· 0x7e8bc0 前七 .text 目标函数族与两处间接边静态核验\n"
"- 卡 2629 HY4-free 请80/实14轮2.07分 succeeded（_r495/cardA 三件套，卡内 22/22）；卡 2630 请80/实32轮8.4分 succeeded 轻微 OVERTIME（_r495/cardB 四件套，卡内 18/18）。\n"
"- 主会话 _r495/main_recompute.py 50/50 PASS、ruleD_recompute.py 21/21 PASS：7 目标有 ret、body_length [73,73,130,39,20,12,41]、E8 入站全 0、prologue 各异且与 helper 0x4d2db0 不同；两表 39 目标并集仅交 0x4d29b0。\n"
"- 四处 0x7e8bc0 dword 引用实为 imm32 中段，指令起点为 0x4d1855 写 [edi+0x5c]、0x4d2d16/0x4d2d66/0x4d2dca 写 [esi]，均 mov [reg+disp],0x7e8bc0。\n"
"- 卡 B：0x4d0956 为 ff 50 08 call [eax+8]，eax 来自 .data BSS 0x8b3d10；0x4d2334 是跳转表基址，真正 FF /4 jmp 在 0x4d19bd，索引表 0x4d2348 仅取值 0..4，五个目标均 .text 且与 helper/第二 vtable 无交集；另 0x4d1c04 为 ff a0 jmp [eax+disp32]。\n"
"- 判定 A H2_HETEROGENEOUS_VTABLE_WITH_H3_RESIDUAL；B H3_MIXED（跳转表 H1 可枚举、间接 call H2 运行期填充）。看板先归档 R439/R440 两段后追加 261 行；未改 EXE/FACT_INDEX/判据，未启动 gamemd.exe，无整段 detail，无孤儿。\n"
).encode()
new_board = new_board_pre + board_rec
assert new_board.count(b'\n') == 261 and new_board.count(b'\r') == 0
write_checked(bp, new_board_pre, new_board, 'BOARD', 0, lf_only=True)

# 2) R14_COMMON section 2.783.
r14p = BASE / 'R14_COMMON.md'
r14 = load(r14p)
assert r14.count(b'\r') == 1081
assert b'## 2.783' not in r14
r14rec = (
"\n## 2.783 · R495 第二 vtable 七目标函数族与间接边静态取证（2026-12-07）\n"
"游戏代码问题：R494 证 0x7e8bc0 前 7 槽为 .text 目标、E8 入站 0、与两表并集仅交 0x4d29b0；这 7 目标是否同族于 helper 0x4d2db0，无直接边区间的 FF /2 与 FF /4 是否指向 helper 或第二 vtable。区分观察：逐函数 ret 边界与 prologue、E8 两套口径入站、间接指令 ModRM 与跳转表静态目标。\n"
"实测：EXE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476。7 目标 0x4d2d10/0x4d29b0/0x4d2a10/0x4d2b20/0x4d2b50/0x4d2ba0/0x4d2980 均有首 ret，body_length [73,73,130,39,20,12,41]，4 字节 prologue 七种各异且无 0x4d2db0 的 53 56 57 8b，E8 入站全 0（raw 与 lite 两套一致）。\n"
"四处 0x7e8bc0 绝对 dword 命中地址 0x4d1858/0x4d2d18/0x4d2d68/0x4d2dcc 均为 imm32 中段而非指令起点，对齐后写指令为 0x4d1855 mov [edi+0x5c],0x7e8bc0 与 0x4d2d16/0x4d2d66/0x4d2dca mov [esi],0x7e8bc0。\n"
"0x4d0956 为 ff 50 08 call [eax+8]，eax 来自 .data BSS 全局槽 0x8b3d10（文件无初值），运行期虚方法槽；0x4d2334 是跳转表基址而非指令，真正 FF /4 jmp 在 0x4d19bd（ff 24 8d 34 23 4d 00），索引来自 byte [0x4d2348+eax]、eax 限 0..30、表内仅值 0..4，五个静态目标 0x4d1c4a/0x4d19c4/0x4d2208/0x4d1ad9/0x4d2311 均 .text 且与 helper/第二 vtable 无交集；另 0x4d1c04 为 ff a0 jmp [eax+0x822cf1]。\n"
"判定 A H2_HETEROGENEOUS_VTABLE_WITH_H3_RESIDUAL；B H3_MIXED：跳转表 H1 局部可枚举，间接 call H2 运行期填充，两类边均不指向 0x4d2db0 或 0x7e8bc0 表内函数。主会话复算 50/50 + 21/21 PASS；运行期对象身份与间接边留 win-main。\n"
).encode()
new_r14 = r14 + r14rec
write_checked(r14p, r14, new_r14, 'R14_COMMON', 1081)

# 3) GOAL ledger section 1829.
ledp = Path('/home/t628/projects/ra2-campaign-forge/lead/GOAL_THREE_TARGETS_20261018.md')
led = load(ledp)
assert led.count(b'\r') == 337
assert b'## \xc2\xa71829' not in led
ledrec = (
"\n## §1829 · R495 第二 vtable 七目标与两处间接边\n"
"- 卡 2629（HY4-free 请80/实14轮2.07分）交付 _r495/cardA 三件套，卡内 22/22；卡 2630（请80/实32轮8.4分，轻微 OVERTIME）交付 _r495/cardB 四件套，卡内 18/18。\n"
"- 主会话 _r495/main_recompute.py 50/50、ruleD_recompute.py 21/21 PASS：7 目标 ret 边界与 body_length 复算一致，E8 入站全 0；四处 0x7e8bc0 引用实为 imm32 中段，指令起点为 4 条 mov [reg+disp],0x7e8bc0。\n"
"- 0x4d0956 call [eax+8] 来自 .data BSS 0x8b3d10；0x4d19bd jmp [ecx*4+0x4d2334] 索引 0..4、五目标 .text 局部且与 helper/第二 vtable 无交集；0x4d1c04 另一 FF /4 jmp [eax+disp32]。\n"
"- 判定 A H2_HETEROGENEOUS_VTABLE_WITH_H3_RESIDUAL；B H3_MIXED。看板先归档 R439/R440 两段后追加至 260 行；未改 EXE/FACT_INDEX/判据，未启动 gamemd.exe，无孤儿。\n"
).encode()
new_led = led + ledrec
write_checked(ledp, led, new_led, 'LEDGER', 337)

# 4) LEAD_LOCK AEF section for R495.
lockp = Path('/home/t628/projects/ra2-campaign-forge/lead/LEAD_LOCK')
lock = load(lockp)
assert lock.count(b'\r') == 137
assert b'## AEF \xc2\xb7 R17 \xe7\xac\xac 495 \xe8\xbd\xae' not in lock
lockrec = (
"\n## AEF · R17 第 495 轮（2026-12-07）· 第二 vtable 七目标与两处间接边静态核验\n"
"- 卡 2629 HY4-free 请80/实14轮2.07分，卡内 22/22；卡 2630 请80/实32轮8.4分（轻微 OVERTIME），卡内 18/18。主会话复算 50/50 + 21/21 PASS。\n"
"- 7 目标 E8 入站全 0、prologue 各异且与 helper 不同，判 H2_HETEROGENEOUS_VTABLE_WITH_H3_RESIDUAL；四处 0x7e8bc0 引用为 imm32 中段，实际写起点 0x4d1855/0x4d2d16/0x4d2d66/0x4d2dca。\n"
"- 0x4d0956 call [eax+8] 运行期填充；0x4d19bd jmp 表 0x4d2334 五目标局部 .text 且与 helper/第二 vtable 无交集；0x4d1c04 另一 FF /4，判 H3_MIXED。\n"
"- 看板先归档 R439/R440 后追加 261 行；未改 EXE/FACT_INDEX/判据，未启动 gamemd.exe，无整段 detail，无孤儿。\n"
).encode()
new_lock = lock + lockrec
write_checked(lockp, lock, new_lock, 'LEAD_LOCK', 137)
print('FOUR_PIECE_R495_DONE')
