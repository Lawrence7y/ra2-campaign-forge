#!/usr/bin/env python3
"""R492 disciplined four-piece append with wx backups, sha/CR asserts and readback."""
import hashlib, os
from pathlib import Path

BASE = Path('/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14')
BAK = Path('/home/t628/projects/ra2-campaign-forge/lead/R17_LEAD_BASELINE')
STAMP = '20261207_R492_FINAL'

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
    tmp = path.with_suffix(path.suffix + '.r492tmp')
    with tmp.open('wb') as f:
        f.write(new)
    os.replace(tmp, path)
    got = load(path)
    assert got == new and sha(got) == sha(new)
    print('WROTE', path, len(old), '->', len(new), 'CR', got.count(b'\r'), 'LF', got.count(b'\n'), 'sha', sha(got)[:16])

# 1) STATUS_BOARD: start 263 lines >= 260, archive earliest two segments first.
bp = BASE / 'STATUS_BOARD.md'
ap = BASE / 'BOARD_ARCHIVE.md'
board = load(bp)
assert board.count(b'\r') == 0 and board.count(b'\n') in (259, 260, 263)
archive = load(ap)
assert archive.count(b'\r') == 2952
# Two earliest segments were already archived in the interrupted run; do not archive again.
assert b'## R435' not in board and b'## R436' not in board
new_board_pre = board
assert new_board_pre.count(b'\n') in (259, 260)
board_rec = (
"## 第 492 轮（2026-12-07）· 安装器入口调用图残差、0x4104c0 消费链与两表错位视图\n"
"- 卡片 2620/2621/2622 HY4-free 各申请80轮，自检 18/18、13/13、15/15；主会话 _r492/main_recompute.py 30/30 PASS。\n"
"- 八安装器锚点复算一致；八候选入口直接 E8 入站仅 0x4d08b0=1，其余 0，不能判八独立运行期构造。\n"
"- 0x4104c0 leaf 复制 0x887680/84/88 到对象 +0/+4/+8 后 ret 4；清零/消费块零 E8 入站，运行期身份缺证。\n"
"- 两表错位 7 dword，共享 25/并集 39；0x8007d0 为 A slot25，仅 6 目标 E8 入站。\n"
"- 看板先归档 R435/R436 两段后追加，未改 EXE/FACT_INDEX/判据，无孤儿。\n"
).encode()
marker = '## 第 492 轮'.encode()
if marker in new_board_pre:
    lines = new_board_pre.splitlines(keepends=True)
    start = next(i for i, l in enumerate(lines) if l.startswith(marker))
    old_record = b''.join(lines[start:])
    new_board = b''.join(lines[:start]) + board_rec
    assert new_board.count(b'\n') <= 300 and new_board.count(b'\r') == 0
    if new_board != board:
        write_checked(bp, board, new_board, 'BOARD', 0, lf_only=True)
    else:
        print('SKIP board record already normalized')
else:
    new_board = new_board_pre + board_rec
    assert new_board.count(b'\n') <= 300 and new_board.count(b'\r') == 0
    write_checked(bp, board, new_board, 'BOARD', 0, lf_only=True)

# 2) R14_COMMON section 2.780.
r14p = BASE / 'R14_COMMON.md'
r14 = load(r14p)
assert r14.count(b'\r') == 1081
r14rec = (
"\n## 2.780 · R492 安装器调用图残差、0x4104c0 槽消费边界与两表错位视图（2026-12-07）\n"
"游戏代码问题：八个表安装器是否确为八个可直接调用构造函数，全局 0x887680/84/88 的槽复制是否静态闭合到虚调用，0x7e8b1c/0x7e8b38 是否同一数组。区分观察：ret 边界与 E8 入站、0x4104c0 ret 前有无间接调用与共享调用者、两表 dword 逐槽对齐与执行属性。\n"
"实测：EXE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476；八个安装器 0x4d088d/0x4d0909/0x4d0a06/0x4d0cb2/0x4d0fa5/0x4d140e/0x4d1663/0x4d255c 均写 0x7e8b38/0x7e8b1c 到同基址 disp0/disp4；八个 R491 候选入口直接 E8 入站仅 0x4d08b0=1（caller 0x6c5fcc），其余 0，判 H3 调用图残差，运行期构造身份未证。\n"
"0x4104c0 从 [esp+4] 取目标对象，逐条把 0x887680/84/88 复制到 +0/+4/+8 后 ret 4；全局引用全 .text 仅 6 处；0x410110 清零块与 0x4104c0 直接 E8 入站均 0，两处 call [eax+0x48] 位于 ret 后的独立相邻函数，清零与安装器无静态边，判 H2 部分闭合 + H3 运行期身份缺证。\n"
"0x7e8b1c[7..31] 与 0x7e8b38[0..24] 25 个 dword 完全一致，并集 39 目标：37 在可执行 .text、2 在非执行 .rdata（0x8007d0 为表 A slot25，0x800768 为表 B slot6）；0x4d2930 为表 A slot29。六目标 0x410220/0x410230/0x410260/0x410300/0x410310/0x4103e0 有直接 E8 入站，其余 33 目标 E8 入站 0；严格字节 prologue 被已知入口 0x4d0860/0x4d0950 证伪为必要判据，不作硬事实。\n"
).encode()
if b'## 2.780' in r14:
    print('SKIP R14 already written', r14.count(b'\n'))
else:
    new_r14 = r14 + r14rec
    write_checked(r14p, r14, new_r14, 'R14_COMMON', 1081)

# 3) GOAL ledger section 1826.
ledp = Path('/home/t628/projects/ra2-campaign-forge/lead/GOAL_THREE_TARGETS_20261018.md')
led = load(ledp)
assert led.count(b'\r') == 337
ledrec = (
"\n## §1826 · R492 静态表对象链取证交接\n"
"- 主攻问题：八安装器入口的调用图、0x887680/84/88 槽复制后消费、两表错位视图；观察为 ret/E8 入站、ret 前间接调用、逐槽 dword 与节属性。\n"
"- 结论：安装器八入口仅 1/8 有直接 E8 caller，不能升格为八独立运行期构造；0x4104c0 leaf 复制三全局后 ret 4，清零/消费/安装器间无静态 E8 边；两表共享 25/并集 39，2 个 .rdata 非代码 slot，仅 6 目标直接 E8 入站。\n"
"- 纪律：卡片 2620/2621/2622 与 _r492/main_recompute.py 30/30 PASS；未改 EXE、FACT_INDEX、check_disc.py 或判据；动态对象身份和间接调用落点留 win-main。\n"
).encode()
if '## §1826'.encode() in led:
    print('SKIP ledger already written', led.count(b'\n'))
else:
    new_led = led + ledrec
    write_checked(ledp, led, new_led, 'LEDGER', 337)

# 4) LEAD_LOCK AEC section.
lockp = Path('/home/t628/projects/ra2-campaign-forge/lead/LEAD_LOCK')
lock = load(lockp)
assert lock.count(b'\r') == 137
lockrec = (
"\n## AEC · R17 第 492 轮（2026-12-07）· 安装器调用图残差与两表错位视图\n"
"- 三张 HY4-free 执行卡 2620/2621/2622 各申请80轮并交付三件套，卡内自检 18/18、13/13、15/15；主会话 _r492/main_recompute.py 30/30 PASS。\n"
"- 八安装器字节锚点复算一致；R491 八候选入口直接 E8 入站 1/8，0x4d255c 的 edi 为入口 callee-saved 而非 call 返回；不能判八独立运行期构造。\n"
"- 0x4104c0 leaf 复制 0x887680/84/88 到对象 +0/+4/+8；清零块和消费块零 E8 入站，间接调用在 ret 后独立函数；运行期身份仍缺。\n"
"- 两表错位 7 dword 共享 25/并集 39；0x8007d0 与 0x800768 非执行，0x8007d0 为 A slot25；仅 6 目标 E8 入站。\n"
"- 看板先归档 R435/R436 两段至 254 行，追加后 259 行；未改 EXE/FACT_INDEX/判据，无孤儿。\n"
).encode()
if '## AEC · R17 第 492 轮'.encode() in lock:
    print('SKIP lock already written', lock.count(b'\n'))
else:
    new_lock = lock + lockrec
    write_checked(lockp, lock, new_lock, 'LEAD_LOCK', 137)
print('FOUR_PIECE_R492_DONE')
