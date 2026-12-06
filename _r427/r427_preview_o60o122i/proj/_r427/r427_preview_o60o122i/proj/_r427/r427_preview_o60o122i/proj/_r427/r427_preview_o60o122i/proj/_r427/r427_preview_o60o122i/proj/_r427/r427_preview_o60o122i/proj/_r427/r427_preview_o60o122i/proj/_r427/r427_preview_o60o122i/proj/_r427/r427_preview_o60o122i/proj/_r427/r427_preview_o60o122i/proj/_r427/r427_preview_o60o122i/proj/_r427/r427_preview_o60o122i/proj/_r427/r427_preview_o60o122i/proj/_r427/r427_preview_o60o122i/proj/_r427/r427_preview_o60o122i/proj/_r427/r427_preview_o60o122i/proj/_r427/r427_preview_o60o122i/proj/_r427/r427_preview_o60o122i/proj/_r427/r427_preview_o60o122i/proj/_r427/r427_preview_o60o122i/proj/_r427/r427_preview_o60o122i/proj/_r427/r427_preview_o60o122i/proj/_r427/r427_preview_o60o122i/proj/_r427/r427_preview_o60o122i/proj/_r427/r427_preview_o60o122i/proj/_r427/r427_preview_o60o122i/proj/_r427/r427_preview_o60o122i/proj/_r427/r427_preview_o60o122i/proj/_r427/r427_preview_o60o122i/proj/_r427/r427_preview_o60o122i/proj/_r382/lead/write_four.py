#!/usr/bin/env python3
"""R382 four-piece writer: wx backups, SHA/CR assertions, one-shot writes, readback."""
import hashlib, time
from pathlib import Path

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
R = ROOT/'lead/next_re_20261117_r14'
COMMON = R/'R14_COMMON.md'
LEDGER = ROOT/'lead/GOAL_THREE_TARGETS_20261018.md'
LOCK = ROOT/'lead/LEAD_LOCK'
BOARD = R/'STATUS_BOARD.md'
ARCHIVE = R/'BOARD_ARCHIVE.md'
BAK = ROOT/'R17_LEAD_BASELINE'
STAMP = time.strftime('%Y%m%dT%H%M%S')
FILES = [COMMON, LEDGER, LOCK, BOARD, ARCHIVE]
EXPECT_CR = {COMMON:1081, LEDGER:337, LOCK:137, BOARD:0, ARCHIVE:2952}

def sha(b): return hashlib.sha256(b).hexdigest()
def cr(b): return b.count(b'\r')

old = {p: p.read_bytes() for p in FILES}
for p, b in old.items():
    assert cr(b) == EXPECT_CR[p], (p, cr(b), EXPECT_CR[p])
    bp = BAK/(p.name + '.R382_' + STAMP + '.bak')
    with bp.open('xb') as f:
        f.write(b)
    assert bp.read_bytes() == b
    print('BACKUP', bp.name, sha(b)[:16])

board_lines = old[BOARD].count(b'\n')
if board_lines >= 260:
    board_text = old[BOARD].decode('utf-8')
    parts = board_text.split('\n## ')
    assert len(parts) > 2
    segs = ['## '+parts[0], '## '+parts[1]]
    remaining = '\n## '.join(parts[2:])
    board_base = remaining.rstrip('\n')
    archive_text = old[ARCHIVE].decode('utf-8').rstrip('\n') + '\n\n' + '\n\n'.join(segs) + '\n'
    print('BOARD_ARCHIVED', len(segs), 'lines_before', board_lines)
else:
    board_base = old[BOARD].decode('utf-8').rstrip('\n')
    archive_text = old[ARCHIVE].decode('utf-8')

new_board = board_base + '''

## R382 · 2026-12-06 · 0x87beb8 静态回调表与 0x87c2a8 索引判据

- 任务 2252（S382-R382-A，HY4-free 80 申请 / harness 3 轮 / 自报 2）未产出证据，按免费卡失败规则退避后同卡重试；任务 2254（harness 19 轮 / 自报 15，无 OVERTIME）交付 H1：0x87beb8 是 .data raw-mapped 静态 dword 表，前三项 0x7c8f46/0x7c8f5d/0x7c8f5d 指向 .text 代码，0x7cbdaf detail 解码为 mov eax,[0x87beb8]/test/je/call eax，随后压 0x815dbc/0x815da8 并调 walker 0x7cbed3。
- 任务 2253（S382-R382-B，HY4-free 80 申请 / harness 47 轮 / 自报 21，无 OVERTIME）交付限定 H2：0x87c368 - 0x87c2a8 = 0xc0 = 48*4，InitializeCriticalSection/LeaveCriticalSection 结构成立；但 71 个消费调用点中 detail 索引 {1,2,3,9,11,13,17,18,19,25,27} 不全在文件映像非零槽 {1,9,13,17} 内，否证“四槽即唯一使用索引”的字面 H1。
- 主会话 _r382/lead/lead_recompute.py.out.json 31/31 PASS：SHA256、段表、9 组正控、负控、Card A 8 dword 与 mov/test/call eax、Card B 48 槽/边界/IAT/71+55 调用点、两卡 verdict 与不变量；0x812000 校正为 0x7cbdce push 而非 cmp。
- 卫生：看板超 260 行时先归档最早两段再追加本轮；五项 CR 保持 1081/337/137/0/2952，归档 CR 不变；未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。
'''

new_common = old[COMMON].decode('utf-8').rstrip('\n') + '''

## 2.669 (R382) gamemd.exe 静态实证：0x87beb8 回调表与 0x87c2a8 索引判据

R382 静态主攻交付两项独立取证。事实 A：0x87beb8 为 .data raw-mapped 静态 dword 表，8 个 dword 为 0x7c8f46/0x7c8f5d/0x7c8f5d/0/0/0/0/0x3fe00000，前两项精确落入 .text 且可解码为代码；0x7cbdaf 从 0x87beb8 取 eax，test 后 call eax，再压 0x815dbc/0x815da8 并调用 walker 0x7cbed3，判 H1 静态回调表。上一轮“0x812000 比较”提示经 raw 校正为 0x7cbdce 的 push 0x812000。事实 B：0x87c2a8 的 48 槽边界 0x87c368 精确成立（差 0xc0），文件映像非零槽为 {1,9,13,17}，初始化器 0x7cd9f5 与消费者 0x7cda56 分别落到 InitializeCriticalSection 与 KERNEL32.dll!LeaveCriticalSection（IAT 0x7e11ec）的静态解码；但 71 个 0x7cda56 调用点 detail 索引为 {1,2,3,9,11,13,17,18,19,25,27}，其中 {2,3,11,18,19,25,27} 不在文件映像非零集合内，故按调度卡判限定 H2（结构支持有界临界区数组，字面“四槽唯一使用”不成立）。主会话 _r382/lead/lead_recompute.py.out.json 31/31 PASS。任务 2252 失败后同卡重试为 2254；2254/2253 HY4-free 申请 80 轮，harness 19/47 轮（自报 15/21），无 OVERTIME。未运行期断言、未改门禁与 FACT_INDEX。
'''

new_ledger = old[LEDGER].decode('utf-8').rstrip('\n') + '''

## §1716 (R382) 0x87beb8 回调表与 0x87c2a8 索引判据

任务 2254：0x87beb8 的 dword 表首三项为 .text 代码入口 0x7c8f46/0x7c8f5d/0x7c8f5d；0x7cbdaf 解码为 mov eax,[0x87beb8]/test/je/call eax 后压表并调用 walker 0x7cbed3，判 H1 静态回调表；0x812000 为 0x7cbdce push 而非 cmp。任务 2253：0x87c2a8 到 0x87c368 精确为 48 dword，非零槽 {1,9,13,17}，初始化/释放 API 结构成立；71 个 0x7cda56 调用点 detail 索引 {1,2,3,9,11,13,17,18,19,25,27} 超出文件映像非零集合，判限定 H2。主会话复算 31/31 PASS。未取得：0x7c8f46/0x7c8f5d 回调的运行期语义、超出文件映像索引的运行期初始化来源。
'''

new_lock = old[LOCK].decode('utf-8').rstrip('\n') + '''

## ZW · R17 第 382 轮（2026-12-06）· 0x87beb8 静态回调表与 0x87c2a8 索引判据

任务 2252（S382-R382-A 首次派发，HY4-free 80 申请 / harness 3 轮 / 自报 2）无产物，按免费卡规则退避并同卡重试；任务 2254（harness 19 轮 / 自报 15，无 OVERTIME）实测 0x87beb8 为 .data raw-mapped 静态 dword 表，前三项 0x7c8f46/0x7c8f5d/0x7c8f5d 为 .text 代码入口；0x7cbdaf detail 解码 mov eax,[0x87beb8]/test eax,eax/je/call eax 后压 0x815dbc/0x815da8 并于 0x7cbdc4 调 0x7cbed3，判 H1。任务 2253（S382-R382-B，HY4-free 80 申请 / harness 47 轮 / 自报 21，无 OVERTIME）实测 0x87c368-0x87c2a8=0xc0=48*4，InitializeCriticalSection/LeaveCriticalSection 链成立，文件映像非零槽 {1,9,13,17}，但 71 个消费调用点 detail 索引 {1,2,3,9,11,13,17,18,19,25,27} 超出该集合，按卡面判限定 H2；21 个 caller 为寄存器/未知索引。主会话 _r382/lead/lead_recompute.py.out.json 31/31 PASS，FINAL_VERDICT.md 落盘。四件套 wx 备份 + SHA/CR 断言写入；五项 CR OK(1081/137/337/0/2952)。看板超 260 行时先归档最早两段再追加本轮。未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。
'''

NEW = {COMMON: new_common.encode(), LEDGER: new_ledger.encode(), LOCK: new_lock.encode(), BOARD: new_board.encode(), ARCHIVE: archive_text.encode()}
for p, b in NEW.items():
    p.write_bytes(b)
for p, b in NEW.items():
    got = p.read_bytes()
    assert got == b
    assert cr(got) == EXPECT_CR[p], (p, cr(got), EXPECT_CR[p])
    print('WRITE_OK', p.relative_to(ROOT), len(got), 'CR', cr(got), 'sha', sha(got)[:16])
lines = new_board.count('\n')
print('BOARD_LINES', lines)
assert lines <= 300
print('ALL_FOUR_PIECES_OK')
