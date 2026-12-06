#!/usr/bin/env python3
"""R381 four-piece writer: wx backups, SHA/CR assertions, one-shot writes, readback."""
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

def sha(b):
    return hashlib.sha256(b).hexdigest()
def cr(b):
    return b.count(b'\r')

old = {p: p.read_bytes() for p in FILES}
for p, b in old.items():
    assert cr(b) == EXPECT_CR[p], (p, cr(b), EXPECT_CR[p])
    bp = BAK/(p.name + '.R381_' + STAMP + '.bak')
    with bp.open('xb') as f:
        f.write(b)
    assert bp.read_bytes() == b
    print('BACKUP', bp.name, sha(b)[:16])

# Board: archive earliest two segments, then append R381.
board_text = old[BOARD].decode('utf-8')
parts = board_text.split('\n## ')
assert len(parts) > 2 and parts[0].startswith('R334') and parts[1].startswith('R335')
segs = ['## '+parts[0], '## '+parts[1]]
remaining = '\n## '.join(parts[2:])
new_board = remaining.rstrip('\n') + '''

## R381 · 2026-12-06 · walker 注册前对象链与四族参数形状

- 任务 2249（S381-R381-A，HY4-free 80 申请 / harness 8 轮 / 自报 7，无 OVERTIME）：0x7cbdaf 族用 [0x87beb8]/[0x812000] 链压 0x815dbc/0x815da8/0x815da4 并于 0x7cbdc4/0x7cbdd3 调 walker；0x7cbe1c 族用 [0xb78204]/[0xb78bc0]/[0xb78bbc] 链压 0x815dc0/0x815dd4 并于 0x7cbe8b/0x7cbe9c 调同一 walker；无共同对象或字段来源，判 H1 独立链。
- 任务 2250（S381-R381-B，HY4-free 80 申请 / harness 13 轮 / 自报 12，无 OVERTIME）：0x7cca34/0x7ccb2e/0x7ccf44/0x7ccffc 四族为 cdecl 格式说明符处理流水线，BSS 0xb78bac/0xb78bb0 读写为格式状态标志（39 处 detail 确认，6 个直接 E8 引用确认），无函数指针/事件码派发，判 H1。
- 主会话 _r381/lead/lead_recompute.py 24/24 PASS：SHA256、8 组正控字节、5 个唯一 push、4 个 walker 调用、19/20 个 BSS 访问 detail 重同步、四族 E8 引用、负控与产物交叉核验。
- 卫生：看板归档 R334/R335 两段后追加本轮；五项 CR 保持 1081/337/137/0/2952，归档 CR 不变；未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。
'''
new_archive = old[ARCHIVE].decode('utf-8').rstrip('\n') + '\n\n' + '\n\n'.join(segs) + '\n'

new_common = old[COMMON].decode('utf-8').rstrip('\n') + '''

## 2.668 (R381) gamemd.exe 静态实证：walker 注册前对象链与四族参数形状

R381 静态主攻两项独立取证。事实 A：0x7cbdaf 族经 0x7cbdba/0x7cbdbf/0x7cbdc9 压 0x815dbc/0x815da8/0x815da4 并在 0x7cbdc4/0x7cbdd3 调共享 walker 0x7cbed3，前置使用 [0x87beb8]/[0x812000]；0x7cbe1c 族经 0x7cbe86/0x7cbe97 压 0x815dc0/0x815dd4 并在 0x7cbe8b/0x7cbe9c 调同一 walker，前置使用 [0xb78204]/[0xb78bc0]/[0xb78bbc] 与 push 1/pop edi。两族无共同对象、分配点或字段来源，判 H1 独立链。事实 B：0x7cca34/0x7ccb2e/0x7ccf44/0x7ccffc 四族为 cdecl 格式说明符处理流水线，BSS 0xb78bac/0xb78bb0 的 19/20 个原始命中全部 detail 解码，表现为格式状态标志而非计数器；无函数指针/事件码派发，判 H1。主会话 _r381/lead/lead_recompute.py 24/24 PASS。任务 2249/2250，HY4-free 申请 80 轮、harness 8/13 轮（自报 7/12），无 OVERTIME。未运行期断言、未改门禁与 FACT_INDEX。
'''

new_ledger = old[LEDGER].decode('utf-8').rstrip('\n') + '''

## §1715 (R381) walker 注册前对象链与四族参数形状

任务 2249：0x7cbdaf 与 0x7cbe1c 两族压入不同 .data 表并各自调 0x7cbed3，前置全局来源不同且栈清理约定不同，唯一共同点为通用 walker，判 H1 独立链。任务 2250：0x7cca34/0x7ccb2e/0x7ccf44/0x7ccffc 四族形成格式说明符处理流水线，BSS 0xb78bac/0xb78bb0 为格式状态标志，判 H1。主会话复算 24/24 PASS。任务 harness 8/13 轮（自报 7/12），无 OVERTIME。未取得：两族注册的运行期先后顺序、四族输出文本与具体游戏语义、BSS 全局运行期内容。
'''

new_lock = old[LOCK].decode('utf-8').rstrip('\n') + '''

## ZV · R17 第 381 轮（2026-12-06）· walker 注册前对象链与四族参数形状

任务 2249（S381-R381-A，HY4-free 80 申请 / harness 8 轮 / 自报 7，无 OVERTIME）：0x7cbdaf 链在 0x7cbdba/0x7cbdbf/0x7cbdc9 压 0x815dbc/0x815da8/0x815da4 并于 0x7cbdc4/0x7cbdd3 调 0x7cbed3，前置使用 [0x87beb8]/[0x812000]；0x7cbe1c 链在 0x7cbe86/0x7cbe97 压 0x815dc0/0x815dd4 并于 0x7cbe8b/0x7cbe9c 调同一 walker，前置使用 [0xb78204]/[0xb78bc0]/[0xb78bbc] 与 push 1/pop edi；唯一共同点是通用 walker，判 H1 独立对象/参数链。任务 2250（S381-R381-B，HY4-free 80 申请 / harness 13 轮 / 自报 12，无 OVERTIME）：0x7cca34/0x7ccb2e/0x7ccf44/0x7ccffc 四族为 cdecl 格式说明符处理流水线，BSS 0xb78bac/0xb78bb0 的 39 个原始 dword 命中全部 detail 解码为格式状态标志读写，6 个直接 E8 引用确认，判 H1 而非回调/事件族。主会话 _r381/lead/lead_recompute.py 24/24 PASS，涵盖 SHA256、8 组正控、5 个 push、4 个 walker 调用、19/20 BSS detail、四族 E8、负控与产物交叉核验；FINAL_VERDICT.md 落盘。看板先归档 R334/R335 两段再追加本轮；五项 CR OK(1081/137/337/0/2952)。未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。
'''

NEW = {
    COMMON: new_common.encode(),
    LEDGER: new_ledger.encode(),
    LOCK: new_lock.encode(),
    BOARD: new_board.encode(),
    ARCHIVE: new_archive.encode(),
}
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
