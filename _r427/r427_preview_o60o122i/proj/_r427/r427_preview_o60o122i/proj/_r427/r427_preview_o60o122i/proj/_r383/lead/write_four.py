#!/usr/bin/env python3
"""R383 four-piece writer: wx backups, SHA/CR assertions, one-shot writes, readback."""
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
    bp = BAK/(p.name + '.R383_' + STAMP + '.bak')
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

## R383 · 2026-12-06 · 0x87beb8 回调入口属性与 0x87c2a8 文件映像外索引溯源

- 任务 2256（S383-R383-A，HY4-free 80 申请 / harness 16 轮 / 自报 15，无 OVERTIME）交付限定 H1：0x7c8f46 在首个 ret 前解码为 call 0x7c8f5e / call 0x7ceaff / mov [0xb781a0],eax / call 0x7ceaaf / fnclex / ret，其首个 callee 0x7c8f5e 写 [0x87c4d4]=0x7ceb82；0x7c8f5d 自身是单条 ret。零格式串 push、零 printf 类调用，判低层 thunk 加空回调，拒绝日志回调 H2 与不可判 H3。
- 任务 2257（S383-R383-B，HY4-free 80 申请 / harness 33 轮 / 自报 22，无 OVERTIME）交付 H1：0x7cda56 的 71 个直接 E8 调用点与 0x7cd9f5 的 55 个调用点全部 detail 验证；立即数索引 {1,2,3,9,11,13,17,18,19,25,27} 的 7 个文件映像外索引全在 [0,47] 内，每个调用点有界窗口均含到 0x7cd9f5 的直接 E8；唯一缩放表达式为 base 0x87c2a8/scale 4/零偏移，判同一惰性初始化种群，拒绝第二表 H2 与不可判 H3。
- 主会话 _r383/lead/lead_recompute.py.out.json 31/31 PASS：SHA256、段表、9 组正控、负控、两入口逐指令和 callee 全局写入、71/55 E8 集合、索引严格相邻验证、7 个额外索引上游初始化器 E8、两卡 verdict 与不变量。复算中修正了主脚本自身段名解析/E8 VA 映射/十进制立即数解析错误，修正后无反例。
- 卫生：看板超 260 行时先归档最早两段再追加本轮；五项 CR 保持 1081/337/137/0/2952，归档 CR 不变；未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。
'''

new_common = old[COMMON].decode('utf-8').rstrip('\n') + '''

## 2.670 (R383) gamemd.exe 静态实证：回调入口属性与临界区文件映像外索引溯源

R383 静态主攻交付两项独立取证，延续 R382 的两条链。事实 A：0x87beb8 表首两项中，0x7c8f46 在首个 ret 前解码为 call 0x7c8f5e / call 0x7ceaff / mov [0xb781a0],eax / call 0x7ceaaf / fnclex / ret，其首个直接 callee 0x7c8f5e 写 raw-backed 全局 [0x87c4d4]=0x7ceb82；0x7c8f5d 自身是单条 ret（空回调）。零 .rdata 格式串 push 与零 printf 类调用，按卡面判 H1 低层 thunk 加空回调，拒绝 H2 日志回调与 H3 不可判。0xb781a0 为 BSS，无 raw 字节，写指令在 .text。事实 B：0x87c2a8 在文件映像外的 7 个索引 {2,3,11,18,19,25,27} 全部落在 [0,47]，其 0x7cda56 调用点的有界窗口均含到初始化器 0x7cd9f5 的直接 E8；71/55 个 E8 调用点全部 detail 验证，唯一缩放表达式为 base 0x87c2a8/scale 4/零偏移，判 H1 同一惰性初始化种群，拒绝第二表 H2 与不可判 H3，不宣称运行期顺序。主会话 _r383/lead/lead_recompute.py.out.json 31/31 PASS。任务 2256/2257 HY4-free 申请 80 轮，harness 16/33 轮（自报 15/22），无 OVERTIME。未运行期断言、未改门禁与 FACT_INDEX。
'''

new_ledger = old[LEDGER].decode('utf-8').rstrip('\n') + '''

## §1717 (R383) 回调入口属性与临界区文件映像外索引溯源

任务 2256：0x87beb8 表首项 0x7c8f46 解码为 call 0x7c8f5e / call 0x7ceaff / mov [0xb781a0],eax / call 0x7ceaaf / fnclex / ret，直接 callee 0x7c8f5e 写 [0x87c4d4]=0x7ceb82；0x7c8f5d 是单条 ret；零格式串 push 与 printf 类调用，判限定 H1。任务 2257：0x87c2a8 文件映像外索引 {2,3,11,18,19,25,27} 的 0x7cda56 调用点有界窗口均含到 0x7cd9f5 的直接 E8，71/55 个 E8 调用点全部 detail 验证，唯一缩放表达式 base 0x87c2a8/scale 4/零偏移，判 H1。主会话独立复算 31/31 PASS。未宣称运行期顺序或值。HY4-free 80 轮申请，harness 16/33 轮，无 OVERTIME。
'''

new_lock = old[LOCK].decode('utf-8').rstrip('\n') + '''

## ZX · R17 第 383 轮（2026-12-06）· 0x87beb8 回调入口与 0x87c2a8 索引溯源双双 H1 并 31/31 复算收口

R383 静态主攻：任务 2256（S383-R383-A，HY4-free 80 申请/harness 16 轮/自报 15）判限定 H1，0x7c8f46 是 call 0x7c8f5e / call 0x7ceaff / mov [0xb781a0],eax / call 0x7ceaaf / fnclex / ret 的低层 thunk，0x7c8f5d 是单条 ret 空回调，首个 callee 写 [0x87c4d4]，零格式串与 printf 类调用；任务 2257（S383-R383-B，HY4-free 80 申请/harness 33 轮/自报 22）判 H1，0x7cda56 的 71 个与 0x7cd9f5 的 55 个 E8 调用点全部 detail 验证，7 个文件映像外索引全在 [0,47] 且各调用点有界窗口含到初始化器 0x7cd9f5 的直接 E8，唯一缩放表达式为 base 0x87c2a8/scale 4/零偏移。主会话 _r383/lead/lead_recompute.py.out.json 31/31 PASS，复算中修正了主脚本自身段名/E8 VA/十进制立即数解析错误，修正后无反例。四件套 wx 备份+SHA/CR 断言写入，五项 CR OK(1081/137/337/0/2952)，看板 262 行先归档最早两段后追加 R383。未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。
'''

def write_assert(p, text):
    p.write_text(text, encoding='utf-8')
    got = p.read_bytes()
    assert cr(got) == EXPECT_CR[p], (p, cr(got), EXPECT_CR[p])
    print('WRITE', p.name, 'sha', sha(got)[:16], 'cr', cr(got))

write_assert(ARCHIVE, archive_text)
write_assert(BOARD, new_board)
write_assert(COMMON, new_common)
write_assert(LEDGER, new_ledger)
write_assert(LOCK, new_lock)
print('BOARD_LINES', BOARD.read_bytes().count(b'\n'))
