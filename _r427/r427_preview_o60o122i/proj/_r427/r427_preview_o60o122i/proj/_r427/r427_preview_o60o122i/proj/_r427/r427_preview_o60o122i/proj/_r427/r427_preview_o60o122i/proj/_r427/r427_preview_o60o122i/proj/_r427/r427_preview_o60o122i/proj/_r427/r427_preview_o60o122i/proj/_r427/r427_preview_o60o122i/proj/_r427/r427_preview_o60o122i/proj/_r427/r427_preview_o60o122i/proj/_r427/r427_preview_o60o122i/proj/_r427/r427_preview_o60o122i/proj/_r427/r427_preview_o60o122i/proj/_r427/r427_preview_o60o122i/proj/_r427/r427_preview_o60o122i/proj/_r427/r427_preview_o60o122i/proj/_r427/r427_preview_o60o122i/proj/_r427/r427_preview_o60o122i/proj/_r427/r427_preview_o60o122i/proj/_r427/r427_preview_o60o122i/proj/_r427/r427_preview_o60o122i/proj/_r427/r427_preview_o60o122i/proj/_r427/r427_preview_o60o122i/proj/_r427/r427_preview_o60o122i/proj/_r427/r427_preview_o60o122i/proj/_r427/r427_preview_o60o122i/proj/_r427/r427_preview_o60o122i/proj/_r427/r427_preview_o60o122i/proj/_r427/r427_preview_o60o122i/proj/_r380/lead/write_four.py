#!/usr/bin/env python3
"""R380 four-piece writer: wx backups, SHA/CR assertions, one-shot writes, readback."""
import hashlib, os, time
from pathlib import Path

ROOT=Path('/home/t628/projects/ra2-campaign-forge')
R=ROOT/'lead/next_re_20261117_r14'
COMMON=R/'R14_COMMON.md'
LEDGER=ROOT/'lead/GOAL_THREE_TARGETS_20261018.md'
LOCK=ROOT/'lead/LEAD_LOCK'
BOARD=R/'STATUS_BOARD.md'
ARCHIVE=R/'BOARD_ARCHIVE.md'
BAK=ROOT/'R17_LEAD_BASELINE'
STAMP=time.strftime('%Y%m%dT%H%M%S')

FILES=[COMMON,LEDGER,LOCK,BOARD,ARCHIVE]
EXPECT_CR={COMMON:1081,LEDGER:337,LOCK:137,BOARD:0,ARCHIVE:2952}

def sha(b): return hashlib.sha256(b).hexdigest()
def cr(b): return b.count(b'\r')

# snapshots and backups
old={p:p.read_bytes() for p in FILES}
for p,b in old.items():
    assert cr(b)==EXPECT_CR[p], (p,cr(b),EXPECT_CR[p])
    bp=BAK/(p.name+'.R380_'+STAMP+'.bak')
    with bp.open('xb') as f: f.write(b)
    assert bp.read_bytes()==b
    print('BACKUP',bp.name,sha(b)[:16])

# board: move first two segments (R332/R333) to archive, append R380
board_text=old[BOARD].decode('utf-8')
parts=board_text.split('\n## ')
assert len(parts)>2 and parts[0].startswith('## R332') and parts[1].startswith('R333')
segs=['## '+parts[0],'## '+parts[1]]
remaining='\n## '.join(parts[2:])
new_board=remaining.rstrip('\n')+'''

## R380 · 2026-12-06 · 相邻指针表族分离与 BSS 全局四函数族

- 任务 2246（S380-R380-A，HY4-free 80 申请 / harness 45 轮 / 自报 20，无 OVERTIME）：0x815da4/0x815da8/0x815dbc 由 0x7cbdaf 族两次调用 0x7cbed3 注册，边界 [0x815da8,0x815dbc) 与 [0x815da4,0x812000)；0x815dc0/0x815dd4 由 0x7cbe1c 族两臂以 [0x815dc0,0x815dd0) 与 [0x815dd4,0x815ddc) 注册同一 walker，判 H2 不同族。0x7caed3 不是同一 walker；0x815de8 起为 RTTI/ASCII 区，不在任何注册范围。
- 任务 2247（S380-R380-B，HY4-free 80 申请 / harness 40 轮 / 自报 20，无 OVERTIME）：0xb78bac/0xb78bb0 的 39 个原始 dword 命中全部重同步 detail 解码，落在 0x7cca34/0x7ccb2e/0x7ccf44/0x7ccffc 四个 ret 边界函数组（2/29/1/7 次访问），与四个 walker 调用点零交集，无统一 esi/edi owner，判 H2 共享全局状态。
- 主会话 _r380/lead/lead_recompute.py 68/68 PASS，独立复算控制字节、表 dword、五个唯一 push 点、walker 差异、39 行 detail、四函数起点、17 个 E8 引用计数与 7 项负控。
- 卫生：看板归档 R332/R333 两段后追加本轮；五项 CR 保持 1081/337/137/0/2952，归档 CR 不变；未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。
'''
new_archive=old[ARCHIVE].decode('utf-8').rstrip('\n')+'\n\n'+'\n\n'.join(segs)+'\n'

new_common=old[COMMON].decode('utf-8').rstrip('\n')+'''

## 2.667 (R380) gamemd.exe 静态实证：相邻 .data 指针表族分离与 BSS 全局四函数族

R380 静态主攻两项独立取证。事实 A：0x815da4/0x815da8/0x815dbc 由 0x7cbdaf 族在 0x7cbdba/0x7cbdbf/0x7cbdc9 压入并以 [0x815da8,0x815dbc) 与 [0x815da4,0x812000) 调用通用 dword walker 0x7cbed3；0x815dc0/0x815dd4 由 0x7cbe1c 族两臂以 [0x815dc0,0x815dd0) 与 [0x815dd4,0x815ddc) 调用同一 walker。五个基址各唯一 raw dword 引用；0x7caed3 不是同一 walker；0x815de8 起为 RTTI/ASCII 区，判 H2 distinct families。事实 B：BSS 全局 0xb78bac/0xb78bb0 的 19/20 个原始 dword 命中全部重同步 detail 解码，分属 0x7cca34（2 次）、0x7ccb2e（29 次）、0x7ccf44（1 次）、0x7ccffc（7 次）四个 ret 边界函数，与四个 walker 调用点零交集，无统一 esi/edi owner，判 H2 shared global state。主会话 _r380/lead/lead_recompute.py 68/68 PASS。任务 2246/2247，HY4-free 申请 80 轮、harness 45/40 轮（自报 20/20），无 OVERTIME。未运行期断言、未改门禁与 FACT_INDEX。
'''

new_ledger=old[LEDGER].decode('utf-8').rstrip('\n')+'''

## §1714 (R380) 相邻指针表族分离与 BSS 全局四函数族

任务 2246：0x815da4/0x815da8/0x815dbc 由 0x7cbdaf 族注册到 0x7cbed3，0x815dc0/0x815dd4 由 0x7cbe1c 族注册到同一 walker，边界不同且 0x815de8 起为 RTTI/ASCII 区，判 H2。任务 2247：0xb78bac/0xb78bb0 的 39 个引用分布在 0x7cca34/0x7ccb2e/0x7ccf44/0x7ccffc 四个 ret 边界函数（2/29/1/7 次访问），与 walker 调用点零交集，判 H2 共享全局状态。主会话复算 68/68 PASS。任务 harness 45/40 轮（自报 20/20），无 OVERTIME。未取得：各函数族运行期调用顺序、0x815da4 前段表与回调分发的具体游戏语义、BSS 全局运行期内容。
'''

new_lock=old[LOCK].decode('utf-8').rstrip('\n')+'''

## ZU · R17 第 380 轮（2026-12-06）· 相邻指针表族分离与 BSS 全局四函数族

任务 2246（S380-R380-A，HY4-free 80 申请 / harness 45 轮 / 自报 20，无 OVERTIME）：0x815da4/0x815da8/0x815dbc 由 0x7cbdaf 族两次调用 0x7cbed3，边界 [0x815da8,0x815dbc) 与 [0x815da4,0x812000)；0x815dc0/0x815dd4 由 0x7cbe1c 族两臂以 [0x815dc0,0x815dd0) 与 [0x815dd4,0x815ddc) 调用同一 walker；五个基址各唯一 raw dword 引用；0x815de8 起 RTTI/ASCII 区，判 H2 distinct families。任务 2247（S380-R380-B，HY4-free 80 申请 / harness 40 轮 / 自报 20，无 OVERTIME）：0xb78bac/0xb78bb0 的 39 个原始 dword 命中全部重同步 detail 解码，落在 0x7cca34/0x7ccb2e/0x7ccf44/0x7ccffc 四个 ret 边界函数组（2/29/1/7 次访问），与四个 walker 调用点零交集，无统一 esi/edi owner，判 H2 shared global state。主会话 _r380/lead/lead_recompute.py 68/68 PASS，涵盖控制字节、表 dword、唯一 push 点、walker 差异、39 行 detail、四函数起点、17 个 E8 引用与 7 项负控。看板先归档 R332/R333 两段再追加本轮；五项 CR OK(1081/137/337/0/2952)。未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。
'''

NEW={COMMON:new_common.encode(),LEDGER:new_ledger.encode(),LOCK:new_lock.encode(),
     BOARD:new_board.encode(),ARCHIVE:new_archive.encode()}
# one-shot writes
for p,b in NEW.items():
    p.write_bytes(b)
# readback
for p,b in NEW.items():
    got=p.read_bytes()
    assert got==b
    assert cr(got)==EXPECT_CR[p], (p,cr(got),EXPECT_CR[p])
    print('WRITE_OK',p.relative_to(ROOT),len(got),'CR',cr(got),'sha',sha(got)[:16])
print('BOARD_LINES',new_board.count('\n'))
assert new_board.count('\n')<=300
print('ALL_FOUR_PIECES_OK')
