#!/usr/bin/env python3
# R376 four-file guarded append: wx backup -> sha/CR assert -> single write -> readback
import hashlib, os, time
from pathlib import Path
ROOT = Path('/home/t628/projects/ra2-campaign-forge')
BASE = ROOT / 'lead/next_re_20261117_r14'
BK = BASE / 'R17_LEAD_BASELINE'
tag = str(int(time.time()))
manifest = []

FILES = [
 ('R14_COMMON', BASE/'R14_COMMON.md', 1081,
  '\n\n## 2.663\n\n'
  'R376 static main attack: branch arms of the 0x7cbe3e/0x7cbe54 arg3 test and container-owner audit of three registered-entry labels. '
  'Task 2232 (HY4-free 80 requested / 13 harness turns, no overtime) delivered H2: 0x7cbe81 and 0x7cbe92 each push two .data range bounds and call shared helper 0x7cbed3, '
  'which walks a dword table with mov eax,[esi] / test eax,eax / call eax / add esi,4; callback-chain termination or state cleanup, not plain string logging. '
  'Byte-verified E8 sites are 0x7cbe8b/0x7cbe9c, correcting card addresses 0x7cbe89/0x7cbe9a by +2. '
  'Task 2233 (HY4-free 80 requested / 32 harness turns, OVERTIME 11.6min vs 8min) delivered H3: 0x648340 reproduces as byte offset 5 of the 6-byte add at 0x64833b, '
  '0x6291d0 and 0x62d760 are exact starts, and zero direct E8 xrefs or symbols exist for all three. Lead recompute 44/44 PASS. '
  'No gamemd.exe launch, no whole-text detail, no dynamic inference, no gate or FACT_INDEX edits.\n'),
 ('LEDGER', ROOT/'lead/GOAL_THREE_TARGETS_20261018.md', 337,
  '\n\n## §1710\n\n'
  'R376 static closure: task 2232 (HY4-free 80/13, no overtime) resolved the two arms of the 0x7cbe3e cmp / 0x7cbe54 jne: '
  '0x7cbe81 pushes 0x815dd0 and 0x815dc0, 0x7cbe92 pushes 0x815ddc and 0x815dd4, both call shared helper 0x7cbed3; '
  'that helper walks a dword table and indirect-calls nonzero entries, so the arms are callback-chain termination / state cleanup (H2), with the nonzero-arg3 arm adding a test ebx,ebx and call 0x7cbeca. '
  'Task 2233 (HY4-free 80/32, OVERTIME 11.6min vs 8min) reproduced all three R375 mid-instruction labels from raw bytes: 0x648340 is interior to the 6-byte add at 0x64833b, '
  '0x6291d0 is mov eax,[0xac4914], 0x62d760 is ret, with zero direct E8 xrefs and zero symbol hits at all three (H3, none of the stated hypotheses). '
  'Lead recompute _r376/lead/lead_recompute.txt 44/44 PASS; verdict _r376/lead/FINAL_VERDICT.md.\n'),
 ('LEAD_LOCK', ROOT/'lead/LEAD_LOCK', 137,
  '\n\n## ZQ · R17 第 376 轮（2026-12-06）· 0x7cbe81/0x7cbe92 分支臂语义与中途落点 owner 复核\n\n'
  'R376 主攻静态：任务2232（HY4-free 申请80/回收13轮，无 OVERTIME）回答 0x7cbe3e 测试 arg3、0x7cbe54 分支后的两臂语义：'
  '0x7cbe81 压入 0x815dd0/0x815dc0，0x7cbe92 压入 0x815ddc/0x815dd4，均调用共享 helper 0x7cbed3；'
  '该 helper 逐 dword mov eax,[esi]、test eax,eax、call eax、add esi,4，判 H2 状态清理/callback-chain termination，非普通字符串日志。'
  '字节重同步将 E8 位置修正为 0x7cbe8b/0x7cbe9c（卡面 0x7cbe89/0x7cbe9a 早 2 字节）。'
  '任务2233（HY4-free 申请80/回收32轮，OVERTIME 11.6min vs 8min）复核 0x648340/0x6291d0/0x62d760 三处标签：'
  '0x648340 为 0x64833b 起 6 字节 add 的内部字节（偏移5），0x6291d0 为 mov eax,[0xac4914] 精确起点，0x62d760 为 ret 精确起点；'
  '全 .text 原始 E8 rel32 交叉核验与 symbols.json 对三处均零命中，判 H3（给定两假设均不成立）。'
  '主会话独立复算 _r376/lead/lead_recompute.txt 44/44 PASS，FINAL_VERDICT.md 落盘。'
  '看板 235 行无需归档，追加后保持 <=300；未启动 gamemd.exe、无整段 detail、无动态推断、未改门禁/FACT_INDEX、无孤儿进程。\n'),
 ('STATUS_BOARD', BASE/'STATUS_BOARD.md', 0,
  '\n## R376 · 2026-12-06 · 0x7cbe81/0x7cbe92 分支臂语义与中途落点 owner 复核\n\n'
  '- 任务号：2232（HY4-free 申请80/回收13轮，H2，无 OVERTIME）、2233（HY4-free 申请80/回收32轮，H3，OVERTIME 11.6min vs 8min）；主会话独立复算 44/44 PASS。\n'
  '- 结论：两臂压入 .data 区间边界并调用共享回调遍历器 0x7cbed3，判状态清理/callback-chain termination；E8 实际位置 0x7cbe8b/0x7cbe9c 修正卡面 +2。0x648340 内部字节、0x6291d0 与 0x62d760 精确起点三标签均可从原始字节复现，三处零直接 E8 xref、零符号命中。\n'
  '- 卫生：看板 235 行无需归档，追加后保持 <=300；四件套 CR 保持 1081/337/137/0，归档 CR=2952；未启动 gamemd.exe、无整段 detail、无动态推断、未改门禁/FACT_INDEX、无孤儿取证进程。\n'),
]

for label, path, exp_cr, addition in FILES:
    old = path.read_bytes()
    cr = old.count(b'\r')
    assert cr == exp_cr, (label, 'old CR mismatch', cr, exp_cr)
    oldsha = hashlib.sha256(old).hexdigest()
    if label == 'STATUS_BOARD':
        assert old.count(b'\n') == 235, (label, 'board LF mismatch', old.count(b'\n'))
    # wx exclusive backup - fails if it already exists
    bak = BK / f'R376_{label}_{tag}_{oldsha[:8]}.bak'
    with open(bak, 'xb') as f:
        f.write(old)
    assert hashlib.sha256(bak.read_bytes()).hexdigest() == oldsha
    # LF discipline for board and R14
    add = addition.encode()
    if label in ('STATUS_BOARD', 'R14_COMMON'):
        assert b'\r' not in add
    new = old + add
    # single write
    with open(path, 'wb') as f:
        f.write(new)
    # readback
    back = path.read_bytes()
    assert back == new
    assert back.count(b'\r') == exp_cr, (label, 'new CR mismatch', back.count(b'\r'))
    assert hashlib.sha256(back[:len(old)]).hexdigest() == oldsha
    if label == 'STATUS_BOARD':
        assert back.count(b'\n') <= 300
    manifest.append((label, str(path), str(bak), oldsha, exp_cr, back.count(b'\r'), back.count(b'\n')))
    print('OK', label, 'CR', exp_cr, 'LF', back.count(b'\n'), 'bak', bak.name)

mf = ROOT / '_r376/lead/backup_manifest.txt'
with open(mf, 'x') as f:
    for row in manifest:
        f.write('\t'.join(map(str,row))+'\n')
print('WROTE', mf)
