#!/usr/bin/env python3
# R377 four-file guarded append: wx backup -> sha/CR assert -> single write -> readback
import hashlib, os, time
from pathlib import Path
ROOT = Path('/home/t628/projects/ra2-campaign-forge')
BASE = ROOT / 'lead/next_re_20261117_r14'
BK = BASE / 'R17_LEAD_BASELINE'
tag = str(int(time.time()))
manifest = []

FILES = [
 ('R14_COMMON', BASE/'R14_COMMON.md', 1081, 21719,
  '\n\n## 2.664\n\n'
  'R377 static main attack: separated two adjacent code families around the branch arms at 0x7cbe81/0x7cbe92. '
  'Task 2237 (HY4-free 80 requested / 17 wait turns, no overtime) confirmed H2: arms call literal 0x7cbed3, which is a dword-array callback walker '
  'with mov eax,[esi] / test eax,eax / call eax / add esi,4 and a backward jmp at 0x7cbee9; the two pushed .data ranges are pointer arrays beginning with zero, not ASCII strings. '
  'Task 2236 (HY4-free 80/28, OVERTIME 12.67min) wrongly added 0x10000 to literal VAs and was set aside; '
  'task 2238 (HY4-free 80/10, no overtime) corrected the literal sites: 0x7cbea8 calls 0x7cbeca, 0x7cbecb is the mid-instruction 0x0d immediate byte, '
  '0x7cbeca calls 0x7cda56 containing call dword ptr [0x7e11ec], while helper D at 0x7cced3 tail-jumps to the separate diagnostic family at 0x7ccc6a. '
  'Lead recompute _r377/lead/lead_recompute.txt 50/50 PASS. No gamemd.exe launch, no whole-text detail, no dynamic inference, no gate or FACT_INDEX edits.\n'),
 ('LEDGER', ROOT/'lead/GOAL_THREE_TARGETS_20261018.md', 337, 53456,
  '\n\n## §1711\n\n'
  'R377 static closure: task 2237 (HY4-free 80/17, no overtime) delivered H2 and reconfirmed R376: the two branch arms push .data pointer ranges and call literal 0x7cbed3, '
  'a dword-array callback walker with indirect call eax and a loop back to 0x7cbed8; entries include 0x7cb3e5/0x7d5791/0x7de12f/0x7d9fbd. '
  'Task 2236 (HY4-free 80/28, OVERTIME 12.67min) was set aside because it added 0x10000 to literal VAs and analyzed unrelated functions. '
  'Task 2238 (HY4-free 80/10, no overtime) separated the adjacent families: literal 0x7cbea8 calls 0x7cbeca; 0x7cbecb is an interior immediate byte of that call; '
  '0x7cbeca calls 0x7cda56 with an indirect call through 0x7e11ec, whereas helper D at 0x7cced3 copies [0xb78bac] to [0xb78bb0] and tail-jumps to 0x7ccc6a in a different cdecl emitter family. '
  'Lead recompute 50/50 PASS; verdict _r377/lead/FINAL_VERDICT.md.\n'),
 ('LEAD_LOCK', ROOT/'lead/LEAD_LOCK', 137, 13273,
  '\n\n## ZR · R17 第 377 轮（2026-12-06）· 0x7cbed3 回调遍历器与 0x7cbeca 诊断路径分离\n\n'
  'R377 主攻静态：任务2237（HY4-free 申请80/回收17轮，无 OVERTIME）确认两臂 0x7cbe81/0x7cbe92 调用字面地址 0x7cbed3，'
  '该 helper 为 dword 数组回调遍历器（mov eax,[esi]/test/call eax/add esi,4/0x7cbee9 向后 jmp 回 0x7cbed8），两处 .data 区间以 0 开头后接 .text 指针，排除 ASCII 字符串假设。'
  '任务2236（HY4-free 申请80/回收28轮，OVERTIME 12.67min）误将字面 VA 加 0x10000 分析无关函数，已弃用。'
  '任务2238（HY4-free 申请80/回收10轮，无 OVERTIME）厘清字面地址：0x7cbea8 call 0x7cbeca，0x7cbecb 是该 call 的 0x0d 立即数中途字节，'
  '0x7cbeca call 0x7cda56 且后者含 call dword ptr [0x7e11ec]；0x7cced3 的 helper D 复制 [0xb78bac] 到 [0xb78bb0] 后尾跳 0x7ccc6a，属另一套 cdecl 诊断/格式化族。'
  '主会话独立复算 _r377/lead/lead_recompute.txt 50/50 PASS，FINAL_VERDICT.md 落盘。'
  '看板 241 行无需归档，追加后保持 <=300；未启动 gamemd.exe、无整段 detail、无动态推断、未改门禁/FACT_INDEX、无孤儿进程。\n'),
 ('STATUS_BOARD', BASE/'STATUS_BOARD.md', 0, 241,
  '\n## R377 · 2026-12-06 · 0x7cbed3 回调遍历器与 0x7cbeca 诊断路径分离\n\n'
  '- 任务号：2237（HY4-free 申请80/回收17轮，H2，无 OVERTIME）、2236（HY4-free 申请80/回收28轮，OVERTIME 12.67min，因地址平移误用弃用）、2238（HY4-free 申请80/回收10轮，H2，无 OVERTIME）；主会话独立复算 50/50 PASS。\n'
  '- 结论：两臂调用的 0x7cbed3 是 dword 数组回调遍历器，.data 区间为零开头指针数组而非字符串；字面 0x7cbea8/0x7cbecb 汇聚到 0x7cbeca -> 0x7cda56 的 IAT 间接调用，与 0x7cced3 -> 0x7ccc6a 的诊断格式化族分离。\n'
  '- 卫生：看板 241 行无需归档，追加后保持 <=300；四件套 CR 保持 1081/337/137/0，归档 CR=2952；未启动 gamemd.exe、无整段 detail、无动态推断、未改门禁/FACT_INDEX、无孤儿取证进程。\n'),
]

for label, path, exp_cr, exp_lf, addition in FILES:
    old = path.read_bytes()
    cr = old.count(b'\r')
    assert cr == exp_cr, (label, 'old CR mismatch', cr, exp_cr)
    assert old.count(b'\n') == exp_lf, (label, 'old LF mismatch', old.count(b'\n'), exp_lf)
    oldsha = hashlib.sha256(old).hexdigest()
    bak = BK / f'R377_{label}_{tag}_{oldsha[:8]}.bak'
    with open(bak, 'xb') as f:
        f.write(old)
    assert hashlib.sha256(bak.read_bytes()).hexdigest() == oldsha
    add = addition.encode()
    if label in ('STATUS_BOARD', 'R14_COMMON'):
        assert b'\r' not in add
    new = old + add
    with open(path, 'wb') as f:
        f.write(new)
    back = path.read_bytes()
    assert back == new
    assert back.count(b'\r') == exp_cr, (label, 'new CR mismatch', back.count(b'\r'))
    assert hashlib.sha256(back[:len(old)]).hexdigest() == oldsha
    if label == 'STATUS_BOARD':
        assert back.count(b'\n') <= 300
    manifest.append((label, str(path), str(bak), oldsha, exp_cr, back.count(b'\r'), back.count(b'\n')))
    print('OK', label, 'CR', exp_cr, 'LF', back.count(b'\n'), 'bak', bak.name)

mf = ROOT/'_r377/lead/backup_manifest.txt'
with open(mf, 'x') as f:
    for row in manifest:
        f.write('\t'.join(map(str,row))+'\n')
print('WROTE', mf)
