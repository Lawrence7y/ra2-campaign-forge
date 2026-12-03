#!/usr/bin/env python3
# R295 round14 four-piece append with strict write discipline, no backticks.
import hashlib, pathlib, datetime
ROOT = pathlib.Path('/home/t628/projects/ra2-campaign-forge')
BASE = ROOT / 'R17_LEAD_BASELINE'
STAMP = datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
R14 = ROOT/'lead/next_re_20261117_r14/R14_COMMON.md'
GOAL = ROOT/'lead/GOAL_THREE_TARGETS_20261018.md'
LOCK = ROOT/'lead/LEAD_LOCK'
BOARD = ROOT/'lead/next_re_20261117_r14/STATUS_BOARD.md'
ARCH = ROOT/'lead/next_re_20261117_r14/BOARD_ARCHIVE.md'

def sha(b): return hashlib.sha256(b).hexdigest()

def snapshot(path, key, exp_cr):
    data = path.read_bytes()
    assert data.count(b'\r') == exp_cr, (key, 'CR pre', data.count(b'\r'), exp_cr)
    backup = BASE / ('%s.r295r14.%s.bak' % (key, STAMP))
    with backup.open('xb') as f: f.write(data)
    assert backup.read_bytes() == data and sha(backup.read_bytes()) == sha(data)
    return data, backup

adds = {
 'R14': ('\n## 2.460 R295 round14 static: COL vtable slot rewrite scan\n\n'
   'Question: do decoded instructions write immediates into the seven slot dwords of the 23 strict COL-prefixed tables, that is, absolute targets table+0 through table+24. '
   'The corpus has 23 strict tables, 161 targets and 889 decoded absolute immediate-to-memory writes, but zero writes to any slot and zero text-immediate writes into any slot. '
   'The 89 round13 table-address stores all use register-indirect destinations and are out-of-line vt pointer stores into object fields, not slot writes. '
   'SLOT_REWRITE_VERDICT=H2 and SLOT_CONTEXT_VERDICT=H2. Positive controls: forced target 0x87e848 recovers two real absolute stores; 0x5cbd8d c7 06 38 e9 7e 00 writes 0x7ee938 into esi-relative field; 0x5d0626 e8 12 85 1f 00 targets 0x7c8b3d. '
   'Negative control 0x7eeb00 fails strict RTTI and has zero slot hits. Raw c7 05 plus slot target and a3 plus slot target both occur zero times. '
   'Audit C1 stale self-attested result hashes, C2 zero-hit tautological checks, C3 in-set negative address and C4 non-independent 89 counts are all confirmed by lead and are non-blocking. '
   'Free exec #1468 15 turns 225 seconds no OVERTIME and #1469 48 turns 343 seconds no OVERTIME; audit #1470 22 turns 725 seconds with OVERTIME note 12.08 min, AUDIT_VERDICT=PASS. '
   'Lead rule-D recompute 18 PASS 0 FAIL, independent detector 12 PASS 0 FAIL. Evidence _r295/round14/EVIDENCE_R295_ROUND14.md. Gate and FACT_INDEX untouched.\n').encode('utf-8'),
 'GOAL': ('\n## §1510 R295 round14：COL 虚表槽原位写扫描\n\n'
   '严格 raw 七槽加 RTTI 判据在 0x7ee800..0x7eec00 得 23 表、161 个 table+0..24 槽目标地址。语料 1392706 行、889 条解码绝对立即数写内存指令，但命中槽目标者为零，写 text 立即数入槽者为零。'
   'round13 的 89 条表地址写全为寄存器间接目的地，是把 vt 指针写入对象字段，不是写槽。SLOT_REWRITE_VERDICT=H2，SLOT_CONTEXT_VERDICT=H2。'
   '正控 0x87e848 强制目标回收两条真实绝对写、0x5cbd8d c7 06 38 e9 7e 00 写值 0x7ee938 入 esi 相对字段、0x5d0626 e8 12 85 1f 00 目标 0x7c8b3d；负控 0x7eeb00 RTTI 失败零命中。'
   '原始编码 c7 05 加槽目标与 a3 加槽目标均为零。审计 C1 结果文件自哈希过期、C2 零命中恒真式、C3 负控在目标集内、C4 两个 89 非独立均由主会话复算确认且不改裁决。'
   'free #1468 15轮225秒无 OVERTIME、#1469 48轮343秒无 OVERTIME；audit #1470 22轮725秒带 OVERTIME 注记，AUDIT_VERDICT=PASS。主会话复算 18/0 与 12/0。证据 _r295/round14/EVIDENCE_R295_ROUND14.md。门禁/FACT_INDEX 不动。\n').encode('utf-8'),
 'LOCK': ('\nYY · R295 第十四轮静态收口. 严格 raw 七槽加 RTTI 判据得 23 张 COL 前导七槽表、161 个槽目标地址；全语料 889 条绝对立即数写内存指令中命中槽目标者为零，写 text 立即数入槽者为零。'
   'round13 的 89 条表地址写全为寄存器间接目的地，是 vt 指针写入对象字段而非写槽，SLOT_REWRITE_VERDICT=H2、SLOT_CONTEXT_VERDICT=H2。'
   '正控 0x87e848 回收两条真实绝对写、0x5cbd8d c7 06 38 e9 7e 00 写 0x7ee938 入 esi 相对字段、0x5d0626 目标 0x7c8b3d；负控 0x7eeb00 结构失败零命中；c7 05 与 a3 加槽目标均零。'
   '审计 C1 结果文件自哈希过期、C2 零命中恒真式、C3 负控在集内、C4 两个 89 非独立均复算确认且不改裁决。free #1468 15轮225秒无 OVERTIME、#1469 48轮343秒无 OVERTIME，audit #1470 22轮725秒带 OVERTIME PASS；主会话 18/0 与 12/0。'
   '证据 _r295/round14/EVIDENCE_R295_ROUND14.md。门禁与 FACT_INDEX 不动，运行期身份留 win-main。\n').encode('utf-8'),
 'BOARD': ('## R295-round14（2026-12-03）· 静态本体：COL 虚表槽原位写扫描\n\n'
   '- 待答问题：23 张严格 COL 七槽表的 table+0..24 槽目标是否被解码立即数指令原位改写；round13 的 89 条表地址写是否其实是槽写。\n'
   '- 主会话复算：23 表、161 槽目标；全语料 889 条绝对立即数写内存指令中槽命中为零、text 立即数入槽为零；89 条 round13 写全为寄存器间接目的地；SLOT_REWRITE_VERDICT=H2、SLOT_CONTEXT_VERDICT=H2。'
   '正控 0x87e848/0x5cbd8d/0x5d0626 有效，负控 0x7eeb00 失败，c7 05 与 a3 编码旁证为零；审计四项矛盾复算确认不阻断；lead 18/0 与 12/0。\n'
   '- free #1468 15轮225秒无 OVERTIME、#1469 48轮343秒无 OVERTIME；audit #1470 22轮725秒带 OVERTIME 注记 PASS。当前看板 249 行无需归档。'
   '门禁/FACT_INDEX 不动；无游戏启动、无整段 detail 反汇编、无孤儿。证据 _r295/round14/EVIDENCE_R295_ROUND14.md。\n').encode('utf-8'),
}

report=[]
for key, path, exp_cr in [('R14', R14, 1081), ('GOAL', GOAL, 337), ('LOCK', LOCK, 137)]:
    data, backup = snapshot(path, key, exp_cr)
    new = data + adds[key]
    assert b'\x60' not in adds[key]
    path.write_bytes(new)
    back = path.read_bytes()
    assert sha(back[:len(data)]) == sha(data)
    assert back[len(data):] == adds[key]
    assert back.count(b'\r') == exp_cr
    report.append((key, sha(data)[:12], sha(back)[:12], exp_cr, back.count(b'\n'), str(backup)))

bpre = BOARD.read_bytes(); bsha = sha(bpre)
assert bpre.count(b'\r') == 0
assert b'\x60' not in adds['BOARD']
assert bpre.count(b'\n') + adds['BOARD'].count(b'\n') <= 300
bbackup = BASE / ('BOARD.r295r14.%s.bak' % STAMP)
with bbackup.open('xb') as f: f.write(bpre)
assert sha(bbackup.read_bytes()) == bsha
BOARD.write_bytes(bpre + adds['BOARD'])
bback = BOARD.read_bytes()
assert sha(bback[:len(bpre)]) == bsha and bback[len(bpre):] == adds['BOARD']
assert bback.count(b'\r') == 0 and bback.count(b'\n') <= 300
report.append(('BOARD_APPEND', bsha[:12], sha(bback)[:12], 0, bback.count(b'\n'), str(bbackup)))

apre = ARCH.read_bytes()
assert apre.count(b'\r') == 2952
report.append(('ARCHIVE_UNCHANGED', sha(apre)[:12], sha(ARCH.read_bytes())[:12], 2952, apre.count(b'\n'), 'no archive needed'))

for r in report: print('PASS', *r)
print('FOUR_PIECE_APPEND_R14_OK')
