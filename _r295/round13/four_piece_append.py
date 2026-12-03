#!/usr/bin/env python3
# R295 round13 four-piece append with strict write discipline and no backticks in appended text.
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
    backup = BASE / ('%s.r295r13.%s.bak' % (key, STAMP))
    with backup.open('xb') as f: f.write(data)
    assert backup.read_bytes() == data and sha(backup.read_bytes()) == sha(data)
    return data, backup

# Board currently 258 lines; archive the first two sections before append.
bdata, barc = snapshot(BOARD, 'BOARD_PREARCHIVE', 0)
adata, aarc = snapshot(ARCH, 'ARCHIVE_PREARCHIVE', 2952)
text = bdata.decode('utf-8')
heads = [i for i, l in enumerate(text.splitlines(keepends=True)) if l.startswith('## ')]
assert len(heads) >= 3
cut = heads[2]
block = ''.join(text.splitlines(keepends=True)[:cut])
remaining = ''.join(text.splitlines(keepends=True)[cut:])
assert block.startswith('## R293AQ') and remaining.startswith('## R293AS')
assert b'\r' not in block.encode('utf-8') and b'\r' not in remaining.encode('utf-8')
arch_new = adata.decode('utf-8') + '\n' + block.rstrip('\n') + '\n'
ARCH.write_bytes(arch_new.encode('utf-8'))
BOARD.write_bytes(remaining.encode('utf-8'))
assert ARCH.read_bytes().count(b'\r') == 2952
assert BOARD.read_bytes().count(b'\r') == 0
assert BOARD.read_bytes().decode('utf-8') == remaining
report = [('ARCHIVE_2_SECTIONS', len(block.encode('utf-8')), sha(adata)[:12], sha(ARCH.read_bytes())[:12], str(aarc)),
          ('BOARD_TRIM', len(remaining.encode('utf-8')), sha(bdata)[:12], sha(BOARD.read_bytes())[:12], str(barc))]

adds = {
 'R14': ('\n## 2.459 R295 round13 static: COL-table constructor write sites and caller graph\n\n'
   'Question: do the COL-prefixed seven-slot tables have one canonical constructor, and do constructor-like bodies share helpers or call the round11 shared slot functions. '
   'Strict raw plus RTTI predicate yields 23 tables in 0x7ee800..0x7eec00. There are 89 decoded immediate-to-memory writes over all 23 tables in 55 ret-bounded bodies. '
   'Four bodies have three or more distinct table writes and cover 12 of 23 tables: 0x5cedd0 to 0x5cee55, 0x5cee60 to 0x5ceee3, 0x5cf8d5 to 0x5d006c, and 0x5d006d to 0x5d0188. '
   'CONSTRUCTOR_VERDICT=H2 because the canonical window 0x5cf8d7..0x5cf98e has exactly three writes 0x5cf94e, 0x5cf967 and 0x5cf987 but is only one of four constructor-like bodies. '
   'CALLGRAPH_VERDICT=H2: cross-body shared callees 0x7b4620, 0x7b46f0, 0x7b6760 and 0x7c8b3d write no three tables, and no direct call reaches the eight round11 shared slot functions. '
   'Positive control 0x5d0626 e8 12 85 1f 00 targets 0x7c8b3d; negative control 0x7eeb00 has invalid RTTI and zero writes. '
   'Audit C1 is a true count-neutral precision defect: card A starts 0x5cf8d5 and 0x5d006d are ret byte plus one, not instruction boundaries; semantic entries are 0x5cf8e0 and 0x5d0070. '
   'Card B CTRL_BOUNDARY_CALLS missing set is vacuous, cross-body H2 rests on zero 3plus-table callees, all_imm is dead, enclosing tail reads module-level a; none changes counts. '
   'Free exec #1464 30 turns 269 seconds no OVERTIME and #1465 33 turns 560 seconds OVERTIME note 9.33 min; audit #1466 27 turns 310 seconds no OVERTIME AUDIT_VERDICT=PASS. '
   'Lead rule-D recompute 22 PASS 0 FAIL. Evidence _r295/round13/EVIDENCE_R295_ROUND13.md. Gate and FACT_INDEX untouched.\n').encode('utf-8'),
 'GOAL': ('\n## §1509 R295 round13：COL 表构造器写站点与调用链\n\n'
   '严格 raw 七槽加 RTTI 判据得 0x7ee800..0x7eec00 内 23 张有效 COL 前导七槽表；89 条解码立即数写内存指令覆盖全部 23 表，分布于 55 个 ret 边界体。'
   '四个含三张以上不同表写入的构造器样体为 0x5cedd0 到 0x5cee55、0x5cee60 到 0x5ceee3、0x5cf8d5 到 0x5d006c、0x5d006d 到 0x5d0188，覆盖 12/23 表。'
   'CONSTRUCTOR_VERDICT=H2：canonical 窗 0x5cf8d7..0x5cf98e 仅三写 0x5cf94e/0x5cf967/0x5cf987，但只是四个构造器样体之一。'
   'CALLGRAPH_VERDICT=H2：跨体共享 callee 0x7b4620/0x7b46f0/0x7b6760/0x7c8b3d 均无三表写入，构造器体直呼 round11 八共享槽函数为零。'
   '审计 C1 精度缺陷由主会话复算确认：0x5cf8d5 与 0x5d006d 是 ret 尾字节加一，真实语义入口为 0x5cf8e0 与 0x5d0070；计数不变。'
   'free #1464 30轮/#1465 33轮带 OVERTIME 注记，audit #1466 27轮 PASS，主会话复算 22/0。证据 _r295/round13/EVIDENCE_R295_ROUND13.md。门禁/FACT_INDEX 不动。\n').encode('utf-8'),
 'LOCK': ('\nXX · R295 第十三轮静态收口. 严格 raw 加 RTTI 判据在 0x7ee800..0x7eec00 得 23 张 COL 前导七槽表；89 条解码立即数写覆盖全部 23 表、55 个 ret 边界体。'
   '四个含三张以上不同表写入的构造器样体覆盖 12/23 表：0x5cedd0 到 0x5cee55、0x5cee60 到 0x5ceee3、0x5cf8d5 到 0x5d006c、0x5d006d 到 0x5d0188；canonical 窗三写 0x5cf94e/0x5cf967/0x5cf987，CONSTRUCTOR_VERDICT=H2。'
   '跨体共享 callee 0x7b4620/0x7b46f0/0x7b6760/0x7c8b3d 均无三表写入，构造器体到 round11 八共享槽函数直呼为零，CALLGRAPH_VERDICT=H2；正控 0x5d0626 到 0x7c8b3d，伪表 0x7eeb00 结构失败。'
   '审计 C1：卡 A 两个体起点是 ret 尾字节加一，真实入口 0x5cf8e0/0x5d0070，计数不变；C2 空转控制与 C3/C4 注记亦复算。'
   'free #1464 30轮269秒无 OVERTIME、#1465 33轮560秒带 OVERTIME 注记，audit #1466 27轮310秒 PASS；主会话复算 22/0。'
   '证据 _r295/round13/EVIDENCE_R295_ROUND13.md。门禁与 FACT_INDEX 不动，运行期身份留 win-main。\n').encode('utf-8'),
 'BOARD': ('## R295-round13（2026-12-03）· 静态本体：COL 表构造器写站点与调用链\n\n'
   '- 待答问题：23 张 COL 前导七槽表是否由单一 canonical 构造器初始化，构造器样体是否共享 helper 或直呼 round11 共享槽函数。\n'
   '- 主会话复算：严格 raw 加 RTTI 得 23 表；89 条写、55 体、4 个构造器样体、覆盖 12/23；canonical 窗三写，CONSTRUCTOR_VERDICT=H2。'
   '跨体共享 callee 均无三表写、round11 直呼零，CALLGRAPH_VERDICT=H2；审计 C1 体起点精度缺陷复算确认但计数不变；lead 22/0。\n'
   '- free #1464 30轮269秒无 OVERTIME、#1465 33轮560秒带 OVERTIME 注记；audit #1466 27轮310秒 PASS 无 OVERTIME。'
   '先归档最早两段至 BOARD_ARCHIVE，四件套写入后行数不超过 300。门禁/FACT_INDEX 不动；无游戏启动、无孤儿。证据 _r295/round13/EVIDENCE_R295_ROUND13.md。\n').encode('utf-8'),
}

for key, path, exp_cr in [('R14', R14, 1081), ('GOAL', GOAL, 337), ('LOCK', LOCK, 137)]:
    data, backup = snapshot(path, key, exp_cr)
    new = data + adds[key]
    path.write_bytes(new)
    back = path.read_bytes()
    assert sha(back[:len(data)]) == sha(data)
    assert back[len(data):] == adds[key]
    assert back.count(b'\r') == exp_cr
    assert b'\x60' not in adds[key]
    report.append((key, sha(data)[:12], sha(back)[:12], exp_cr, back.count(b'\n'), str(backup)))

bpre = BOARD.read_bytes(); bsha = sha(bpre)
assert bpre.count(b'\r') == 0
assert bpre.count(b'\n') + adds['BOARD'].count(b'\n') <= 300
assert b'\x60' not in adds['BOARD']
bbackup = BASE / ('BOARD.r295r13.posttrim.%s.bak' % STAMP)
with bbackup.open('xb') as f: f.write(bpre)
assert sha(bbackup.read_bytes()) == bsha
BOARD.write_bytes(bpre + adds['BOARD'])
bback = BOARD.read_bytes()
assert sha(bback[:len(bpre)]) == bsha and bback[len(bpre):] == adds['BOARD']
assert bback.count(b'\r') == 0 and bback.count(b'\n') <= 300
report.append(('BOARD_APPEND', bsha[:12], sha(bback)[:12], 0, bback.count(b'\n'), str(bbackup)))

for r in report: print('PASS', *r)
print('FOUR_PIECE_APPEND_R13_OK')
