#!/usr/bin/env python3
# R295 round15 four-piece append with strict write discipline, no backticks.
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
    backup = BASE / ('%s.r295r15.%s.bak' % (key, STAMP))
    with backup.open('xb') as f: f.write(data)
    assert backup.read_bytes() == data and sha(backup.read_bytes()) == sha(data)
    return data, backup

adds = {
 'R14': ('\n## 2.461 R295 round15 static: vt store caller chain and in-place slot mutation scan\n\n'
   'Question A: are the 89 round13 out-of-line vt pointer stores reached through a dedicated per-table constructor or a shared allocator path, tested by decoded instruction-boundary E8/E9 callers whose target lands in the store body, with ret byte plus one correction. CALLER_VERDICT=H2: 41 of 89 stores have at least one caller and 48 have none; 37 distinct caller bodies; maximum coverage by any single caller body is 7, zero bodies reach 45; histogram cover 7 to 2 bodies, 6 to 2, 4 to 1, 3 to 4, 2 to 16, 1 to 12. The four named callees 0x7b4620/0x7b46f0/0x7b6760/0x7c8b3d reach zero stores. '
   'Question B: do any decoded writes mutate a slot in place via a register-indirect destination whose base register carries table base provenance in the same ret-bounded body. MUTATE_VERDICT=H2: 89 provenance candidates all value stores, zero lea or mov loads of a table address into a destination base register, zero qualifying mutations, zero overlap between round13 stores and mutations, raw LE table bytes in .text 89 all in immediate fields, bounded detail decoding only on candidates. '
   'Controls: 0x5d0626 e8 12 85 1f 00 targets 0x7c8b3d; 0x5cbd8d c7 06 38 e9 7e 00 writes value 0x7ee938 into esi-relative field; negative 0x7eeb00 fails RTTI with zero hits. '
   'Free exec #1472 hy4flash-free 1 turn 741 seconds with OVERTIME note 12.35 min versus 8 min delivered A; #1473 hy4flash-free 19 turns 308 seconds no OVERTIME delivered B. DeepSeek audit #1474 24 turns 264 seconds no OVERTIME AUDIT_VERDICT=PASS with three non-blocking notes: 24th RTTI structure 0x7eebd4 excluded because slot3 0x806c50 is in .rdata and relaxed count 91 still max_cover 9; ret count 31082 ret-only versus 31965 including int3 with identical bodies; negative-result residual path not constructively excluded. Lead rule-D recompute 17 PASS 0 FAIL, audit note recompute 3 PASS 0 FAIL. Evidence _r295/round15/EVIDENCE_R295_ROUND15.md. Gate and FACT_INDEX untouched.\n').encode('utf-8'),
 'GOAL': ('\n## §1511 R295 round15：vt 写调用链与槽原位变异扫描\n\n'
   '问题 A：round13 的 89 条 out-of-line vt 指针写是否经专用 per-table 构造器或共享 allocator 路径，判据为呼目标落在写所在 ret 边界体内且做 ret 尾字节加一修正。CALLER_VERDICT=H2：89 写中 41 条有至少一个 caller、48 条无，37 个 caller body，单一 caller 最大覆盖 7，零 body 达 45；直方图 cover 7 对 2、6 对 2、4 对 1、3 对 4、2 对 16、1 对 12。四个具名 callee 0x7b4620/0x7b46f0/0x7b6760/0x7c8b3d 到达零。'
   '问题 B：是否存在经寄存器间接目的地且基址寄存器在同体内载入表地址的槽原位改写。MUTATE_VERDICT=H2：89 个 provenance 候选全是值存储，载入表地址到目的基址的 lea/mov 为零，合格变异为零，与 round13 重叠为零，.text 中 89 次表地址 LE 全在 immediate 字段，有界 detail 仅用于候选。'
   '正控 0x5d0626 到 0x7c8b3d、0x5cbd8d 写值 0x7ee938 入 esi 相对字段，负控 0x7eeb00 结构失败零命中。free #1472 1轮741秒带 OVERTIME 注记、#1473 19轮308秒无 OVERTIME；audit #1474 24轮264秒无 OVERTIME PASS；主会话复算 17/0 与审计注记 3/0。证据 _r295/round15/EVIDENCE_R295_ROUND15.md。门禁/FACT_INDEX 不动。\n').encode('utf-8'),
 'LOCK': ('\nZZ · R295 第十五轮静态收口. 89 条 round13 out-of-line vt 指针写的调用者链判据为 E8/E9 目标落在写所在 ret 边界体内且 ret 尾字节加一修正：41 条有 caller、48 条无，37 个 caller body，单一最大覆盖 7，零 body 达 45，CALLER_VERDICT=H2；四个具名 callee 0x7b4620/0x7b46f0/0x7b6760/0x7c8b3d 到达零。寄存器间接基址带表 provenance 的槽原位变异扫描：89 个候选全是值存储、零 provenance 载入、零合格变异、与 round13 重叠零，MUTATE_VERDICT=H2；.text 中 89 次表地址 LE 全在 immediate 字段。正控 0x5d0626 到 0x7c8b3d、0x5cbd8d 写 0x7ee938 入 esi 相对字段，负控 0x7eeb00 结构失败。free #1472 1轮741秒带 OVERTIME 注记、#1473 19轮308秒无 OVERTIME，audit #1474 24轮264秒无 OVERTIME PASS 三条不阻断注记，主会话复算 17/0 与 3/0。证据 _r295/round15/EVIDENCE_R295_ROUND15.md。门禁与 FACT_INDEX 不动，运行期身份留 win-main。\n').encode('utf-8'),
 'BOARD': ('## R295-round15（2026-12-03）· 静态本体：vt 写调用链与槽原位变异扫描\n\n'
   '- 待答问题：89 条 out-of-line vt 写是否由共享 allocator 路径到达，以及是否存在寄存器间接基址带表 provenance 的槽原位改写。\n'
   '- 主会话复算：23 表 161 槽，89 存储 55 体；41/48 caller 分布、37 caller body、最大覆盖 7、零 body 达 45、直方图 7:2/6:2/4:1/3:4/2:16/1:12，四具名 callee 零覆盖，CALLER_VERDICT=H2。89 候选全值存储、零 provenance 载入、零变异、与 round13 重叠零，MUTATE_VERDICT=H2。正控 0x5d0626/0x5cbd8d 有效，负控 0x7eeb00 失败。'
   '审计三条不阻断注记复算 3/0（第 24 结构 0x7eebd4 slot3 在 .rdata，放宽 91 存储 max_cover 9；ret 31082 对 31965 含 int3；负向残余路径为强度边界）；lead 17/0。\n'
   '- free #1472 1轮741秒带 OVERTIME 注记、#1473 19轮308秒无 OVERTIME；audit #1474 24轮264秒无 OVERTIME PASS。当前看板 254 行无需归档。门禁/FACT_INDEX 不动；无游戏启动、无整段 detail 反汇编、无孤儿。证据 _r295/round15/EVIDENCE_R295_ROUND15.md。\n').encode('utf-8'),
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
bbackup = BASE / ('BOARD.r295r15.%s.bak' % STAMP)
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
print('FOUR_PIECE_APPEND_R15_OK')
