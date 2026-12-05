#!/usr/bin/env python3
import hashlib, datetime
from pathlib import Path
ROOT=Path('/home/t628/projects/ra2-campaign-forge')
BAK=ROOT/'R17_LEAD_BASELINE'
TS=datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
TAG='R323X'
FILES={
'r14':{'path':ROOT/'lead/next_re_20261117_r14/R14_COMMON.md','expected_cr':1081,'append':
'\n## 2.605 R323X alternate-constructor slot class and absolute dispatch band\n\n'
'R323X used three free HY4 cards at 80 requested turns each: executor tasks 2024 and 2025 reported 55 and 19 framework turns and auditor task 2026 reported 37 framework turns, all with no OVERTIME. '
'Question A verdict H2 SAME_OBJECT: the two 0x477db0-preceded 0x7e4dd8 stores at 0x66713f and 0x667162 share the single ESI base and lea ecx pattern of the two 0x477be0 peer sites; the parent body has exactly one ESI write at 0x66565c, and scalar stores at 0x66714a and 0x667157 link the db0 slots to the same object tail. '
'Question B verdict NO_BINDING: 1460 absolute dword ptr indirect rows read 190 cells in 0x7e1100..0x7e1400, all LE32 values in .text range, none equal 0x665fe8, 0x66607d, 0x477be0 or 0x477db0 or fake controls; zero symbols overlaps. '
'Lead rule-D recomputation passed 48 of 48 checks after correcting three wrong expected constants in the lead script; observed bytes were verified by E8 math. Static evidence only; no gate or FACT_INDEX change.\n'},
'ledger':{'path':ROOT/'lead/GOAL_THREE_TARGETS_20261018.md','expected_cr':337,'append':
'\n## §1652 R323X alternate-constructor slot class and absolute dispatch band\n\n'
'R323X examined the two 0x477db0-preceded immediate 0x7e4dd8 stores 0x66713f and 0x667162 against the 53 0x477be0-preceded stores in parent ret body 0x665647..0x667a26. '
'All four constructor call sites (0x665fe8, 0x66607d, 0x66713a, 0x66715d) take their lea ecx arguments from one ESI base established once at 0x66565c; the db0 slots 0x13c8 and 0x13f0 are linked into the same object tail by scalar stores at 0x66714a and 0x667157, and the 0x1c stride recurs 35 times among the be0-group displacements. Verdict H2 SAME_OBJECT, not a distinct peer class. '
'Card B found 1460 absolute dword ptr indirect call or jmp rows reading 190 cells in the .rdata band 0x7e1100..0x7e1400 with zero LE32 or symbols bindings to either peer or constructor; the auditor agreed while noting the literal instruction-address reading of that band is vacuous H3. '
'Free HY4 tasks 2024, 2025 and 2026 used 55, 19 and 37 framework turns without OVERTIME; auditor found no omitted stores or sites but corrected a circular stride argument in card A. Lead rule-D recomputation passed 48/48. F23 and F35 remain unraised.\n'},
'lock':{'path':ROOT/'lead/LEAD_LOCK','expected_cr':137,'append':
'XXXX - R323X static closure. Q1 H2 SAME_OBJECT: the two 0x477db0-preceded 0x7e4dd8 stores at 0x66713f and 0x667162 share the single ESI base and lea ecx pattern of the two 0x477be0 peer sites; exactly one ESI write at 0x66565c, db0 slots 0x13c8 and 0x13f0 linked by scalar stores at 0x66714a and 0x667157, 0x1c stride recurs 35 times in the be0 group, so no distinct peer class. Q2 NO_BINDING: 1460 absolute dword ptr indirect rows read 190 cells in 0x7e1100..0x7e1400 with all LE32 values in .text range, zero target or fake equalities and zero symbols overlaps; the auditor noted the literal instruction-address reading is vacuous H3 because the band is .rdata. Free executors 2024 55 turns 6.03 min and 2025 19 turns 3.32 min, auditor 2026 37 turns 4.30 min, all 80 requested and no OVERTIME; lead rule-D 48/48 PASS. Evidence _r323/EVIDENCE_R323X.md.\n'},
'board':{'path':ROOT/'lead/next_re_20261117_r14/STATUS_BOARD.md','expected_cr':0,'append':
'## R323X / 静态本体：替补构造槽归属与绝对派发带\n'
'- 两问：0x66713f 与 0x667162 两处 0x477db0 前置 vptr 写是否属于独立 peer 类；绝对 dword ptr 间接派发单元落在 0x7e1100..0x7e1400 是否绑定两个构造 peer。判词 H2 SAME_OBJECT / NO_BINDING。\n'
'- 四个构造调用点 0x665fe8、0x66607d、0x66713a、0x66715d 的 lea ecx 均来自唯一 ESI 基址 0x66565c；db0 槽 0x13c8 与 0x13f0 由 0x66714a 和 0x667157 标量写连入同一对象尾部，0x1c 步长在 be0 组出现 35 次。\n'
'- 1460 行绝对间接调用读取 190 个 .rdata 单元，全部 LE32 落在 .text 范围，零命中 0x665fe8、0x66607d、0x477be0、0x477db0 及假控；符号零重叠。审计同意并指出按指令地址字面解释该带为空 H3。\n'
'- 免费执行卡 2024 55 轮 6.03 分、2025 19 轮 3.32 分，审计卡 2026 37 轮 4.30 分，均申请 80 轮且无 OVERTIME；主会话规则 D 复核 48/48 PASS，修正了卡片 A 的循环步长论证。\n'
'- 看板 236+5=241 行，无需归档；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r323/EVIDENCE_R323X.md。\n'}}
old={}; oldsha={}
for k,it in FILES.items():
    old[k]=it['path'].read_bytes(); assert old[k].count(b'\r')==it['expected_cr'],(k,'old CR')
    oldsha[k]=hashlib.sha256(old[k]).hexdigest()
new={k:old[k]+FILES[k]['append'].encode('utf-8') for k in FILES}
for k in FILES:
    assert new[k].count(b'\r')==FILES[k]['expected_cr'],(k,'new CR')
board_lines=len(new['board'].decode('utf-8').splitlines())
assert board_lines<=300, board_lines
for k,it in FILES.items():
    bp=BAK/f'{TS}_{TAG}_{it["path"].name}_{oldsha[k][:10]}.wx.bak'
    with bp.open('xb') as f: f.write(old[k])
    assert bp.read_bytes()==old[k]
    with it['path'].open('wb') as f: f.write(new[k])
    rb=it['path'].read_bytes(); assert rb==new[k]
    print('WROTE',k,'old_sha',oldsha[k],'new_sha',hashlib.sha256(rb).hexdigest(),'new_lines',len(rb.decode('utf-8').splitlines()),'CR',rb.count(b'\r'),'backup',bp.name)
print('BOARD_LINES',board_lines)
