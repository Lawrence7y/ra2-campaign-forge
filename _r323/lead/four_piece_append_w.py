#!/usr/bin/env python3
import hashlib, datetime
from pathlib import Path
ROOT=Path('/home/t628/projects/ra2-campaign-forge')
BAK=ROOT/'R17_LEAD_BASELINE'
TS=datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
TAG='R323W'
FILES={
'r14':{'path':ROOT/'lead/next_re_20261117_r14/R14_COMMON.md','expected_cr':1081,'append':
'\n## 2.604 R323W indirect provenance and parent-body constructor split\n\n'
'R323W used three free HY4 cards at 80 requested turns each: executor tasks 2020 and 2021 reported 18 and 21 framework turns, and auditor task 2022 reported 15 framework turns, all with no OVERTIME. '
'Question A verdict NO_BOUNDED_ROUTE: across 27347 indirect call or jmp rows there are zero bindings of any site to peer constructors 0x665fe8 or 0x66607d by raw literal, raw LE32 bytes or nearest-prior-write provenance, and zero such indirect rows inside the strict parent body 0x665647..0x667a26. '
'Question B verdict REFINE: the 55 immediate stores of 0x7e4dd8 have 55 distinct displacements and irregular call intervals, with the nearest preceding constructor call being 0x477be0 in 53 cases and 0x477db0 in 2 cases, refuting a single fixed-stride 0x477be0 idiom. '
'Lead rule-D recomputation passed 33 of 33 checks after correcting the lead classifier to include 4212 absolute dword ptr indirect operands. Static evidence only; no gate or FACT_INDEX change.\n'},
'ledger':{'path':ROOT/'lead/GOAL_THREE_TARGETS_20261018.md','expected_cr':337,'append':
'\n## §1651 R323W indirect provenance and alternate parent constructor\n\n'
'R323W classified the full 27347-row indirect call or jmp corpus by decoded provenance: 19335 register-based memory operands, 4212 absolute dword ptr operands and 3800 bare register operands, with zero sites naming 0x665fe8 or 0x66607d as a raw literal or a 0x7e4dd8-derived vtable-slot load. '
'The 0x556519 rep-prefixed call is included. The two parent-slot constructor peers remain unsplittable along any statically bounded decoded incoming route; this is not a runtime reachability claim. '
'In strict parent ret body 0x665647..0x667a26, the 55 stores of immediate 0x7e4dd8 have 55 distinct effective displacements, all 55 addresses match PE raw bytes, and the nearest preceding constructor call is 0x477be0 for 53 stores but 0x477db0 for 2 stores at 0x66713f and 0x667162, preceded by calls at 0x66713a and 0x66715d. '
'Call-to-slot byte distances take values 5, 11, 17, 18 and 25, so no single fixed-stride repeated idiom holds. '
'Free HY4 tasks 2020, 2021 and 2022 used 18, 21 and 15 framework turns without OVERTIME; auditor independently flagged the two alternate-constructor sites missed by card B. Lead rule-D recomputation passed 33/33. F23 and F35 remain unraised.\n'},
'lock':{'path':ROOT/'lead/LEAD_LOCK','expected_cr':137,'append':
'WWWW - R323W static closure. Q1 NO_BOUNDED_ROUTE: all 27347 indirect call or jmp rows have zero provenance bindings to peers 0x665fe8 or 0x66607d, zero raw LE32 peer literals and zero indirect rows in the strict parent body; the peers cannot be split by any decoded static incoming edge. Q2 REFINE: the 55 immediate 0x7e4dd8 stores in parent body 0x665647..0x667a26 have 55 distinct displacements, nonconstant call-to-slot intervals of 5, 11, 17, 18 and 25 bytes, and the preceding constructor call is 0x477be0 in 53 cases but 0x477db0 in 2 cases at stores 0x66713f and 0x667162; card B missed those two because it searched only 0x477be0, and lead and auditor found them. Free executors 2020 18 turns 3.82 min and 2021 21 turns 5.40 min, auditor 2022 15 turns 2.38 min, all 80 requested and no OVERTIME; lead rule-D 33/33 PASS. Evidence _r323/EVIDENCE_R323W.md.\n'},
'board':{'path':ROOT/'lead/next_re_20261117_r14/STATUS_BOARD.md','expected_cr':0,'append':
'## R323W / 静态本体：间接调用来源与父体替补构造调用\n'
'- 两问：全部间接 call/jmp 是否能静态绑定到 0x665fe8 或 0x66607d；父体 55 个 vptr 写是否来自单一固定步长的 0x477be0 构造例程。判词 NO_BOUNDED_ROUTE / REFINE。\n'
'- 27347 行间接调用拆为 19335 寄存器基址、4212 绝对 dword ptr、3800 裸寄存器；0x556519 rep 前缀调用已计入。零行按字面量或最近写来源绑定两个 peer，父体内零间接行。\n'
'- 55 个立即数 0x7e4dd8 写具有 55 个不同位移，55/55 PE 字节匹配；最近前置构造调用 53 次为 0x477be0、2 次为 0x477db0（0x66713f 与 0x667162），调用到槽距离 5/11/17/18/25 字节，固定步长假设被否证。\n'
'- 免费执行卡 2020 18 轮 3.82 分、2021 21 轮 5.40 分，审计卡 2022 15 轮 2.38 分，均申请 80 轮且无 OVERTIME；主会话规则 D 复核 33/33 PASS，发现审计也独立指出卡片 B 漏掉两处 0x477db0。\n'
'- 看板 230+5=235 行，无需归档；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r323/EVIDENCE_R323W.md。\n'}}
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
