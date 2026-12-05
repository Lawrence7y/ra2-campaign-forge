#!/usr/bin/env python3
import hashlib, datetime
from pathlib import Path
ROOT=Path('/home/t628/projects/ra2-campaign-forge')
BAK=ROOT/'R17_LEAD_BASELINE'
TS=datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
TAG='R323U'
FILES={
'r14':{'path':ROOT/'lead/next_re_20261117_r14/R14_COMMON.md','expected_cr':1081,'append':
'\n## 2.602 R323U upstream direct callers and parent-slot store encoding\n\n'
'R323U used three free HY4 cards at 80 requested turns each: executor tasks 2012 and 2013 reported 15 and 11 framework turns with no OVERTIME, and auditor task 2014 reported 11 framework turns with no OVERTIME. '
'Question A was H3 by the card rule: no decoded direct E8 caller of 0x665fe8 or 0x66607d exists in the 1392706-row corpus, so the two constructor peers cannot be split further along decoded E8 incoming edges; ret bodies remain boundable. '
'Question B was H1: the two slot stores at 0x665ff9 and 0x66608e share opcode C7 and modrm 86 and immediate 0x7e4dd8, differing only in disp32 for ESI+0x6cc versus ESI+0x734, with no ESI reassignment or ret between each constructor call and its slot store. '
'Lead rule-D recomputation passed 35 of 35 checks. Static evidence only; no gate or FACT_INDEX change.\n'},
'ledger':{'path':ROOT/'lead/GOAL_THREE_TARGETS_20261018.md','expected_cr':337,'append':
'\n## §1649 R323U parent-slot caller boundary and store encoding\n\n'
'R323U tightened the R323T parent-slot result. Across 1392706 decoded rows there are zero direct E8 calls targeting 0x665fe8 or 0x66607d, so the two call-0x477be0 peers before the ESI+0x6cc and ESI+0x734 writes cannot be distinguished by a further decoded caller; this is H3 by the card rule and is not a runtime reachability claim. '
'In strict ret body 0x665647..0x667a26 there are 53 calls to 0x477be0, two decoded writes to 0x6cc or 0x734 and 55 decoded writes of 0x7e4dd8. '
'The writes at 0x665ff9 and 0x66608e have identical opcode C7, modrm 86 and immediate 0x7e4dd8, with only disp32 changing from 0x6cc to 0x734; no ESI reassignment or ret lies in the narrow intervals after the constructor calls. '
'Vtable 0x7e4dd8 maps to ?$TypeList@H and 0x7e4db8 maps to ?$VectorClass@H using integer vtable VA comparison. '
'Free HY4 tasks 2012, 2013 and 2014 used 15, 11 and 11 framework turns without OVERTIME; lead rule-D recomputation passed 35/35. Static evidence only; F23 and F35 remain unraised.\n'},
'lock':{'path':ROOT/'lead/LEAD_LOCK','expected_cr':137,'append':
'UUUU - R323U static closure. Q1 H3: zero decoded direct E8 callers of 0x665fe8 or 0x66607d, so no further decoded caller split between the two 0x477be0 peers before ESI+0x6cc and ESI+0x734 writes. Q2 H1: 0x665ff9 and 0x66608e share opcode C7, modrm 86 and immediate 0x7e4dd8, differing only in disp32, with no ESI reassignment or ret between constructor calls and stores. Strict parent body has 53 calls to 0x477be0, two slot writes and 55 0x7e4dd8 writes. Free executors 2012 15 turns 2.23 min and 2013 11 turns 2.95 min, auditor 2014 11 turns 3.32 min, all 80 requested and no OVERTIME; lead rule-D 35/35 PASS. Evidence _r323/EVIDENCE_R323U.md.\n'},
'board':{'path':ROOT/'lead/next_re_20261117_r14/STATUS_BOARD.md','expected_cr':0,'append':
'## R323U / 静态本体：构造调用对等的上游边界与槽写编码\n'
'- 两问：0x665fe8 与 0x66607d 是否有更上层直接 E8 调用者；两条父槽写指令是否仅位移不同。判词 H3/H1。\n'
'- 1392706 行中到两个对等地址的直接 E8 调用均为零；ret 边界可界定，故 H3 不是解码失败，也不声称运行期不可达。\n'
'- 父体 0x665647..0x667a26 有 53 个到 0x477be0 的调用、2 个目标槽写、55 个 0x7e4dd8 写；0x665ff9 与 0x66608e 均为 C7 86 加 disp32 与立即数 0x7e4dd8，仅 disp32 不同，窄区间无 ESI 重写与 ret。\n'
'- 免费执行卡 2012 15 轮 2.23 分、2013 11 轮 2.95 分，审计卡 2014 11 轮 3.32 分，均申请 80 轮且无 OVERTIME；主会话规则 D 35/35 PASS。\n'
'- 看板 218+5=223 行，无需归档；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r323/EVIDENCE_R323U.md。\n'}}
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
