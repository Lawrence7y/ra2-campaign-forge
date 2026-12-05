#!/usr/bin/env python3
# R323S4 controlled four-piece append with exclusive backups and readback checks.
import hashlib
import datetime
from pathlib import Path

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
BAK = ROOT / 'R17_LEAD_BASELINE'
TS = datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
TAG = 'R323S4'

FILES = {
    'r14': {
        'path': ROOT / 'lead/next_re_20261117_r14/R14_COMMON.md',
        'expected_cr': 1081,
        'append': (
            '\n## 2.600 R323S4 direct-callee and caller-slot closure\n\n'
            'R323S4 used two free HY4 executor cards at 80 requested turns each, tasks 2005 and 2006 with 38 and 16 reported turns; neither reported OVERTIME. '
            'Card A verdict H2: strict ret body 0x477be0..0x477c0e has zero direct calls and only the 0x7e4db8 store at 0x477bf8; the branch-tail call at 0x477c15 to 0x7c8e17 lies outside the strict body, and 0x7c8e17 contains zero 0x7e4db8 and zero 0x7e4e78 stores. Controls 0x4779d9 and 0x477dab write 0x7e4e78 inline at 0x477a5a and 0x477df3. '
            'Card B verdict H2: two direct call sites 0x52d132 and 0x668f56 reach 0x6691e0; the four stores use EBX set from ESP, caller this registers and pushed arguments are syntactically distinct, and the paired writes sit beside parent-slot offsets ESI+0x6cc and ESI+0x734 while 0x7e4e78 and 0x7e4dd8 map to different symbol classes. '
            'Lead rule-D recomputation passed 24 checks in _r323/lead/ruleD_recompute_s4.json. Static evidence only; no gate or FACT_INDEX change.\n'
        ),
    },
    'ledger': {
        'path': ROOT / 'lead/GOAL_THREE_TARGETS_20261018.md',
        'expected_cr': 337,
        'append': (
            '\n## §1647 R323S4 direct-callee and caller-slot closure\n\n'
            'R323S4 resolved the strict-body correction at 0x477be0: its strict ret body has zero direct calls, the call at 0x477c15 is on a branch tail outside that body, and direct callee 0x7c8e17 has no vtable stores. The strict body is therefore genuinely unpaired under the direct-callee static rule, while controls 0x4779d9 and 0x477dab keep inline 0x7e4e78 writes. '
            'The common body 0x6691ce..0x66b8ee is reached by two direct call sites, 0x52d132 and 0x668f56, both targeting 0x6691e0. The four 0x7e4e78 and 0x7e4dd8 stores use EBX from ESP, not a caller this register or pushed object argument, and they sit beside parent-slot offsets ESI+0x6cc and ESI+0x734. '
            'Symbols map 0x7e4e78 to ?$DynamicVectorClass@H and 0x7e4dd8 to ?$TypeList@H, so the evidence supports two object slots at static symbol level rather than two phases of one slot. '
            'Free HY4 tasks 2005 and 2006 used 38 and 16 turns without OVERTIME; lead rule-D streaming recomputation passed 24 checks. Static evidence only; F23 and F35 remain unraised.\n'
        ),
    },
    'lock': {
        'path': ROOT / 'lead/LEAD_LOCK',
        'expected_cr': 137,
        'append': (
            'RRRR - R323S4 static closure. Q1 H2: 0x477be0 strict ret body 0x477be0..0x477c0e has zero direct calls and only 0x7e4db8 at 0x477bf8; branch-tail call 0x477c15 targets 0x7c8e17, whose body has no 0x7e4db8 or 0x7e4e78 store; controls write 0x7e4e78 inline. '
            'Q2 H2: two callers 0x52d132 and 0x668f56 target 0x6691e0; store base EBX comes from ESP while caller bases are distinct; store pairs sit beside ESI+0x6cc and ESI+0x734 and map to different symbols classes. '
            'Free executors 2005 38 turns 5.88 min and 2006 16 turns 3.82 min, both 80 requested, no OVERTIME; lead rule-D recomputation 24/24 PASS. Evidence _r323/EVIDENCE_R323S4.md.\n'
        ),
    },
    'board': {
        'path': ROOT / 'lead/next_re_20261117_r14/STATUS_BOARD.md',
        'expected_cr': 0,
        'append': (
            '## R323S4 / 静态本体：0x477be0 直接被调用体与共同体调用点槽位\n'
            '- 两问：0x477be0 缺失的 0x7e4e78 是否来自直接被调用体；0x66a9d6/0x66af05 共同体的调用点及两组配对写入是单槽两阶段还是两对象槽。判词 H2/H2。\n'
            '- 卡 A 复算：0x477be0 严格 ret 体 0x477be0..0x477c0e 零直接调用，只有 0x477bf8 的 0x7e4db8；分支尾 0x477c15 调用 0x7c8e17，该体零 vtable store；对照 0x4779d9/0x477dab 在严格体内联写 0x7e4e78。\n'
            '- 卡 B 复算：两调用点 0x52d132/0x668f56 均到 0x6691e0；四处写入基址 EBX 来自 ESP，调用者 this 与压入参数不同；父槽偏移 ESI+0x6cc 与 ESI+0x734；0x7e4e78 与 0x7e4dd8 映射不同符号类。\n'
            '- 免费执行卡 2005 38 轮 5.88 分、2006 16 轮 3.82 分，均申请 80 轮且无 OVERTIME；主会话规则 D 流式复算 24/24 PASS。\n'
            '- 看板 206+5=211 行，无需归档；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r323/EVIDENCE_R323S4.md。\n'
        ),
    },
}

old = {}
oldsha = {}
for k, item in FILES.items():
    old[k] = item['path'].read_bytes()
    assert old[k].count(b'\r') == item['expected_cr'], (k, 'old CR', old[k].count(b'\r'))
    oldsha[k] = hashlib.sha256(old[k]).hexdigest()

new = {k: old[k] + FILES[k]['append'].encode('utf-8') for k in FILES}
for k in FILES:
    assert new[k].count(b'\r') == FILES[k]['expected_cr'], (k, 'new CR', new[k].count(b'\r'))
board_lines = len(new['board'].decode('utf-8').splitlines())
assert board_lines <= 300, board_lines

for k, item in FILES.items():
    name = item['path'].name
    bp = BAK / f'{TS}_{TAG}_{name}_{oldsha[k][:10]}.bak'
    with bp.open('xb') as f:
        f.write(old[k])
    assert bp.read_bytes() == old[k]
    with item['path'].open('wb') as f:
        f.write(new[k])
    rb = item['path'].read_bytes()
    assert rb == new[k]
    assert hashlib.sha256(rb).hexdigest() == hashlib.sha256(new[k]).hexdigest()
    print('WROTE', k, 'old_sha', oldsha[k], 'new_sha', hashlib.sha256(rb).hexdigest(), 'new_lines', len(rb.decode('utf-8').splitlines()), 'CR', rb.count(b'\r'), 'backup', bp.name)
print('BOARD_LINES', board_lines)
print('DONE')
