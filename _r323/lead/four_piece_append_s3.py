#!/usr/bin/env python3
# R323S3 controlled four-piece append with exclusive backups and readback checks.
import hashlib
import datetime
from pathlib import Path

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
BAK = ROOT / 'R17_LEAD_BASELINE'
TS = datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
TAG = 'R323S3'

FILES = {
    'r14': {
        'path': ROOT / 'lead/next_re_20261117_r14/R14_COMMON.md',
        'expected_cr': 1081,
        'append': (
            '\n## 2.599 R323S3 store-path and remaining vtable-store bodies\n\n'
            'R323S3 used two free HY4 executor cards at 80 requested turns each, tasks 2002 and 2003 with 69 and 12 reported turns; task 2002 carries OVERTIME at 9.52 minutes. '
            'Card A result H2: the 0x7e4e78 stores at 0x66a9d6 and 0x66af05 lie in one clean ret-bounded body 0x6691ce..0x66b8ee; all 38 diverting branches between them rejoin before the second store, so the later write statically supersedes the earlier one. '
            'Card B result H2: the four remaining stores at 0x4887b1, 0x5c14e1, 0x5c150b and 0x6f43d1 have clean ret boundaries but zero paired 0x7e4db8-before-0x7e4e78 writes, so none is a full static constructor peer. '
            'The control body 0x477be0 itself lacks a 0x7e4e78 write in its strict ret boundary, while 0x4779d9 and 0x477dab retain the paired pattern. '
            'Lead rule-D recomputation passed all checks in _r323/lead/ruleD_recompute_s3.json. Static evidence only; no gate or FACT_INDEX change.\n'
        ),
    },
    'ledger': {
        'path': ROOT / 'lead/GOAL_THREE_TARGETS_20261018.md',
        'expected_cr': 337,
        'append': (
            '\n## §1646 R323S3 store-path closure\n\n'
            'R323S3 resolved the 0x66a9d6 and 0x66af05 0x7e4e78 stores as one fall-through path inside a ret-bounded body, with 38 branches all rejoining before 0x66af05 and four destination writes at 0x66a9d6, 0x66a9dc, 0x66af05 and 0x66af0b in static address order. '
            'The four remaining stores at 0x4887b1, 0x5c14e1, 0x5c150b and 0x6f43d1 have clean ret boundaries but no paired 0x7e4db8-before-0x7e4e78 write, so they are not constructor peers under the strict rule. '
            'A strict-body correction was recorded: control 0x477be0 has only the 0x7e4db8 write and no 0x7e4e78 write inside its own ret boundary; controls 0x4779d9 and 0x477dab keep the paired pattern. '
            'Free HY4 tasks 2002 and 2003 used 69 and 12 turns, with task 2002 marked OVERTIME; lead streaming rule-D recomputation passed. '
            'Static evidence only; F23 and F35 remain unraised.\n'
        ),
    },
    'lock': {
        'path': ROOT / 'lead/LEAD_LOCK',
        'expected_cr': 137,
        'append': (
            'QQQQ - R323S3 static closure. Q1 H2: 0x66a9d6 and 0x66af05 are on one fall-through path in body 0x6691ce..0x66b8ee, 38 diverting branches all rejoin before the second store, four writes to dword ptr [ebx] in static address order. '
            'Q2 H2: remaining 0x7e4e78 stores at 0x4887b1, 0x5c14e1, 0x5c150b and 0x6f43d1 have clean ret boundaries but zero paired 0x7e4db8-before-0x7e4e78 writes; strict peer controls are 0x4779d9 and 0x477dab, while 0x477be0 lacks a 0x7e4e78 write in its strict body. '
            'Free executors 2002 69 turns 9.52 min OVERTIME and 2003 12 turns 4.18 min, both 80 requested; lead rule-D streaming recomputation PASS. Evidence _r323/EVIDENCE_R323S3.md.\n'
        ),
    },
    'board': {
        'path': ROOT / 'lead/next_re_20261117_r14/STATUS_BOARD.md',
        'expected_cr': 0,
        'append': (
            '## R323S3 / 静态本体：双 store 路径与剩余构造器同族核验\n'
            '- 两问：0x66a9d6 与 0x66af05 的 0x7e4e78 store 是否互斥分支；0x4887b1/0x5c14e1/0x5c150b/0x6f43d1 是否具构造器同族配对写入。判词 H2/H2。\n'
            '- 卡 A 复算：共同 ret 体 0x6691ce..0x66b8ee，两 store 之间 38 个 diverting branches 全部在 0x66af05 前重汇合，0 个逃逸；同体 dword ptr [ebx] 写四处，静态地址序为 0x66a9d6、0x66a9dc、0x66af05、0x66af0b。\n'
            '- 卡 B 复算：四个剩余 store 均有干净 ret 边界，但先 0x7e4db8 后 0x7e4e78 配对写入为 0；全表 0x7e4db8 命中 101、0x7e4e78 命中 26；0x7e4e78 七槽与 symbols.json 的 ?$DynamicVectorClass@H 精确一致。\n'
            '- 严格体校正：0x477be0 自身 ret 界内只有 0x7e4db8 写入、无 0x7e4e78 写入；0x4779d9 与 0x477dab 保持配对模式。\n'
            '- 免费执行卡 2002 69 轮 9.52 分带 OVERTIME、2003 12 轮 4.18 分无超时，均申请 80 轮；主会话规则 D 流式复算 18 项全 PASS。\n'
            '- 看板 199+6=205 行，无需归档；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r323/EVIDENCE_R323S3.md。\n'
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
