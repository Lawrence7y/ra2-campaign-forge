#!/usr/bin/env python3
# R323T controlled four-piece append with exclusive backups and readback checks.
import hashlib
import datetime
from pathlib import Path

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
BAK = ROOT / 'R17_LEAD_BASELINE'
TS = datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
TAG = 'R323T'

FILES = {
    'r14': {
        'path': ROOT / 'lead/next_re_20261117_r14/R14_COMMON.md',
        'expected_cr': 1081,
        'append': (
            '\n## 2.601 R323T parent-slot peer and downstream closure\n\n'
            'R323T used three free HY4 cards at 80 requested turns each: executor tasks 2008 and 2009 reported 38 and 20 turns with no OVERTIME, and auditor task 2010 reported 18 turns with no OVERTIME. '
            'Question A was corrected to H1: 0x665fe8 and 0x66607d are distinct call 0x477be0 instructions immediately preceding the 0x7e4dd8 writes to ESI+0x6cc at 0x665ff9 and ESI+0x734 at 0x66608e, all inside parent ret body 0x665647..0x667a26. '
            'Executor A had reported H2 only under a narrow adjacent-vptr-store criterion; rule D overruled it after lead recomputed the two constructor-call peers 24/24 PASS. '
            'Question B remained H2: both executor and auditor direct-E8 closures reached zero 0x7e4e78 stores and zero same-base pairs; lead rule-D recomputation passed 32/32 checks. '
            'Static evidence only; no gate or FACT_INDEX change.\n'
        ),
    },
    'ledger': {
        'path': ROOT / 'lead/GOAL_THREE_TARGETS_20261018.md',
        'expected_cr': 337,
        'append': (
            '\n## §1648 R323T parent-slot vptr peers and downstream ret bodies\n\n'
            'R323T corrected the R323S4 parent-slot interpretation. The two parent writes at 0x665ff9 and 0x66608e are preceded by distinct constructor calls at 0x665fe8 and 0x66607d, both targeting 0x477be0, inside the parent ret body 0x665647..0x667a26. '
            'The vtable 0x7e4db8 written by 0x477be0 maps to ?$VectorClass@H. The two writes target ESI+0x6cc and ESI+0x734 with immediate 0x7e4dd8, which maps to ?$TypeList@H, so the static evidence now supports two independently initialized parent slots with separate call peers rather than a shared unpaired write. '
            'Downstream direct-E8 reachability from 0x477be0 or 0x477c15 still contains zero 0x7e4e78 stores and zero same-base pairs, so the strict-body unpaired result for 0x477bf8 survives. '
            'Free HY4 tasks 2008, 2009 and 2010 used 38, 20 and 18 turns without OVERTIME; lead rule-D recomputation passed 24/24 on the corrected A evidence and 32/32 on B. Static evidence only; F23 and F35 remain unraised.\n'
        ),
    },
    'lock': {
        'path': ROOT / 'lead/LEAD_LOCK',
        'expected_cr': 137,
        'append': (
            'SSSS - R323T static closure. Q1 corrected H1: 0x665fe8 and 0x66607d are distinct call 0x477be0 peers before the 0x7e4dd8 writes to ESI+0x6cc at 0x665ff9 and ESI+0x734 at 0x66608e, all in parent ret body 0x665647..0x667a26. '
            'Q2 H2: direct-E8-reachable closures from 0x477be0 or 0x477c15 have zero reached 0x7e4e78 stores and zero same-base pairs. '
            'Free executors 2008 38 turns 7.83 min and 2009 20 turns 7.00 min, auditor 2010 18 turns 4.27 min, all 80 requested and no OVERTIME; lead rule-D 24/24 on corrected A and 32/32 on B. Evidence _r323/EVIDENCE_R323T.md.\n'
        ),
    },
    'board': {
        'path': ROOT / 'lead/next_re_20261117_r14/STATUS_BOARD.md',
        'expected_cr': 0,
        'append': (
            '## R323T / 静态本体：父槽 vptr 调用对等与下游 ret 闭包\n'
            '- 两问：0x6cc 与 0x734 父槽是否有各自 vptr 初始化对等；0x477be0 下游直接 E8 闭包是否补写 0x7e4e78。判词经规则 D 纠正为 H1/H2。\n'
            '- 卡 A 纠正：0x665fe8 与 0x66607d 为两个不同 call 0x477be0，分别紧邻 0x665ff9 的 ESI+0x6cc 与 0x66608e 的 ESI+0x734 写入，均在父体 0x665647..0x667a26；执行卡 H2 口径过窄，主会话复算 24/24 PASS 后改判 H1。\n'
            '- 卡 B 维持：执行卡与审计卡的直接 E8 可达闭包均无 0x7e4e78 store、无同基址配对；主会话规则 D 32/32 PASS。\n'
            '- 免费执行卡 2008 38 轮 7.83 分、2009 20 轮 7.00 分，审计卡 2010 18 轮 4.27 分，均申请 80 轮且无 OVERTIME。\n'
            '- 看板 212+5=217 行，无需归档；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r323/EVIDENCE_R323T.md。\n'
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
    bp = BAK / f'{TS}_{TAG}_{name}_{oldsha[k][:10]}.wx.bak'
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
