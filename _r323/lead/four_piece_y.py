#!/usr/bin/env python3
from pathlib import Path
import hashlib
import sys

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
BASE = ROOT / 'lead/next_re_20261117_r14'
BK = ROOT / 'R17_LEAD_BASELINE'
STAMP = '20261205T131000_R323Y'

FILES = [
    ('R14_COMMON', BASE / 'R14_COMMON.md', 1081),
    ('LEDGER', ROOT / 'lead/GOAL_THREE_TARGETS_20261018.md', 337),
    ('LEAD_LOCK', ROOT / 'lead/LEAD_LOCK', 137),
    ('STATUS_BOARD', BASE / 'STATUS_BOARD.md', 0),
]

ADD = {
    'R14_COMMON': b'## 2.606\n\nR323Y static closure: strict constructor bodies 0x477db0 and 0x477be0 differ in field-write family. Body 0x477db0 has 32 rows, 11 memory writes and immediate writes 0x7e4db8, 0x7e4e78 and 0xa; body 0x477be0 has 22 rows, 6 memory writes and immediate write 0x7e4db8 only. Both write to esi base, but 0x477db0 uniquely writes [esi], 0x7e4e78 at 0x477df3, [esi+0x14], 0xa and [esi+0x10], 0. The scalar stores 0x66714a [esi+0x13e8], ebx and 0x667157 [esi+0x13ec], ebp are destination-side intra-object tail fields: esi base, one write and zero reads each, no vtable-like immediate. Source provenance is unresolved; nearest whole-body prior writes are 0x665663 xor ebx, ebx and 0x6664e3 mov ebp, 0x3ff00000. Lead classification destination H1 and provenance H3. Free HY4 tasks 2028 16 turns 3.65 min, 2029 18 turns 1.93 min and 2030 22 turns 4.05 min, all 80 requested and no OVERTIME; lead rule-D 33/33 PASS. Evidence _r323/EVIDENCE_R323Y.md.\n',
    'LEDGER': '## §1653\n\nR323Y static main attack plus four-piece, all invariants OK. Three free HY4 cards at 80 requested turns: executor 2028 16 framework turns 3.65 min H1 different field families no OVERTIME, executor 2029 18 turns 1.93 min H1 destination-side tail fields no OVERTIME, auditor 2030 22 turns 4.05 min AGREE on card A and DISAGREE H3 on card B source provenance no OVERTIME. Question A: the strict ret-bounded body at 0x477db0 is 0x477da8..0x477e0a with 32 rows and 11 esi memory writes; 0x477be0 is 0x477bd9..0x477c0e with 22 rows and 6 esi memory writes. Only 0x477db0 writes 0x7e4e78 at 0x477df3, 0xa at [esi+0x14] and 0 at [esi+0x10], so the two constructors initialize different field families despite sharing esi. Question B: scalar stores 0x66714a [esi+0x13e8], ebx and 0x667157 [esi+0x13ec], ebp have esi base, one write and zero reads each, and no vtable-like immediate, so destination-side classification is intra-object tail field. Source provenance remains H3 because the nearest whole-body prior source writes are 0x665663 xor ebx, ebx and 0x6664e3 mov ebp, 0x3ff00000. Lead rule-D _r323/lead/ruleD_recompute_y.py 33/33 PASS. Evidence _r323/EVIDENCE_R323Y.md.\n'.encode('utf-8'),
    'LEAD_LOCK': b'YYYY - R323Y static closure. Q1 H1 DIFFERENT_FIELD_FAMILY: strict body 0x477db0 0x477da8..0x477e0a has 32 rows, 11 esi memory writes and immediate writes 0x7e4db8, 0x7e4e78 and 0xa, while 0x477be0 0x477bd9..0x477c0e has 22 rows, 6 writes and only 0x7e4db8; unique 0x477db0 rows are 0x477df3 c706784e7e00, 0x477df9 c746140a000000 and 0x477e00 c7461000000000. Q2 destination H1 and provenance H3: 0x66714a and 0x667157 write esi tail fields 0x13e8 and 0x13ec with zero reads and no vtable-like immediate, but nearest whole-body source writes 0x665663 and 0x6664e3 leave register flow unresolved. Free executors 2028 16 turns 3.65 min and 2029 18 turns 1.93 min, auditor 2030 22 turns 4.05 min, all 80 requested and no OVERTIME; lead rule-D 33/33 PASS. Evidence _r323/EVIDENCE_R323Y.md.\n',
    'STATUS_BOARD': '## R323Y 静态主攻与四件套\n\n- 问题一：0x477db0 与 0x477be0 严格函数体是否初始化不同字段族。裁定 H1：0x477db0 体 0x477da8..0x477e0a 共 32 行、11 条 esi 内存写；0x477be0 体 0x477bd9..0x477c0e 共 22 行、6 条写。仅 0x477db0 写 0x7e4e78、[esi+0x14] 立即数 0xa 和 [esi+0x10] 立即数 0，故字段族不同。\n- 问题二：0x66714a 与 0x667157 是否同一 esi 父对象尾字段。目标侧 H1，来源侧 H3：两处均写 esi 偏移 0x13e8 和 0x13ec，父体内各 1 次写、0 次读、无虚表样立即数；但最近全源寄存器写入是 0x665663 xor ebx, ebx 和 0x6664e3 mov ebp, 0x3ff00000，源流仍未决。\n- 免费 HY4 执行卡 2028 16 轮 3.65 分钟、2029 18 轮 1.93 分钟、审计卡 2030 22 轮 4.05 分钟，均申请 80 轮且无 OVERTIME；审计卡 A AGREE，卡 B DISAGREE H3。主会话规则 D 独立复算 _r323/lead/ruleD_recompute_y.py 33/33 PASS。证据 _r323/EVIDENCE_R323Y.md。\n- 看板 242+4=246 行，无需归档；无启动、无整段 detail、无动态推断、无孤儿进程；门禁与 FACT_INDEX 未改。\n'.encode('utf-8'),
}


def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


for tag, path, expected_cr in FILES:
    data = path.read_bytes()
    assert data.count(b'\r') == expected_cr, (tag, 'pre-CR', data.count(b'\r'))
    add = ADD[tag]
    if expected_cr == 0:
        assert b'\r' not in add, (tag, 'LF-only addendum')
    backup = BK / f'{STAMP}_{tag}_{sha(path)[:10]}.wx.bak'
    with backup.open('xb') as f:
        f.write(data)
    assert backup.read_bytes() == data, (tag, 'backup readback')
    out = data + add
    with path.open('wb') as f:
        f.write(out)
    check = path.read_bytes()
    assert check == out, (tag, 'write readback')
    assert check.count(b'\r') == expected_cr, (tag, 'post-CR', check.count(b'\r'))
    print(tag, 'backup', backup.name, 'bytes', len(data), 'to', len(check), 'CR', check.count(b'\r'))
