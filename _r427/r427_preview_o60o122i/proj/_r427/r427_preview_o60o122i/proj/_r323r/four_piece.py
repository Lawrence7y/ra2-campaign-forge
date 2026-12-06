#!/usr/bin/env python3
"""R323R four-piece append with wx backups, sha+CR assertions and readback."""
from pathlib import Path
import hashlib
import datetime

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
BASE = ROOT / 'lead/next_re_20261117_r14/R17_LEAD_BASELINE'
TS = datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
R = 'R323R'
files = {
    'R14': ROOT / 'lead/next_re_20261117_r14/R14_COMMON.md',
    'LED': ROOT / 'lead/GOAL_THREE_TARGETS_20261018.md',
    'LOCK': ROOT / 'lead/LEAD_LOCK',
    'BOARD': ROOT / 'lead/next_re_20261117_r14/STATUS_BOARD.md',
}
exp_cr = {'R14': 1081, 'LED': 337, 'LOCK': 137, 'BOARD': 0}
old = {k: v.read_bytes() for k, v in files.items()}
for k, b in old.items():
    assert b.count(b'\r') == exp_cr[k], (k, 'old CR', b.count(b'\r'))
oldsha = {k: hashlib.sha256(b).hexdigest() for k, b in old.items()}
assert len(old['BOARD'].splitlines()) == 252

r14_add = (
    '## 2.591\n'
    'R323R static. Card A task 1977 H2: in the 0x7c91d0 to 0x7c92d0 window 112 decoded rows and three rets '
    '0x7c9229, 0x7c9258 and 0x7c92cd; after the first ret 17 jump rows with 13 distinct targets from 0x7c9210 to 0x7c92c6. '
    'The jump graph has 112 nodes, 28 edges and 84 weak components; both later rets are singleton components and share no '
    'component with any post-first-ret jump target, so one reachable control-flow component including both later rets is '
    'not established. Card B task 1978 H2: across the ten vtables with strict indirect sites near LE32 stores in '
    '0x5c0000 to 0x5c2000 there are 30 stores, 15 indirect call or jmp sites and 32 neighborhood pairs, with zero pairs '
    'having both identical decoded base register and identical strict body; for example 0x7e1668 store 0x5c0703 uses esp '
    'against indirect 0x5c06e1 using edx in the same body, and 0x7ee27c store 0x5c1540 uses edi against indirect 0x5c159d '
    'using eax. Free executors 1977 14 turns 2.33 min no overtime and 1978 30 turns 9.38 min OVERTIME, both 80 requested; '
    'lead rule-D 37/37 PASS after correcting a mistyped positive-control byte prefix in the lead script. '
    'Evidence _r323r/EVIDENCE_R323R.md.\n'
)
led_add = (
    '## §1638\n'
    'R323R static main attack: the 13 post-first-ret jump targets at 0x7c91d0 do not form one weak component with the '
    'later rets 0x7c9258 and 0x7c92cd; the graph has 84 components and both later rets are singletons, so the prior '
    'linear fall-through observation is not a connectivity proof. Near the 30 LE32 vtable store sites in 0x5c0000 to '
    '0x5c2000, 15 register-indirect call or jmp sites form 32 pairs, but zero pairs share both decoded base register and '
    'strict body, so the R323Q spatial proximity is not a static construction-and-dispatch path. Free executors 1977 '
    '14 turns no overtime and 1978 30 turns with OVERTIME, both 80 requested; lead rule-D 37/37 PASS. No FACT_INDEX or '
    'gate edit; F23 and F35 stay unraised because coverage.tsv and function_atlas.tsv remain absent, and the 86.19 '
    'historical value is unchanged. Evidence _r323r/EVIDENCE_R323R.md.\n'
)
lock_add = (
    'HHH - R323R static closure. Q1 H2: the 0x7c91d0 window has 112 decoded rows, 17 post-first-ret jumps and 13 distinct '
    'targets, but the jump graph has 84 weak components with both later rets 0x7c9258 and 0x7c92cd as singletons, so no '
    'component contains a jump target and both later rets. Q2 H2: ten vtables have 30 store sites and 15 strict '
    'register-indirect sites near stores in 0x5c0000 to 0x5c2000, and zero of 32 pairs have both same base register and '
    'same strict body; 0x7e1668 store base esp versus indirect base edx and 0x7ee27c store base edi versus indirect base '
    'eax are representative. Free executors 1977 14 turns 2.33 min no overtime and 1978 30 turns 9.38 min OVERTIME, both '
    '80 requested; lead rule-D 37/37 PASS. Evidence _r323r/EVIDENCE_R323R.md.\n'
)
board_add = (
    '## 第 323 轮 R323R 静态本体收口\n'
    '- 两问：0x7c91d0 首 ret 后 13 个跳转目标是否与 0x7c9258、0x7c92cd 构成同一弱连通控制流分量；0x5c0000 至 0x5c2000 内有间接点的十个虚表其 store 与间接点是否同基址且同严格体。判词 H2/H2。\n'
    '- 卡 A：窗口 112 行、三处 ret、17 个首 ret 后跳转、13 个不同目标；跳转图 112 节点 28 边 84 分量，两个后续 ret 均为单点分量且与所有跳转目标不同分量，前向顺序到达不构成连通证据。\n'
    '- 卡 B：10 虚表 30 个 store、15 个间接点、32 个邻域配对，零配对同时满足同基址与同严格体；0x7e1668 store esp 对间接 edx、0x7ee27c store edi 对间接 eax 为典型，静态不支持构造-分派路径。\n'
    '- 免费执行 1977 14 轮 2.33 分无 OVERTIME，1978 30 轮 9.38 分有 OVERTIME，均申请 80 轮；主会话规则 D 37/37 PASS，正控字节订正后全过。\n'
    '- 已先归档最早两段至 BOARD_ARCHIVE；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r323r/EVIDENCE_R323R.md。\n'
)

new = {
    'R14': old['R14'] + r14_add.encode('utf-8'),
    'LED': old['LED'] + led_add.encode('utf-8'),
    'LOCK': old['LOCK'] + lock_add.encode('utf-8'),
    'BOARD': old['BOARD'] + board_add.encode('utf-8'),
}
assert new['R14'].count(b'\r') == 1081
assert new['LED'].count(b'\r') == 337
assert new['LOCK'].count(b'\r') == 137
assert new['BOARD'].count(b'\r') == 0
assert len(new['BOARD'].splitlines()) <= 300, len(new['BOARD'].splitlines())
for k, added in [('R14', r14_add), ('LED', led_add), ('LOCK', lock_add), ('BOARD', board_add)]:
    assert b'\x60' not in added.encode('utf-8'), k

names = {'R14': 'R14_COMMON', 'LED': 'LEDGER', 'LOCK': 'LEAD_LOCK', 'BOARD': 'BOARD'}
for k in files:
    bp = BASE / f'{TS}_{R}_{names[k]}_{oldsha[k][:10]}.bak'
    with bp.open('xb') as f:
        f.write(old[k])
    assert bp.read_bytes() == old[k]
    with files[k].open('wb') as f:
        f.write(new[k])
    rb = files[k].read_bytes()
    assert rb == new[k]
    assert hashlib.sha256(rb).hexdigest() == hashlib.sha256(new[k]).hexdigest()
    print('WROTE', k, 'old_sha', oldsha[k], 'new_lines', len(rb.splitlines()), 'CR', rb.count(b'\r'), 'backup', bp.name)
print('DONE')
