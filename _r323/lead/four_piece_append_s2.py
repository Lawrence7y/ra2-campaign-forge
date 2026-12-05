#!/usr/bin/env python3
from pathlib import Path
import hashlib, datetime

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
BASE = ROOT / 'lead/next_re_20261117_r14/R17_LEAD_BASELINE'
TS = datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
R = 'R323S2'
files = {
    'R14': ROOT / 'lead/next_re_20261117_r14/R14_COMMON.md',
    'LED': ROOT / 'lead/GOAL_THREE_TARGETS_20261018.md',
    'LOCK': ROOT / 'lead/LEAD_LOCK',
    'BOARD': ROOT / 'lead/next_re_20261117_r14/STATUS_BOARD.md',
    'ARCHIVE': ROOT / 'lead/next_re_20261117_r14/BOARD_ARCHIVE.md',
}
exp_cr = {'R14': 1081, 'LED': 337, 'LOCK': 137, 'BOARD': 0, 'ARCHIVE': 2952}
old = {k: v.read_bytes() for k, v in files.items()}
for k, b in old.items():
    assert b.count(b'\r') == exp_cr[k], (k, 'old CR', b.count(b'\r'))
oldsha = {k: hashlib.sha256(b).hexdigest() for k, b in old.items()}

r14_add = (
    '## 2.598 R323S2 vtable slot identity and sibling constructors\n'
    'R323S2 used two free HY4 executor cards at 80 requested turns each, tasks 1999 and 2000 with 20 and 12 turns and no OVERTIME, plus lead rule-D recomputation. '
    'PE bytes at 0x7e4e78 enumerate seven dwords ending in zero and exactly match symbols.json class ?$DynamicVectorClass@H, whose +8 vfunc is 0x477e10; the three +8 dispatch calls resolve there, while the +0x3c8 site is OUT_OF_RANGE for both 0x7e4e78 and 0x7e4db8. '
    'Constructor 0x477be0 writes 0x7e4db8 at 0x477bf8 before both rets, and the two sibling bodies containing 0x7e4e78 stores at 0x477a5a and 0x477df3 show the same base-then-derived write pattern. Static evidence only. Evidence _r323/EVIDENCE_R323S2.md.\n'
)
led_add = (
    '## §1645 R323S2 concrete vtable slots and constructor peers\n'
    'R323S2 identified the stored 0x7e4e78 vtable as the seven-slot ?$DynamicVectorClass@H record in symbols.json, with PE slots matching the symbol vfunc list exactly. '
    'The three call dword ptr [edx+8] sites target 0x477e10, vfunc index 2, while the call dword ptr [edx+0x3c8] site is OUT_OF_RANGE for both candidate vtables and has no static slot target. '
    'Constructor 0x477be0 writes base vtable 0x7e4db8 before both rets, and the two sibling bodies containing 0x7e4e78 stores at 0x477a5a and 0x477df3 each show ecx-to-esi plus a prior 0x7e4db8 write. '
    'Free HY4 tasks 1999 and 2000 used 20 and 12 turns with no OVERTIME; lead rule-D streamed the corpus and recomputed both verdicts. Static evidence only; F23 and F35 remain unraised.\n'
)
lock_add = (
    'PPPP - R323S2 static closure. Q1 H1: PE 0x7e4e78 has seven slots 0x477b10/0x477c30/0x477e10/0x477840/0x477f10/0x477870/0x477890, exactly matching symbols.json ?$DynamicVectorClass@H; three +8 calls target 0x477e10 and +0x3c8 is OUT_OF_RANGE for both 0x7e4e78 and 0x7e4db8. '
    'Q2 H1: 0x477be0 writes 0x7e4db8 at 0x477bf8 before rets 0x477c0e and 0x477c27; sibling bodies 0x4779d9..0x477a65 and 0x477dab..0x477e0a write 0x7e4db8 before 0x7e4e78 at 0x477a5a and 0x477df3. '
    'Free executors 1999 20 turns 3.57 min and 2000 12 turns 2.73 min, both 80 requested, no OVERTIME; lead rule-D streaming recomputation PASS. Evidence _r323/EVIDENCE_R323S2.md.\n'
)
board_add = (
    '## R323S2 / 静态本体：虚表槽位与构造器同族写入\n'
    '- 两问：0x7e4e78 是否可命名为具体 RTTI 类且 +8、+0x3c8 调用可定位；0x477be0 与另外两处 0x7e4e78 store 是否构成基类先写、派生类后写的静态同族证据。判词 H1/H1。\n'
    '- PE 0x7e4e78 七槽与 symbols.json 的 ?$DynamicVectorClass@H 精确一致，+8 目标为 0x477e10、vfunc 索引 2；+0x3c8 对 0x7e4e78 与 0x7e4db8 均 OUT_OF_RANGE，不主张运行期目标。\n'
    '- 0x477be0 在 0x477bf8 写 0x7e4db8，先于 0x477c0e 与 0x477c27 两个 ret；0x4779d9..0x477a65 与 0x477dab..0x477e0a 两体均有 ecx-to-esi 与先 0x7e4db8 后 0x7e4e78 的写入。\n'
    '- 免费执行卡 1999 20 轮 3.57 分、2000 12 轮 2.73 分，均申请 80 轮且无 OVERTIME；主会话流式规则 D 复算全部 PASS。\n'
    '- 看板 200+7=207 行，无需归档；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r323/EVIDENCE_R323S2.md。\n'
)

btext = old['BOARD'].decode('utf-8')
marker = '## R315 · 静态本体：12 字节记录模式与第二 TLS 消费者'
idx = btext.index(marker)
first_two = btext[:idx]
rest = btext[idx:]
arch_add = ('\n' + first_two.rstrip() + '\n')
new_board = rest + board_add

new = {
    'R14': old['R14'] + r14_add.encode('utf-8'),
    'LED': old['LED'] + led_add.encode('utf-8'),
    'LOCK': old['LOCK'] + lock_add.encode('utf-8'),
    'BOARD': new_board.encode('utf-8'),
    'ARCHIVE': old['ARCHIVE'] + arch_add.encode('utf-8'),
}
assert new['R14'].count(b'\r') == 1081
assert new['LED'].count(b'\r') == 337
assert new['LOCK'].count(b'\r') == 137
assert new['BOARD'].count(b'\r') == 0
assert new['ARCHIVE'].count(b'\r') == 2952
assert len(new['BOARD'].decode('utf-8').splitlines()) <= 300, len(new['BOARD'].splitlines())

names = {'R14': 'R14_COMMON', 'LED': 'LEDGER', 'LOCK': 'LEAD_LOCK', 'BOARD': 'BOARD', 'ARCHIVE': 'ARCHIVE'}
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
    print('WROTE', k, 'old_sha', oldsha[k], 'new_sha', hashlib.sha256(rb).hexdigest(), 'new_lines', len(rb.decode('utf-8').splitlines()), 'CR', rb.count(b'\r'), 'backup', bp.name)
print('DONE')
