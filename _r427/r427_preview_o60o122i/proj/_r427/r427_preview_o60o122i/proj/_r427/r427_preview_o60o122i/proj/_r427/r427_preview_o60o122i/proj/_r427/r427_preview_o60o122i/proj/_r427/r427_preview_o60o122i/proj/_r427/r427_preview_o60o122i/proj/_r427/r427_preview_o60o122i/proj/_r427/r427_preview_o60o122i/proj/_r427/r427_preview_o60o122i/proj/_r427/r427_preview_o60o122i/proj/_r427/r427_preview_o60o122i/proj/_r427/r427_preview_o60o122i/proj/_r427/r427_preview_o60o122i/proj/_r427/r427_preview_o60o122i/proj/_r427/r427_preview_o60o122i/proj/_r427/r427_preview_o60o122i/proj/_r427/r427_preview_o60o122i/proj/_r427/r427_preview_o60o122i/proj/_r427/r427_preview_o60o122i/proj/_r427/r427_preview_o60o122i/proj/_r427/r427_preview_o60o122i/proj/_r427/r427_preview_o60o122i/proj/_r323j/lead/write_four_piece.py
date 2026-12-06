import hashlib
import os
import time

ROOT = '/home/t628/projects/ra2-campaign-forge'
BASE = os.path.join(ROOT, 'R17_LEAD_BASELINE')
STAMP = time.strftime('%Y%m%dT%H%M%S')
TAG = 'R323J'

R14 = os.path.join(ROOT, 'lead', 'next_re_20261117_r14', 'R14_COMMON.md')
LED = os.path.join(ROOT, 'lead', 'GOAL_THREE_TARGETS_20261018.md')
LOCK = os.path.join(ROOT, 'lead', 'LEAD_LOCK')
BOARD = os.path.join(ROOT, 'lead', 'next_re_20261117_r14', 'STATUS_BOARD.md')

R14_TEXT = '''
## 2.584
R323J static. Card A task 1956 H1: three exact vtable installation sites are decoded and raw at 0x5956cb (MapSeedClass 0x7ed8e4), 0x5c1024 and 0x5c1067 (MultiplayerBattleTeam 0x7ee258); zero exact vfunc decoded or raw references and zero E8/E9 transfers to exact vfunc entries. Four nearby anchors 0x597a2b/0x597755/0x597d5a/0x5c13ca are ret bytes and stay NEARBY_ONLY. Card B task 1957 H2: four strict ret-bounded exact-entry bodies 0x597760 (185 rows 663 bytes), 0x597a30 (185 rows 708 bytes), 0x597d60 (120 rows 468 bytes) and 0x5c10d0 (11 rows 30 bytes) have zero vptr hits, zero indirect call or jmp and zero exact inbound transfers; no stable field-level signature. Free executors 1956 18 turns and 1957 27 turns, both 80 requested with OVERTIME against 1-minute wait floor; lead rule-D 85/85 PASS in _r323j/lead/verify.txt, including correction that 0x5c13cb is a real jne target and not a fake address.
'''

LED_TEXT = '''
## §1632
R323J static evidence: the two nearby-anchor classes have exact vtable writes at 0x5956cb, 0x5c1024 and 0x5c1067, with no exact vfunc call or jmp targets, so installation is proved but dispatch stays virtual. Four exact-entry vfunc bodies show no vptr installation and no stable field-level signature, so no semantic distinction is established. No FACT_INDEX grade change: F23 and F35 remain unraised because coverage.tsv and function_atlas.tsv are absent; 86.19 historical value unchanged. No gate or FACT_INDEX edit.
'''

LOCK_TEXT = '''
AAA - R323J static closure. Card A H1: MapSeedClass vtable 0x7ed8e4 written at 0x5956cb and MultiplayerBattleTeam vtable 0x7ee258 written at 0x5c1024/0x5c1067; zero exact vfunc references or E8/E9 transfers; four nearby ret anchors remain NEARBY_ONLY. Card B H2: four exact-entry ret bodies have zero vptr hits, zero indirect dispatch and no field-level signature. Free executors 1956 18 turns and 1957 27 turns, both with OVERTIME against 1-minute wait floor; lead rule-D 85/85 PASS and NEG_B fake address corrected to 0x5c13cd. Evidence _r323j/EVIDENCE_R323J.md.
'''

BOARD_TEXT = '''
## 第 323 轮 R323J 静态本体收口
- 两问：两个 nearby-anchor 类是否有精确虚表安装或 vfunc 分派点；四个精确入口体是否有可区分字段级语义。判词 H1/H2。
- 卡 A：精确 decoded 与 raw 命中同为 3，均落在虚表写：0x5956cb 写 0x7ed8e4，0x5c1024 与 0x5c1067 写 0x7ee258；精确 vfunc 引用与 E8/E9 入边全为 0，四个 nearby 锚点是 ret 且只标 NEARBY_ONLY。
- 卡 B：四体分别 0x597760/0x5979f4、0x597a30/0x597cf1、0x597d60/0x597f31、0x5c10d0/0x5c10eb，vptr 命中、间接 call/jmp、精确入边均为 0，无稳定字段级签名。
- 免费执行 1956 18 轮 6.7 分、1957 27 轮 7.1 分，均申请 80 轮且均按 1 分钟等待预算标记 OVERTIME；主会话规则 D 85/85 PASS，订正卡 A NEG_B 把真实分支目标 0x5c13cb 误列为假地址的问题。
- 证据 _r323j/EVIDENCE_R323J.md；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。
'''

TARGETS = [
    ('R14', R14, R14_TEXT, 1081),
    ('LED', LED, LED_TEXT, 337),
    ('LOCK', LOCK, LOCK_TEXT, 137),
    ('BOARD', BOARD, BOARD_TEXT, 0),
]

for key, path, text, expected_cr in TARGETS:
    raw = open(path, 'rb').read()
    old_sha = hashlib.sha256(raw).hexdigest()
    old_cr = raw.count(b'\r')
    if old_cr != expected_cr:
        raise SystemExit('FATAL %s old CR %d != %d' % (key, old_cr, expected_cr))
    if b'\r' in text.encode('utf-8'):
        raise SystemExit('FATAL %s append text contains CR' % key)
    bak = os.path.join(BASE, '%s_%s_%s_%s_%d.bak' % (STAMP, TAG, key, old_sha[:12], expected_cr))
    with open(bak, 'xb') as f:
        f.write(raw)
    # assert backup is a byte-identical copy before touching the original
    if hashlib.sha256(open(bak, 'rb').read()).hexdigest() != old_sha:
        raise SystemExit('FATAL %s backup sha mismatch' % key)
    # one-shot write, preserving the exact old bytes then appending
    with open(path, 'wb') as f:
        f.write(raw + text.encode('utf-8'))
    new = open(path, 'rb').read()
    if not new.startswith(raw):
        raise SystemExit('FATAL %s readback lost old bytes' % key)
    if new[len(raw):] != text.encode('utf-8'):
        raise SystemExit('FATAL %s readback append mismatch' % key)
    if new.count(b'\r') != expected_cr:
        raise SystemExit('FATAL %s new CR %d != %d' % (key, new.count(b'\r'), expected_cr))
    print('%s OK old_sha=%s new_cr=%d new_sha=%s backup=%s' % (
        key, old_sha[:12], new.count(b'\r'), hashlib.sha256(new).hexdigest()[:12], os.path.basename(bak)))