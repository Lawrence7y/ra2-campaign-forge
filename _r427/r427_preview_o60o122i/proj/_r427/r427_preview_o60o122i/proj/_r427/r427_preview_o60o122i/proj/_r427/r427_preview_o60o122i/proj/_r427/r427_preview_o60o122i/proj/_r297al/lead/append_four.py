from pathlib import Path
import hashlib
import os
import time

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
BASE = ROOT / 'R17_LEAD_BASELINE'
STAMP = time.strftime('%Y%m%dT%H%M%S')
TAG = 'R297AL'

R14 = ROOT / 'lead/next_re_20261117_r14/R14_COMMON.md'
LED = ROOT / 'lead/GOAL_THREE_TARGETS_20261018.md'
LOCK = ROOT / 'lead/LEAD_LOCK'
BOARD = ROOT / 'lead/next_re_20261117_r14/STATUS_BOARD.md'
ARCH = ROOT / 'lead/next_re_20261117_r14/BOARD_ARCHIVE.md'

EXPECT = {
    'R14_COMMON.md': (3462387, 1081, 21142, 'faf7abc4b19c5f797ead0b1a6657289e34d2213844f82e2938e49b457741867f'),
    'GOAL_THREE_TARGETS_20261018.md': (6339330, 337, 52905, '6b617eb0108c187a0390fceb641d9a459388ddbfc39fe83690f0dd47a357c98c'),
    'LEAD_LOCK': (2517175, 137, 12850, '928fceea2893c06cbebb7c636f624766bcf534f77630b443d86d0bb3785c44c5'),
    'STATUS_BOARD.md': (36454, 0, 198, '6c57dff7e7d33428e66a788cc24e6fe8aa69cbdc3bb3d82a240c838f85124500'),
    'BOARD_ARCHIVE.md': (2333184, 2952, 13182, '4d44f746d6a441d22aeeaab76b3c7e800625467719e3dd15bac2172c5d2f63bb'),
}

R14_ADD = '''

## 2.525
R297AL static main attack: global 0xb0cc1c has one direct write at 0x6d0081 with bytes a31cccb000 and five reads; exact decoded E8 into its body start 0x6cfe20 is one at 0x692293 while the write site has zero direct edges. Table 0xb0cb78 has 21 token rows, one semantic indexed store, 14 loads and six address materializations; 0x6cfd20 has two E8 callers and 0x6cfd30 has none, but the two-tiny-accessor-only H1 is refuted by additional non-trivial bodies. Free executors 1726 and 1727, auditor 1728 CONFIRMED; lead rule D 40/40 PASS after correcting write-classification and nop-boundary counting. Evidence _r297al/EVIDENCE_R297AL.md.
'''

LED_ADD = '''

## §1575
R297AL static main attack: recorded the unique 0xb0cc1c producer at 0x6d0081 and the 0xb0cb78 index accessors with exact decoded E8/E9 site lists. The global body starts at 0x6cfe20 and ends at 0x6d024d; lead counts 389 TSV rows including nop padding and 1070 inclusive bytes, correcting the executor 394-row and 1069-byte labels without changing the write, byte anchor or edge set. The table has one semantic indexed store at 0x6cfd20, zero direct callers into 0x6cfd30, and 0x6cfd40 plus 0x6cfd60 as auxiliary bodies; H2 tiny-pair-only stands. Free 1726 17 turns, 1727 21 turns, audit 1728 15 turns, no OVERTIME; lead rule D 40/40 PASS. No gate or FACT_INDEX edit, no estimated value and no dynamic claim. Evidence _r297al/EVIDENCE_R297AL.md.
'''

LOCK_ADD = '''
AC-297 · R297AL 静态本体收口. 0xb0cc1c 全表 6 次引用中唯一直接写为 0x6d0081 的 a31cccb000，五读分别在 0x6d0782/0x6d10ac/0x6d143a/0x6d177b/0x6d17b8；写者体 0x6cfe20 至 0x6d024d 有一条精确 E8 入边 0x692293，写点自身零直接边，0x6d00ba 的 jmp 只是 token 命中。0xb0cb78 共 21 行，语义上 1 个索引写、14 个索引读、6 个地址装载；0x6cfd20 两条 E8 入边 0x674693/0x6746ef，0x6cfd30 零入边，但检查体 0x6cfd40 与缩放体 0x6cfd60 等存在，故两微型访问器独占 H1 被否，H2 成立。免费执行 #1726 17 轮 380 秒、#1727 21 轮 316 秒，审计 #1728 15 轮 255 秒，均无 OVERTIME 且 CONFIRMED；主会话规则 D 40/40 PASS，订正体行数 394 为 389、字节数 1069 为 1070。无 gamemd 启动、无整段 detail、无孤儿，门禁与 FACT_INDEX 未改。证据 _r297al/EVIDENCE_R297AL.md。
'''

BOARD_ADD = '''

## R297AL 静态本体收口
0xb0cc1c 唯一直接写为 0x6d0081 的 a31cccb000，另有五读；写者体 0x6cfe20-0x6d024d 精确 E8 入边仅 0x692293，写点零直接边。0xb0cb78 共 21 行，语义索引写 1、读 14、地址装载 6；0x6cfd20 两条 E8 入边、0x6cfd30 零入边，但另有 0x6cfd40/0x6cfd60 与非平凡引用体，判 H2。免费执行 #1726 17 轮 380 秒、#1727 21 轮 316 秒，审计 #1728 15 轮 255 秒 CONFIRMED，无 OVERTIME；主会话规则 D 40/40 PASS，订正体 394 行为 389 行、1069 字节为 1070 字节。无动态、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。证据 _r297al/EVIDENCE_R297AL.md。
'''

def stat(p):
    b = p.read_bytes()
    return len(b), b.count(b'\r'), b.count(b'\n'), hashlib.sha256(b).hexdigest()

def snapshot(paths):
    return {p.name: stat(p) for p in paths}

def make_backup(p):
    dest = BASE / f'{TAG}.{STAMP}.{p.name}.wx.bak'
    with dest.open('xb') as f:
        f.write(p.read_bytes())
    return dest

targets = [R14, LED, LOCK, BOARD, ARCH]
for name, expect in EXPECT.items():
    actual = stat(next(p for p in targets if p.name == name))
    assert actual == expect, (name, actual, expect)
assert BOARD.read_bytes().count(b'\n') < 260

before = {p.name: p.read_bytes() for p in targets}
backups = [make_backup(p) for p in targets]
for p, backup in zip(targets, backups):
    assert backup.read_bytes() == before[p.name]

additions = {
    R14: R14_ADD,
    LED: LED_ADD,
    LOCK: LOCK_ADD,
    BOARD: BOARD_ADD,
    ARCH: '',
}
for p, addition in additions.items():
    assert '\r' not in addition
    assert '`' not in addition
    with p.open('ab') as f:
        f.write(addition.encode('utf-8'))

after = {
    'R14_COMMON.md': (3462387 + len(R14_ADD.encode()), 1081, 21142 + R14_ADD.count('\n'), None),
    'GOAL_THREE_TARGETS_20261018.md': (6339330 + len(LED_ADD.encode()), 337, 52905 + LED_ADD.count('\n'), None),
    'LEAD_LOCK': (2517175 + len(LOCK_ADD.encode()), 137, 12850 + LOCK_ADD.count('\n'), None),
    'STATUS_BOARD.md': (36454 + len(BOARD_ADD.encode()), 0, 198 + BOARD_ADD.count('\n'), None),
    'BOARD_ARCHIVE.md': (2333184, 2952, 13182, None),
}
for p in targets:
    size, cr, lf, _ = stat(p)
    exp_size, exp_cr, exp_lf, _ = after[p.name]
    assert (size, cr, lf) == (exp_size, exp_cr, exp_lf), (p.name, (size, cr, lf), (exp_size, exp_cr, exp_lf))
assert stat(BOARD)[2] <= 300
assert stat(ARCH)[3] == '4d44f746d6a441d22aeeaab76b3c7e800625467719e3dd15bac2172c5d2f63bb'

for p, backup in zip(targets, backups):
    assert backup.read_bytes() + additions[p].encode('utf-8') == p.read_bytes()

print('R297AL_FOUR_PIECE_APPEND_OK')
for p in targets:
    print(p.name, stat(p))
print('BOARD_LINES', stat(BOARD)[2])
print('BACKUPS', *[str(x) for x in backups], sep='\n')
