from pathlib import Path
import hashlib
import sys
import time

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
BASE = ROOT / 'R17_LEAD_BASELINE'

FILES = [
    ('R14_COMMON', ROOT / 'lead/next_re_20261117_r14/R14_COMMON.md', 1081),
    ('LEDGER', ROOT / 'lead/GOAL_THREE_TARGETS_20261018.md', 337),
    ('LEAD_LOCK', ROOT / 'lead/LEAD_LOCK', 137),
    ('STATUS_BOARD', ROOT / 'lead/next_re_20261117_r14/STATUS_BOARD.md', 0),
]

APPEND = {
    'R14_COMMON': (
        b'\n## 2.526\n'
        b'R297AM static main attack: five global 0xb0cc1c read bodies all use the 0xb0cb78 and 0xb0c1c0 index formula under the executor body convention, but decoded rel32 E8 and E9 edges into the 0x6d1770 and 0x6d17b1 dispatch starts are zero; only rel8 or fall-through reaches them, so H2 stands. The three vtable slot zero values 0x7e195c, 0x7edfac and 0x7f108c have seven immediate stores in five destination forms and seven distinct ret-bounded bodies, with exact decoded in-edge counts 0,0,1,1,1,1,1 under the lead convention, so one-shared-family H1 is refuted. Free 1730 19 turns, 1731 16 turns, audit 1732 label-REFUTED with audit turns unavailable; lead rule D 31/31 PASS after three card-label corrections. Evidence _r297am/EVIDENCE_R297AM.md.\n'
    ),
    'LEDGER': (
        b'\n## \xc2\xa71576\n'
        b'R297AM static main attack: recorded the H2 decision that the five 0xb0cc1c read bodies do not feed the 0x6d1770 and 0x6d17b1 dispatch pair by decoded E8 or E9 edges, and that the three vtable slot zero writer values form three disjoint families. Raw dword slot pairs are 3 and 3, TSV tokens for those slots are zero, card-side byte expectations and one E8 label were corrected by lead recomputation. Free 1730 19 turns, 1731 16 turns, 1732 REFUTED on card labels with audit turns unavailable; lead rule D 31/31 PASS. No gate or FACT_INDEX edit, no estimated value and no dynamic claim.\n'
    ),
    'LEAD_LOCK': (
        'AD-297 · R297AM 静态本体收口. 0xb0cc1c 五个读体均含 0xb0cb78 与 0xb0c1c0 索引公式引用，但到 0x6d1770 与 0x6d17b1 的精确 E8/E9 入边全零，rel8 jne 与顺延不计，判 H2。三张表槽 0 值 0x7e195c/0x7edfac/0x7f108c 共七处立即数写、五种目的形式、七个 ret 界体，主会话口径精确入边为 0,0,1,1,1,1,1，判非同族 H2。免费执行 #1730 19 轮、#1731 16 轮，审计 #1732 因卡片标签错误 REFUTED 且审计实际轮次不可得；主会话规则 D 订正三处卡片标签后 31/31 PASS。无 gamemd 启动、无整段 detail、无孤儿，门禁与 FACT_INDEX 未改。证据 _r297am/EVIDENCE_R297AM.md。\n'
    ).encode('utf-8'),
    'STATUS_BOARD': (
        'R297AM 静态主攻收口：0xb0cc1c 五读体共享 0xb0cb78 与 0xb0c1c0 索引公式，但到 0x6d1770/0x6d17b1 的精确 E8/E9 入边为零，rel8 与顺延不计入，判 H2。0x7e195c/0x7edfac/0x7f108c 七处立即数写分五种目的形式、七个 ret 界体，主会话口径入边为 0,0,1,1,1,1,1，判非同族 H2。免费执行 #1730 19 轮、#1731 16 轮，审计 #1732 因卡片标签错误 REFUTED 且轮次不可得；主会话规则 D 订正后 31/31 PASS。无动态、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。证据 _r297am/EVIDENCE_R297AM.md。\n'
    ).encode('utf-8'),
}


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def cr_count(data):
    return data.count(b'\r')


for name, path, expected_cr in FILES:
    old = path.read_bytes()
    old_cr = cr_count(old)
    old_sha = sha256(old)
    if old_cr != expected_cr:
        raise SystemExit(f'{name}: CR mismatch before write: {old_cr} != {expected_cr}')
    backup = BASE / f'{path.name}.before_R297AM_{int(time.time() * 1000000)}.bak'
    with backup.open('xb') as f:
        f.write(old)
    if not backup.exists() or sha256(backup.read_bytes()) != old_sha or cr_count(backup.read_bytes()) != old_cr:
        raise SystemExit(f'{name}: wx backup verification failed')
    addition = APPEND[name]
    if b'`' in addition:
        raise SystemExit(f'{name}: addition contains backtick')
    if name == 'STATUS_BOARD':
        if old.count(b'\n') + 1 >= 260:
            raise SystemExit('STATUS_BOARD: archiving threshold reached, do not append blindly')
        new = old.rstrip(b'\n') + b'\n\n' + addition
    else:
        new = old.rstrip(b'\n') + b'\n\n' + addition
    if cr_count(new) != expected_cr:
        raise SystemExit(f'{name}: CR changed after append: {cr_count(new)} != {expected_cr}')
    with path.open('wb') as f:
        f.write(new)
    got = path.read_bytes()
    if sha256(got) != sha256(new) or cr_count(got) != expected_cr:
        raise SystemExit(f'{name}: post-write verification failed')
    print(f'{name}: old_sha={old_sha} new_sha={sha256(got)} cr={cr_count(got)} bytes={len(got)} lf={got.count(bytes([10]))} backup={backup.name}')
