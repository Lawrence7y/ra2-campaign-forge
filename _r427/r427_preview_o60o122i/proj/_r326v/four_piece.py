#!/usr/bin/env python3
"""Append the four R323/R326V pieces with wx backups, sha/CR assertions and readback."""
import hashlib
from pathlib import Path

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
BASE = ROOT / 'lead/next_re_20261117_r14/R17_LEAD_BASELINE'
R14 = ROOT / 'lead/next_re_20261117_r14/R14_COMMON.md'
LEDGER = ROOT / 'lead/GOAL_THREE_TARGETS_20261018.md'
LOCK = ROOT / 'lead/LEAD_LOCK'
BOARD = ROOT / 'lead/next_re_20261117_r14/STATUS_BOARD.md'
ARCHIVE = ROOT / 'lead/next_re_20261117_r14/BOARD_ARCHIVE.md'
STAMP = '20261205_104500_r326v'


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def cr_count(data):
    return data.count(b'\r')


def backup_unique(path, tag):
    name = 'SUPERSEDED.%s_%s_%s.bak' % (tag, STAMP, sha(path)[:12])
    out = BASE / name
    with open(out, 'xb') as f:
        f.write(path.read_bytes())
    return out


def assert_state(path, old_sha, cr):
    data = path.read_bytes()
    assert sha(path) == old_sha, 'sha mismatch for ' + str(path)
    assert cr_count(data) == cr, 'CR mismatch for ' + str(path)


def append_lf(path, old_sha, expected_cr, text):
    assert_state(path, old_sha, expected_cr)
    backup_unique(path, path.stem.replace('.', '_'))
    data = path.read_bytes()
    addition = text.encode('utf-8')
    assert b'\r' not in addition, 'addition contains CR'
    with open(path, 'wb') as f:
        f.write(data + addition)
    after = path.read_bytes()
    assert after == data + addition, 'readback mismatch'
    assert cr_count(after) == expected_cr, 'CR changed for ' + str(path)
    return sha(path), len(after.splitlines())


r14_text = """## 2.595
R326V static main attack. Card A task 1989 H1: on the 0x7c9232 to 0x7c9258 path, all three concrete predicates have a prior in-scan write in the 0x3000-byte predecessor window. The nearest writes are 0x7c920b shr ecx,2 for the ecx use at 0x7c9235, 0x7c9234 inc edi for test edi,3 at 0x7c923c, and 0x7c9235 dec ecx for shr ecx,2 at 0x7c9246; all three classify as arith-on-reg. Card B task 1990 H1: the 160 outside vtable stores form 44 destination operands in 85 ret bodies; 16 exact same-body destination-to-indirect-base loads exist, with 9 in strict store-before-load order, for example 0x58e16c store to [esp+0x14], 0x58e24f mov edx,[esp+0x14], and 0x58e25c call dword ptr [edx+8]. Near misses are 2956. Free executors 1989 13 turns 2.93 min and 1990 15 turns 5.12 min, both 80 requested with no OVERTIME; lead rule-D all controls PASS and strict-order recount 9. Evidence _r326v/EVIDENCE_R326V.md.
"""

ledger_text = """## §1642
R326V static main attack. In the 0x7c9232 to 0x7c9258 predicate path, the ecx and edi values at 0x7c9235, 0x7c923c and 0x7c9246 each have a nearest prior arithmetic write inside the bounded predecessor scan, so the path is tied to in-window register provenance rather than an external-only value. Across the 160 genuine outside vtable stores, destination grouping yields 44 operands and 85 ret-bounded bodies; 16 exact destination-to-indirect-base loads exist in the same bodies, with 9 ordered store before load. This is operand-level construction-to-dispatch evidence, not a runtime execution claim. Free executors 1989 13 turns and 1990 15 turns, both 80 requested with no OVERTIME; lead rule-D recomputation all controls PASS. No FACT_INDEX or gate edit; F23 and F35 stay unraised because coverage.tsv and function_atlas.tsv remain absent, and the 86.19 historical value is unchanged. Evidence _r326v/EVIDENCE_R326V.md.
"""

lock_text = """
LLLL - R326V static closure. Q1 H1: the nearest prior writes for the three concrete predicates on the 0x7c9232 to 0x7c9258 path are 0x7c920b shr ecx,2, 0x7c9234 inc edi and 0x7c9235 dec ecx, all arith-on-reg in the 0x3000-byte predecessor scan. Q2 H1: the 160 outside vtable stores form 44 destinations in 85 ret bodies, with 16 exact destination-to-indirect-base matches and 9 store-before-load ordered matches, such as 0x58e16c to 0x58e24f to 0x58e25c. Free executors 1989 13 turns 2.93 min and 1990 15 turns 5.12 min, both 80 requested with no OVERTIME; lead rule-D all controls PASS. Evidence _r326v/EVIDENCE_R326V.md.
"""

board_text = """## 第 323 轮 R326V 静态本体收口
- 两问：0x7c9232 至 0x7c9258 路径三个谓词寄存器是否有窗口内前驱写入；160 个外部 vtable store 是否有同体目的槽到间接基址装载。判词 H1/H1。
- 卡 A：0x3000 字节前驱 3910 行，三个最近写入为 0x7c920b shr ecx,2、0x7c9234 inc edi、0x7c9235 dec ecx，均 arith-on-reg；582 个引用字节锚点零失败。
- 卡 B：160 store 分 44 目的操作数、85 ret 体；16 个同体精确装载，其中 9 个 store 在 load 之前，如 0x58e16c 到 0x58e24f 到 0x58e25c；近似未命中 2956，300 个引用锚点零失败。
- 免费执行 1989 13 轮 2.93 分、1990 15 轮 5.12 分，均申请 80 轮且无 OVERTIME；主会话独立复算全控 PASS，严格顺序复算 9。
- 看板 253 行未达归档阈值；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r326v/EVIDENCE_R326V.md。
"""

old = {}
for p in (R14, LEDGER, LOCK, BOARD, ARCHIVE):
    old[p] = sha(p)

r14_sha, r14_lines = append_lf(R14, old[R14], 1081, r14_text)
led_sha, led_lines = append_lf(LEDGER, old[LEDGER], 337, ledger_text)
lock_sha, lock_lines = append_lf(LOCK, old[LOCK], 137, lock_text)

# Board still 253 lines, below 260, so no archive operation. Append one section.
assert len(BOARD.read_bytes().splitlines()) < 260, 'unexpected board line count'
board_sha, board_lines = append_lf(BOARD, old[BOARD], 0, board_text)
assert board_lines <= 300, 'board too large'
assert sha(ARCHIVE) == old[ARCHIVE], 'archive unexpectedly changed'

print('R14', r14_sha, r14_lines, cr_count(R14.read_bytes()))
print('LEDGER', led_sha, led_lines, cr_count(LEDGER.read_bytes()))
print('LOCK', lock_sha, lock_lines, cr_count(LOCK.read_bytes()))
print('BOARD', board_sha, board_lines, cr_count(BOARD.read_bytes()))
print('ARCHIVE', sha(ARCHIVE), cr_count(ARCHIVE.read_bytes()))
