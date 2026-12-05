#!/usr/bin/env python3
import hashlib
import re
from datetime import datetime
from pathlib import Path

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
BASE = ROOT / 'lead/next_re_20261117_r14/R17_LEAD_BASELINE'
STAMP = datetime.utcnow().strftime('%Y%m%dT%H%M%SZ')

R14 = ROOT / 'lead/next_re_20261117_r14/R14_COMMON.md'
LEDGER = ROOT / 'lead/GOAL_THREE_TARGETS_20261018.md'
LOCK = ROOT / 'lead/LEAD_LOCK'
BOARD = ROOT / 'lead/next_re_20261117_r14/STATUS_BOARD.md'
ARCHIVE = ROOT / 'lead/next_re_20261117_r14/BOARD_ARCHIVE.md'

EXPECTED = {
    R14: (1081, 0),
    LEDGER: (337, 0),
    LOCK: (137, 0),
    BOARD: (0, 0),
    ARCHIVE: (2952, 0),
}

r14_add = '''## 2.568
R319 static. Q1 H1: threshold accessor getter 0x7cf762 is bytes a184c58700c3 and setter 0x7cf768 is bytes 8b4424043df8030000760333c0c36a01a384c5870058c3; the setter accepts only values at most 0x3f8 and stores at 0x7cf778. All five exact 0x87c584 token hits in .text are at 0x7c9475, 0x7cf763, 0x7cf779, 0x7d0f9c and 0x7d339d; the three non-accessor hits are reads. Raw E8 and E9 rel32 references to either accessor are zero and no section contains a dword slot equal to either address. Executor A misclassified 0x7cf779 as an add with unknown access; lead raw bytes prove mov [0x87c584], eax. Q2 H1: sub-arena 0x7cfecd VirtualAlloc region is 0x8000 bytes at 0x7cff1d, bound edx is edi plus 0x7000, row loop 0x7cff3d to 0x7cff74 increments 0x1000 and runs eight times, storing next and current row links at row offsets 0x10 and 0x14. Executors 1899 and 1900 delivered; auditor 1901 dispatched without final report before closure. Lead rule-D 20 controls PASS. Evidence _r319/EVIDENCE_R319.md.
'''

ledger_add = '''## §1618
R319 static closure. Answered the two open business questions from the R317 continuation list. The 0x87c584 arena bound is set only by the tiny setter 0x7cf768, which has no direct E8 or E9 caller and rejects sizes above 0x3f8; the allocator reads the global directly at 0x7c9475, 0x7d0f9a and 0x7d339b. The 0x7cfecd sub-arena initializer reserves 0x8000 bytes, links eight rows at 0x1000-byte stride up to a 0x7000-byte bound, and uses row-base offsets 0xc, 0x10, 0x14, 0xff8 and 0xffc. No dynamic values, no gate or FACT_INDEX edits. Evidence _r319/EVIDENCE_R319.md.
'''

lock_add = '''ABI · R319 static closure. Q1 H1: 0x87c584 has one getter 0x7cf762 and one setter 0x7cf768, both without direct E8 or E9 references; the setter stores only a caller argument at most 0x3f8, and the other three token hits are direct reads in allocators. Q2 H1: 0x7cfecd reserves 0x8000 bytes through VirtualAlloc and links eight 0x1000-byte rows up to a 0x7000 bound. Free executors 1899 and 1900 delivered reproducible evidence; auditor 1901 was dispatched but returned no final report before closure. Lead rule-D recomputed SHA, PE anchors, imports, all token rows, all raw E8 and E9 xrefs, both disassembly windows and 20 controls PASS, including the correction that executor A's 0x7cf779 row is a store. Evidence _r319/EVIDENCE_R319.md.

'''

board_add = '''## 第 319 轮 R319 静态本体收口
- 两问：0x87c584 竞技场阈值由哪条路径设置；0x7cfecd 子竞技场是否按 0x1000 步长链接到 0x7000 边界。判词 H1/H1。
- 规则 D：getter 0x7cf762 为 a184c58700c3，setter 0x7cf768 为 8b4424043df8030000760333c0c36a01a384c5870058c3，仅接受不大于 0x3f8 的参数；0x87c584 五处 token 中三处为读，0x7cf779 为写，原始 E8/E9 到两个访问器均为 0。子竞技场 VirtualAlloc 大小 0x8000，edx 为 edi 加 0x7000，行循环 0x7cff3d 至 0x7cff74 每次加 0x1000，共八次。
- 免费执行 1899、1900 交付；审计 1901 已派但收口前未返回终报。主会规则 D 复算 SHA、PE 锚点、导入、token、xref、两段体与 20 项正反控全部 PASS，并订正执行卡 A 对 0x7cf779 的误分类。
- 看板先归档最早两段；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r319/EVIDENCE_R319.md。
'''


def read_state(path):
    data = path.read_bytes()
    text = data.decode('utf-8')
    return text, hashlib.sha256(data).hexdigest(), text.count('\r')


def backup_and_write(path, new_text, expected_cr, allow_archive=False):
    old_text, old_sha, cr = read_state(path)
    assert cr == expected_cr, (path, 'CR mismatch', cr, expected_cr)
    bak = BASE / (path.name + '.' + STAMP + '.bak')
    with bak.open('xb') as f:
        f.write(old_text.encode('utf-8'))
    assert bak.read_bytes() == old_text.encode('utf-8')
    merged = old_text + new_text if allow_archive else old_text.rstrip('\n') + '\n' + new_text
    if not allow_archive:
        assert '\r' not in merged
    else:
        assert merged.count('\r') == cr
    path.write_bytes(merged.encode('utf-8'))
    back, sha2, cr2 = read_state(path)
    assert back == merged and sha2 != old_sha and cr2 == expected_cr
    print(path.name, 'old_sha', old_sha[:16], 'new_sha', sha2[:16], 'CR', cr2, 'lines', len(back.splitlines()), 'backup', bak.name)


board_text, board_sha, board_cr = read_state(BOARD)
assert board_cr == 0 and '\r' not in board_text
lines = board_text.splitlines(keepends=True)
starts = [i for i, line in enumerate(lines) if line.startswith('## ')]
assert len(starts) >= 3
cut = starts[2]
archived = ''.join(lines[:cut])
remaining = ''.join(lines[cut:])
assert archived.endswith('\n\n') or archived.endswith('\n')
assert len(remaining.splitlines()) + len(board_add.splitlines()) <= 300

backup_and_write(ARCHIVE, archived, 2952, allow_archive=True)
backup_and_write(BOARD, board_add, 0)
def append_with_cr_preserved(path, new_text, expected_cr):
    old_text, old_sha, cr = read_state(path)
    assert cr == expected_cr, (path, 'CR mismatch', cr, expected_cr)
    bak = BASE / (path.name + '.' + STAMP + '.bak')
    with bak.open('xb') as f:
        f.write(old_text.encode('utf-8'))
    assert bak.read_bytes() == old_text.encode('utf-8')
    merged = old_text.rstrip('\n') + '\n' + new_text
    assert merged.count('\r') == expected_cr
    path.write_bytes(merged.encode('utf-8'))
    back, sha2, cr2 = read_state(path)
    assert back == merged and sha2 != old_sha and cr2 == expected_cr
    print(path.name, 'old_sha', old_sha[:16], 'new_sha', sha2[:16], 'CR', cr2, 'lines', len(back.splitlines()), 'backup', bak.name)


append_with_cr_preserved(R14, r14_add, 1081)
append_with_cr_preserved(LEDGER, ledger_add, 337)
append_with_cr_preserved(LOCK, lock_add, 137)

for path, (exp_cr, _) in EXPECTED.items():
    text, sha, cr = read_state(path)
    assert cr == exp_cr, (path, cr, exp_cr)
    print('FINAL', path.name, 'CR', cr, 'lines', len(text.splitlines()), 'sha256', sha[:16])
