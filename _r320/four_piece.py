#!/usr/bin/env python3
import hashlib
from pathlib import Path

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
BASE = ROOT / 'lead/next_re_20261117_r14/R17_LEAD_BASELINE'
STAMP = '20261205T043500Z'
D = ROOT / 'lead/next_re_20261117_r14'
R14 = D / 'R14_COMMON.md'
LEDGER = ROOT / 'lead/GOAL_THREE_TARGETS_20261018.md'
LOCK = ROOT / 'lead/LEAD_LOCK'
BOARD = D / 'STATUS_BOARD.md'
ARCHIVE = D / 'BOARD_ARCHIVE.md'
EXPECTED = {R14:1081, LEDGER:337, LOCK:137, BOARD:0, ARCHIVE:2952}

r14_add = '''## 2.569
R320 static. Q1 H2: setter 0x7cf768 and getter 0x7cf762 have zero little-endian dword materializations in .text, .rdata and .data and zero raw E8 or E9 rel32 references; the nearest indirect ff /2 or ff /4 site to any 0x87c584 token is 0x359fcf away, so no 64KB indirect route exists. Q2 H2: allocator 0x7c946e is 78 bytes ending at ret c3 0x7c94bb, with E8 calls only to 0x7cd9f5, 0x7cfb13 and 0x7cda56 and no E8 or E9 to 0x7c9442; the direction is reversed because 0x7c9442 begins 837c2404e0 and calls 0x7c946e at 0x7c944d. Raw E8 xrefs to 0x7c9442 are 0x7c8e1d and 0x7c943a, both pushing dword ptr [esp+8]. Free executors 1903 and 1904 delivered with no overtime; auditor 1905 A1 through B3 PASS. Lead rule-D 26 controls PASS. Evidence _r320/EVIDENCE_R320.md.
'''

ledger_add = '''## §1619
R320 static closure. Two R319 follow-up todo items answered. No static byte sequence materializes the address of setter 0x7cf768 or getter 0x7cf762, no raw E8 or E9 xref reaches either, and no indirect call within 64KB of a 0x87c584 token reads a pointer slot for them. The 0x7c946e body does not call 0x7c9442; instead 0x7c9442 calls 0x7c946e at 0x7c944d and is called from 0x7c8e1d and 0x7c943a with a final stack argument push. Free executors 1903 23 turns 6.55 min and 1904 18 turns 2.82 min, auditor 1905 16 turns 5.85 min all no overtime and all claims PASS. No gate or FACT_INDEX edits, no dynamic values. Evidence _r320/EVIDENCE_R320.md.
'''

lock_add = '''ACI · R320 static closure. Q1 H2: no materialized address or raw E8 or E9 reference exists for setter 0x7cf768 or getter 0x7cf762; all dword materialization censuses are zero and no indirect call site lies within 64KB of a 0x87c584 token. Q2 H2: 0x7c946e has no E8 or E9 to 0x7c9442 and ends at ret c3 0x7c94bb; 0x7c9442 instead calls 0x7c946e at 0x7c944d, with only two inbound E8 sites 0x7c8e1d and 0x7c943a. Free executors 1903 and 1904 delivered in 23 and 18 turns, auditor 1905 in 16 turns, all no overtime; lead rule-D 26 controls PASS. Evidence _r320/EVIDENCE_R320.md.

'''

board_add = '''## 第 320 轮 R320 静态本体收口
- 两问：0x7cf768 阈值 setter 是否有静态间接路由；0x7c946e 是否调用 0x7c9442。判词 H2/H2。
- 规则 D：两个访问器地址的 dword 物化和 E8/E9 交叉引用均为 0，距 0x87c584 token 最近的 ff /2 或 ff /4 点在 0x46f4a6，相距 0x359fcf。0x7c946e 体 78 字节止于 0x7c94bb，三条 E8 仅到 0x7cd9f5、0x7cfb13、0x7cda56；0x7c9442 反而在 0x7c944d 调用 0x7c946e，入站 E8 只有 0x7c8e1d 与 0x7c943a。
- 免费执行 1903 23 轮 6.55 分、1904 18 轮 2.82 分，免费审计 1905 16 轮 5.85 分，均无超时，A1 至 B3 全 PASS；主会规则 D 复算 26 项正反控全 PASS。
- 看板先归档最早两段；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r320/EVIDENCE_R320.md。
'''

def state(p):
    b = p.read_bytes()
    return b.decode('utf-8'), b.count(b'\r'), hashlib.sha256(b).hexdigest()

def write_once(p, text, cr, append=True):
    old, cr0, sha0 = state(p)
    assert cr0 == cr, (p, cr0, cr)
    if append and text.strip() in old:
        print('ALREADY PRESENT', p.name)
        return
    bak = BASE / (p.name + '.' + STAMP + '.bak')
    with bak.open('xb') as f:
        f.write(old.encode('utf-8'))
    merged = old.rstrip('\n') + '\n' + text if append else old + text
    assert merged.count('\r') == cr
    p.write_bytes(merged.encode('utf-8'))
    back, cr1, sha1 = state(p)
    assert back == merged and sha1 != sha0 and cr1 == cr
    print('WROTE', p.name, sha0[:16], sha1[:16], 'CR', cr1, 'lines', len(back.splitlines()))

board_text, board_cr, _ = state(BOARD)
lines = board_text.splitlines(keepends=True)
starts = [i for i,l in enumerate(lines) if l.startswith('## ')]
assert board_cr == 0 and len(starts) >= 3
cut = starts[2]
archived = ''.join(lines[:cut])
remaining = ''.join(lines[cut:])
assert len(remaining.splitlines()) + len(board_add.splitlines()) <= 300

write_once(ARCHIVE, archived, 2952, append=False)
write_once(BOARD, board_add, 0)
write_once(R14, r14_add, 1081)
write_once(LEDGER, ledger_add, 337)
write_once(LOCK, lock_add, 137)

for p, cr in EXPECTED.items():
    _, c, sha = state(p)
    assert c == cr
    print('FINAL', p.name, 'CR', c, 'sha256', sha[:16])
