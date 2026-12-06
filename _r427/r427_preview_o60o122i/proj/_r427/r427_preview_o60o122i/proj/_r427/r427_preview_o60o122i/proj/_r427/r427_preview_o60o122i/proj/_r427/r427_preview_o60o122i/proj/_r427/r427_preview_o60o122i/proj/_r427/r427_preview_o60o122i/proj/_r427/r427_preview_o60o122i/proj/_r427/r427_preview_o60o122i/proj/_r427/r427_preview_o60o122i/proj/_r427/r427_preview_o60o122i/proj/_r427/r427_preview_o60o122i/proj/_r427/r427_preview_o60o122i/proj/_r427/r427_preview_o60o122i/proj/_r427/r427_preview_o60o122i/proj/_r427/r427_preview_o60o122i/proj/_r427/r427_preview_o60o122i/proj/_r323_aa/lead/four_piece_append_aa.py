#!/usr/bin/env python3
# R323AA four-piece append with wx backups, hash and CR assertions, single write and readback.
import datetime
import hashlib
from pathlib import Path

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
BASE = ROOT / 'R17_LEAD_BASELINE'
R14 = ROOT / 'lead/next_re_20261117_r14/R14_COMMON.md'
LED = ROOT / 'lead/GOAL_THREE_TARGETS_20261018.md'
LOCK = ROOT / 'lead/LEAD_LOCK'
BOARD = ROOT / 'lead/next_re_20261117_r14/STATUS_BOARD.md'
STAMP = datetime.datetime.now().strftime('%Y%m%dT%H%M%S')

R14_ADD = """

## 2.608

R323AA static closure. Q1 H1: a whole-corpus census of qualifying bracketed operand occurrences with base esi and displacement 0x10, 0x14, 0x13e8 or 0x13ec found 3769 base-esi records, with 1623 writes, 1939 reads and 207 other, of which 3765 lie outside the strict parent body 0x665647..0x667a26. The four parent-body target writes remain unique at 0x66567c, 0x66567f, 0x66714a and 0x667157, but 0x66fe06 and 0x66fe0c read the rare tail fields and 0x66fe26 uses fstp on 0x13e8, so the prior parent-only one-write and zero-read wording must be limited to that strict body. Q2 H1 under the decoded-body CFG: after excluding the leading 0x665647 ret and treating calls as fall-through only, the body has 111 blocks, 112 edges, 111 reachable blocks and one dominator iteration. 0x665663 dominates 0x66714a and 0x6664e3 dominates 0x667157; both stores share block B105 with one incoming fall-through edge from B104. The decoded body has no branch between the writers and the stores, so this is a static decoded-CFG result and not a dynamic claim. Free HY4 executor tasks 2035 and 2036 reported 26 and 24 framework turns in 8.78 and 3.87 minutes, both 80 requested; task 2035 carried an OVERTIME note against the 8-minute minimum budget. Free HY4 auditor task 2037 reported 15 framework turns in 4.65 minutes. Lead rule-D recomputation passed 27 of 27 checks after correcting the lead classifier, PE section offsets and one narrow-census filter; the auditor agreed with both cards but noted that fstp at 0x66fe26 is a strict memory store although the executor bucketed it as other. No gamemd.exe launch, no whole-text detail disassembly and no gate or FACT_INDEX change.
"""

LED_ADD = """

## §1655

R323AA static main attack plus four-piece, all invariants OK. Three free HY4 cards at 80 requested turns: executor 2035 used 26 framework turns in 8.78 minutes with an OVERTIME note against the 8-minute budget and returned H1 for the whole-corpus displacement census; executor 2036 used 24 turns in 3.87 minutes and returned H1 for decoded-body CFG dominance; auditor 2037 used 15 turns in 4.65 minutes. Question A: base-esi occurrences of displacements 0x10, 0x14, 0x13e8 and 0x13ec total 3769 records, with 1623 writes, 1939 reads, 207 other and 3765 outside the strict parent body. The four target writes remain unique inside 0x665647..0x667a26, while 0x66fe06 and 0x66fe0c read the rare tail fields and 0x66fe26 uses fstp on 0x13e8; strict semantics classify the fstp record as a store rather than the executor other bucket. Question B: decoded CFG of the strict parent body has 111 blocks, 112 edges and 111 reachable blocks; 0x665663 dominates 0x66714a and 0x6664e3 dominates 0x667157, with both stores in B105 and a single incoming fall-through edge from B104. This holds under decoded edges with calls as fall-through and makes no dynamic execution-order claim. Lead rule-D recomputation _r323_aa/lead/ruleD_recompute_aa.py passed 27 of 27 checks; Card B treated the first TSV line as a header and reported 1392705 data rows, while the byte-verified physical line count is 1392706. Evidence _r323_aa/EVIDENCE_R323AA.md. F23 and F35 remain unraised.
"""

LOCK_ADD = "AAAA - R323AA static closure. Q1 H1: whole-corpus base-esi displacement census finds 3769 records, 1623 writes, 1939 reads, 207 other and 3765 outside the strict parent body, with 0x66fe06 and 0x66fe0c reading rare tail fields and 0x66fe26 fstp on 0x13e8, so the earlier one-write zero-read wording is strict-parent-only. Q2 H1: decoded-body CFG after excluding the leading ret has 111 blocks, 112 edges and 111 reachable blocks; 0x665663 dominates 0x66714a and 0x6664e3 dominates 0x667157, both stores in B105 reached from B104 by one fall-through edge. Free executors 2035 26 turns 8.78 min OVERTIME and 2036 24 turns 3.87 min, auditor 2037 15 turns 4.65 min, all 80 requested; lead rule-D 27/27 PASS. Evidence _r323_aa/EVIDENCE_R323AA.md.\n"

BOARD_ADD = """## R323AA 静态主攻与四件套

- 问题一：全语料中 base esi 且位移 0x10/0x14/0x13e8/0x13ec 的访问是否仍限于父体四次写入。裁定 H1：共 3769 条，写 1623、读 1939、其他 207，父体外 3765；0x66fe06 与 0x66fe0c 读出尾字段，0x66fe26 以 fstp 写 0x13e8，旧结论仅适用于严格父体。
- 问题二：0x665663 与 0x6664e3 是否在解码 CFG 中支配两处 store。裁定 H1：排除首条 ret 后有 111 块、112 边、111 可达块，一次迭代收敛；两 writer 均支配对应 store，store 同在 B105 且只有 B104 一条进入边。该结论不含动态执行序。
- 免费 HY4 执行卡 2035 26 轮 8.78 分钟（最小预算 8 分钟，标记 OVERTIME）、2036 24 轮 3.87 分钟，审计卡 2037 15 轮 4.65 分钟，均申请 80 轮。主会话规则 D 复算 27/27 PASS；审计同意两张执行卡，并指出 fstp 按严格语义应算存储。证据 _r323_aa/EVIDENCE_R323AA.md。
- 看板 254+4=258 行，无需归档；无启动、无整段 detail、无动态推断、无孤儿进程；门禁与 FACT_INDEX 未改。
"""


def sha(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def cr_count(path):
    return path.read_bytes().count(b'\r')


def append(path, text, label, expected_cr, expected_sha=None):
    old_bytes = path.read_bytes()
    old_sha = hashlib.sha256(old_bytes).hexdigest()
    old_cr = old_bytes.count(b'\r')
    if expected_sha is not None and old_sha != expected_sha:
        raise SystemExit('unexpected sha for %s: %s' % (label, old_sha))
    if old_cr != expected_cr:
        raise SystemExit('unexpected CR for %s: %d' % (label, old_cr))
    backup = BASE / ('%s_R323AA_%s_%s.wx.bak' % (label, STAMP, old_sha[:12]))
    with backup.open('xb') as f:
        f.write(old_bytes)
    if sha(backup) != old_sha:
        raise SystemExit('backup sha mismatch for %s' % label)
    new_bytes = old_bytes + text.encode('utf-8')
    if b'\r' in text.encode('utf-8'):
        raise SystemExit('CR in append text for %s' % label)
    path.write_bytes(new_bytes)
    read = path.read_bytes()
    if read != new_bytes or hashlib.sha256(read).hexdigest() != hashlib.sha256(new_bytes).hexdigest():
        raise SystemExit('readback mismatch for %s' % label)
    if read.count(b'\r') != expected_cr:
        raise SystemExit('CR changed for %s' % label)
    print('%s old_sha=%s new_sha=%s cr=%d backup=%s' % (label, old_sha, hashlib.sha256(read).hexdigest(), read.count(b'\r'), backup.name))


append(R14, R14_ADD, 'R14', 1081)
append(LED, LED_ADD, 'LED', 337)
append(LOCK, LOCK_ADD, 'LOCK', 137)
append(BOARD, BOARD_ADD, 'BOARD', 0)
print('board_lines=%d' % len(BOARD.read_text(encoding='utf-8').splitlines()))
