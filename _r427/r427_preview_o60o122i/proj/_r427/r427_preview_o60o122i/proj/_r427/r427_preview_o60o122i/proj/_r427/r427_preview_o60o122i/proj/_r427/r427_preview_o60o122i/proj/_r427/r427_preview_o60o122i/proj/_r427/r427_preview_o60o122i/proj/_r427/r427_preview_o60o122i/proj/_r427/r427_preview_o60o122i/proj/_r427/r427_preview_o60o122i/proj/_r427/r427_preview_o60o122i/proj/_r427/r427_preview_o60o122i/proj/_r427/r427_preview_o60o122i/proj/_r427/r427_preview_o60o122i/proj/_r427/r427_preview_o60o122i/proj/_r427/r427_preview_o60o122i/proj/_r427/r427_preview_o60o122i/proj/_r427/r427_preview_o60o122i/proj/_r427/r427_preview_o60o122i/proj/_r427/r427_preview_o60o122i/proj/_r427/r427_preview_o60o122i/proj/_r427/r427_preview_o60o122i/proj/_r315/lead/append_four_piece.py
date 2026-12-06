#!/usr/bin/env python3
"""R315 four-piece append with wx backups, sha/CR assertions, one-shot writes, readback."""
import hashlib, os, sys
from pathlib import Path

BASE = Path('/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14')
BK = BASE / 'R17_LEAD_BASELINE'
R14 = BASE / 'R14_COMMON.md'
LED = BASE.parent / 'GOAL_THREE_TARGETS_20261018.md'
LOCK = BASE.parent / 'LEAD_LOCK'
BOARD = BASE / 'STATUS_BOARD.md'

EXPECT = {
    R14: ('beea842b8d3221b55a317bfd99dbae2aabd24d5a006a9fe861f871c5327965cc', 1081),
    LED: ('fe70f64d8ea50d1c0309bb6669c9019f116d3f132e471581c478373c33316abd', 337),
    LOCK: ('e78cb8c187e4e61a20083dfe4b3a4ffd0abad9999027113ca90b9bdb86057dce', 137),
    BOARD: ('b635b376362426c3cc9104fe1cce0ebe4d124c6e0e9a8a713898d4ca05a8330b', 0),
}
ADD = {
 # values are UTF-8 text appended as bytes

 R14: '''## 2.561 R315 12-byte record schema and second TLS consumer
Q1 H1: 0x7d4b92 has a 25-row strict body that scans 12-byte records: base from the first-pushed [esp+8], count from 0x87cba4, key compared at +4, stride base+12*count, matched record pointer on hit and zero on miss. Field +8 is a callback pointer written at 0x7d48db and read at 0x7d4a83/0x7d4a87; field +0 is read by the sibling 0x7d5a2e lookup, also 25 rows, with one call site 0x7d5903.
Q2 H1: the second 0x7d4b92 call site 0x7d4a7b lies in a separate 138-row strict body from 0x7d4a10 to ret 0x7d4b91. That body calls 0x7d140b at 0x7d4a6e, sets esi=eax at 0x7d4a73 and pushes [esi+0x50] at 0x7d4a75; zero direct xrefs to 0x7d4a0e or 0x7d4a10 and fake 0x7d4a0f zero. The 0x7d482c strict body ends at 0x7d4974 and has 105 rows.
Free executors 1871 and 1872 delivered Q1 H1 and Q2 H1; free auditor 1873 wrote _r315/audit. Lead rule-D reproduced three hashes, 1392706 rows, eight table-global token rows, three lookup call xrefs, body counts 25/138/105/25, 14 PE anchors and all eight controls. Evidence _r315/EVIDENCE_R315.md.
''',
 LED: '''## §1611 R315 static: 12-byte record schema and second TLS consumer
Q1 H1: 0x7d4b92 scans 12-byte records with count at 0x87cba4, key at +4 and callback at +8; the 0x7d5a2e sibling scans the same layout by field +0. Q2 H1: the 0x7d4a7b call site lies in a separate 138-row TLS consumer at 0x7d4a10 that calls 0x7d140b and pushes [esi+0x50].
Free executors 1871 and 1872, free auditor 1873, lead rule-D reproduced all numbers and controls. Evidence _r315/EVIDENCE_R315.md.
''',
 LOCK: '''AAB · R315 static closure. Q1 H1: 0x7d4b92 has a 25-row strict body that scans 12-byte records with count at 0x87cba4, key at +4, stride base+12*count, callback at +8; the 0x7d5a2e sibling is 25 rows and compares +0, with its single call site 0x7d5903. Q2 H1: the 0x7d4a7b call site is in a separate 138-row strict body from 0x7d4a10 to ret 0x7d4b91, which calls 0x7d140b at 0x7d4a6e, sets esi=eax at 0x7d4a73 and pushes [esi+0x50] at 0x7d4a75; the 0x7d482c body ends at 0x7d4974 with 105 rows. Free executors 1871 and 1872, free auditor 1873, lead rule-D reproduced three hashes, 1392706 rows, eight table-global token rows, three lookup xrefs, body counts 25/138/105/25, 14 PE anchors and all eight controls. No gamemd launch, no whole-text detail, no runtime values, no orphan, no gate or FACT_INDEX change. Evidence _r315/EVIDENCE_R315.md.
''',
 BOARD: '''## R315 · 静态本体：12 字节记录模式与第二 TLS 消费者
- 两问：0x7d4b92 的 12 字节记录模式；0x7d4a7b 所属函数如何获取 TLS 对象与传入 +0x50 表。判词 H1/H1。
- 规则 D：0x7d4b92 严格体 25 行，计数 0x87cba4、键 +4、步幅 base+12*count、回调 +8；免费执行 1871/1872、审计 1873，主会复算 1392706 行与八项控制。
- 看板归档两旧段后 247 行，追加后 <=300 行，CR=0；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r315/EVIDENCE_R315.md。
''',
}

def backup(path):
    h, cr = EXPECT[path]
    data = path.read_bytes()
    assert hashlib.sha256(data).hexdigest() == h, (path, 'sha')
    assert data.count(b'\r') == cr, (path, 'cr', data.count(b'\r'))
    fd = os.open(BK / ('R315_FINAL_' + path.name + '.bak'), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    with os.fdopen(fd, 'wb') as f:
        f.write(data)
    return data

for path, add in ADD.items():
    data = backup(path)
    addb = add.encode('utf-8')
    out = data.rstrip(b'\n') + b'\n\n' + addb
    if path == BOARD:
        assert out.count(b'\r') == 0
        assert len(out.splitlines()) <= 300, len(out.splitlines())
    fd = os.open(path, os.O_WRONLY | os.O_TRUNC)
    with os.fdopen(fd, 'wb') as f:
        f.write(out)
    chk = path.read_bytes()
    assert chk == out and hashlib.sha256(chk).hexdigest() != EXPECT[path][0]
    assert chk.count(b'\r') == EXPECT[path][1]
    print(path.name, 'lines', len(chk.splitlines()), 'CR', chk.count(b'\r'), 'sha', hashlib.sha256(chk).hexdigest())
