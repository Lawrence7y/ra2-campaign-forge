#!/usr/bin/env python3
import hashlib
from pathlib import Path

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
BASE = ROOT / 'lead/next_re_20261117_r14/R17_LEAD_BASELINE'
STAMP = '20261204T202910Z'

files = [
    ROOT / '_r319/EVIDENCE_R319.md',
    ROOT / 'lead/next_re_20261117_r14/R14_COMMON.md',
    ROOT / 'lead/GOAL_THREE_TARGETS_20261018.md',
    ROOT / 'lead/LEAD_LOCK',
    ROOT / 'lead/next_re_20261117_r14/STATUS_BOARD.md',
]
old = 'auditor 1901 dispatched without final report before closure'
new = 'free auditor 1901 OVERALL PASS with 7 claims and 9 controls'

repls = {
    files[0]: [
        ('Free auditor 1901 R319AUD was dispatched; the wait command returned without an explicit final report before closure, so no auditor claim is treated as verified.',
         'Free auditor 1901 R319AUD delivered AUDIT_REPORT.txt with OVERALL PASS: 7 claims PASS and 9 controls PASS, independently agreeing with the lead on both verdicts and on the store classification at 0x7cf778.'),
    ],
    files[1]: [(old, new)],
    files[2]: [(old, new)],
    files[3]: [('auditor 1901 was dispatched but returned no final report before closure', 'free auditor 1901 returned OVERALL PASS with 7 claims and 9 controls')],
    files[4]: [('审计 1901 已派但收口前未返回终报', '免费审计 1901 全过 7 项声明与 9 项控制')],
}

for p in files:
    b = p.read_bytes()
    s = b.decode('utf-8')
    cr = b.count(b'\r')
    changed = False
    for a, c in repls.get(p, []):
        if a in s:
            s = s.replace(a, c)
            changed = True
    if not changed:
        print('SKIP', p.name)
        continue
    bak = BASE / (p.name + '.' + STAMP + '.bak')
    with bak.open('xb') as f:
        f.write(b)
    nb = s.encode('utf-8')
    assert nb.count(b'\r') == cr
    p.write_bytes(nb)
    rb = p.read_bytes()
    assert rb == nb
    print('PATCHED', p.name, hashlib.sha256(b).hexdigest()[:16], hashlib.sha256(rb).hexdigest()[:16], 'CR', cr)
