#!/usr/bin/env python3
"""R315 four-piece accounting correction with wx backups, sha/CR assertions, one-shot writes, readback."""
import hashlib, os
from pathlib import Path
BASE = Path('/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14')
BK = BASE / 'R17_LEAD_BASELINE'
R14 = BASE/'R14_COMMON.md'; LED = BASE.parent/'GOAL_THREE_TARGETS_20261018.md'
LOCK = BASE.parent/'LEAD_LOCK'; BOARD = BASE/'STATUS_BOARD.md'
EXPECT = {
 R14: ('9357be6b64667b06bc8c5ff6b0b70da84cfc930483ede6abe6beb8a6cb00c56b',1081),
 LED: ('fedbb2b9b8453da79f78a2f3d2489ee4d60cac04bba79e2dee1ac581df5395a0',337),
 LOCK: ('9a7ac3faf89bdb8e5110e84dcc61e8e9ff6e156280aee8db0a2dd71ed53ceded',137),
 BOARD: ('f72ab5823be3f0d74f517489aff3e362ec0e77a58c1dbb183c32f2bb130823a3',0),
}
OLD = {
 # ASCII literal markers; use unicode text via decode below

 R14: 'Free executors 1871 and 1872 delivered Q1 H1 and Q2 H1; free auditor 1873 wrote _r315/audit. Lead rule-D reproduced three hashes, 1392706 rows, eight table-global token rows, three lookup call xrefs, body counts 25/138/105/25, 14 PE anchors and all eight controls. Evidence _r315/EVIDENCE_R315.md.',
 LED: 'Free executors 1871 and 1872, free auditor 1873, lead rule-D reproduced all numbers and controls. Evidence _r315/EVIDENCE_R315.md.',
 LOCK: 'Free executors 1871 and 1872, free auditor 1873, lead rule-D reproduced three hashes, 1392706 rows, eight table-global token rows, three lookup xrefs, body counts 25/138/105/25, 14 PE anchors and all eight controls. No gamemd launch, no whole-text detail, no runtime values, no orphan, no gate or FACT_INDEX change. Evidence _r315/EVIDENCE_R315.md.',
 BOARD: '- 规则 D：0x7d4b92 严格体 25 行，计数 0x87cba4、键 +4、步幅 base+12*count、回调 +8；免费执行 1871/1872、审计 1873，主会复算 1392706 行与八项控制。',
}
NEW = {
 R14: 'Free executor 1871 8 turns 5.03 min and 1872 12 turns 1.75 min no overtime; free auditor 1873 23 turns 10.32 min OVERTIME against 8.0 min, Q1 and Q2 H1 with all eight controls PASS and one formatting refutation on the missing VERDICT line in cardA result.txt. Lead rule-D reproduced three hashes, 1392706 rows, eight table-global token rows, three lookup call xrefs, body counts 25/138/105/25, 14 PE anchors and all eight controls. Evidence _r315/EVIDENCE_R315.md.',
 LED: 'Free executors 1871 8 turns 5.03 min and 1872 12 turns 1.75 min no overtime; free auditor 1873 23 turns 10.32 min OVERTIME with Q1 H1 and Q2 H1. Lead rule-D reproduced all numbers and controls. Evidence _r315/EVIDENCE_R315.md.',
 LOCK: 'Free executor 1871 8 turns 5.03 min and 1872 12 turns 1.75 min no overtime; free auditor 1873 23 turns 10.32 min OVERTIME against 8.0 min with Q1 and Q2 H1 and all eight controls PASS, one formatting refutation on the missing VERDICT line in cardA result.txt. Lead rule-D reproduced three hashes, 1392706 rows, eight table-global token rows, three lookup xrefs, body counts 25/138/105/25, 14 PE anchors and all eight controls. No gamemd launch, no whole-text detail, no runtime values, no orphan, no gate or FACT_INDEX change. Evidence _r315/EVIDENCE_R315.md.',
  BOARD: '- 免费执行 1871 8 轮 5.03 分、1872 12 轮 1.75 分无超时；审计 1873 23 轮 10.32 分 OVERTIME，Q1/Q2 均 H1、八控 PASS、一处格式反驳。主会复算 1392706 行、三哈希、八项控制与 14 个 PE 锚点。',
}
for p,(h,cr) in EXPECT.items():
    d=p.read_bytes()
    assert hashlib.sha256(d).hexdigest()==h, (p,'sha')
    assert d.count(b'\r')==cr, (p,'cr')
    assert OLD[p].encode('utf-8') in d, (p,'old')
    fd=os.open(BK/('R315_ACC_'+p.name+'.bak'),os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
    with os.fdopen(fd,'wb') as f: f.write(d)
    out=d.replace(OLD[p].encode('utf-8'),NEW[p].encode('utf-8'),1)
    fd=os.open(p,os.O_WRONLY|os.O_TRUNC)
    with os.fdopen(fd,'wb') as f: f.write(out)
    chk=p.read_bytes()
    assert chk==out and hashlib.sha256(chk).hexdigest()!=h
    assert chk.count(b'\r')==cr
    print(p.name,'lines',len(chk.splitlines()),'CR',chk.count(b'\r'),'sha',hashlib.sha256(chk).hexdigest())
