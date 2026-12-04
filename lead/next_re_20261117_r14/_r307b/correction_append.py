#!/usr/bin/env python3
"""R307B correction append: authoritative re-tool wait_subagents turn counts and OVERTIME."""
from pathlib import Path
import hashlib, datetime
BASE=Path('/home/t628/projects/ra2-campaign-forge')
BAK=BASE/'R17_LEAD_BASELINE'
items=[
 # R14 correction already applied before a post-write assertion bug; skip it.
 # R14 tuple omitted: already applied.
 ('LED', BASE/'lead/GOAL_THREE_TARGETS_20261018.md',
  "### R307B correction\nHarness wait record supersedes self-reported turns: 1839 30 turns no overtime; 1840 36 turns OVERTIME 10.78 min versus 8.0 budget; 1841 39 turns no overtime, AUDIT.md AGREEMENT on both questions. Conclusions Q1 H2 and Q2 H1 are unchanged.\n", 337, 53048),
 ('LOCK', BASE/'lead/LEAD_LOCK',
  "\nTT-307B-CORR · authoritative turn counts from re-tool wait_subagents: 1839 30 turns no overtime, 1840 36 turns OVERTIME 10.78 min versus 8.0 min budget, 1841 39 turns no overtime with AUDIT.md AGREEMENT on Q1 and Q2. Self-reported executor counts were inaccurate; verdicts unchanged.\n", 137, 12909),
 ('BOARD', BASE/'lead/next_re_20261117_r14/STATUS_BOARD.md',
  "- 轮末修正：harness wait 权威轮次为 1839 30 轮无 OVERTIME、1840 36 轮 OVERTIME 10.78 分钟（预算 8 分钟）、1841 39 轮无 OVERTIME 且 AUDIT.md 两问均 AGREEMENT；执行卡自报轮次作废，H2/H1 结论不变。\n", 0, 257),
]
def sha(b): return hashlib.sha256(b).hexdigest()
stamp=datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
for tag,p,add,ecr,elf in items:
    old=p.read_bytes()
    assert old.count(b'\r')==ecr,(tag,'old cr',old.count(b'\r'))
    assert old.count(b'\n')==elf,(tag,'old lf',old.count(b'\n'))
    assert b'\r' not in add.encode()
    bak=BAK/(f'{stamp}_R307BCORR_{tag}_{sha(old)[:12]}.bak')
    with open(bak,'xb') as f: f.write(old)
    assert bak.read_bytes()==old
    with open(p,'wb') as f: f.write(old+add.encode())
    got=p.read_bytes()
    assert got.count(b'\r')==ecr and got.count(b'\n')==elf+add.count('\n')
    print(tag,'backup',bak.name,'cr',got.count(b'\r'),'lf',got.count(b'\n'),'sha',sha(got)[:12])
