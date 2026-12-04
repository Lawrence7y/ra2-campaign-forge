#!/usr/bin/env python3
"""Amend board line for audit completion and add allocator addendum to R14/ledger/lock. wx backup discipline."""
import hashlib
from pathlib import Path
from datetime import datetime
ROOT=Path('/home/t628/projects/ra2-campaign-forge')
BAK=ROOT/'R17_LEAD_BASELINE'
FILES={
 'BOARD':(ROOT/'lead/next_re_20261117_r14/STATUS_BOARD.md',0),
 'R14':(ROOT/'lead/next_re_20261117_r14/R14_COMMON.md',1081),
 'LED':(ROOT/'lead/GOAL_THREE_TARGETS_20261018.md',337),
 'LOCK':(ROOT/'lead/LEAD_LOCK',137),
}
def sha(b): return hashlib.sha256(b).hexdigest()
pre={k:p.read_bytes() for k,(p,_) in FILES.items()}
for k,(p,cr) in FILES.items(): assert pre[k].count(b'\r')==cr,(k,pre[k].count(b'\r'))
stamp=datetime.now().strftime('%Y%m%dT%H%M%S')
for k,(p,cr) in FILES.items():
    bk=BAK/f'{stamp}_R317B2FIX_{k}_{sha(pre[k])[:12]}.bak'
    with open(bk,'xb') as f: f.write(pre[k])
    assert sha(bk.read_bytes())==sha(pre[k])

new={k:pre[k] for k in FILES}
old='- 免费执行 1883、1884 交付 H2/H2 与 H2（callee H2/H1）；免费审计 1885 证据写入时仍在跑。主会规则 D 复算三哈希、1392706 行、全部计数、xref 54/11、体 6/121、PE 锚点、八项控制与 token 自测。'.encode()
rep='- 免费执行 1883 10 轮 2.12 分、1884 11 轮 3.03 分均无超时；免费审计 1885 18 轮 9.65 分 OVERTIME，Q1/Q2 均 H2 且八项控制全 PASS，独立驳倒执行卡 NEG-B1 口径。主会规则 D 复算三哈希、1392706 行、全部计数、xref 54/11、体 6/121、PE 锚点、八项控制与 token 自测。'.encode()
assert new['BOARD'].count(old)==1
new['BOARD']=new['BOARD'].replace(old,rep)

addon={
'R14':b'\nLead addendum: the 0x7c9430 callee forwards into 0x7c9442, a bounded retry allocator with a size ceiling of 0x20, a small-block path at 0x7c946e against free-list bound 0x87c584, and a retry through 0x7d06e8; global 0xb782c4 has exactly three decoded rows. This establishes allocator semantics one call deeper while keeping the strict-body Q2 verdict H2. Auditor 1885 OVERTIME 9.65 min concurred with H2/H2 and refuted the executor NEG-B1 artifact.\n',
'LED':b'\nAddendum: 0x7c9442 is a bounded retry allocator (size ceiling 0x20, small-block path 0x7c946e, retry via 0x7d06e8); auditor 1885 OVERTIME 9.65 min concurred H2/H2 and refuted the executor NEG-B1 artifact.\n',
'LOCK':b'\nR317 A2/B2 addendum: the 0x7c9442 continuation is a bounded small-block retry allocator, and auditor 1885 18 turns 9.65 min OVERTIME concurred on H2/H2, refuting the executor NEG-B1 artifact.\n',
}
for k in ('R14','LED','LOCK'): new[k]=new[k]+addon[k]

for k,(p,cr) in FILES.items():
    with open(p,'wb') as f: f.write(new[k])
    rb=p.read_bytes()
    assert rb.count(b'\r')==cr,(k,'CR',rb.count(b'\r'))
    assert rb!=pre[k],(k,'no change')
    print(k,'CR',rb.count(b'\r'),'LF',rb.count(b'\n'),'bytes',len(rb),'sha',sha(rb)[:16])
print('OK')
