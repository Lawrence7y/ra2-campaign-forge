#!/usr/bin/env python3
"""R307B four-piece append with wx backup, sha/CR assertion, single write, reread verify."""
from pathlib import Path
import hashlib, datetime

BASE=Path('/home/t628/projects/ra2-campaign-forge')
BAK=BASE/'R17_LEAD_BASELINE'
R14=BASE/'lead/next_re_20261117_r14/R14_COMMON.md'
LED=BASE/'lead/GOAL_THREE_TARGETS_20261018.md'
LOCK=BASE/'lead/LEAD_LOCK'
BOARD=BASE/'lead/next_re_20261117_r14/STATUS_BOARD.md'

def sha(b): return hashlib.sha256(b).hexdigest()

r14_new = """## 2.553 R307B static body: b78bc4 reader profiles and 87c2a8 companion array

Two game-code questions were answered from static bytes only. Q1: do the 17 reader sites of the 20-entry object-address table at 0xb78bc4 share a dominant field-offset profile? Q2: does the dword array at 0x87c2a8 share an index domain with the 0x87bf50 stride-0x20 objects?

Lead rule-D recomputation in _r307b/lead_ruleD.py emitted 60 checks plus a caller-link addendum, all hashes, row count and controls matching. TSV 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e with 1392706 rows; PE 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476; symbols 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688. Positive controls: 19 b78bc4 operand rows including two a3 writers, four 87c2a8 rows, six PE anchors matching TSV bytes. Negative controls: b78bc5 and 87c2a9 each zero rows.

Q1 verdict H2: no strict majority field profile. Lead groups by offsets (0x0c) with esi*4 at seven sites, offsets (0x0c) without scale at four sites, and offsets (0x0c,0x1c) with esi*4 at three sites. Executor 1839 found groups of 6,4,3,3,1 and offset 0x0c at 12 of 17 sites. Auditor Q1_ANSWER DIVERGENT. The shared stride and +0x0c recurrence support a common 0x20-byte layout but not one uniform read sequence.

Q2 verdict H1 at the caller level: 0x87c2a8 is a 48-entry dword companion table. Strict bodies at 0x7cd991, 0x7cd9fc, 0x7cda04 and 0x7cda5c take the index from [esi] or [ebp+8] with no b78bc4 inside, but callers map object indices to table indices: 0x7cb42c cmp eax,0x14, 0x7cb431 add eax,0x1c, 0x7cb435 call 0x7cd9f5; 0x7cb44f mov ecx,0x87bf50, 0x7cb458 cmp eax,0x87c1b0, 0x7cb45f sub eax,ecx, 0x7cb461 sar eax,5, 0x7cb464 add eax,0x1c, 0x7cb468 call 0x7cda56. Loop 0x7cd989 walks 0x87c2a8 to 0x87c368 stride 4. Object index 0..19 maps to table index 28..47. No runtime value inferred.

Free executors 1839 (16 turns, no overtime) and 1840 (35 turns, H1, controls PASS); auditor 1841 Q1_ANSWER DIVERGENT and Q2_ANSWER SHARED_INDEX_DOMAIN, both independently reproduced by the lead. Evidence _r307b/EVIDENCE_R307B.md and lead_ruleD_recompute.txt. Static only: no gamemd launch, no whole-section detail, no gate or FACT_INDEX change.
"""

led_new = """## §1603 R307B static: object table readers and companion array
- Q1 H2 on one dominant field profile at the 17 read sites of 0xb78bc4. Lead 60-check recomputation, executor 1839 and auditor Q1_ANSWER DIVERGENT agree; offset +0x0c recurs at 12 of 17 sites but no profile is a strict majority.
- Q2 H1 on the companion-array interpretation of 0x87c2a8. Caller bytes at 0x7cb42c, 0x7cb431, 0x7cb435, 0x7cb44f, 0x7cb458, 0x7cb461, 0x7cb464 and 0x7cb468 map object VA 0x87bf50..0x87c1b0 to array index ((va-0x87bf50)>>5)+0x1c; loop 0x7cd989 covers 48 dword entries up to 0x87c368. Strict bodies alone show no co-occurrence and are explicitly not used as refutation.
- Evidence _r307b/EVIDENCE_R307B.md; free executors 1839 and 1840, auditor 1841; all three data hashes and positive and negative controls reproduced. No runtime inference, no gate or FACT_INDEX modification.
"""

lock_new = "\nTT-307B · R307B static closure. At the 17 readers of the 20-entry object-address table 0xb78bc4, H2 on one dominant field profile: the largest profile group covers well under half the sites, while offset +0x0c recurs at 12 of 17 sites and supports a common 0x20-byte layout. At 0x87c2a8, H1 on the companion-array interpretation: caller bytes at 0x7cb42c cmp eax 0x14, 0x7cb431 add eax 0x1c and 0x7cb44f through 0x7cb468 map 0x87bf50..0x87c1b0 objects to 0x87c2a8 indices 28..47 in a 48-entry table; strict bodies alone showed no co-occurrence, so that negative was refined rather than kept as a refutation. Free executors 1839 16 turns and 1840 35 turns, auditor 1841 Q1 DIVERGENT and Q2 SHARED_INDEX_DOMAIN; lead rule-D 60 checks plus caller addendum PASS. Evidence _r307b/EVIDENCE_R307B.md.\n"

board_new = """## R307B · 静态本体：0xb78bc4 读者字段口径与 0x87c2a8 伴随表
- 两问：17 个 0xb78bc4 读者是否共享单一字段访问画像；0x87c2a8 是否与 0x87bf50 的 20 个 stride-0x20 对象共享索引域。
- 主会规则 D 60 项复算 + 调用方补充 PASS。Q1 判 H2：没有过半画像，+0x0c 在 12/17 站点复现，共同 0x20 布局成立但访问序列不统一；执行 1839 与审计 Q1 DIVERGENT 一致。
- Q2 判 H1：0x7cb42c cmp eax 0x14、0x7cb431 add eax 0x1c、0x7cb435 call 0x7cd9f5，以及 0x7cb44f..0x7cb468 把对象 VA 映射为 ((va-0x87bf50)>>5)+0x1c；0x7cd989 循环覆盖 0x87c2a8..0x87c368 共 48 项。严格体本身无共现，故只作细化不作反驳。
- 免费执行 1839 16 轮、1840 35 轮；审计 1841 Q1 DIVERGENT、Q2 SHARED_INDEX_DOMAIN。无启动、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。证据 _r307b/EVIDENCE_R307B.md。
"""

items=[
    ('R14', R14, r14_new, 1081, 21282),
    ('LED', LED, led_new, 337, 53044),
    ('LOCK', LOCK, lock_new, 137, 12907),
    ('BOARD', BOARD, board_new, 0, 252),
]
stamp=datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
for tag,path,add,exp_cr,exp_lf in items:
    old=path.read_bytes()
    assert old.count(b'\r')==exp_cr, (tag,'old cr',old.count(b'\r'))
    assert old.count(b'\n')==exp_lf, (tag,'old lf',old.count(b'\n'))
    oldsha=sha(old)
    bak=BAK/(f'{stamp}_R307B_{tag}_{oldsha[:12]}.bak')
    with open(bak,'xb') as f: f.write(old)
    assert bak.read_bytes()==old
    new=old+add.encode('utf-8')
    assert b'\r' not in add.encode('utf-8')
    with open(path,'wb') as f: f.write(new)
    got=path.read_bytes()
    assert got==new and sha(got)==sha(new)
    assert got.count(b'\r')==exp_cr, (tag,'new cr',got.count(b'\r'))
    print(tag,'backup',bak.name,'oldsha',oldsha[:12],'cr',got.count(b'\r'),'lf',got.count(b'\n'),'newsha',sha(got)[:12])
