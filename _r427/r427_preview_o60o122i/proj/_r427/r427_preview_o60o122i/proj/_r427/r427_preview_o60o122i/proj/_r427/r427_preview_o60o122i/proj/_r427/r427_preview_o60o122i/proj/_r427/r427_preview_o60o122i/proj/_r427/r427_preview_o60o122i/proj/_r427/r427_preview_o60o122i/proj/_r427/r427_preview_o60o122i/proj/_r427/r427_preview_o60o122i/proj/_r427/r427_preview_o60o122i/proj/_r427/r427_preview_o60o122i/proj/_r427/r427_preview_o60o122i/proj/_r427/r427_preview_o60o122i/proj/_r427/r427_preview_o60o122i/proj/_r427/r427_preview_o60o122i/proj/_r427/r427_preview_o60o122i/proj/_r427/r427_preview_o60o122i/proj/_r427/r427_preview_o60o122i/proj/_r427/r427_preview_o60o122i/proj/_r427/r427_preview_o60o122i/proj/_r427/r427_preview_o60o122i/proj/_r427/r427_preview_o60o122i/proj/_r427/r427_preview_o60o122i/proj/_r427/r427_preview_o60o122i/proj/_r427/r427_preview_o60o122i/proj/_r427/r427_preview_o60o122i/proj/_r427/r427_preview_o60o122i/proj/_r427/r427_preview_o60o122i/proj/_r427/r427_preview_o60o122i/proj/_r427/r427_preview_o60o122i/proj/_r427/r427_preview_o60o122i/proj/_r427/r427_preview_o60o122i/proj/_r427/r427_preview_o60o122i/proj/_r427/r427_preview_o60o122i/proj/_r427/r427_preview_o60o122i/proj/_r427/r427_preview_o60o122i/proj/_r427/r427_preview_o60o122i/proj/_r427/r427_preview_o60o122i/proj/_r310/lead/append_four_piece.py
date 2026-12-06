#!/usr/bin/env python3
# R310 disciplined four-piece append: wx backup, assert old sha+CR, one write, readback.
from pathlib import Path
import datetime, hashlib
root=Path('/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14')
base=root/'R17_LEAD_BASELINE'
stamp=datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
r14 = """
## 2.556 R310 static body: lifecycle wrapper chain and reserved-slot target
Q1 asks whether the two 0x87c2a8 accessors 0x7cd960 and 0x7cd989 belong to one lifecycle chain. Under a direct-call and sentinel predicate, lead rule-D in _r310/lead/ruleD_recompute.txt finds one direct caller for each: 0x7d1387 for 0x7cd960 and 0x7d13da for 0x7cd989; the first call site is reached only from 0x7cd87a. The 32-row strict body of 0x7d1386 writes the shared sentinel 0x87c7a8 at 0x7d1395, pushes it at 0x7d13ae and calls init2 at 0x7d13bf. The 8-row body at 0x7d13da calls 0x7cd989, reads the same sentinel at 0x7d13df and clears it at 0x7d13f0. Q1 H1.
Q2 asks whether the four reserved-slot dwords identify the second table written at object field +0x50. The dwords are 0x00b78238, 0x00b78268, 0x00b78280 and 0x00b78250; token-boundary census finds zero decoded operand rows for those values. The second-table base 0x87cb20 has exactly three references: 0x7d13fc writes it to [eax+0x50], 0x7d14ed compares a field value to it and 0x7d4888 loads it before a copy-on-write replacement. Q2 H2 under this identity predicate; the reserved slots are not the +0x50 second table.
Free executors 1851 and 1852 and free auditor 1853 all succeeded with no overtime. Auditor found Card A listed 14 callers of 0x7d140b where lead and auditor both find 18; the four disputed rows are real TSV call sites and do not change Q1. Three corpus hashes, xrefs, body rows, PE byte anchors and positive and negative controls reproduced by lead. No game launch, no whole-text detail, no gate or FACT_INDEX change. Evidence _r310/EVIDENCE_R310.md.
"""
led = """
## §1606 R310 static: lifecycle wrapper chain and second-table identity
Q1 H1. Direct-call xrefs are unique for 0x7cd960 and 0x7cd989, entering at 0x7d1386 and the small body at 0x7d13da. The first body writes and pushes sentinel 0x87c7a8 and installs field +0x50 through 0x7d13f8; the second reads and clears the same sentinel after the walker. The only direct caller of 0x7d1386 is 0x7cd87a inside the startup frame beginning at 0x7cd80f.
Q2 H2 under an identity predicate. Reserved-slot dwords 0x00b78238, 0x00b78268, 0x00b78280 and 0x00b78250 have zero decoded operand hits. The second-table base 0x87cb20 appears only at 0x7d13fc, 0x7d14ed and 0x7d4888; the lifecycle body writes it to object field +0x50, a destructor-style body compares it, and 0x7d4888 copies it before replacement. The reserved slots are therefore not that second table under this predicate.
Free executors 1851 and 1852 and free auditor 1853 succeeded with no overtime. Auditor correction on 0x7d140b caller count is 18 not 14, reproduced by lead. Three hashes and controls passed. Evidence _r310/EVIDENCE_R310.md.
"""
lock = """
WW · R310 static closure. The two 0x87c2a8 accessors are phases of one sentinel-linked lifecycle: 0x7cd960 is called only from 0x7d1387 inside 0x7d1386, and 0x7cd989 is called only from 0x7d13da; 0x7d1386 writes and pushes 0x87c7a8 and calls 0x7d13f8 to install 0x87cb20 at field +0x50, while 0x7d13da reads and clears the same sentinel. Q1 H1. The four reserved-slot dwords 0x00b78238, 0x00b78268, 0x00b78280 and 0x00b78250 have zero decoded operand rows and do not equal or address the 0x87cb20 second table, Q2 H2 under the explicit identity predicate. Free executors 1851 and 1852 and free auditor 1853, all succeeded, no overtime; lead rule-D reproduced hashes, xrefs, bodies, PE anchors and controls. Evidence _r310/EVIDENCE_R310.md.
"""
board = """## R310 · 静态本体：生命周期包装链与保留槽目标判定
- 两问：0x7cd960 与 0x7cd989 是否属于同一生命周期链；四保留槽 dword 是否标识对象 +0x50 安装的第二张表。
- 规则 D：直接 call xref 各为一，0x7d1386 写并压入 0x87c7a8，调用 0x7d13f8 安装 0x87cb20 到 +0x50；0x7d13da 调 walker 后读并清同一哨兵，判 Q1 H1。
- 四槽值 0x00b78238、0x00b78268、0x00b78280、0x00b78250 的解码操作数命中为零；0x87cb20 仅三处引用 0x7d13fc、0x7d14ed、0x7d4888，按身份判据 Q2 H2。
- 免费执行 1851、1852，审计 1853，全部成功无超时；审计订正 Card A 的 0x7d140b 调用者为 18 非 14，主会复算支持订正。三哈希、PE 字节与正反控复现；无启动、无整段 detail、无门禁变更。证据 _r310/EVIDENCE_R310.md。
"""
items=[
 ('R14_COMMON.md', root/'R14_COMMON.md', r14.encode(), 1081, 0, None, '082cb9644dfaa4e3ae7e5c8e17bc1be39d7aa320df6a235548a3ab6a4107f5f5'),
 ('GOAL_THREE_TARGETS_20261018.md', root.parent/'GOAL_THREE_TARGETS_20261018.md', led.encode(), 337, 0, None, '083865e22b4a280a6544c20dffd0288ff1a387f42bb1e9d2c44485f3dfe7a072'),
 ('LEAD_LOCK', root.parent/'LEAD_LOCK', lock.encode(), 137, 0, None, 'aa4c8b367a32942a0007b1d1a589d853e89d68bc585537f85c05ebf09649b648'),
 ('STATUS_BOARD.md', root/'STATUS_BOARD.md', board.encode(), 0, 0, 300, '0d8e6a01b1fe95e865a01402a871cbf3467c402dd46763d83c7e9a309bf14023'),
]
for tag,p,add,cr_expected,cr_add,maxlines,sha_expected in items:
    old=p.read_bytes()
    assert hashlib.sha256(old).hexdigest()==sha_expected,(tag,'old sha')
    assert old.count(bytes([13]))==cr_expected,(tag,'old CR',old.count(bytes([13])))
    assert bytes([13]) not in add and bytes([96]) not in add,(tag,'add hygiene')
    new=old+add
    assert new.count(bytes([13]))==cr_expected+cr_add,(tag,'new CR')
    if maxlines is not None:
        assert len(new.splitlines())<=maxlines,(tag,'lines',len(new.splitlines()))
    bn=base/f'R310_FOURPIECE_{tag}_{stamp}_{hashlib.sha256(old).hexdigest()[:8]}.bak'
    with bn.open('xb') as f: f.write(old)
    assert bn.read_bytes()==old
    with p.open('wb') as f: f.write(new)
    read=p.read_bytes(); assert read==new
    print(tag,'old_cr',cr_expected,'new_cr',read.count(bytes([13])),'lines',len(read.splitlines()),'sha',hashlib.sha256(read).hexdigest()[:12],'bak',bn.name)
