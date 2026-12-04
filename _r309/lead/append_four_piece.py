#!/usr/bin/env python3
# Disciplined four-piece append: wx backup, assert old sha+CR, single write, readback.
from pathlib import Path
import datetime, hashlib, sys
root=Path('/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14')
base=root/'R17_LEAD_BASELINE'
stamp=datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
turnline=sys.argv[1] if len(sys.argv)>1 else ''
r14 = '''
## 2.555 R309 static body: 87c2a8 reserved slots and init protocol
Two game-code questions were answered from decoded bytes only. Q1: does the 48-entry array at 0x87c2a8 have four reserved slots whose in-loop exclusions match the post-loop push set. Q2: is one lazy-init helper the sole strict-body writer and are the array readers limited to four functions. The earlier pointer to indirect code sites at 0x7e11e4/e8/ec was refined: those are slot globals, not code addresses; TSV has zero decoded rows in 0x7e11d0..0x7e1200.
Lead rule-D in _r309/lead/lead_recompute.txt: the 34-row strict body of walker 0x7cd989 loads edi from [0x7e11e4], excludes 0x87c2ec, 0x87c2dc, 0x87c2cc and 0x87c2ac at 0x7cd99c through 0x7cd9b4, then pushes exactly those four dwords at 0x7cd9d2 through 0x7cd9ea followed by call edi. Both sets are equal, indices 1, 9, 13, 17; Q1 H1. The 44 ordinary entries dispatch via push eax and call edi inside the loop.
Lead rule-D in _r309/lead/ruleD_q2_recompute.txt: the sole array write under a body-scoped predicate is 0x7cda38 mov dword ptr [esi], edi in the 0x7cd9f5 lazy-init body, with esi from 0x7cda04 lea esi,[eax*4+0x87c2a8] and allocation via 0x7c9430. Global array-address readers are exactly 0x7cd991, 0x7cd9fc, 0x7cda04 and 0x7cda5c; function-level readers are 0x7cd960, 0x7cd989, 0x7cd9f5 and 0x7cda56. Q2 H1.
Card A free executor 1847 verdict H1. Card B free executor 1848 reported H2 from a zero writer count produced by a destination-token predicate that excluded the register-based mov [esi],edi, while its own PE anchor at 0x7cda38 contains bytes 893e; lead treats that H2 as a predicate artifact, not a refutation. Free auditor 1849 independently found the reserved-slot predicate true and the sole writer 0x7cda38, and marked AGREEMENT on both questions. All three corpus hashes, positive and negative controls and PE anchors reproduced. No game launch, no whole-text detail, no gate or FACT_INDEX change. Evidence _r309/EVIDENCE_R309.md.
'''
led = '''
## §1605 R309 static: 87c2a8 reserved slots and lazy-init writer
Q1 H1 on a mixed table at 0x87c2a8. The 34-row strict body of 0x7cd989 excludes dwords 0x87c2ac, 0x87c2cc, 0x87c2dc and 0x87c2ec from the in-loop ordinary dispatch, then pushes the same four dwords to the same indirect callee loaded from [0x7e11e4]. Indices are 1, 9, 13, 17 relative to base with stride 4; the four slots are also consumed by the helper at 0x7cd960 via [0x7e11f4], so they are reserved rather than dead.
Q2 H1 under one body-scoped predicate. The only array write is 0x7cda38 mov dword ptr [esi], edi inside the 0x7cd9f5 lazy-init body, with esi from 0x7cda04 lea esi,[eax*4+0x87c2a8] and edi from allocation through 0x7c9430. Address-level readers are 0x7cd991, 0x7cd9fc, 0x7cda04 and 0x7cda5c; no extra reader function was found. Card B H2 is recorded as a predicate artifact because its own anchor shows the write and its extra-reader set is empty. Free executors 1847 and 1848 and free auditor 1849; lead rule-D reproduced both questions and all controls. Evidence _r309/EVIDENCE_R309.md.
'''
lock = '''
VV · R309 static closure. The 0x87c2a8 array is a mixed 48-entry table with four reserved slots 0x87c2ac, 0x87c2cc, 0x87c2dc and 0x87c2ec at indices 1, 9, 13 and 17; the walker 0x7cd989 excludes exactly those slots in-loop and pushes exactly those dwords to the same callee loaded from [0x7e11e4] after the loop, Q1 H1. The sole array entry write is 0x7cda38 mov [esi], edi in the 0x7cd9f5 lazy-init body; four address-level readers and no extra reader function, Q2 H1 under a body-scoped predicate. Card B H2 was a destination-token predicate artifact. Free executors 1847 and 1848, auditor 1849; lead rule-D and controls PASS. Evidence _r309/EVIDENCE_R309.md.
'''
board = '''## R309 · 静态本体：0x87c2a8 保留槽与惰性初始化写入
- 两问：48 项 0x87c2a8 数组是否有四个保留槽且循环排除集等于循环后入栈集；惰性初始化体是否唯一写者且读者限于四函数。旧待办把 0x7e11e4/e8/ec 当代码地址，实测为零解码行，改判为间接调用槽全局。
- 主会规则 D：0x7cd989 严格体 34 行，0x7cd99c 至 0x7cd9b4 排除 0x87c2ec、dc、cc、ac，0x7cd9d2 至 0x7cd9ea 以同一 callee 入栈同一四槽，索引 1、9、13、17，Q1 判 H1。
- 主会规则 D：唯一数组写入 0x7cda38 mov [esi], edi；地址级读者 0x7cd991、0x7cd9fc、0x7cda04、0x7cda5c，函数级读者四函数，Q2 判 H1。Card B 的 H2 来自目的操作数判据漏掉寄存器基址写入，其自身 PE 锚点含 893e，按判据差异记录不采信。
- 免费执行 1847、1848，审计 1849，两问均 AGREE；三哈希、正反控与 PE 锚点复现。无启动、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。证据 _r309/EVIDENCE_R309.md。
'''
items=[
 ('R14_COMMON.md', root/'R14_COMMON.md', r14.encode(), 1081, 0, None),
 ('GOAL_THREE_TARGETS_20261018.md', root.parent/'GOAL_THREE_TARGETS_20261018.md', led.encode(), 337, 0, None),
 ('LEAD_LOCK', root.parent/'LEAD_LOCK', lock.encode(), 137, 0, None),
 ('STATUS_BOARD.md', root/'STATUS_BOARD.md', board.encode(), 0, 0, 300),
]
for tag,p,add,cr_expected,cr_add,maxlines in items:
    if tag=='R14_COMMON.md':
        assert b'## 2.555 R309 static body' in p.read_bytes(), 'R309 R14 append missing'
        print('R14_COMMON.md already appended, skipped'); continue
    old=p.read_bytes()
    assert old.count(b'\r')==cr_expected, (tag,'old CR',old.count(b'\r'))
    assert b'\r' not in add
    new=old+add
    nb=new.count(b'\r')
    assert nb==cr_expected+cr_add,(tag,'new CR',nb)
    if maxlines is not None:
        n=len(new.splitlines()); assert n<=maxlines,(tag,'lines',n)
    bn=base/f'R309_FOURPIECE_{tag}_{stamp}_{hashlib.sha256(old).hexdigest()[:8]}.bak'
    with bn.open('xb') as f: f.write(old)
    assert bn.read_bytes()==old
    with p.open('wb') as f: f.write(new)
    assert p.read_bytes()==new
    d=p.read_bytes()
    print(tag,'old_cr',cr_expected,'new_cr',d.count(b'\r'),'lines',len(d.splitlines()),'sha',hashlib.sha256(d).hexdigest()[:12],'bak',bn.name)
