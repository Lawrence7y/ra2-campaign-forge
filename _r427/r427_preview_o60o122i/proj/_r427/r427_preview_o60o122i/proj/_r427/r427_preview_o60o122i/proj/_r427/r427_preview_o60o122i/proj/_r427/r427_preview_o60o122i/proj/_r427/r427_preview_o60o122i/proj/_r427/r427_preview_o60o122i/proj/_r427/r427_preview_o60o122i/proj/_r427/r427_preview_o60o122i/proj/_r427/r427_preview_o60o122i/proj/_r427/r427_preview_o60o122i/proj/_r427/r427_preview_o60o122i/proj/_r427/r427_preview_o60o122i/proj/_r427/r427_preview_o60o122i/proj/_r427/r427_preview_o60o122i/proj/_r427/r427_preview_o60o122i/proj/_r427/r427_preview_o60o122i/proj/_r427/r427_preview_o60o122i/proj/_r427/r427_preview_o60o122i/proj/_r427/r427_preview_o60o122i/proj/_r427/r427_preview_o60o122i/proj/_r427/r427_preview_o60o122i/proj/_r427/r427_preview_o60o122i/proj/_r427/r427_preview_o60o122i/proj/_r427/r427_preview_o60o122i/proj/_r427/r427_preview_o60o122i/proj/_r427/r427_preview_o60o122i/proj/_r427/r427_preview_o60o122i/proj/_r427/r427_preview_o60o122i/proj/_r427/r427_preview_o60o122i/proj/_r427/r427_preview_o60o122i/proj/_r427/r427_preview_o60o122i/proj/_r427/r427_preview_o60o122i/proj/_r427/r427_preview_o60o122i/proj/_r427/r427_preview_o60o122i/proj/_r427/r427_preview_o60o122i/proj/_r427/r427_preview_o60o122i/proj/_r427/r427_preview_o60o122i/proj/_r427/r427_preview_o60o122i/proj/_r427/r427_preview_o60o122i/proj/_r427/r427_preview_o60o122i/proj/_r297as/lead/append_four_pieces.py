#!/usr/bin/env python3
# R297AS four-piece append: wx backup, old sha and CR assertions, single write, readback.
from pathlib import Path
import hashlib

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
BASE = ROOT / 'lead/next_re_20261117_r14/R17_LEAD_BASELINE'
FILES = {
    'R14_COMMON': (ROOT / 'lead/next_re_20261117_r14/R14_COMMON.md', 1081),
    'LEDGER': (ROOT / 'lead/GOAL_THREE_TARGETS_20261018.md', 337),
    'LEAD_LOCK': (ROOT / 'lead/LEAD_LOCK', 137),
    'STATUS_BOARD': (ROOT / 'lead/next_re_20261117_r14/STATUS_BOARD.md', 0),
}
ADD = {
    'R14_COMMON': ("\n## 2.532\n\nR297AS static main attack. Helper 0x7c970c, the sole outgoing target of generic helper 0x7c978a, is itself a generic runtime helper: strict body 0x7c970c..0x7c9789 has 37 decoded rows, five direct outgoing calls, zero vtable literal stores, zero offset 0x5518 writes and zero sub esp patterns, with exactly one decoded E8 in-edge from 0x7c978e and zero fake in-edges at 0x7c970d. The two dereference reads of static .data address 0x87f7e8 at 0x429331 and 0x6933a4 are the same dword cell written with MouseClass vptr 0x7e1964 at 0x40d1b2, not a separate pointer container. All seven listed 0x67e870 callers have zero vtable literal stores and zero offset 0x5518 writes. Evidence _r297as/EVIDENCE_R297AS.md. Lead rule D 49 of 49 PASS. Dispatch was refused for low memory and both work items were executed by the main session in one streaming pass; no subagent turn count is claimed.\n").encode(),
    'LEDGER': ("\n## §1582\n\nRecorded R297AS static main attack close. Helper 0x7c970c is H2 generic runtime helper: 37-row strict body ending at 0x7c9789 ret, five outgoing calls to 0x7cbec1, 0x7d107d twice, 0x7d0f45 and 0x7cbeca, zero vtable literal stores, zero 0x5518 writes, zero sub esp, one E8 in-edge from 0x7c978e, zero fake in-edges at 0x7c970d, PE bytes 56e8af270000ff35. Dereference reads at 0x429331 and 0x6933a4 load the same dword cell 0x87f7e8 written with MouseClass vptr 0x7e1964 at 0x40d1b2, followed by indirect calls at 0x42933e and 0x6933b1; this is the vptr slot, not a distinct pointer container. Seven listed 0x67e870 callers have zero vtable stores and zero 0x5518 writes. No runtime claim and no gate or FACT_INDEX edit. Evidence _r297as/EVIDENCE_R297AS.md. Rule D 49 PASS.\n").encode(),
    'LEAD_LOCK': ("\nAJ-297 · R297AS 静态本体收口. 0x7c970c 定为 H2 通用运行时辅助：严格体 0x7c970c..0x7c9789 共 37 行解码指令，五条直接出边至 0x7cbec1、0x7d107d 两次、0x7d0f45、0x7cbeca，零表字面量写、零 0x5518 写、零 sub esp；语料仅一条精确 E8 入边来自 0x7c978e，假地址 0x7c970d 零入边。0x429331 与 0x6933a4 两处解引用均为 mov edx, dword ptr [0x87f7e8]，与 0x40d1b2 写入 MouseClass vptr 0x7e1964 的是同一 dword 单元，随即在 0x42933e 与 0x6933b1 经 edx 间接调用，故为 vptr 槽读取而非独立指针容器。七个列出的 0x67e870 调用者均零表字面量写、零 0x5518 写。派发因实时内存过低被拒，两工作项由主会话一次流式执行完成，无子代理轮次；主会话规则 D 49/49 PASS。无 gamemd 启动、无整段 detail、无孤儿，门禁与 FACT_INDEX 未改。证据 _r297as/EVIDENCE_R297AS.md。\n").encode(),
    'STATUS_BOARD': (b"R297AS | static | helper 0x7c970c H2 generic (37-row body, 5 out-edges, 1 E8 in-edge); 0x87f7e8 deref reads at 0x429331/0x6933a4 are same MouseClass vptr cell as 0x40d1b2 write, not separate container; 7 listed 0x67e870 callers zero vtable stores and zero 0x5518 writes; rule D 49/49 PASS; dispatch refused for low memory, main session executed both items; evidence _r297as/EVIDENCE_R297AS.md\n"),
}
OLD = {
    'R14_COMMON': '8c9d8020403e7104',
    'LEDGER': '59ad212828c5f3ca',
    'LEAD_LOCK': '46224505d4ffe6f0',
    'STATUS_BOARD': '539fe925af35301b',
}
for key, (path, want_cr) in FILES.items():
    old = path.read_bytes()
    assert hashlib.sha256(old).hexdigest().startswith(OLD[key]), (key, 'old sha')
    assert old.count(b'\r') == want_cr, (key, 'old CR', old.count(b'\r'))
    assert b'\x60' not in ADD[key], (key, 'backtick')
    bak = BASE / (path.name + '.r297as.' + OLD[key])
    with bak.open('xb') as f:
        f.write(old)
    new = old + ADD[key]
    assert new.count(b'\r') == want_cr, (key, 'new CR', new.count(b'\r'))
    assert new.startswith(old), (key, 'append only')
    with path.open('wb') as f:
        f.write(new)
    read = path.read_bytes()
    assert read == new, (key, 'readback')
    print('APPENDED', key, 'old_sha', OLD[key], 'new_sha', hashlib.sha256(read).hexdigest()[:16], 'CR', read.count(b'\r'), 'bytes', len(read))
board = FILES['STATUS_BOARD'][0].read_bytes()
assert board.count(b'\n') <= 300, ('board lines', board.count(b'\n'))
print('BOARD_LINES', board.count(b'\n'))
