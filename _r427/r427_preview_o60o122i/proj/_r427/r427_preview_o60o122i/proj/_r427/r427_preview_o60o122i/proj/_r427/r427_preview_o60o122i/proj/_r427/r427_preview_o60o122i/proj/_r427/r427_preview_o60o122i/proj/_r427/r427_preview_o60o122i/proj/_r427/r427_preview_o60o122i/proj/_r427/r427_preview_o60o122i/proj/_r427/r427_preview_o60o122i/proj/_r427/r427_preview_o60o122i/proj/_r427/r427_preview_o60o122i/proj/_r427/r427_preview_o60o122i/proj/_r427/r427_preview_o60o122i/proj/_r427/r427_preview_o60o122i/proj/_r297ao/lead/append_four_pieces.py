#!/usr/bin/env python3
# R297AO four-piece append with wx backups, old sha assertion, single write and readback.
from pathlib import Path
import hashlib, uuid
ROOT = Path('/home/t628/projects/ra2-campaign-forge')
BASE = ROOT / 'lead/next_re_20261117_r14/R17_LEAD_BASELINE'
FILES = {
 'R14_COMMON': ROOT/'lead/next_re_20261117_r14/R14_COMMON.md',
 'LEDGER': ROOT/'lead/GOAL_THREE_TARGETS_20261018.md',
 'LEAD_LOCK': ROOT/'lead/LEAD_LOCK',
 'STATUS_BOARD': ROOT/'lead/next_re_20261117_r14/STATUS_BOARD.md',
}
OLD = {
 'R14_COMMON': ('a8457d2efed689e2f28d8104b26272fb6dda272de346d8d0aed0243367c942e6', 1081),
 'LEDGER': ('075832a07905b60491c99ff57ac76c0c5682a4e222e487ead9201f29a59fc064', 337),
 'LEAD_LOCK': ('b5c609c3b59fc908630a97686794b80e565768f13258e7235c0623361bc07afd', 137),
 'STATUS_BOARD': ('d03566faebad4350aa3b680e689284763c0a19f7ce5101f7d4e387f648f48926', 0),
}
def sha(b): return hashlib.sha256(b).hexdigest()
suffix = uuid.uuid4().hex[:10]
append = {
 'R14_COMMON': ("\n## 2.528 R297AO post-call vptr bases and dispatch edges\n"
  "Three post-call vtable slot zero stores at 0x5bda68, 0x5be0b4 and 0x6922cb are register base plus 0x5518 object local writes from ECX-derived this pointers, not shared table installs. Exact E8 callers into the three writer bodies are 0x40d195, 0x67e870 and 0x5bda43, three distinct sources, so one construction family is refuted. Dispatch 0x6d1770 and 0x6d17b1 have zero rel32 E8 or E9 in-edges; the sole decoded cross-body edge is rel8 jne 0x6d1779 to 0x6d17b1 crossing the ret at 0x6d17ae. Evidence _r297ao/EVIDENCE_R297AO.md. Lead rule D 28 of 28 PASS. Free executor 1738 21 turns no OVERTIME, 1739 61 turns with OVERTIME and failed, auditor 1740 11 turns no OVERTIME.\n").encode(),
 'LEDGER': ("\n## §1578 R297AO static body evidence\n"
  "Recorded object-local vptr store forms at 0x5bda68, 0x5be0b4 and 0x6922cb with ModRM mod=2 reg=0 disp32=0x5518 and ECX-derived bases at 0x5bda41, 0x5bdf75 and 0x692291. Three exact decoded E8 writers are 0x40d195, 0x67e870 and 0x5bda43. Dispatch pair 0x6d1770 and 0x6d17b1 has one cross-body jne from 0x6d1779 and zero direct rel32 call or jump edges. Evidence _r297ao/EVIDENCE_R297AO.md. Rule D 28 PASS. No gate or FACT_INDEX edit.\n").encode(),
 'LEAD_LOCK': ("\nAF-297 · R297AO 静态本体收口. 三处调用后 vptr 字面量写 0x5bda68, 0x5be0b4, 0x6922cb 均为寄存器基址加 0x5518 的对象本地字段写，基址分别来自 0x5bda41, 0x5bdf75, 0x692291 的 ECX this 指针；三个写体的精确 E8 入边为 0x40d195, 0x67e870, 0x5bda43 三个不同源，故非同一构造族。派发对 0x6d1770 与 0x6d17b1 精确 rel32 调用跳转入边为零，唯一跨体解码边是 0x6d1779 的 rel8 jne 跨过 0x6d17ae 的 ret。免费执行 #1738 21 轮无 OVERTIME、#1739 61 轮带 OVERTIME 失败，审计 #1740 11 轮无 OVERTIME；主会话规则 D 28/28 PASS。无 gamemd 启动、无整段 detail、无孤儿，门禁与 FACT_INDEX 未改。证据 _r297ao/EVIDENCE_R297AO.md。\n").encode(),
 'STATUS_BOARD': (b"R297AO | static | store bases are this plus 0x5518 at 0x5bda68/0x5be0b4/0x6922cb; three distinct E8 writers; dispatch pair has one cross-body jne from 0x6d1779; rule D 28/28 PASS; 1738 21 turns no OT, 1739 61 turns OT failed, 1740 11 turns no OT; evidence _r297ao/EVIDENCE_R297AO.md\n"),
}
for key, path in FILES.items():
    old = path.read_bytes()
    oldsha, oldcr = OLD[key]
    assert sha(old) == oldsha, (key, 'old sha mismatch')
    assert old.count(b'\r') == oldcr, (key, 'old CR mismatch')
    if key == 'STATUS_BOARD':
        assert old.count(b'\n') == 206 and old.count(b'\n') < 260
    bak = BASE / (path.name + '.r297ao.' + suffix)
    with bak.open('xb') as f: f.write(old)
    new = old + append[key]
    with path.open('wb') as f: f.write(new)
    read = path.read_bytes()
    assert sha(read) == sha(new), (key, 'readback mismatch')
    assert read.count(b'\r') == oldcr, (key, 'CR changed')
    assert read.startswith(old), (key, 'old bytes not preserved')
    print(key, 'backup', bak.name, 'old_sha_ok', 'new_len', len(new), 'CR', read.count(b'\r'), 'LF', read.count(b'\n'))
