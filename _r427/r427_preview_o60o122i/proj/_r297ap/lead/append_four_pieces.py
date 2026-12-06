#!/usr/bin/env python3
# R297AP four-piece append with wx backups, old sha assertion, single write and readback.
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
 'R14_COMMON': ('e427058dcf95b3c06ba759bf33844cfdffd5ab73771cd7fe7e10e1c558f82853', 1081),
 'LEDGER': ('4ca4e52c201dba20c42257b44e0cef02454a764c93e82039193d2c1634cd1b8e', 337),
 'LEAD_LOCK': ('95bfbc6e5ac374d0efd3748500471dc7f32afe66694c6110cf3fe69e43d692a2', 137),
 'STATUS_BOARD': ('e6d545dfc3e10d36a391c6a83210273a9bccd86ad35279de5edaaffb92f1bd33', 0),
}
def sha(b): return hashlib.sha256(b).hexdigest()
suffix = uuid.uuid4().hex[:10]
append = {
 'R14_COMMON': ("\n## 2.529 R297AP writer callers and dispatch entry\n"
  "The three vptr slot zero writer bodies 0x5bda40, 0x5bdf70 and 0x692290 each have one exact decoded E8 rel32 in-edge, from 0x40d195, 0x67e870 and 0x5bda43 respectively. The 0x692290 caller sits inside the 0x5bda40 writer body, so the three sources are distinct but not three independent construction roots. Dispatch bodies 0x6d1770 and 0x6d17b1 have zero E8/E9/EB decoded in-edges; the sole edge is rel8 jne 0x6d1779 to 0x6d17b1, cross-body under both the first-real-instruction and nop-inclusive conventions. Fake targets 0x5bda41 and 0x6d1771 have zero exact edges. Evidence _r297ap/EVIDENCE_R297AP.md. Lead rule D 17 of 17 PASS; auditor 10 of 10 PASS. Free executors 1742 16 turns and 1743 6 turns, auditor 1744 15 turns, all without OVERTIME.\n").encode(),
 'LEDGER': ("\n## §1579 R297AP static caller and dispatch edges\n"
  "Recorded exact decoded E8 caller sources into three vptr writers at 0x5bda40, 0x5bdf70 and 0x692290: 0x40d195, 0x67e870 and 0x5bda43. Note that 0x5bda43 is inside the 0x5bda40 writer body, so the sources are distinct but not three independent construction roots. Dispatch pair 0x6d1770 and 0x6d17b1 has one cross-body jne from 0x6d1779 under both body conventions and zero E8/E9/EB decoded in-edges. Evidence _r297ap/EVIDENCE_R297AP.md. Rule D 17 PASS, auditor 10 PASS. No gate or FACT_INDEX edit.\n").encode(),
 'LEAD_LOCK': ("\nAG-297 · R297AP 静态本体收口. 三个 vptr 写体 0x5bda40, 0x5bdf70, 0x692290 各有且仅有一条精确解码 E8 入边，源为 0x40d195, 0x67e870, 0x5bda43；其中 0x5bda43 位于 0x5bda40 写体内部，故三源互异但非三条独立构造根。派发对 0x6d1770 与 0x6d17b1 的 E8/E9/EB 精确解码入边为零，唯一跨体边为 rel8 jne 0x6d1779 指向 0x6d17b1，在首实指令与含 nop 两种体约定下均为跨体。假目标 0x5bda41 与 0x6d1771 均无精确边。免费执行 #1742 16 轮、#1743 6 轮，审计 #1744 15 轮，均无 OVERTIME；主会话规则 D 17/17 PASS，审计 10/10 PASS。无 gamemd 启动、无整段 detail、无孤儿，门禁与 FACT_INDEX 未改。证据 _r297ap/EVIDENCE_R297AP.md。\n").encode(),
 'STATUS_BOARD': (b"R297AP | static | three writer E8 sources 0x40d195/0x67e870/0x5bda43, last inside first writer; dispatch pair one cross-body jne 0x6d1779 under both conventions; rule D 17/17 PASS, audit 10/10 PASS; 1742 16 turns no OT, 1743 6 turns no OT, 1744 15 turns no OT; evidence _r297ap/EVIDENCE_R297AP.md\n"),
}
for key, path in FILES.items():
    old = path.read_bytes()
    oldsha, oldcr = OLD[key]
    assert sha(old) == oldsha, (key, 'old sha mismatch')
    assert old.count(b'\r') == oldcr, (key, 'old CR mismatch')
    if key == 'STATUS_BOARD':
        assert old.count(b'\n') == 207 and old.count(b'\n') < 260
    bak = BASE / (path.name + '.r297ap.' + suffix)
    with bak.open('xb') as f: f.write(old)
    new = old + append[key]
    with path.open('wb') as f: f.write(new)
    read = path.read_bytes()
    assert sha(read) == sha(new), (key, 'readback mismatch')
    assert read.count(b'\r') == oldcr, (key, 'CR changed')
    assert read.startswith(old), (key, 'old bytes not preserved')
    print(key, 'backup', bak.name, 'old_sha_ok', 'new_len', len(new), 'CR', read.count(b'\r'), 'LF', read.count(b'\n'))
