#!/usr/bin/env python3
"""R296Z four-piece append with wx exclusive backups and CR/LF assertions."""
import hashlib, os, time
from pathlib import Path

ROOT = Path("/home/t628/projects/ra2-campaign-forge")
BASE = ROOT / "R17_LEAD_BASELINE"
DIR = ROOT / "lead/next_re_20261117_r14"
STAMP = time.strftime("%Y%m%dT%H%M%S")

def sha(b): return hashlib.sha256(b).hexdigest()

def append(path, section, expected_cr, expected_lines=None):
    b = path.read_bytes()
    old_sha = sha(b)
    cr = b.count(b"\r")
    lines = b.count(b"\n")
    assert cr == expected_cr, (path, cr, expected_cr)
    if expected_lines is not None:
        assert lines == expected_lines, (path, lines, expected_lines)
    # unique backup via wx, never overwrite
    bk = BASE / (path.name + ".R296Z_" + STAMP + ".bak")
    with open(bk, "xb") as f:
        f.write(b)
    assert sha(bk.read_bytes()) == old_sha, bk
    # one-shot write of the new content
    add = section.encode("utf-8")
    assert b"\r" not in add and b"`" not in add, path
    path.write_bytes(b + add)
    new = path.read_bytes()
    assert new.startswith(b)
    assert new.endswith(add)
    assert new.count(b"\r") == expected_cr, (path, new.count(b"\r"))
    print("APPENDED %s old_sha=%s new_sha=%s backup=%s cr=%d lines=%d->%d" %
          (path.relative_to(ROOT), old_sha, sha(new), bk.relative_to(ROOT), cr, lines, new.count(b"\n")))

r14 = """
## 2.496 R296Z static main attack: vptr writer shapes and thunk globals
Q1: the 58-body 0x7e5b88 family and 52-body 0x7e5ba0 family have no family-exclusive constructor prologue; the only signature covering 58 of 58 and 52 of 52 is an after-pattern je 0x?, push esi, call 0x?, add esp 4, mov eax esi, and it also appears in 82 of 1732 non-target c706 writes into [esi], so H3. Prefix histograms differ: the largest shared prefix covers 36 of 58 versus 33 of 52, with alternate prefixes covering 19 of 58 and 18 of 52. Q2: 0xb782c4 has three source reads and zero destination writes in the whole TSV and lies in an unbacked zero-fill tail of writable .data, while 0xb782d8 has one read, one AND-clear and three mov-immediate writes of 1, so H2. Direct call operands are 54 for 0x7c9430 and 4498 for 0x7c8b3d, whose PE thunks are six and four instructions. Free executor 1613 36 turns 544 seconds with OVERTIME 9.07 min versus 8.0 min, free executor 1614 39 turns 940 seconds with OVERTIME 15.67 min versus 8.0 min, both 80 requested; auditor 1615 19 turns 518 seconds, 50 requested, OVERTIME 8.63 min versus 8.0 min, P1 to P4 and P6 to P8 PASS, P5 aggregate PASS but per-body prefix insufficient on 38 of 110, P9 and P10 bookkeeping observations, all claims recomputed by lead; lead rule-D 39 of 39 PASS. Gate recheck rc=1 with C16 and C16b FAIL, C16b unpinned 80 measured before append. No gamemd launch, no whole-text detail disassembly, no gate or FACT_INDEX edits, no orphans. Evidence _r296z/EVIDENCE_R296Z.md.
"""

led = """
## §1546 R296Z 静态本体：vptr 写入体形态与 thunk 全局
58 体 0x7e5b88 家族与 52 体 0x7e5ba0 家族无独占共同构造前序；唯一覆盖 58/58 与 52/52 的是共享后续签名 je 0x?、push esi、call 0x?、add esp 4、mov eax esi，该签名也在 1732 次非目标 c706 写 [esi] 中出现 82 次，判 H3；前缀直方图不同，最大共同前缀仅 36/58 对 33/52。0xb782c4 全 TSV 三处源读零写入且位于可写 .data 无文件支撑的零填充尾部，0xb782d8 一读一 AND 清零三写 1，判 H2；0x7c9430 与 0x7c8b3d 直接调用数 54 与 4498，PE thunk 分别六与四指令。free #1613 36 轮 544 秒记录 OVERTIME 9.07 对 8.0 分钟、#1614 39 轮 940 秒记录 OVERTIME 15.67 对 8.0 分钟，均申请 80；audit #1615 19 轮 518 秒申请 50，记录 OVERTIME 8.63 对 8.0 分钟，P1 至 P4、P6 至 P8 PASS，P5 聚合 PASS 但 38/110 逐体前缀资料不足，P9/P10 账面观察，结论均由主会话复算；规则 D 39/39 PASS。门禁 C16/C16b FAIL，追加前 C16b unpinned 80；未改门禁/FACT_INDEX，无动态、无整段 detail、无孤儿。证据 _r296z/EVIDENCE_R296Z.md。
"""

lock = """

**RRRR · R296Z 收口.** 两虚表 c706 写入体 58 与 52 交集零，无家族独占构造前序，唯一全覆盖后续签名在非目标 1732 次写入中出现 82 次，H3；0xb782c4 三读零写且零填充尾部，0xb782d8 一读四写，H2；PE thunk 0x7c9430 六指令、0x7c8b3d 四指令。free #1613 36 轮 OVERTIME、#1614 39 轮 OVERTIME，audit #1615 19 轮 OVERTIME，规则 D 39/39 PASS；门禁 C16/C16b FAIL，追加前 C16b unpinned 80。无动态、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。证据 _r296z/EVIDENCE_R296Z.md。
"""

board = """
## 第 296 轮 R296Z 静态本体收口
两虚表 58 加 52 写入体无独占共同前序，全覆盖后续签名同时命中 82/1732 非目标写，H3；0xb782c4 三读零写零填充、0xb782d8 一读四写，H2；free #1613 36 轮、#1614 39 轮、audit #1615 19 轮均记录 OVERTIME，规则 D 39/39 PASS。门禁 C16/C16b FAIL，追加前 C16b unpinned 80，未改门禁/FACT_INDEX，无动态、无整段 detail、无孤儿。证据 _r296z/EVIDENCE_R296Z.md。
"""

append(DIR / "R14_COMMON.md", r14, 1081)
append(ROOT / "lead/GOAL_THREE_TARGETS_20261018.md", led, 337)
append(ROOT / "lead/LEAD_LOCK", lock, 137)
append(DIR / "STATUS_BOARD.md", board, 0, expected_lines=119)
