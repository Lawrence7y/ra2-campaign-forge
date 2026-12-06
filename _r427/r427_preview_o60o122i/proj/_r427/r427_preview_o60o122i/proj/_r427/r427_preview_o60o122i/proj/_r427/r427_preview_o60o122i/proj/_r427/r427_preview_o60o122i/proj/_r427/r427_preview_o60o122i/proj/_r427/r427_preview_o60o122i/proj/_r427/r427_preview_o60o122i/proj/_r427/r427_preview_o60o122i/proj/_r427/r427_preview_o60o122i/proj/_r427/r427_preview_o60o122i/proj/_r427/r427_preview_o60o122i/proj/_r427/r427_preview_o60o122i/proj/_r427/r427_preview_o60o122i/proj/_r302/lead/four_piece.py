#!/usr/bin/env python3
"""R302 S302 four-piece append: wx-exclusive backup, assert old sha256/CR, one-shot write, readback."""
import hashlib, os, datetime
BASE = "/home/t628/projects/ra2-campaign-forge"
D = BASE + "/lead/next_re_20261117_r14"
BACK = D + "/R17_LEAD_BASELINE"
STAMP = datetime.datetime.now().strftime("%Y%m%dT%H%M%S")
AUDIT = "free #1597 29 turns 623 seconds recorded OVERTIME 10.38 min versus 8.0 min, free #1598 19 turns 172 seconds and audit #1599 22 turns 282 seconds no OVERTIME; lead rule-D 24 of 24 PASS."
FILES = [
    (D + "/R14_COMMON.md", "R14_COMMON", 1081,
     "\n## 2.492 R302 S302 static body: initializer caller shapes and peripheral globals\n"
     "Q1: initializer 0x7d10c2 has exactly six decoded direct callers at 0x7c98e7, 0x7cb106, 0x7d3793, 0x7d37bb, 0x7dd089 and 0x7dd0b7, all e8 relative calls targeting 0x7d10c2, with push counts 10, 9, 8, 8, 9, 8 and six distinct push operand keys; no add 0xf and and 0xfffffff0 alignment pair in any caller body, so H2 material difference holds. "
     "Q2: globals 0x7e12a8 and 0x7e12b0 have 13 decoded references in the whole TSV, 7 plus 6, comprising 11 call dword ptr and 2 jmp dword ptr rows, zero writers and zero non-call data readers; fake operands 0x7e12a9 and 0x7e12b1 have zero hits; only 3 references lie in the 0x7d10c2 body, so H2 holds. "
     + AUDIT + " Gate recheck rc=1 with exactly C16 and C16b FAIL and C16b unpinned 76. No gamemd launch, no whole-text detail disassembly, no gate or FACT_INDEX edits, no orphans. Evidence _r302/EVIDENCE_R302_S302.md.\n"),
    (BASE + "/lead/GOAL_THREE_TARGETS_20261018.md", "LEDGER", 337,
     "\n## §1542 R302 S302 静态本体：初始化器调用形态与外围全局\n"
     "全 TSV 中 0x7d10c2 恰六处直接调用，按 0x7c98e7、0x7cb106、0x7d3793、0x7d37bb、0x7dd089、0x7dd0b7 顺序前置 push 数为 10、9、8、8、9、8，六种不同实参键，均无 add 与 and 对齐对，H2。0x7e12a8 与 0x7e12b0 全 TSV 共 13 处解码引用，7 加 6，其中 11 处 call dword ptr、2 处 jmp dword ptr，零写者零普通读，伪操作数零命中，仅 3 处在 0x7d10c2 体内，H2。"
     + AUDIT + " 门禁仍 only C16/C16b 两 FAIL，C16b unpinned 76；未改门禁或 FACT_INDEX。证据 _r302/EVIDENCE_R302_S302.md。\n"),
    (BASE + "/lead/LEAD_LOCK", "LEAD_LOCK", 137,
     "\n**ZZZR · R302 S302 收口.** 0x7d10c2 六调用点 push 数 10/9/8/8/9/8 且六种实参形态，H2；0x7e12a8 与 0x7e12b0 共 13 引用、11 间接调用、2 间接跳、零写者，仅三处在 0x7d10c2 体，H2。"
     + AUDIT + " 门禁 C16/C16b 两 FAIL，C16b unpinned 76。运行期回调目标、槽值与对象身份留 win-main。证据 _r302/EVIDENCE_R302_S302.md。\n"),
    (D + "/STATUS_BOARD.md", "STATUS_BOARD", 0,
     "\n## 第 296 轮 · R302 S302 静态本体：调用形态与外围全局双 H2\n"
     "- 待答：0x7d10c2 六调用点是否同实参族；0x7e12a8/0x7e12b0 是否仅单调用槽。判词均 H2。\n"
     "- 六调用点 push 数 10/9/8/8/9/8，六种实参键，无 add 与 and 对齐对；PE e8 目标全为 0x7d10c2，伪目标零命中。\n"
     "- 两全局共 13 解码引用，11 间接调用 2 间接跳，零写者，10 处在 0x7d10c2 体外；PE ff15/ff25 锚点与 +1 负控实测匹配。\n"
     "- free #1597 29轮623秒有 OVERTIME 记录，#1598 19轮172秒、audit #1599 22轮282秒无 OVERTIME；lead 规则 D 24/24 PASS。\n"
     "- 门禁 rc=1 仍 C16/C16b 两 FAIL，C16b unpinned 76；未改门禁/FACT_INDEX，无动态取证、无整段 detail、无孤儿。证据 _r302/EVIDENCE_R302_S302.md。\n"),
]
for path, label, exp_cr, addition in FILES:
    data = open(path, "rb").read()
    old_cr = data.count(b"\r")
    old_sha = hashlib.sha256(data).hexdigest()
    assert old_cr == exp_cr, (label, "CR", old_cr, exp_cr)
    add_b = addition.encode("utf-8")
    assert b"\r" not in add_b and b"\x60" not in add_b, (label, "addition hygiene")
    bak = os.path.join(BACK, STAMP + "_R302S302_" + label + ".bak")
    fd = os.open(bak, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    assert hashlib.sha256(open(bak, "rb").read()).hexdigest() == old_sha
    new = data + add_b
    with open(path, "wb") as f:
        f.write(new)
    rb = open(path, "rb").read()
    assert rb == new and rb.startswith(data)
    assert rb.count(b"\r") == exp_cr, (label, "post CR", rb.count(b"\r"))
    print(label, "BACKUP", os.path.basename(bak), "old_sha", old_sha[:16],
          "new_sha", hashlib.sha256(rb).hexdigest()[:16],
          "CR", rb.count(b"\r"), "LF", rb.count(b"\n"), "OK")
