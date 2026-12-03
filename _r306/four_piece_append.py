#!/usr/bin/env python3
# R306 four-piece append with wx backups, old sha/CR assertion, single write, readback.
import hashlib, os, time

BASE = "lead/next_re_20261117_r14"
BK = os.path.join(BASE, "R17_LEAD_BASELINE")
TS = str(int(time.time()))

SPEC = [
    ("R14_COMMON.md", os.path.join(BASE, "R14_COMMON.md"), 1081,
     "R14",
     "\n## 2.477\n\n"
     "R306 static body evidence. Q1: is the 0x87c584 global a one-writer one-reader flag between getter 0x7cf762 and setter 0x7cf768? H2 confirmed: whole-TSV census found 5 exact operand references, one writer at 0x7cf778 and four readers at 0x7c9473, 0x7cf762, 0x7d0f9a and 0x7d339b; three readers are compare chains, and direct E8 calls to both accessor stubs remain zero. PE anchors 0x7cf762=a184c58700, 0x7cf768=8b442404, 0x7cf778=a384c58700, negative control 0x87c585 zero hits. Q2: do globals 0xb78b8c and 0xb78b90 form a paired cursor in the 0x7cfb13 allocator walk? H1 confirmed under the card's scoped wording: within function interval (0x7cfb12,0x7cfe1b] the walk reads 0xb78b8c at 0x7cfb63 and compares ebx with 0xb78b90 at 0x7cfdf5 before clearing 0xb78b90 at 0x7cfe08; the parameter snapshot at 0x7cfb03 lies in the preceding function. Census 0xb78b8c=4 refs and 0xb78b90=21 refs; PE anchors 0x7cfb03=a3908bb700, 0x7cfb63=a18c8bb700, 0x7cfdf5=3b1d908bb700. Free executors #1537 19 turns/253s and #1538 1 turn/778s with OVERTIME noted; auditor #1539 51 turns with error_max_turns and OVERTIME noted, output landed. Lead recompute 14/14 PASS and rule-D 25/25 PASS; the auditor strict all-three-same-function FAIL is corrected to the scoped H1 wording. No gamemd launch, no whole-text detail, no orphan processes; gates and FACT_INDEX untouched. Evidence _r306/EVIDENCE_R306.md.\n"),
    ("GOAL_THREE_TARGETS_20261018.md", "lead/GOAL_THREE_TARGETS_20261018.md", 337,
     "LEDGER",
     "\n## §1527\n\n"
     "R306 ledger entry. Static main attack closed two R305 open items under exact-token census. Global 0x87c584: 5 references, one writer at 0x7cf778 and four readers at 0x7c9473/0x7cf762/0x7d0f9a/0x7d339b, so the one-writer one-reader hypothesis is refuted; getter/setter direct E8 callers remain zero. Globals 0xb78b8c/0xb78b90: 4 and 21 references; the 0x7cfb13 function interval (0x7cfb12,0x7cfe1b] holds the start read at 0x7cfb63 and the exit compare at 0x7cfdf5, H1 under scoped wording, while the 0x7cfb03 snapshot write lies in the preceding function. Free executors #1537 19 turns/253s and #1538 1 turn/778s with OVERTIME; auditor #1539 51 turns error_max_turns with OVERTIME, output landed with 42 PASS/3 FAIL under strict framing. Lead recompute 14/14 PASS and rule-D 25/25 PASS corrected B3/B_verdict to scoped H1. Corpus TSV 3677ef4c, PE 73201cc0. No gate, FACT_INDEX, or invariant change. Evidence _r306/EVIDENCE_R306.md.\n"),
    ("LEAD_LOCK", "lead/LEAD_LOCK", 137,
     "LOCK",
     "ZZZZD · R306 待续. 继续追 0x87c584 三处额外读者 0x7c9473/0x7d0f9a/0x7d339b 的上层条件链；getter/setter 仍零直接 E8 调用，间接进入与运行期落点留 win-main 动态派单。0xb78b8c/0xb78b90 配对限定于 0x7cfb13 函数体内的读-比较，0x7cfb03 参数写在上一函数；继续静态核验 0x7cfaf8 写与 0x7cfae7 比较、0x7cfc08 和 0x7cfe08 写回的边界语义。次优先门禁 C16/C16b 自然真实行、C11 十二永不 FAIL id、C20 realpath/inode，台账 F24/F29 精度审计与 F23/F35 裁定，coverage.tsv/function_atlas.tsv 不可读禁止预估回填。\n"
     "ZZZZE · R306 静态本体收口. 0x87c584 五引用一写四读，H2；0xb78b8c 四引用、0xb78b90 二十一引用，(0x7cfb12,0x7cfe1b] 区间 0x7cfb63 读起点与 0x7cfdf5 比较边界配对，H1 限定口径，0x7cfb03 参数写在上一函数。free #1537/#1538、audit #1539 已派；主会话 14/14 与规则 D 25/25 PASS。#1538 与 #1539 如实记录 OVERTIME，#1539 另记 error_max_turns。无动态取证、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。证据 _r306/EVIDENCE_R306.md。\n"),
    ("STATUS_BOARD.md", os.path.join(BASE, "STATUS_BOARD.md"), 0,
     "BOARD",
     "## 第 306 轮 · R306 静态本体：0x87c584 访问普查 + 0xb78b8c/0xb78b90 游标配对\n"
     "- 待答：0x87c584 是否单写单读？0xb78b8c/0xb78b90 是否在 0x7cfb13 函数内配对？H2/H1（限定口径）。\n"
     "- A：全 TSV 五处精确引用，一写 0x7cf778、四读 0x7c9473/0x7cf762/0x7d0f9a/0x7d339b，getter/setter 零直接 E8 调用；额外三读者为 cmp 比较链。\n"
     "- B：0xb78b8c 四引用、0xb78b90 二十一引用；(0x7cfb12,0x7cfe1b] 内 0x7cfb63 读起点、0x7cfdf5 比较边界，0x7cfb03 参数写在上一函数。\n"
     "- PE 锚点 0x7cf762=a184c58700、0x7cf778=a384c58700、0x7cfb03=a3908bb700、0x7cfb63=a18c8bb700、0x7cfdf5=3b1d908bb700；负控 0x87c585/0xb78b8d 零命中。\n"
     "- free #1537 19轮253秒、#1538 1轮778秒（OVERTIME），audit #1539 51轮 error_max_turns（OVERTIME）；主会话 14/14、规则 D 25/25 PASS。无动态取证、无整段 detail、无孤儿；门禁/FACT_INDEX 未改。开局看板 256 行无需归档，追加后 <=300。证据 _r306/EVIDENCE_R306.md。\n"),
]

EXPECT = {
    "R14_COMMON.md": "be79d791fd6915b7eb416f8168bc9dd02721ece793bb0a579d30698209b1fbcd",
    "GOAL_THREE_TARGETS_20261018.md": "14c1f0a6f9e1d695584b834fab54f22284801e66ec0e9d3ea7f7b17dd8968fbb",
    "LEAD_LOCK": "1b430f08f9d413ec52f3ea16edd6ea916072458f3170a295a48b76370be7e839",
    "STATUS_BOARD.md": "62a937c19314d7ad18a2789039be8064fb9418a41d95f3f2b10d6c96aec48293",
}

def sha(b): return hashlib.sha256(b).hexdigest()

def main():
    for name, path, cr_expected, tag, addition in SPEC:
        old = open(path, "rb").read()
        oldsha = sha(old)
        assert oldsha == EXPECT[name], (name, oldsha)
        assert old.count(b"\r") == cr_expected, (name, old.count(b"\r"))
        backup = os.path.join(BK, f"{name}.before_r306_{tag}_{TS}.bak")
        fd = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        with os.fdopen(fd, "wb") as f:
            f.write(old); f.flush(); os.fsync(f.fileno())
        assert sha(open(backup, "rb").read()) == oldsha
        new = old + addition.encode("utf-8")
        with open(path, "wb") as f:
            f.write(new)
        got = open(path, "rb").read()
        assert sha(got) == sha(new)
        assert got.startswith(old)
        assert got.count(b"\r") == cr_expected, (name, got.count(b"\r"))
        assert b"`" not in addition.encode("utf-8")
        print(name, "old", oldsha[:16], "new", sha(got)[:16], "CR", got.count(b"\r"))
    board = open(os.path.join(BASE, "STATUS_BOARD.md"), "rb").read()
    lines = board.count(b"\n") + (1 if board and not board.endswith(b"\n") else 0)
    assert lines <= 300, lines
    print("BOARD_LINES", lines)

if __name__ == "__main__":
    main()
