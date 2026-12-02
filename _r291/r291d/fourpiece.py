#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R291D 四件套追加与 300 行看板归档：wx 独占备份 -> 断言旧 sha/CR -> 一次性写入 -> 回读校验。"""
import hashlib, os, time
ROOT = "/home/t628/projects/ra2-campaign-forge"
BASE = ROOT + "/R17_LEAD_BASELINE"
BOARD = ROOT + "/lead/next_re_20261117_r14/STATUS_BOARD.md"
ARCHIVE = ROOT + "/lead/next_re_20261117_r14/BOARD_ARCHIVE.md"
FILES = {
    "r14": (ROOT + "/lead/next_re_20261117_r14/R14_COMMON.md", 1081),
    "ledger": (ROOT + "/lead/GOAL_THREE_TARGETS_20261018.md", 337),
    "lock": (ROOT + "/lead/LEAD_LOCK", 137),
    "board": (BOARD, 0),
    "archive": (ARCHIVE, 2952),
}
TAG = "r291d_" + time.strftime("%Y%m%dT%H%M%S")
def sha(b): return hashlib.sha256(b).hexdigest()

old = {}
for k, (p, ecr) in FILES.items():
    b = open(p, "rb").read()
    cr = b.count(b"\r")
    assert cr == ecr, (k, cr, ecr)
    old[k] = (sha(b), len(b), b.count(b"\n"), cr)
    bak = BASE + "/" + os.path.basename(p) + "." + TAG + ".bak"
    with open(bak, "xb") as f:
        f.write(b)
    assert sha(open(bak, "rb").read()) == old[k][0]
    print("BACKUP", bak, "sha", old[k][0][:8], "bytes", old[k][1], "lf", old[k][2])

# Board archive: board 258 lines, adding 3 lines will reach 261 (<260? no: 258+N).
# Must archive earliest 2 sections if board >= 260 after append. We'll archive first two sections.
blines = open(BOARD, "rb").read().decode("utf-8").split("\n")
# find section boundaries
secs = []
for i, ln in enumerate(blines):
    if ln.startswith("## R"):
        secs.append(i)
assert len(secs) >= 2
end_second = secs[2] if len(secs) > 2 else len(blines)
archive_text = "\n".join(blines[:end_second])
if not archive_text.endswith("\n"):
    archive_text += "\n"
board_kept = blines[end_second:]
new_board_text = "\n".join(board_kept)

r14 = """

## 2.371 【R291D，2026-12-02】0xabfda0 对象 +0x28 指针写全函数体复检：仍未发现；RTTI COL 归属链 PE 字节层不闭合

卡1120 hy4flash-free/exec 15/80 轮、卡1121 hy4flash-free/exec 17/80 轮均无 OVERTIME；卡1122 deepseek/audit 上限 50 轮，若未交付以主会话复算为准。A：全语料 10 处 mov reg,0xabfda0，按完整函数体边界（file start + direct call targets + first real insn after ret，span 内最后 ret 为终点）与保守 def-use 复检，目的操作数 [reg+0x28] 的写类指令 0；全语料另有 2488 条类型未定 +0x28 写，不归此对象。0x5d58ec fstp qword ptr [0xabfdc8] 是绝对地址速率换算写（base=NONE，叶子 0x5d58e0 内无基址载入），不属于对象成员访问路径。适用范围仅为静态语料与上述边界，不断言运行期必无写。B：虚表 0x7eed20 的 -1 槽 0x806f28 起 20 字节为 000000000000000000000000f0078300186f8000，首 dword 为 0 非标准 COL；第 4 个 dword 0x8307f0 指向完整名字串 ?AV?$DynamicVectorClass@PAVMultiplayerGameMode@@@@。另有标准 pTD-first COL 0x806ef0（pTD=0x8307f0/sig=1/cdOffset=ffffffff），但 0x806f28 前后 0x100 内无 0x7eed20 或 0x7eed1c 链接，0x806f28 与 0x806ef0 间无 PE 字节链接字段，关联仍缺链接。主会话独立复算 28/28 PASS，正控 0x5d7d03/0x5d8713/0x5d58ec/-1 槽、反控 0x5d5ec7/0x5d5fe6 全部命中或排除；证据 _r291/r291d/EVIDENCE_R291D.md。
"""
ledger = """

## §1424 · R291D +0x28 全函数体复检与 RTTI COL 归属链

0xabfda0 基址载入 10 处，完整函数体内 [reg+0x28] 指针写 0（按最后 ret 边界与 def-use），2488 条类型未定写不归此对象；0x5d58ec 为绝对地址 fstp qword，非对象成员写。虚表 -1 槽 0x806f28 起 20 字节首 dword 为 0，非标准 COL；第 4 dword 0x8307f0 指向 ?AV?$DynamicVectorClass@PAVMultiplayerGameMode@@@@；标准 COL 0x806ef0 与 0x806f28 无字节链接，关联仍缺链接。主会话复算 28/28 PASS。证据 _r291/r291d/EVIDENCE_R291D.md。
"""
lock = """

**AAC · R291D 收口.** 静态本体：0xabfda0 对象 +0x28 指针写假设在 10 处基址载入的完整函数体与保守 def-use 下仍未发现（H2，严格限定）；0x5d58ec 为绝对地址 fstp qword 速率换算写、非对象成员路径。RTTI COL：虚表 -1 槽 0x806f28 非标准 COL，0x8307f0 可读出 DynamicVectorClass<MultiplayerGameMode> 名字串，标准 pTD-first COL 0x806ef0 与之无 PE 字节链接，关联仍缺链接（H2）。卡1120/1121 各 15/17 轮无 OVERTIME，主会话复算 28/28 PASS。未取得：间接调用 [edx+4] 目标、运行期 new 返回值、0x806f28 与 0x806ef0 的结构关系、31 调用者子系统名。
"""
board = """## R291D (2026-12-02) · 静态本体：0xabfda0 +0x28 全函数体复检仍无指针写；RTTI COL 归属链 PE 字节层不闭合

卡1120 hy4flash-free/exec 15/80 轮、卡1121 hy4flash-free/exec 17/80 轮均无 OVERTIME；卡1122 deepseek/audit 回收中。10 处基址载入的完整函数体内 [reg+0x28] 写 0；0x5d58ec 为绝对地址 fstp qword 速率换算写、非对象成员。0x806f28 起 20 字节首 dword 为 0 非标准 COL，0x8307f0 指向 DynamicVectorClass<MultiplayerGameMode> 名字串；标准 COL 0x806ef0 与 -1 槽目标无 PE 字节链接。主会话独立复算 28/28 PASS，正控/反控全过，未开整段 detail。证据 _r291/r291d/EVIDENCE_R291D.md。

"""

# Compose new bytes
new_archive = open(ARCHIVE, "rb").read() + archive_text.encode("utf-8")
new_board = (new_board_text + "\n" + board).encode("utf-8")
assert new_board.count(b"\r") == 0
assert new_board.count(b"\n") <= 300, new_board.count(b"\n")

adds = {
    "r14": r14.encode("utf-8"),
    "ledger": ledger.encode("utf-8"),
    "lock": lock.encode("utf-8"),
}
for k in ("r14", "ledger", "lock"):
    p, ecr = FILES[k]
    nb = open(p, "rb").read() + adds[k]
    assert nb.count(b"\r") == ecr
    with open(p, "wb") as f:
        f.write(nb)
    rb = open(p, "rb").read()
    assert rb == nb and sha(rb[:old[k][1]]) == old[k][0]
    print("WRITE", k, "bytes", old[k][1], "->", len(rb), "CR", rb.count(b"\r"), "LF", rb.count(b"\n"))

with open(ARCHIVE, "wb") as f:
    f.write(new_archive)
rb = open(ARCHIVE, "rb").read()
assert rb == new_archive and rb.count(b"\r") == 2952 and sha(rb[:old["archive"][1]]) == old["archive"][0]
print("WRITE archive bytes", old["archive"][1], "->", len(rb), "CR", rb.count(b"\r"), "LF", rb.count(b"\n"))

with open(BOARD, "wb") as f:
    f.write(new_board)
rb = open(BOARD, "rb").read()
assert rb == new_board and rb.count(b"\r") == 0 and rb.count(b"\n") <= 300
print("WRITE board bytes", old["board"][1], "->", len(rb), "CR", rb.count(b"\r"), "LF", rb.count(b"\n"))
print("ARCHIVED", end_second, "lines; kept", len(board_kept), "lines")
