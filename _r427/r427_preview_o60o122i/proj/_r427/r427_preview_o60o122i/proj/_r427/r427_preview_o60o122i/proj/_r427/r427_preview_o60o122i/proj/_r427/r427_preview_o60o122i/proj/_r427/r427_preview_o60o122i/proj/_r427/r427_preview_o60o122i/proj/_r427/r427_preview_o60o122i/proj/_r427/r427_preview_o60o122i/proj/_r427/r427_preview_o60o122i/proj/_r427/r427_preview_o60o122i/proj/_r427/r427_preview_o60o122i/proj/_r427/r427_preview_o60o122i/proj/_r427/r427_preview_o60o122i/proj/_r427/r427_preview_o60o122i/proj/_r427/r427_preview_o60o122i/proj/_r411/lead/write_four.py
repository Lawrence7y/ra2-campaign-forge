#!/usr/bin/env python3
"""R411 four-piece append writer with wx backups, sha256/CR assertions, one-shot writes."""
import hashlib
import os
import shutil

ROOT = "/home/t628/projects/ra2-campaign-forge"
R14 = f"{ROOT}/lead/next_re_20261117_r14/R14_COMMON.md"
LED = f"{ROOT}/lead/GOAL_THREE_TARGETS_20261018.md"
LOCK = f"{ROOT}/lead/LEAD_LOCK"
BOARD = f"{ROOT}/lead/next_re_20261117_r14/STATUS_BOARD.md"
ARCHIVE = f"{ROOT}/lead/next_re_20261117_r14/BOARD_ARCHIVE.md"
BAKDIR = f"{ROOT}/lead/next_re_20261117_r14/R17_LEAD_BASELINE"

SPEC = [
    (R14, "r411append.r14", "3e01df15e5394117fd51892ef6d0499a3d2102db2348b66bac8d5697917591d2", 1081,
     "\n## 2.698\n\nR411 静态主攻双卡+主会话独立复算：任务 2354（Card A，HY4-free 请求80/实际42轮，6.05min，无OVERTIME）与 2355（Card B，HY4-free 请求80/实际22轮，2.73min，无OVERTIME）复算 R406–R410 五组静态结论；关键订正：0xa83d10+0x18（0xa83d28）在 0x4e7e77 有 1 处对齐绝对写 891d283da800（条件清零），不是静态无写；+0x24 绝对写仍 0；+0x3c 绝对写 4 处（0x52d9de/0x685231/0x688109/0x68ace9）成立但语义需弱化为仅 0x68ace9/0x688109 可证为对象指针写；114 处 mov ecx,0xa83d10 紧邻调用 87 次，目标 0x720b20×22/0x720ea0×20/0x721210×16/0x720bb0×7/0x720fd0×6/0x7207f0×2；主会话 _r411/lead/recompute.py 44/44 PASS，exe sha 73201cc0...67476，.text sha c0368a17...4eb738。\n"),
    (LED, "r411append.ledger", "7af45f661ad21670891ff6e96c1961576e3d88e6cb9b885138763d7ca54ec71b", 337,
     "\n## §1745\n\nR411 静态主攻：FACT_INDEX 当前指针 V657（sha54ba09d8.../571709B/75行）复测一致，V658 已存在但未指针化；五组 R406–R410 结论中 114/87/117/3/3/1 与两组正负控均可复算，原“+0x18/+0x24 静态无写”必须按 0x4e7e77 条件清零订正，暂不按原口径升 V659；+0x3c 四处写点计数成立，语义细分为对象指针写/清零/批量状态写，读侧 488 处支持一次缓存多次读取。\n"),
    (LOCK, "r411append.lock", "c85f63c6ba69548c339b53cb2949e9e38c2c64fc37c007bc190cd8f070b86032", 137,
     "\n## AAZ · R17 第 411 轮（2026-12-06）· R406–R410 静态结论复算与 +0x18 写点订正\n\n- 两张 HY4-free 执行卡任务 2354/2355（请求 80，实际 42/22 轮，均无 OVERTIME）分别完成五组结论机械核验与 +0x3c 调用链取证；主会话独立复算 44/44 PASS，纠正 Card A 原口径：+0x18 存在 0x4e7e77 条件清零写，+0x24 绝对写 0；+0x3c 四处绝对写成立但语义需弱化。\n- FACT_INDEX 指针 V657 校验一致，V658 已存在未指针化；本轮不改 FACT_INDEX_CURRENT.md、不改门禁/FACT_INDEX，仅记录可复算结论与订正建议，下轮按新口径决定是否升版。\n"),
]

def read(path):
    with open(path, "rb") as fh:
        return fh.read()

def write_once(path, data):
    with open(path, "wb") as fh:
        fh.write(data)

def backup(path, tag):
    old = read(path)
    bak = f"{BAKDIR}/{os.path.basename(path)}.{tag}.20261206T132500.bak"
    with open(bak, "xb") as fh:
        fh.write(old)
    return bak

# Backup all before any write.
baks = []
for path, tag, sha, cr, text in SPEC:
    baks.append(backup(path, tag))
board_old = read(BOARD)
baks.append(backup(BOARD, "r411append.board"))
baks.append(backup(ARCHIVE, "r411append.archive"))

# Assert old hashes and CRs.
for (path, tag, sha, cr, text), bak in zip(SPEC, baks[:len(SPEC)]):
    old = read(path)
    assert hashlib.sha256(old).hexdigest() == sha, (path, "sha")
    assert old.count(b"\r") == cr, (path, "cr")
assert hashlib.sha256(board_old).hexdigest() == "90202e4dbd3fc87ea427f6d2ff2e6144e6a0f30f888b2b00f2cbb527f4dd78b4"
assert board_old.count(b"\r") == 0
archive_old = read(ARCHIVE)
assert hashlib.sha256(archive_old).hexdigest() == "74f1f8fa7c0bef4d421095eee0dbd477fb9b5e88f6db8b6aa07841f3b85f715a"
assert archive_old.count(b"\r") == 2952

# Board archiving: move earliest two sections (R363, R364) to archive before appending.
board_text = board_old.decode("utf-8")
lines = board_text.split("\n")
starts = [i for i, l in enumerate(lines) if l.startswith("## R")]
assert len(starts) >= 2
cut = starts[2]
archived = "\n".join(lines[:cut]).rstrip("\n") + "\n"
remaining = "\n".join(lines[cut:]).lstrip("\n")
archive_new = archive_old + b"\n" + archived.encode("utf-8")
write_once(ARCHIVE, archive_new)
assert archive_new.count(b"\r") == 2952

board_entry = """## R411（2026-12-06）静态结论复算与 +0x18 写点订正
- 任务 2354(Card A，HY4-free 请80/实际42轮，6.05min 无OVERTIME)：H2，复算五组结论，订正 0xa83d10+0x18 静态写：0x4e7e77 对齐绝对写 891d283da800（条件清零）1 处，+0x24 绝对写 0；114/反控0/三处+0x14写/唯一0x408560 call/指针校验全部吻合。
- 任务 2355(Card B，HY4-free 请80/实际22轮，2.73min 无OVERTIME)：H1，+0x3c 绝对写 4 处（0x52d9de/0x685231/0x688109/0x68ace9）成立；紧邻调用目标 0x720b20×22/0x720ea0×20/0x721210×16/0x720bb0×7/0x720fd0×6/0x7207f0×2；语义弱化为仅两处可证对象指针写。
- 主会话 _r411/lead/recompute.py 44/44 PASS；看板先归档最早 R363/R364 两段再追加本轮；五项 CR OK(1081/137/337/0/2952)；未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。
"""
board_new = (remaining.rstrip("\n") + "\n\n" + board_entry).encode("utf-8")
assert board_new.count(b"\r") == 0
assert len(board_new.decode("utf-8").split("\n")) <= 300
write_once(BOARD, board_new)

# Append four-piece entries.
for path, tag, sha, cr, text in SPEC:
    old = read(path)
    assert hashlib.sha256(old).hexdigest() == sha
    assert old.count(b"\r") == cr
    new = old + text.encode("utf-8")
    assert new.count(b"\r") == cr
    write_once(path, new)
    back = read(path)
    assert back == new
    assert hashlib.sha256(back).hexdigest() != sha
    print(os.path.basename(path), "old_cr", cr, "new_bytes", len(back))

print("board_lines", len(read(BOARD).decode("utf-8").split("\n")))
print("archive_cr", read(ARCHIVE).count(b"\r"), "board_cr", read(BOARD).count(b"\r"))
print("backups", baks)
