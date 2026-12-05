#!/usr/bin/env python3
"""Archive the first two board sections and append the R323 board record."""
import hashlib
from pathlib import Path

ROOT = Path("/home/t628/projects/ra2-campaign-forge")
BAK = ROOT / "R17_LEAD_BASELINE"
BOARD = ROOT / "lead/next_re_20261117_r14/STATUS_BOARD.md"
ARCHIVE = ROOT / "lead/next_re_20261117_r14/BOARD_ARCHIVE.md"
BAK.mkdir(parents=True, exist_ok=True)

old_board = BOARD.read_bytes()
old_archive = ARCHIVE.read_bytes()
assert old_board.count(b"\r") == 0
assert old_archive.count(b"\r") == 2952
old_board_sha = hashlib.sha256(old_board).hexdigest()
old_archive_sha = hashlib.sha256(old_archive).hexdigest()

text = old_board.decode("utf-8")
lines = text.splitlines()
# Find the first two top-level section starts at line 1 or after a blank line.
starts = [i for i, line in enumerate(lines) if line.startswith("## ") and (i == 0 or lines[i-1] == "")]
assert len(starts) >= 3, starts
cut = starts[2]
archived = "\n".join(lines[:cut]).rstrip("\n") + "\n"
kept = "\n".join(lines[cut:]).lstrip("\n")
assert archived and kept
assert len(lines[:cut]) >= 2

record = (
    "## R323 / VPTR provenance and this-convention audit\n"
    "- 本轮两问：0x59aa1f/0x70960d 的 0x7e4e78 store 是否可回溯到构造路径；四个存活间接调用是否使用 this-in-ecx 派发。判词 H1/H1。\n"
    "- 卡 A：0x70960d 所在体入口到 store 无跳转，精确槽写、0x477be0 构造器调用与 lea ecx 对象指针成立，判 ENTRY_PATH_VPTR；0x59aa1f 体有三条前置跳转但不跳过 store，严格判 TEMPORARY_LOCAL。\n"
    "- 卡 B：0x59aaaf、0x59ac02、0x7096e4、0x70975d 均有近邻 ecx 设置，edx 仅作 [edx+8] 或 [edx+0x3c8] 调用基址，无参数化使用，四处 THIS_DISPATCH。\n"
    "- 免费执行卡 1996/1997 各申请 80 轮，实际 15/14 轮、4.55/2.90 分、无 OVERTIME；主会话独立复算全部通过并修正五处解析缺陷。\n"
    "- 产物 _r323/EVIDENCE_R323_VPTR_THIS.md、_r323/lead/ruleD_recompute.py；证据文件零 CR/零反引号；未启动 gamemd.exe、未做整段 detail 扫描、未改门禁或 FACT_INDEX。\n"
)
assert "\r" not in archived and "`" not in archived
assert "\r" not in kept and "`" not in kept
assert "\r" not in record and "`" not in record

new_archive = old_archive + archived.encode("utf-8")
new_board = kept.encode("utf-8") + record.encode("utf-8")
assert new_board.count(b"\r") == 0
assert new_archive.count(b"\r") == 2952
assert new_board.count(b"\n") <= 300

for path, old_sha, new_data, label in [
    (ARCHIVE, old_archive_sha, new_archive, "archive"),
    (BOARD, old_board_sha, new_board, "board"),
]:
    bak = BAK / f"R323_{label}_rotate_{old_sha[:16]}.bak"
    with bak.open("xb") as fh:
        fh.write(path.read_bytes())
    with path.open("wb") as fh:
        fh.write(new_data)
    back = path.read_bytes()
    assert back == new_data
    assert hashlib.sha256(back).hexdigest() == hashlib.sha256(new_data).hexdigest()
    print(label, "old_sha", old_sha, "new_sha", hashlib.sha256(back).hexdigest(),
          "CR", back.count(bytes([13])), "lines", back.count(bytes([10])),
          "backup", bak.name, "PASS")

print("archived_sections", len(lines[:cut]), "archived_lines", archived.count("\n"),
      "kept_lines", kept.count("\n"))
