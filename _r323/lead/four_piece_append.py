#!/usr/bin/env python3
"""R323 controlled four-piece append with exclusive backups and readback checks."""
import hashlib
from pathlib import Path

ROOT = Path("/home/t628/projects/ra2-campaign-forge")
BAK = ROOT / "R17_LEAD_BASELINE"

FILES = {
    "r14": {
        "path": ROOT / "lead/next_re_20261117_r14/R14_COMMON.md",
        "expected_cr": 1081,
        "append": (
            "\n## 2.597 R323 vptr construction provenance and this-convention dispatch\n\n"
            "R323 used two free HY4 executor cards at 80 requested turns each, tasks 1996 and 1997 with 15 and 14 turns and no OVERTIME, plus lead rule-D recomputation. "
            "Body B at 0x709576 to 0x70960d is ENTRY_PATH_VPTR: exact slot write to dword ptr [esp+0x18], literal 0x7e4e78, no unconditional jump from entry to store, lea ecx object setup and call to constructor 0x477be0. "
            "Body A at 0x59a8f0 to 0x59aa1f is TEMPORARY_LOCAL under the strict rule because three unconditional jumps precede the store though none skips it. "
            "All four surviving indirect calls at 0x59aaaf, 0x59ac02, 0x7096e4 and 0x70975d are THIS_DISPATCH with no edx argument use. "
            "Evidence in _r323/EVIDENCE_R323_VPTR_THIS.md. Static only; no gate or FACT_INDEX change.\n"
        ),
    },
    "ledger": {
        "path": ROOT / "lead/GOAL_THREE_TARGETS_20261018.md",
        "expected_cr": 337,
        "append": (
            "\n## §1644 R323 vptr provenance and call convention\n\n"
            "R323 traced the four surviving strict vtable spans. Store 0x70960d in body 0x709576 is entry-path vptr provenance with constructor call 0x477be0 and object pointer setup; store 0x59aa1f in body 0x59a8f0 is a strict temporary local because three unconditional jumps precede it though none skips the store. "
            "The four indirect calls 0x59aaaf, 0x59ac02, 0x7096e4 and 0x70975d show this-in-ecx setup and edx used only as the vtable base. "
            "Free HY4 tasks 1996 and 1997 used 15 and 14 turns with no OVERTIME; lead rule-D recomputation passed with five parser fixes before acceptance. "
            "Static evidence only; F23 and F35 remain unraised.\n"
        ),
    },
    "lock": {
        "path": ROOT / "lead/LEAD_LOCK",
        "expected_cr": 137,
        "append": "UUU R323: vptr provenance H1, body B entry-path, body A temporary-local; four THIS_DISPATCH calls; tasks 1996/1997 recomputed by lead.\n",
    },
    "board": {
        "path": ROOT / "lead/next_re_20261117_r14/STATUS_BOARD.md",
        "expected_cr": 0,
        "append": (
            "## R323 / VPTR provenance and this-convention audit\n"
            "- 本轮两问：0x59aa1f/0x70960d 的 0x7e4e78 store 是否可回溯到构造路径；四个存活间接调用是否使用 this-in-ecx 派发。判词 H1/H1。\n"
            "- 卡 A：0x70960d 所在体入口到 store 无跳转，精确槽写、0x477be0 构造器调用与 lea ecx 对象指针成立，判 ENTRY_PATH_VPTR；0x59aa1f 体有三条前置跳转但不跳过 store，严格判 TEMPORARY_LOCAL。\n"
            "- 卡 B：0x59aaaf、0x59ac02、0x7096e4、0x70975d 均有近邻 ecx 设置，edx 仅作 [edx+8] 或 [edx+0x3c8] 调用基址，无参数化使用，四处 THIS_DISPATCH。\n"
            "- 免费执行卡 1996/1997 各申请 80 轮，实际 15/14 轮、4.55/2.90 分、无 OVERTIME；主会话独立复算全部通过并修正五处解析缺陷。\n"
            "- 产物 _r323/EVIDENCE_R323_VPTR_THIS.md、_r323/lead/ruleD_recompute.py；证据文件零 CR/零反引号；未启动 gamemd.exe、未做整段 detail 扫描、未改门禁或 FACT_INDEX。\n"
        ),
    },
}

BAK.mkdir(parents=True, exist_ok=True)
reports = []
for key, cfg in FILES.items():
    path = cfg["path"]
    old = path.read_bytes()
    old_sha = hashlib.sha256(old).hexdigest()
    old_cr = old.count(b"\r")
    assert old_cr == cfg["expected_cr"], (key, old_cr)
    if key == "board":
        old_lines = old.count(b"\n")
        assert old_lines < 260, (key, old_lines)

    bak = BAK / f"R323_{key}_four_piece_{old_sha[:16]}.bak"
    with bak.open("xb") as fh:
        fh.write(old)

    addition = cfg["append"].encode("utf-8")
    assert b"\r" not in addition and b"`" not in addition
    new = old + addition
    # One-shot write; no append mode.
    with path.open("wb") as fh:
        fh.write(new)

    back = path.read_bytes()
    back_sha = hashlib.sha256(back).hexdigest()
    assert back == new
    assert back_sha == hashlib.sha256(old + addition).hexdigest()
    assert back.count(b"\r") == cfg["expected_cr"], (key, back.count(b"\r"))
    if key == "board":
        assert back.count(b"\n") <= 300
    reports.append(f"{key} old_sha={old_sha} new_sha={back_sha} CR={back.count(bytes([13]))} lines={back.count(bytes([10]))} backup={bak.name} PASS")

out = "\n".join(reports) + "\n"
(ROOT / "_r323/lead/four_piece_append.out").write_text(out, encoding="utf-8", newline="\n")
print(out)
