#!/usr/bin/env python3
"""R346 four-piece append with exclusive wx backups and readback verification."""
import hashlib, os, time

ROOT = "/home/t628/projects/ra2-campaign-forge"
BASE = ROOT + "/R17_LEAD_BASELINE"
FILES = {
    "common": ROOT + "/lead/next_re_20261117_r14/R14_COMMON.md",
    "ledger": ROOT + "/lead/GOAL_THREE_TARGETS_20261018.md",
    "lock": ROOT + "/lead/LEAD_LOCK",
    "board": ROOT + "/lead/next_re_20261117_r14/STATUS_BOARD.md",
}
EXP_CR = {"common": 1081, "ledger": 337, "lock": 137, "board": 0}
SECTIONS = {
    "common": "## 2.633 · R17 第 346 轮（2026-12-05）· 0x7c9484 调用体与三个写体 API 角色\n"
              "本轮静态取证：0x7c9484 所在严格 ret 有界体为 0x7c946e..0x7c94bb，共 30 行；三条直接 E8 出边为 0x7cd9f5、0x7cfb13、0x7cda56，0x7c94b3 有一条经 0x7e1278 的 HeapAlloc 间接调用，tracked globals 与 vtable immediate 写均为 0。按卡面规则 H1 仅由分配器调用支撑，不声称对象状态构建或运行期并发执行。三个写体中只有 0x7cf7e8..0x7cfb12 含唯一 IAT HeapFree 调用并伴两条 mov 式字段写；另外两体无 IAT 调用且仅 guard clear。免费 HY4 2129 实际 51 轮带 OVERTIME、2130 实际 15 轮无超时，主会话复算 28/28 PASS。证据 _r346/EVIDENCE_R346.md。\n",
    "ledger": "## §1680 · R17 第 346 轮（2026-12-05）· 调用体分配器边与写体 IAT 差异\n"
              "Q1 卡面 H1、窄义裁定：0x7c9484 的体 0x7c946e..0x7c94bb 共 30 行，直接边 0x7c947e/0x7c9484/0x7c948d，唯一 IAT 边 0x7c94b3 ff1578127e00 解析为 KERNEL32.dll HeapAlloc hint 409；0xb78b88/0xb78b90/0xb78b98 引用与写全 0。H1 依据只是分配器调用，不等于 field-0x50 对象构造。Q2：0x7cf79c/0x7cf7e8/0x7cfb13 三体 7/264/275 行；仅第二体 0x7cfaac 唯一解析 HeapFree hint 415，写 0xb78b90 与 0xb78b88 各一条 mov；另两体无 IAT 且只写 0xb78b90 为 0。跨家族审计 2131 等待超时未回收，不采信结论。证据 _r346/EVIDENCE_R346.md。\n",
    "lock": "## YM · R17 第 346 轮（2026-12-05）· 调用体 HeapAlloc 边与三写体 API 角色\n"
            "- Q1 卡面 H1、窄义裁定：0x7c9484 e88a660000 call 0x7cfb13 位于严格体 0x7c946e..0x7c94bb，共 30 行，前驱 ret 0x7c946d，入口唯一解码入边 0x7c944d e81c000000。三条直接出边为 0x7c947e e872450000 到 0x7cd9f5、0x7c9484 e88a660000 到 0x7cfb13、0x7c948d e8c4450000 到 0x7cda56；唯一间接调用 0x7c94b3 ff1578127e00 经导入表唯一解析为 KERNEL32.dll HeapAlloc hint 409。\n"
            "- Q1 控制：体内 0xb78b88、0xb78b90、0xb78b98 引用与写全 0，vtable immediate 命中与写全 0；0x7cfb13 三调用者为 0x7c9484、0x7d0fb6、0x7d33ab。假 E8 目标 0x7c9485、0x7cfb14、0x7d02bf、0x7d02c6 命中 0。H1 只由 HeapAlloc 边支撑，不声称对象构造或运行期同时执行。\n"
            "- Q2 H2：三写体 0x7cf79c..0x7cf7bc、0x7cf7e8..0x7cfb12、0x7cfb13..0x7cfe1b 分别 7、264、275 行。仅第二体含 IAT 调用 0x7cfaac ff157c127e00 指向 0x7e127c，唯一解析 KERNEL32.dll HeapFree hint 415；其字段写为 0x7cfb03 a3908bb700 与 0x7cfb08 8935888bb700。第一、三体无 IAT 调用，写签名均为 8325908bb70000 对 0xb78b90 的 guard clear。\n"
            "- 调度与复算：免费 HY4 任务 2129 申请 80 轮、实际 51 轮、成功但 wait 记 OVERTIME 12.02 分对 8.0 分预算；2130 申请 80 轮、实际 15 轮、成功且无 OVERTIME；跨家族审计 2131 申请 65 轮但 wait 420 秒被终止且无结论，不采信。主会话 _r346/lead_recompute_full.txt 共 28 正控、0 负控，ALL_LEAD_ASSERTIONS_PASS=True。\n"
            "- 卫生：看板先归档最早两段；无 gamemd 启动、无整段 detail、无动态推断、无孤儿取证进程，门禁/FACT_INDEX 未改。证据 _r346/EVIDENCE_R346.md。\n",
    "board": "## R346 · 2026-12-05 · 调用体 HeapAlloc 边与三写体 API 角色\n"
             "- Q1 窄义 H1：0x7c9484 严格体 0x7c946e..0x7c94bb 共 30 行，三直接 E8 出边，唯一间接调用 0x7c94b3 经 0x7e1278 解析为 HeapAlloc；tracked globals 与 vtable immediate 全 0。H1 仅由分配器调用支撑，不声称对象构造。\n"
             "- Q2 H2：三写体行数 7/264/275；仅第二体 0x7cfaac 唯一解析 HeapFree，并有两条 mov 式字段写；另两体无 IAT 且仅 guard clear。\n"
             "- 免费 HY4 2129/2130 实际 51/15 轮，2129 有 OVERTIME；2131 审计 wait 超时未回收，不采信。主会话复算 28/28 PASS。看板先归档两段，CR 全保持，无 gamemd 启动、无整段 detail、无动态推断、无孤儿进程，门禁/FACT_INDEX 未改。证据 _r346/EVIDENCE_R346.md。\n",
}

os.makedirs(BASE, exist_ok=True)
stamp = time.strftime("%Y%m%dT%H%M%S")
for key, path in FILES.items():
    raw = open(path, "rb").read()
    old_cr = raw.count(b"\r")
    old_sha = hashlib.sha256(raw).hexdigest()
    assert old_cr == EXP_CR[key], (key, old_cr)
    assert SECTIONS[key].encode("utf-8") not in raw, key
    bak = "%s/R346_%s_%s.bak" % (BASE, key, stamp)
    fd = os.open(bak, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    with os.fdopen(fd, "wb") as f:
        f.write(raw)
    assert hashlib.sha256(open(bak, "rb").read()).hexdigest() == old_sha
    new = raw + SECTIONS[key].encode("utf-8")
    with open(path, "wb") as f:
        f.write(new)
    back = open(path, "rb").read()
    assert back == new
    assert back.count(b"\r") == old_cr, (key, back.count(b"\r"))
    assert SECTIONS[key].encode("utf-8") in back
    print("WRITE_OK %s old_sha=%s new_cr=%d backup=%s" % (key, old_sha, back.count(b"\r"), os.path.basename(bak)))
board_lines = open(FILES["board"], "rb").read().count(b"\n")
assert board_lines <= 300, board_lines
print("BOARD_LINES=%d" % board_lines)
print("ALL_FOUR_PIECE_WRITES_OK=True")
