#!/usr/bin/env python3
# R345 four-piece append with exclusive wx backups and readback verification.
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
    "common": "## 2.632 · R17 第 345 轮（2026-12-05）· 移除体 IAT 导入解析与守卫写体调用者\n"
              "本轮静态取证：移除体 0x7d02be..0x7d038e 的两条 IAT 调用解析为 KERNEL32.dll VirtualFree hint 703（0x7e1290）与 HeapFree hint 415（0x7e127c），各 IAT RVA 唯一命中一个导入 thunk 槽，PE 与 TSV 调用字节一致。四个 0xb78b90 写体中仅 0x7cf7e8 与 0x7cfb13 各有三条 E8 直调，0x7cf79c 与 0x7d02be 为零；六个调用者 ret 有界体对 0xb78b88/0xb78b90/0xb78b98 引用与写均为 0，静态不能区分复位路径。免费 HY4 任务 2126 实际 20 轮、2127 实际 22 轮，均申请 80 轮；2127 回收记录有 OVERTIME 8.77 分对 8.0 分预算。主会话 _r345/lead_recompute.txt 全 PASS。证据 _r345/EVIDENCE_R345.md。\n",
    "ledger": "## §1679 · R17 第 345 轮（2026-12-05）· IAT 唯一导入名与守卫写体调用者零差异\n"
              "Q1 H1：0x7d02e2 的 ff1590127e00 经 PE 导入表唯一解析为 KERNEL32.dll VirtualFree，hint 703，thunk RVA 0x793310，hint/name RVA 0x79457e；0x7d034f 的 ff157c127e00 唯一解析为 KERNEL32.dll HeapFree，hint 415，thunk RVA 0x7932fc，hint/name RVA 0x79452e。两槽各唯一命中一个导入项，伪 RVA 0x3e1291/0x3e127d 命中 0。Q2 H2：0xb78b90 四写体中 0x7cf7e8 三调用者 0x7c9406/0x7d0fd8/0x7d101c、0x7cfb13 三调用者 0x7c9484/0x7d0fb6/0x7d33ab，0x7cf79c 与 0x7d02be 调用者 0；六个调用者体 watched globals 写 0。免费 HY4 2126/2127 实际 20/22 轮，2127 有 OVERTIME，复算全 PASS。证据 _r345/EVIDENCE_R345.md。\n",
    "lock": "## YL · R17 第 345 轮（2026-12-05）· 移除体 IAT 解析与守卫写体调用者零差异\n"
            "- Q1 H1：移除体 0x7d02be..0x7d038e 的两条间接调用 0x7d02e2 ff1590127e00 与 0x7d034f ff157c127e00 分别指向 IAT 0x7e1290 和 0x7e127c。导入表复算：0x7e1290 是 KERNEL32.dll VirtualFree，hint 703，thunk RVA 0x793310，hint/name RVA 0x79457e，raw thunk dword 7e457900，raw IAT dword f00c4100；0x7e127c 是 KERNEL32.dll HeapFree，hint 415，thunk RVA 0x7932fc，hint/name RVA 0x79452e，raw thunk dword 2e457900，raw IAT dword 640c4100。两槽各唯一命中一个导入项。\n"
            "- Q1 控制：全语料引用两 IAT 地址共 10 行（0x7c9428、0x7cf6f7、0x7cf706、0x7cfa27、0x7cfaac、0x7cfea9、0x7d02e2、0x7d034f、0x7dce62、0x7dce98）；伪 RVA 0x3e1291 和 0x3e127d 导入槽命中 0；PE 与 TSV 调用字节逐字节一致。不作运行期调用顺序或实际调用断言。\n"
            "- Q2 H2：0xb78b90 四写体中 0x7cf7e8 的 E8 调用者为 0x7c9406/e8dd630000、0x7d0fd8/e80be8ffff、0x7d101c/e8c7e7ffff；0x7cfb13 的 E8 调用者为 0x7c9484/e88a660000、0x7d0fb6/e858ebffff、0x7d33ab/e863c7ffff；0x7cf79c 与 0x7d02be 调用者 0。六个调用者 ret 有界体对 0xb78b88/0xb78b90/0xb78b98 的引用与写均 0。\n"
            "- Q2 控制：四个入口 PE dword 指针 0、TSV lea 载入 0；条目 operand 计数为 0x7cf79c 一条 jne、0x7cf7e8 三条、0x7cfb13 三条、0x7d02be 零条；九处 PE/TSV 锚点一致。静态不能区分复位路径，差异只可能在 callee state 或运行时控制流。\n"
            "- 调度与复算：免费 HY4 任务 2126 申请 80 轮、实际 20 轮、成功且无 OVERTIME；2127 申请 80 轮、实际 22 轮、成功但 wait 记录 OVERTIME 8.77 分对 8.0 分预算。主会话 _r345/lead_recompute.txt 末行 ALL_LEAD_ASSERTIONS_PASS=True；规则 D 以该脚本为准。\n"
            "- 卫生：看板 259 行无需归档；无 gamemd 启动、无整段 detail、无动态推断、无孤儿取证进程，门禁/FACT_INDEX 未改。证据 _r345/EVIDENCE_R345.md。\n",
    "board": "## R345 · 2026-12-05 · 移除体 IAT 解析与守卫写体调用者零差异\n"
             "- Q1 H1：0x7d02e2 ff1590127e00 解析为 KERNEL32.dll VirtualFree hint 703，0x7d034f ff157c127e00 解析为 KERNEL32.dll HeapFree hint 415；两 IAT RVA 各唯一命中导入槽，伪 RVA 命中 0，PE 与 TSV 调用字节一致，不作运行期调用断言。\n"
             "- Q2 H2：0xb78b90 四写体中 0x7cf7e8 与 0x7cfb13 各有三条 E8 调用者，0x7cf79c 与 0x7d02be 零调用者；六个调用者 ret 有界体 watched globals 写 0，静态无法区分复位路径。\n"
             "- 免费 HY4 任务 2126/2127 实际 20/22 轮，均申请 80 轮；2127 有 OVERTIME 记录。主会话 _r345/lead_recompute.txt 全 PASS。看板 259 行无需归档，CR 全保持，无 gamemd 启动、无整段 detail、无动态推断、无孤儿进程，门禁/FACT_INDEX 未改。证据 _r345/EVIDENCE_R345.md。\n",
}

os.makedirs(BASE, exist_ok=True)
stamp = time.strftime("%Y%m%dT%H%M%S")
for key, path in FILES.items():
    raw = open(path, "rb").read()
    old_cr = raw.count(b"\r")
    old_sha = hashlib.sha256(raw).hexdigest()
    assert old_cr == EXP_CR[key], (key, old_cr)
    assert SECTIONS[key].encode("utf-8") not in raw, key
    bak = "%s/R345_%s_%s.bak" % (BASE, key, stamp)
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
