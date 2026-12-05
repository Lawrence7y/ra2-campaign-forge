#!/usr/bin/env python3
# R344 four-piece append with exclusive wx backups and readback verification.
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
    "common": "## 2.631 · R17 第 344 轮（2026-12-05）· 零直调移除体入口与 0x7cf7e8 三调用者写者归属\n"
              "本轮静态取证：0x7d02bd..0x7d038e 移除体入口无 PE dword 指针、无 TSV lea、无 E8/E9 直调（均 0），入口读 0xb78b90 守卫，守卫为 0 时 je 直退；0xb78b90 21 引用中 4 次写均落在 0x7cf7xx/0x7cfe/0x7d03 游戏代码体，0 次 CRT 写。0x7cf7e8 的三条 E8 直调 0x7c9406/0x7d0fd8/0x7d101c 所在 ret 有界体对 0xb78b88/0xb78b90/0xb78b98 引用与字段写均为 0。免费 HY4 卡 2123（12 轮）与 2124（25 轮）均申请 80 轮、无 OVERTIME，主会话规则 D 复算 _r344/lead_recompute.txt 全 PASS。证据 _r344/EVIDENCE_R344.md。\n",
    "ledger": "## §1678 · R17 第 344 轮（2026-12-05）· 移除体入口无静态指针与三调用者无字段写\n"
              "Q1：移除体 0x7d02be..0x7d038e 入口的 PE dword、TSV lea、E8/E9 rel32 引用均为 0，主会话保守裁定 H3（静态入口指针不可得），HY4 2123 按体内两条 IAT 间接调用判 H2（运行期入口候选）；两者共享硬事实。0xb78b90 是游戏态守卫：21 引用、4 写（0x7cf79c/0x7cfb03/0x7cfe08/0x7d0387），CRT 写 0。Q2 H2：0x7cf7e8 三调用者 0x7c9406、0x7d0fd8、0x7d101c 的 ret 有界体均不写数组字段或全局，唯一位移写 0x7d0f8e 是共享体 ebp+0xc 栈槽，非 0xb78b98 字段。免费 HY4 2123/2124 实际 12/25 轮，复算全 PASS。证据 _r344/EVIDENCE_R344.md。\n",
    "lock": "## YK · R17 第 344 轮（2026-12-05）· 移除体入口静态指针缺失与三调用者无字段写\n"
            "- Q1 主会话 H3：0x7d02bd..0x7d038e 移除体入口 0x7d02be 在 PE 全段 little-endian dword 命中 0、TSV lea/operands 命中 0、E8/E9 rel32 目标命中 0；入口 a1908bb700 读 0xb78b90，test 后 0x7d02c5 je 0x7d038e 直接跳过。HY4 2123 以体内两条 IAT 间接调用判 H2（运行期候选），主会话保守取 H3，不把体内 IAT 调用误作入口边。\n"
            "- 0xb78b90 守卫定性：全语料 21 引用、4 写（0x7cf79c、0x7cfb03、0x7cfe08、0x7d0387），写所在体 0x7cf7xx/0x7cfe/0x7d03 均无已知 CRT import 调用，判 GAME_STATE；0xb78b88 8 引用 1 写（0x7cfb08），0xb78b98 13 引用 2 写（0x7cf794、0x7cfe55）。\n"
            "- Q2 H2：0x7cf7e8 三条 E8 直调 0x7c9406/e8dd630000、0x7d0fd8/e80be8ffff、0x7d101c/e8c7e7ffff；三调用者 ret 有界体对 0xb78b88/0xb78b90/0xb78b98 引用与字段写全 0。0x7d0fd8 与 0x7d101c 位于同一体 0x7d0f45..0x7d107c，0x7d0f8e 的 ebp+0xc 栈写是 H1 误报，非 0x14 步长字段。\n"
            "- 锚点：语料 sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，1392706 行失败 0；PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476。0x7d02be/a1908bb700、0x7d02c5/0f84c3000000、三调用者 E8 窗与 TSV 逐字节一致；伪地址 0x7d02bf/0x7d02c6/0x7c9407/0x7d0fd9/0x7d101d 命中均 0。\n"
            "- 调度与复算：免费 HY4 任务 2123 实际 12 轮、2124 实际 25 轮，均申请 80 轮并成功回收，无 OVERTIME；主会话 _r344/lead_recompute.txt 修正内存写分类后 ALL_LEAD_ASSERTIONS_PASS=True，规则 D 以该脚本为准。\n"
            "- 卫生：看板 255 行无需归档；无 gamemd 启动、无整段 detail、无动态推断、无孤儿取证进程，门禁/FACT_INDEX 未改。证据 _r344/EVIDENCE_R344.md。\n",
    "board": "## R344 · 2026-12-05 · 移除体入口无静态指针与三调用者无字段写\n"
             "- Q1 主会话 H3：0x7d02be 的 PE dword、TSV lea、E8/E9 直调均为 0，入口读 0xb78b90 守卫且为 0 时 je 0x7d038e 跳过；HY4 2123 以体内 IAT 间接调用判 H2（运行期候选）。0xb78b90 4 写全在游戏代码体，CRT 写 0。\n"
             "- Q2 H2：0x7cf7e8 三调用者 0x7c9406/0x7d0fd8/0x7d101c 所在体对 watched globals 与 0x14 字段写均 0；0x7d0f8e 的 ebp+0xc 是栈槽误报，0x7d0fd8 与 0x7d101c 同体。\n"
             "- 免费 HY4 任务 2123/2124 实际 12/25 轮，均申请 80 轮并回收，无 OVERTIME；主会话 _r344/lead_recompute.txt 复算全 PASS。看板 255 行无需归档，CR 全保持，无 gamemd 启动、无整段 detail、无动态推断、无孤儿进程，门禁/FACT_INDEX 未改。证据 _r344/EVIDENCE_R344.md。\n",
}

os.makedirs(BASE, exist_ok=True)
stamp = time.strftime("%Y%m%dT%H%M%S")
for key, path in FILES.items():
    raw = open(path, "rb").read()
    old_cr = raw.count(b"\r")
    old_sha = hashlib.sha256(raw).hexdigest()
    assert old_cr == EXP_CR[key], (key, old_cr)
    assert SECTIONS[key].encode("utf-8") not in raw, key
    bak = "%s/R344_%s_%s.bak" % (BASE, key, stamp)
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
print("ALL_FOUR_PIECE_WRITES_OK=True")
