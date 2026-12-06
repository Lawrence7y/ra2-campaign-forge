#!/usr/bin/env python3
# R343 four-piece append with exclusive wx backups and readback verification.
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
    "common": "## 2.630 · R17 第 343 轮（2026-12-05）· CRT 命令行全局双消费者与 0x14 步长双体收口\n"
              "本轮静态取证：0xb78ba8 唯一写 0x7cd89b 来自 GetCommandLineA 结果；两读 0x7d5a77 和 0x7d5ba2 分属 0x7d5a68..0x7d5abf 裁剪体与 0x7d5b79..0x7d5c11 argv 构造体，各自唯一 E8 直调来自 CRT 启动体 0x7cd8c6 与 0x7cd8aa。0x14 步长数组两组访问分属 0x7cf7e8..0x7cfb12（三条直调：0x7c9406/0x7d0fd8/0x7d101c，0x14 相关 7 行，字段 101 行）和 0x7d02be..0x7d038e（直调 0，0x14 相关 2 行，字段 8 行）。主会话更正 E8 rel32 小端解码后重算全部 PASS；证据 _r343/EVIDENCE_R343.md。\n",
    "ledger": "## §1677 · R17 第 343 轮（2026-12-05）· 0xb78ba8 命令行指针双消费者与 0x14 步长双体\n"
              "Q1 H2：0xb78ba8 一写两读，写于 0x7cd89b（GetCommandLineA 后），两读分属 token 裁剪体 0x7d5a68..0x7d5abf 与 argv 构造体 0x7d5b79..0x7d5c11，各自唯一 E8 入口来自 CRT 启动体 0x7cd8c6/e89d810000 与 0x7cd8aa/e8ca820000，非单一对象消费者。Q2 H1：0x14 步长访问分属 0x7cf7e8..0x7cfb12（263 指令，3 条直调）与 0x7d02be..0x7d038e（52 指令，0 条直调），字段与步长序列不同；小体入口落点留 win-main 动态。免费 HY4 卡 2120/2121 各申请 80 轮，主会话规则 D 复算 PASS（含小端 rel32 更正）。证据 _r343/EVIDENCE_R343.md。\n",
    "lock": "## YJ · R17 第 343 轮（2026-12-05）· CRT 命令行全局双消费者与 0x14 步长双体收口\n"
            "- Q1 H2：0xb78ba8 唯一写 0x7cd89b a3a88bb700 在 CRT 启动体 0x7cd80f..0x7cd90b，紧随 0x7cd896 调 GetCommandLineA；两读 0x7d5a77（8b35a88bb700）与 0x7d5ba2（a1a88bb700）分属 0x7d5a68..0x7d5abf 引号/空白裁剪体与 0x7d5b79..0x7d5c11 argv 构造体。两体各唯一直调来自同一 CRT 体：0x7cd8c6 e89d810000、0x7cd8aa e8ca820000。判为命令行字符串处理，非对象状态消费者。\n"
            "- Q2 H1：0x7cfa21/0x7cfa41/0x7cfa5b 属 0x7cf7e8..0x7cfb12（263 指令，E8 直调 0x7c9406/0x7d0fd8/0x7d101c，0x14 行 7、字段行 101）；0x7d02cb/0x7d02e8/0x7d0302 属 0x7d02be..0x7d038e（52 指令，直调 0，0x14 行 2、字段行 8）。两体字段序列不同，共同尾 motif lea eax,[eax+eax*4] 后加减 0x14 证明记录步长 0x14。\n"
            "- 锚点：语料 sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，1392706 行失败 0；PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476。0x7cd89b/a3a88bb700、0x7d5a77/8b35a88bb700、0x7d5ba2/a1a88bb700、0x7cfa21/8b0d888bb700、0x7d02cb/8b0d888bb700 逐字节复核。\n"
            "- 调度与复算：免费 HY4 任务 2120、2121 均申请 80 轮并交付 _r343/cardA/result.txt 与 _r343/cardB/result.txt；wait_subagents 因子代理长时间未收尾而阻塞，辅助等待进程已由主会话终止，按未正常回收如实记录，未收到正式 OVERTIME 标记。主会话 _r343/lead_recompute.txt 更正 E8 rel32 小端解码后 CORRECTED_ALL_LEAD_ASSERTIONS_PASS=True，0x7cf6b1 唯一调用者 0x7cd868 与 R342 一致。\n"
            "- 卫生：看板 251 行无需归档；无 gamemd 启动、无整段 detail、无动态推断、无孤儿取证进程，门禁/FACT_INDEX 未改。证据 _r343/EVIDENCE_R343.md。\n",
    "board": "## R343 · 2026-12-05 · CRT 命令行全局双消费者与 0x14 步长双体\n"
             "- Q1 H2：0xb78ba8 唯一写 0x7cd89b 接 GetCommandLineA；两读 0x7d5a77/0x7d5ba2 分属裁剪体 0x7d5a68..0x7d5abf 与 argv 构造体 0x7d5b79..0x7d5c11，各自唯一 E8 来自 CRT 体 0x7cd8c6/0x7cd8aa。\n"
             "- Q2 H1：0x14 步长两组分属 0x7cf7e8..0x7cfb12（3 条直调，字段 101 行）与 0x7d02be..0x7d038e（直调 0，字段 8 行），步长 motif lea eax,[eax+eax*4] 加/减 0x14 一致但字段序列不同。\n"
             "- 免费 HY4 卡 2120/2121 均申请 80 轮并交付结果；wait_subagents 阻塞未正常回收，辅助等待进程已终止；主会话更正 E8 rel32 小端解码后复算全 PASS，0x7cf6b1 仍唯一由 0x7cd868 调用。看板 251 行无需归档，CR 全保持，无 gamemd 启动、无整段 detail、无动态推断、无孤儿进程，门禁/FACT_INDEX 未改。证据 _r343/EVIDENCE_R343.md。\n",
}

os.makedirs(BASE, exist_ok=True)
stamp = time.strftime("%Y%m%dT%H%M%S")
for key, path in FILES.items():
    raw = open(path, "rb").read()
    old_cr = raw.count(b"\r")
    old_sha = hashlib.sha256(raw).hexdigest()
    assert old_cr == EXP_CR[key], (key, old_cr)
    assert SECTIONS[key].encode("utf-8") not in raw, key
    bak = "%s/R343_%s_%s.bak" % (BASE, key, stamp)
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
