#!/usr/bin/env python3
"""R508 four-piece append with write discipline:
wx backup -> assert old sha256 + CR -> one-shot write -> read-back verify.
Sections: R14_COMMON 2.796 / LEDGER 1842 / LEAD_LOCK AER? -> next code / STATUS_BOARD R508.
Expected CR before+after: R14 1081, LEDGER 337, LOCK 137, BOARD 0, ARCHIVE 2952.
"""
import hashlib, os, sys, datetime
from pathlib import Path

ROOT = Path("/home/t628/projects/ra2-campaign-forge")
BD = ROOT / "lead/next_re_20261117_r14"
BASE = BD / "R17_LEAD_BASELINE"
FILES = {
    "R14": BD / "R14_COMMON.md",
    "LED": ROOT / "lead/GOAL_THREE_TARGETS_20261018.md",
    "LOCK": ROOT / "lead/LEAD_LOCK",
    "BOARD": BD / "STATUS_BOARD.md",
    "ARCHIVE": BD / "BOARD_ARCHIVE.md",
}
EXPECT_CR = {"R14": 1081, "LED": 337, "LOCK": 137, "BOARD": 0, "ARCHIVE": 2952}

# Filled from actual measured round results before running (edit these strings).
SECTIONS = {
"R14": """
## 2.796（R508 · 2026-12-07 · 0x7cda56 临界区 IAT 实证与 0x69e580 断链裁定）
- 两张 HY4-free 执行卡：任务 2668（S508-R508-A，请 80/实 40轮6.52分，_r508/cardA/ 四件套）与任务 2669（S508-R508-B，请 80/实 17轮3.40分，_r508/cardB/ 四件套）。两卡均无 OVERTIME（wait_subagents 回执确认）。
- A 卡：0x7c8e17 与 0x7c9430 均为 6 指令 cdecl 薄 thunk，分别以 push 1 与 push [0xb782c4] 转到 0x7c9442；0x7c9442 调度核比较 [esp+4] 与 -0x20，经 0x7c946e 的 [0x87c584] 上界检查后依次调用 0x7cd9f5/0x7cfb13/0x7cda56。0x7cda56 内 ff15 [0x7e11ec] 经 pefile 独立解析为 KERNEL32!LeaveCriticalSection，卡内首版 raw E8 rel32 口径 0/0 为缺陷，末版修正为 54/55，与主会话纯字节一致。
- 主会话有界 detail 复算订正 A 卡假阴性：0x7cd9f5 完整窗口为临界区数组懒初始化加 Enter 例程，全局表基 0x87c2a8（4 字节步进），push 0x18 经 0x7c9430 分配 0x18 字节对象，0x7cda38 mov [esi],edi 写入表项，IAT 0x7e11f4=InitializeCriticalSection、0x7e11e8=EnterCriticalSection。R507 的“堆分配加缓存”在字节层部分成立，但对象语义应订正为 Win32 临界区而非游戏对象；0x7cda56 由“间接透传”收敛为确定 LeaveCriticalSection。A 卡首版 global_write_sites=0 为假阴性，末版自行修正为 1（0x7cda38），与主会话一致。
- B 卡：H1 单链可达拒绝、H2 断链确认——0x4aef71 调 0x69e740（e8 caf71e00）而非 0x69e580，0x4aef7c..0x4af277 内 eax 首槽写=0，0x7e2104/0x7e2070 写基址为入参 esi。0x69e7e0 链显示 0x69e580 返回 eax 仅作表基、ecx 来自 [esp+8] 索引、24 字节步进、16 位字段拷贝到 [ebx]/[ebx+4]/[ebx+8]，与 0x4aef7c 无 eax 传播。全 .text C7 口径 0x7e2104=41/0x7e2070=40/成对 40 组，订正 R507“十次成对写”为全段多族集合而非单段。0x004f4480 三 call 0x6d3d10（0x4f44df/0x4f44f4/0x4f4515，push 0/1/2，全局 0x88731c/0x887324），函数体内 0x8872fc/0x88732c 引用=0，H4 模式互斥静态不可判；三族分离 H3 成立。
- 主会话复算：_r508/main_recompute.json 6/6 PASS（纯字节 E8 入站 0x7c9430=54/0x7cd9f5=55/0x7c8e17=2832/0x69e580=5/0x004f4480=26/0x6d3d10=3，模式 fc728800=31/2c738800=16，错锚与 deadbeef 负控 0）；_r508/main_disasm_check.json 8/8 PASS（临界区数组、IAT 符号、断链与三站点逐指令复核）。未改 EXE/FACT_INDEX/check_disc.py/判据，未启动 gamemd.exe，无整段 detail，无孤儿。
""".lstrip("\n"),
"LED": """
## §1842（R508 · 2026-12-07 · 临界区数组 IAT 实证与 eax 断链）
- task 2668（HY4-free，请 80/实 40轮6.52分，_r508/cardA/ 四件套）与 task 2669（HY4-free，请 80/实 17轮3.40分，_r508/cardB/ 四件套）交付；两卡均无 OVERTIME。
- A 卡：0x7c8e17/0x7c9430 为 6 指令薄 thunk 转 0x7c9442；0x7cda56 的 0x7e11ec 经 pefile 解析为 KERNEL32!LeaveCriticalSection，卡内首版 raw E8 0/0 为缺陷，末版修正为 54/55，与主会话一致。
- 主会话订正：0x7cd9f5 是临界区数组懒初始化加 Enter（表基 0x87c2a8、4 字节步进、0x18 字节 CS、0x7cda38 mov [esi],edi 写表项、IAT InitializeCriticalSection/EnterCriticalSection）；A 卡 global_write_sites=0 为假阴性。R507“堆分配加缓存”订正为 Win32 临界区语义。
- B 卡：0x4aef71 调 0x69e740 而非 0x69e580，eax 首槽写=0，H1 拒绝 H2 断链确认；0x69e7e0 为 16 位字段表到 32 位输出结构的 24 字节步进拷贝；全 .text 成对写 41/40/40 组订正 R507 单段口径；0x004f4480 三站点 push 0/1/2 用全局 0x88731c/0x887324，模式槽 0x8872fc/0x88732c 函数内引用=0，H4 静态不可判，H3 三族分离成立。
- 主会话复算 main_recompute.json 6/6、main_disasm_check.json 8/8 PASS；看板归档 R408/R409 两段后追加 R508；四件套 wx 备份加 sha/CR/LF 断言，CR 1081/337/137/0/2952 不变。
""".lstrip("\n"),
"LOCK": """
## AES · R17 第 508 轮（2026-12-07）· 临界区数组 IAT 实证与 0x69e580 断链
- 本轮主攻 gamemd.exe 静态：两张 HY4-free 执行卡 2668（请 80/实 40轮6.52分，_r508/cardA/）与 2669（请 80/实 17轮3.40分，_r508/cardB/）完成独立取证，均无 OVERTIME。
- A 卡结论：0x7c8e17/0x7c9430 为 6 指令薄 thunk 转 0x7c9442；0x7cda56 内 0x7e11ec 为 KERNEL32!LeaveCriticalSection；0x7cfb13 两全局读 0xb78b94/0xb78b8c。卡内首版 raw E8 0/0 为缺陷，末版修正为 54/55，与主会话一致。
- 主会话订正 A 卡假阴性并给出重大语义订正：0x7cd9f5 是临界区数组懒初始化加 Enter（全局表基 0x87c2a8、4 字节步进、0x18 字节 CRITICAL_SECTION 经 0x7c9430 分配、0x7cda38 写表项、IAT InitializeCriticalSection/EnterCriticalSection）；R507 的游戏对象堆分配定性订正为 Win32 临界区。
- B 卡结论：0x4aef71 调 0x69e740 非 0x69e580，0x4aef7c..0x4af277 eax 首槽写=0，H1 拒绝 H2 断链确认；三族分离 H3 成立；全 .text 成对写 41/40/40 组订正 R507 单段口径；0x004f4480 三站点 push 0/1/2 用 0x88731c/0x887324，模式槽函数内引用=0，H4 静态不可判。
- 主会话复算 main_recompute.json 6/6 与 main_disasm_check.json 8/8 PASS；未改 EXE/FACT_INDEX/check_disc.py/判据；未启动 gamemd.exe；无整段 detail；无孤儿。
""".lstrip("\n"),
"BOARD": """
## R508（2026-12-07）静态主攻：临界区数组 IAT 实证与 0x69e580 断链
- 2668 A（HY4-free，请80/实40轮6.52分，_r508/cardA/ 四件套）与 2669 B（HY4-free，请80/实17轮3.40分，_r508/cardB/ 四件套）均无 OVERTIME。
- 主会话有界 detail 订正 R507：0x7cd9f5 是临界区数组懒初始化加 Enter（表基 0x87c2a8、4 字节步进、0x18 字节 CRITICAL_SECTION、0x7cda38 写表项、IAT InitializeCriticalSection/EnterCriticalSection）；0x7cda56 收敛为 LeaveCriticalSection（0x7e11ec），A 卡 global_write_sites=0 为假阴性；raw E8 首版 0/0 末版修正为 54/55 与主会话一致。
- B 卡：0x4aef71 调 0x69e740 非 0x69e580，eax 首槽写=0，H1 拒绝 H2 断链；全 .text 成对写 41/40/40 组订正 R507 单段口径；0x004f4480 三站点 push 0/1/2 用 0x88731c/0x887324，0x8872fc/0x88732c 函数内引用=0，H4 不可判，H3 三族分离成立。
- 主会话 main_recompute.json 6/6、main_disasm_check.json 8/8 PASS；看板先归档 R408/R409 两段后追加本轮；四件套 wx 备份加 sha/CR/LF 断言；未改 EXE/FACT_INDEX/check_disc.py/判据；未启动 gamemd.exe；无整段 detail；无孤儿。
""".lstrip("\n"),
}

def sha(b):
    return hashlib.sha256(b).hexdigest()

def cr(b):
    return b.count(b"\r")

def wx_backup(path, tag):
    os.makedirs(BASE, exist_ok=True)
    stamp = datetime.datetime.now().strftime("%Y%m%dT%H%M%S")
    dst = BASE / f"{stamp}_R508_FOURPIECE_{tag}.bak"
    raw = path.read_bytes()
    with dst.open("xb") as f:
        f.write(raw)
    return dst, sha(raw)

def main():
    plan = {}
    for k, p in FILES.items():
        raw = p.read_bytes()
        assert cr(raw) == EXPECT_CR[k], f"{k} CR expected {EXPECT_CR[k]} got {cr(raw)}"
        if k == "ARCHIVE":
            continue  # CR-only invariant check, no append this round
        assert "PLACEHOLDER" not in SECTIONS[k], f"{k} placeholder not filled"
        sec = SECTIONS[k].encode("utf-8")
        # LF-only sections for all targets (CR invariant unchanged)
        assert b"\r" not in sec, f"{k} section contains CR"
        plan[k] = (p, raw, sec)
        if k == "BOARD":
            nl = raw.count(b"\n") + sec.count(b"\n")
            assert nl <= 300, f"board line overflow: {nl}"
    backups = {}
    for k, (p, raw, sec) in plan.items():
        backups[k] = wx_backup(p, k)
        assert sha(backups[k][0].read_bytes()) == backups[k][1] == sha(raw)
    for k, (p, raw, sec) in plan.items():
        with p.open("wb") as f:
            f.write(raw + sec)
    for k, (p, raw, sec) in plan.items():
        now = p.read_bytes()
        assert now == raw + sec, f"{k} readback mismatch"
        assert cr(now) == EXPECT_CR[k], f"{k} CR drift"
    board_lines = (FILES["BOARD"].read_bytes()).count(b"\n")
    print("R508_FOURPIECE_OK", "board_lines", board_lines,
          {k: sha(v[0].read_bytes())[:12] for k, v in plan.items()},
          "backups", {k: os.path.basename(v[0].name) for k, v in backups.items()})

if __name__ == "__main__":
    main()
