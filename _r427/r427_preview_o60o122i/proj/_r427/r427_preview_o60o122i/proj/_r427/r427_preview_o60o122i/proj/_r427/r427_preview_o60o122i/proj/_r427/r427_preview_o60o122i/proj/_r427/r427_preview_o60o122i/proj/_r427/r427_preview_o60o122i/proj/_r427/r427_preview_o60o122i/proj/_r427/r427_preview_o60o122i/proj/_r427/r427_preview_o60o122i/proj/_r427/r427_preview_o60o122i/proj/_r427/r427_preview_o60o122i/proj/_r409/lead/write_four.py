#!/usr/bin/env python3
"""R409 four-piece append with pre/post SHA+CR assertions and a single write per file."""
import hashlib
import os

BASE = "/home/t628/projects/ra2-campaign-forge/"

def E(s):
    return s.encode("utf-8")

SPEC = {
    "common": dict(
        path="lead/next_re_20261117_r14/R14_COMMON.md", mode="ab", cr=1081, cr_after=1081,
        sha="e521b1090d78bb751e5043d75fc6d40b3209419a688f9ebc000faaac4ed7feb1",
        section=E(
            "## 2.696\n\n"
            "- R409 静态主攻双卡（任务2348 Card A / 任务2349 Card B，HY4-free 请求80轮，实际44/20轮，无 OVERTIME）：0xa83d10 RVA 0x683d10 落入 .data 虚拟区但超出 rawsize（delta 0x271d10 > 0x6c000）→加载期 BSS 零填充，初值 0x00000000；字节签名 b9 10 3d a8 00 命中 114（disasm_lite 按指令边界仅 1，为口径差异），反控 0xa83d11 命中 0；三处 0x7207f0 E8 call 前最后 ecx 写均为 mov ecx,0xa83d10，裁定 H1（.data BSS 全局容器对象本体），H2/H3/H4 排除。\n"
            "- R409 0x408610..0x4087df 窗口 464B/148条指令，sha 320c5f19...a8577：imul 实在 0x40879e(imul eax,edx)与 0x4087aa(imul eax,ecx)，0x4087b6 为 mov [ebx+0x14],eax；因子 0x40879b [ebx+0x10] * 0x40878e word[esi+2] * 0x4087a1 dword[esi+4]，[ebx+4] 仅写 1(0x408760 tag=0x11)/写 0(0x40877b tag=1)，前者经 0x4087b9 je → 0x4087c0 sar eax,2 后 0x4087c3 写入，后者直写不 sar；窗口内 [ebx+0x14] 写 3 处（0x408798/0x4087b6/0x4087c3）。\n"
        )),
    "led": dict(
        path="lead/GOAL_THREE_TARGETS_20261018.md", mode="ab", cr=337, cr_after=337,
        sha="64001759effa9eff356e72100875ec7397a92d32cc46dd49525a3550abb9eb21",
        section=E(
            "## §1743\n\n"
            "- R409 从静态字节确认 0xa83d10 为 .data BSS 全局对象本体：初值零，114 处 mov ecx,立即数，三处 0x7207f0 call 的 this 均取该全局；字段 +4/+8 各 7 处读，+0x10/+0x12 分别 3/4 处字节写，+0x3c 1 处 dword 写，未见 +0x18/+0x24 直接写。\n"
            "- R409 更正 0x408610 fmt 分支下游计算：imul 在 0x40879e/0x4087aa，0x4087b6 是普通写；[ebx+4]=1 触发 sar eax,2，=0 不触发；tag=0x11 → (2*nChannels*nSamplesPerSec)>>2，tag=1 → (wBitsPerSample/8)*nChannels*nSamplesPerSec。\n"
        )),
    "lock": dict(
        path="lead/LEAD_LOCK", mode="ab", cr=137, cr_after=137,
        sha="7bc5e8ffd1cbfe4000cbc2595f5339e646c9913e1bcc7614da4c32080a447e07",
        section=E(
            "\n## AAX · R17 第 409 轮（2026-12-06）· 0xa83d10 BSS 对象本体与 fmt 分支 imul 链双实证\n\n"
            "- 任务2348(Card A，HY4-free 请求80/实际44轮，4.3min，无OVERTIME)：H1，0xa83d10 落 .data BSS（delta 0x271d10 > raw 0x6c000）初值 0；b9 10 3d a8 00 字节签名 114 处/反控 0xa83d11 命中 0；三处 0x7207f0 E8 call 前最后 ecx 写均为该全局。\n"
            "- 任务2349(Card B，HY4-free 请求80/实际20轮，1.87min，无OVERTIME)：H2（更正表达式），窗口 0x408610..0x4087df sha 320c5f19...a8577；imul 在 0x40879e/0x4087aa，[ebx+4] 仅写 1/0，前者 sar eax,2 后者不 sar，[ebx+0x14] 写 3 处（0x408798/0x4087b6/0x4087c3）。\n"
            "- 主会话 _r409/lead/recompute.py、recompute2.py 独立复算通过：exe sha 73201cc0...3476；纠正 disasm_lite 按指令边界漏报 114→1（采用字节锚点 114），卡面 imul 位置错误已更正；看板 252 行无需归档；wx 备份+SHA/CR 断言写入§2.696/§1743/AAX 第409轮/R409 记录；五项CR OK(1081/137/337/0/2952)。未启动gamemd.exe、未整段detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。\n"
        )),
    "board": dict(
        path="lead/next_re_20261117_r14/STATUS_BOARD.md", mode="ab", cr=0, cr_after=0,
        sha="0e5e1ab68b4fa7acd9e3768e963d51626d4d26b10026c1676b2316f80d6c7a72",
        section=E(
            "## R409（2026-12-06）0xa83d10 BSS 对象本体与 fmt 分支 imul 链双实证\n\n"
            "- 任务2348(Card A HY4-free请80/实际44轮，无OVERTIME)：H1，0xa83d10 落 .data BSS（delta 0x271d10 > raw 0x6c000）初值零；b9 10 3d a8 00 字节签名 114/反控 0；三处 0x7207f0 call 的 ecx 均来自该全局。\n"
            "- 任务2349(Card B HY4-free请80/实际20轮，无OVERTIME)：H2（更正），窗口 0x408610..0x4087df sha 320c5f19...a8577；imul 在 0x40879e/0x4087aa，0x4087b6 为 mov，[ebx+4]=1 触发 sar、=0 不触发，[ebx+0x14] 写 3 处（0x408798/0x4087b6/0x4087c3）。\n"
            "- 主会话独立复算通过，纠正 disasm_lite 漏报 114→1 与 imul 位置；看板 252 行无需归档；五项CR OK(1081/137/337/0/2952)。未启动gamemd.exe、未整段detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。\n"
        )),
}

for tag, s in SPEC.items():
    p = BASE + s["path"]
    old = open(p, "rb").read()
    assert hashlib.sha256(old).hexdigest() == s["sha"], (tag, "old sha mismatch")
    assert old.count(b"\r") == s["cr"], (tag, "old CR mismatch")
    assert old.endswith(b"\n"), (tag, "no trailing LF")
    assert b"\r" not in s["section"], (tag, "section has CR")
    new = old + s["section"]
    assert new.count(b"\r") == s["cr_after"], (tag, "new CR mismatch")
    with open(p, s["mode"]) as f:
        f.write(s["section"])
        f.flush()
        os.fsync(f.fileno())
    chk = open(p, "rb").read()
    assert chk == new, (tag, "readback mismatch")
    assert chk.count(b"\r") == s["cr_after"], (tag, "readback CR mismatch")
    print(tag, "OK", "CR", chk.count(b"\r"), "LF", chk.count(b"\n"),
          "sha256", hashlib.sha256(chk).hexdigest())
