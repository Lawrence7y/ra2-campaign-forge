#!/usr/bin/env python3
"""R366 four-piece append with wx backups, sha/CR assertions, single write, readback."""
from pathlib import Path
import hashlib, datetime

ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / "lead/next_re_20261117_r14"
BACKUP = BASE / "R17_LEAD_BASELINE"
STAMP = datetime.datetime.now().strftime("%Y%m%dT%H%M%S")
TARGETS = {
    "R14": (BASE / "R14_COMMON.md", 1081),
    "GOAL": (ROOT / "lead/GOAL_THREE_TARGETS_20261018.md", 337),
    "LOCK": (ROOT / "lead/LEAD_LOCK", 137),
    "BOARD": (BASE / "STATUS_BOARD.md", 0),
}
NAMES = {"R14": "R14_COMMON.md", "GOAL": "GOAL_THREE_TARGETS_20261018.md", "LOCK": "LEAD_LOCK", "BOARD": "STATUS_BOARD.md"}

R14 = """

## 2.653

- R366 static main attack: task 2202 (HY4 free, 80 requested turns, 15 harness turns, 13 self-reported, [OVERTIME 2.63 min vs 2 min wait budget]) delivered _r366/cardA; lead recompute _r366/lead/lead_recompute_cardA.txt passed 20/20. From 988 class records, 954 are parseable and PE-mapped. R365 equality counts reproduce exactly: vt-4==col 866, col+12==td 954, td+0==vftable 954, triple 866. The 88 residual records all pass the COL-shaped chain but fail vt-4==recorded col. Their 88 distinct vt-4 dwords are members of no recorded COL_va set: all-valid 0/88, H2-pass 0/88, all-parseable 0/88. All 88 dwords satisfy X+12==some recorded td and td+0==vftable. Verdict H3: unrecorded COL-like structures, not aliases of another recorded class COL. No run-time identity is claimed.
- R366 task 2203 (HY4 free, 80 requested turns, 46 harness turns, 24 self-reported, [OVERTIME 14.78 min vs 2 min wait budget]) delivered _r366/cardB; lead recompute _r366/lead/lead_recompute_cardB.txt passed 44/44. The full-text disasm_lite scan reproduced 792 exact references to 0x7b46f0 (call 766, jmp 25, push 1) with two fake controls at zero. All 24 thin E9 thunks were located, each loading a distinct global ecx base and each referenced by a push-immediate address site; no direct E8 or FF/2 call targets any thunk. Verdict H1 accepted: the 24 thunks feed the shared helper 0x7c978a through push-argument calls. Lead corrected the card wording on the helper count: 51 is a raw overlapping-caller-window occurrence count, not a unique-site count. Independent recomputation finds 27 unique calls to 0x7c978a inside the caller windows and 16 strict push thunk; call 0x7c978a; pop ecx; ret sequences across the whole .text scan. See _r366/lead/CARD_B_LEAD_CORRECTION.md.
- Hygiene: all numbers measured from disk; no gamemd launch, no dynamic inference, no whole-text detail disassembly, no gate/FACT_INDEX edit, no orphan forensic processes. Board had 249 lines before append, so no archival was needed.
"""

GOAL = """

## §1700

- R366 静态主攻任务 2202（HY4 free，申请 80 轮，harness 15 轮，自报 13 轮，等待预算 2 分钟对实测 2.63 分钟标记 OVERTIME）交付 _r366/cardA 判 H3；主会话复算 _r366/lead/lead_recompute_cardA.txt 20/20 PASS。988 条类记录中 954 条可解析并 PE 映射。R365 等式原样复现：vt-4==col 866、col+12==td 954、td+0==vftable 954、三重 866。88 条 residual 均满足 COL 形态链但 vt-4 不等于本记录 col；其 88 个互异 vt-4 dword 对全部已记录 COL 集合的成员数均为 0（all-valid 0/88、H2-pass 0/88、all-parseable 0/88），且 88/88 满足 X+12==某记录 td 与 td+0==vftable。裁定为未记录的 COL 形结构，而非其他记录 COL 的别名；未作运行时身份推断。
- R366 任务 2203（HY4 free，申请 80 轮，harness 46 轮，自报 24 轮，等待预算 2 分钟对实测 14.78 分钟标记 OVERTIME）交付 _r366/cardB 判 H1；主会话复算 _r366/lead/lead_recompute_cardB.txt 44/44 PASS。全段 disasm_lite 复现 0x7b46f0 精确引用 792=766 call+25 jmp+1 push，两个假控零命中。24 个 E9 薄跳板全部定位，各加载不同全局 ecx 基址，且均有 push 立即数地址引用；无任何 E8 或 FF/2 直接调用。H1 接受：24 个薄跳板经 push 参数调用共享辅助函数 0x7c978a。主会话更正卡片辅助函数计数措辞：51 是重叠调用方窗口的原始出现次数，不是唯一站点数；独立复算得到窗口内 27 个唯一 0x7c978a 调用、全段 16 处严格 push thunk; call 0x7c978a; pop ecx; ret 序列。更正见 _r366/lead/CARD_B_LEAD_CORRECTION.md。
- 卫生：全部数字实测；未启动 gamemd、未做动态推断、未对整段 .text 开 detail、未改门禁/FACT_INDEX、无孤儿取证进程。看板 249 行，未触发归档。
"""

LOCK = """

## ZG · R17 第 366 轮（2026-12-06）· RTTI 残额 COL 别名证伪与 E9 薄跳板共享调用裁定
R366 静态主攻回答两个具体问题。其一，R365 的 88 条 residual 类记录中，vt-4 指向的 COL 形地址是否为 symbols.json 其他类已记录 col_va 的别名；其二，R365 发现的 24 个 mov ecx,global 加 E9 薄跳板的静态调用方与全局基址为何，能否由字节证据分类。免费 HY4 执行卡 2202（申请 80 轮，harness 15 轮，自报 13 轮，等待 2.63 分钟对 2 分钟预算标记 OVERTIME）交付 _r366/cardA 判 H3；主会话独立复算 _r366/lead/lead_recompute_cardA.txt 20/20 PASS。954 条有效记录中 vt-4==col 866、col+12==td 954、td+0==vftable 954、三重 866；88 条 residual 的 88 个互异 vt-4 dword 对 all-valid、H2-pass、all-parseable 三个已记录 COL 集合的成员数全为 0，且 88/88 均满足 X+12==某记录 td 与 td+0==vftable，故为未记录的 COL 形结构而非别名。免费 HY4 执行卡 2203（申请 80 轮，harness 46 轮，自报 24 轮，等待 14.78 分钟对 2 分钟预算标记 OVERTIME）交付 _r366/cardB 判 H1；主会话独立复算 _r366/lead/lead_recompute_cardB.txt 44/44 PASS。0x7b46f0 精确引用 792=call 766+jmp 25+push 1，假控零命中；24 个 E9 薄跳板各加载不同全局 ecx 基址且各有 push 立即数地址引用，无 E8 或 FF/2 直接调用。H1 裁定依据为 24 个薄跳板经 push 参数调用共享辅助函数 0x7c978a；主会话更正卡片中 51 的措辞，该数为重叠调用方窗口原始出现次数，独立复算得到窗口内 27 个唯一 0x7c978a 调用与全段 16 处严格 push thunk; call 0x7c978a; pop ecx; ret 序列，见 _r366/lead/CARD_B_LEAD_CORRECTION.md。产物落在项目根 _r366/，Card B 原始沙盒副本位于 lead/next_re_20261117_r14/_r366/cardB/。未启动 gamemd、无动态推断、无整段 detail、无孤儿进程、未改门禁与 FACT_INDEX，看板 249 行无需归档。
"""

BOARD = """## R366 (2026-12-06) RTTI 残额 COL 别名证伪与 E9 薄跳板共享调用裁定
- 问题一：88 条 residual 的 vt-4 目标是否为已记录 COL 别名。任务 2202（HY4 free，80 申请，15 harness/13 自报轮，OVERTIME 2.63 分钟对 2 分钟预算）判 H3；主会话复算 20/20 PASS。954 有效记录中三链 866，88 条 residual 的 88 个互异 vt-4 dword 对三类已记录 COL 集合均 0 命中，但 88/88 为 COL 形态链，裁定未记录结构而非别名。
- 问题二：24 个 E9 薄跳板的调用方与全局基址。任务 2203（HY4 free，80 申请，46 harness/24 自报轮，OVERTIME 14.78 分钟对 2 分钟预算）判 H1；主会话复算 44/44 PASS。792=766+25+1；24 薄跳板各不相同全局基址、各有 push 地址引用、无直接 call，共享辅助函数 0x7c978a。主会话更正 51 为重叠窗口原始次数；唯一窗口内调用 27，全段严格序列 16。
- 卫生：四件套 wx 备份与 sha/CR 断言；看板 249+6=255 行不归档；无启动、无整段 detail、无动态值、无孤儿进程，门禁/FACT_INDEX 未改。证据 _r366/。
"""

def read_check(key):
    path, expected_cr = TARGETS[key]
    original = path.read_bytes()
    original_sha = hashlib.sha256(original).hexdigest()
    cr = original.count(b"\r")
    assert cr == expected_cr, (key, "old CR mismatch", cr, expected_cr)
    if key == "BOARD":
        assert original.count(b"\n") <= 260, ("board line count", original.count(b"\n"))
    assert original.endswith(b"\n")
    backup = BACKUP / ("%s_R366.pre.%s.wx.bak" % (key, STAMP))
    with backup.open("xb") as fh:
        fh.write(original)
    assert hashlib.sha256(backup.read_bytes()).hexdigest() == original_sha
    return path, original, original_sha

def append(key, text):
    path, original, original_sha = read_check(key)
    payload = original + text.encode("utf-8")
    path.write_bytes(payload)
    readback = path.read_bytes()
    assert hashlib.sha256(readback).hexdigest() == hashlib.sha256(payload).hexdigest()
    assert readback.startswith(original)
    assert readback.count(b"\r") == TARGETS[key][1]
    if key == "BOARD":
        assert readback.count(b"\n") <= 300
    print(key, "old_sha", original_sha, "new_sha", hashlib.sha256(readback).hexdigest(), "CR", readback.count(b"\r"), "LF", readback.count(b"\n"))

for k in ("R14", "GOAL", "LOCK", "BOARD"):
    append(k, {"R14": R14, "GOAL": GOAL, "LOCK": LOCK, "BOARD": BOARD}[k])
