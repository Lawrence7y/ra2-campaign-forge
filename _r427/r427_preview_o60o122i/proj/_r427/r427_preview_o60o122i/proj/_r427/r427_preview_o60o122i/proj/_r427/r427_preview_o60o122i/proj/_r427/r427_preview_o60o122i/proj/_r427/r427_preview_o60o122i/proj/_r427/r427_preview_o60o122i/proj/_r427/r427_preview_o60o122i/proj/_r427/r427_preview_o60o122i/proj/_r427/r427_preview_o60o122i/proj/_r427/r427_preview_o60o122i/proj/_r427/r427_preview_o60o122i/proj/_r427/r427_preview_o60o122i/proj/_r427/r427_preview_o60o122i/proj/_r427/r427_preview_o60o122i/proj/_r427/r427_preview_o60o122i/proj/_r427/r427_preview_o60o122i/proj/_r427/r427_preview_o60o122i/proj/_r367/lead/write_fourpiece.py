#!/usr/bin/env python3
"""R367 four-piece append with wx backups, sha/CR assertions, single write, readback."""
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

R14 = """

## 2.654

- R367 static main attack on two independent questions. Task 2205 (HY4 free, 80 requested, 30 harness turns, 21 self-reported, elapsed 7.37 min within 8 min budget) delivered _r367/cardA: for the 88 R366 residual COL-shaped dwords X, classify embedded base-class COL slot versus separately allocated descriptor from byte windows and symbols.json bases fields. Verdict H3 inconclusive majority. From disk: 988 raw classes, 954 mapped-valid, 866 H2-pass, 954 chain-pass, 88 residual, 0 failing-chain; 48/88 X lie within abs(VA-C)<=64 of a recorded col_va, 6/88 resolve a base name to a COL owner, 0/88 equal any vtable-4, and 94 raw LE32 xref hits occur with 0 inside a COL neighborhood. Exact rules yield 6 embedded, 39 separate, 43 inconclusive. Lead recompute _r367/lead/lead_recompute_cardA.txt 38/38 PASS; lead note _r367/lead/CARD_A_LEAD_NOTE.md clarifies that "separate" means only absence of the card's neighborhood anchor plus at most one static xref, not proof of separate allocation.
- Task 2206 (HY4 free, 80 requested, 36 harness turns, 12 self-reported, elapsed 9.05 min; [OVERTIME 1.05 min vs 8 min budget]) delivered _r367/cardB: decode the shared helper 0x7c978a and classify helper calls and strict thunk sequences by caller function boundary. Verdict H1 one shared helper entry with stable stack-argument ABI. From disk: 792 exact refs to 0x7b46f0 = call 766 + jmp 25 + push 1, fake controls zero; 24 thunks, 24 distinct global ecx bases, 24 push sites; 280 helper calls across .text, 27 unique in-window calls, 16 strict push-thunk/call-helper/pop-ecx/ret sequences; 256-byte helper window decoded to 91 instructions with 1 indirect call path and 10 stack-argument references; all 16 strict sequences target 0x7c978a with ret epilogue; 43/43 sites have byte-exact boundaries, classification 32 unique, 8 shared, 3 inconclusive, all vfunc/vtable cross-checks unresolved. Lead recompute _r367/lead/lead_recompute_cardB.txt 41/41 PASS.
- Hygiene: all numbers measured from disk; no gamemd launch, no dynamic inference, no whole-text detail disassembly, no gate/FACT_INDEX edit, no orphan forensic processes. Board had 253 lines before append, so no archival was needed.
"""

GOAL = """

## §1701

- R367 静态主攻任务 2205（HY4 free，申请 80 轮，harness 30 轮，自报 21 轮，实测 7.37 分钟未超 8 分钟预算）交付 _r367/cardA 判 H3；主会话复算 _r367/lead/lead_recompute_cardA.txt 38/38 PASS。对 R366 的 88 个未记录 COL 形 dword X 做 48 字节窗口与 bases 字段分类：954 有效记录、866 H2、954 链、88 residual、0 失败链；48/88 的 X 落在记录 COL 的 +/-64 邻域，6/88 经 bases 名解析到 COL owner，0/88 等于任何 vtable-4；94 处原始 LE32 xref 中 0 处落在 COL 邻域。按卡片精确规则 6 embedded、39 separate、43 inconclusive，多数 inconclusive 故 H3。主会话笔记 _r367/lead/CARD_A_LEAD_NOTE.md 明确 separate 仅表示不满足邻域锚点且最多一处静态 xref，不等于证明独立分配。
- 任务 2206（HY4 free，申请 80 轮，harness 36 轮，自报 12 轮，实测 9.05 分钟对 8 分钟预算标记 OVERTIME）交付 _r367/cardB 判 H1；主会话复算 _r367/lead/lead_recompute_cardB.txt 41/41 PASS。共享辅助函数 0x7c978a 单一入口、稳定栈参数 ABI：全段 0x7b46f0 精确引用 792=766 call+25 jmp+1 push，假控零命中；24 薄跳板、24 个不同全局基址、24 push 站点；全段 280 处 0x7c978a 调用、窗口内 27 个唯一调用、16 处严格 push thunk; call 0x7c978a; pop ecx; ret 序列；256 字节 helper 窗口解码 91 条指令、1 条间接调用路径、10 处栈参数引用；16 处严格序列全部指向 0x7c978a 且 ret 收尾；43/43 站点字节精确边界，分类 32 unique、8 shared、3 inconclusive，所有 vfunc/vtable 交叉核对未解析。未作运行时对象身份推断。
- 卫生：全部数字实测；未启动 gamemd、未做动态推断、未对整段 .text 开 detail、未改门禁/FACT_INDEX、无孤儿取证进程。看板 253 行，未触发归档。
"""

LOCK = """

## ZH · R17 第 367 轮（2026-12-06）· 残额 COL 结构邻域裁定与共享辅助函数字节解码
R367 静态主攻回答两个具体问题。其一，R366 的 88 条 residual 类记录 vt-4 指向的 COL 形 dword X，是嵌入其他已记录类的基类 COL 槽，还是独立描述符；其二，共享辅助函数 0x7c978a 的函数体与调用方边界能否由字节证据分类。免费 HY4 执行卡 2205（申请 80 轮，harness 30 轮，自报 21 轮，7.37 分钟未超 8 分钟预算）交付 _r367/cardA 判 H3；主会话独立复算 _r367/lead/lead_recompute_cardA.txt 38/38 PASS。954 有效记录中 vt-4==col 866、col+12==td 954、td+0==vftable 954、三重 866；88 条 residual 的 88 个互异 X 均满足 X+12==记录 td 且 td+0==vftable，但对三类已记录 COL 集合成员数均为 0。邻域 abs(VA-C)<=64 下 48/88 命中，bases 名解析 owner 6/88，X 等于 vtable-4 0/88，94 处原始 LE32 xref 中 0 处位于 COL 邻域。按卡片规则 6 embedded、39 separate、43 inconclusive，多数 inconclusive 故 H3。主会话笔记指出 separate 只是没有邻域锚点且最多一处静态 xref，不能据此声称独立分配，见 _r367/lead/CARD_A_LEAD_NOTE.md。免费 HY4 执行卡 2206（申请 80 轮，harness 36 轮，自报 12 轮，9.05 分钟对 8 分钟预算标记 OVERTIME）交付 _r367/cardB 判 H1；主会话独立复算 _r367/lead/lead_recompute_cardB.txt 41/41 PASS。全段 disasm_lite 复现 0x7b46f0 精确引用 792=call 766+jmp 25+push 1，假控零命中；24 个 E9 薄跳板各加载不同全局 ecx 基址且各有 push 地址引用；0x7c978a 单一入口，256 字节函数体解码 91 条指令、1 条间接调用路径、10 处栈参数引用；全段 280 处 0x7c978a 调用、窗口内 27 个唯一调用、16 处严格 push thunk; call 0x7c978a; pop ecx; ret 序列；43/43 站点字节精确边界，分类 32 unique、8 shared、3 inconclusive，vfunc/vtable 交叉核对全部未解析。产物落在项目根 _r367/，Card A 原始沙盒副本位于 lead/next_re_20261117_r14/_cards/_cards/。未启动 gamemd、无动态推断、无整段 detail、无孤儿进程、未改门禁与 FACT_INDEX，看板 253 行无需归档。
"""

BOARD = """## R367 (2026-12-06) 残额 COL 结构邻域裁定与共享辅助函数字节解码
- 问题一：88 个未记录 COL 形 X 是嵌入基类槽还是独立描述符。任务 2205（HY4 free，80 申请，30 harness/21 自报轮，7.37 分钟未超 8 分钟）判 H3；主会话复算 38/38 PASS。954 有效、866 H2、954 链、88 residual、0 失败链；48/88 X 在 +/-64 COL 邻域，6/88 bases 解析 owner，0/88 等于 vtable-4，94 处原始 xref 中 0 处在邻域。分类 6 embedded、39 separate、43 inconclusive；separate 不等于证明独立分配，见 _r367/lead/CARD_A_LEAD_NOTE.md。
- 问题二：共享辅助函数 0x7c978a 函数体与调用方边界。任务 2206（HY4 free，80 申请，36 harness/12 自报轮，OVERTIME 9.05 分钟对 8 分钟）判 H1；主会话复算 41/41 PASS。792=766+25+1 假控零；24 薄跳板/24 全局基址/24 push 站点；全段 280 处 helper 调用、窗口内 27 唯一、16 严格序列；helper 体 91 指令、1 间接调用、10 栈参数引用；43/43 边界精确，32 unique/8 shared/3 inconclusive，vfunc 交叉核对全未解析。
- 卫生：四件套 wx 备份与 sha/CR 断言；看板 253+6=259 行不归档；无启动、无整段 detail、无动态值、无孤儿进程，门禁/FACT_INDEX 未改。证据 _r367/。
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
    backup = BACKUP / ("%s_R367.pre.%s.wx.bak" % (key, STAMP))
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
