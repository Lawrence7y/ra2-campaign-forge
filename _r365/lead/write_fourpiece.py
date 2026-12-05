#!/usr/bin/env python3
"""R365 four-piece append with wx backups, sha/CR assertions, single write, readback."""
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
    "ARCHIVE": (BASE / "BOARD_ARCHIVE.md", 2952),
}
NAMES = {
    "R14": "R14_COMMON.md", "GOAL": "GOAL_THREE_TARGETS_20261018.md",
    "LOCK": "LEAD_LOCK", "BOARD": "STATUS_BOARD.md", "ARCHIVE": "BOARD_ARCHIVE.md",
}

R14 = """

## 2.652

- R365 static main attack: task 2197 (HY4 free, 80 requested turns, 17 harness turns, 15 self-reported) delivered _r365/cardA and task 2199 (same card forced rerun, 12/13 turns) reproduced the same artifacts; lead recompute _r365/lead/lead_recompute_cardA.txt passed 69/69. From 988 class records, 954 have all three VAs parseable and PE-mapped and 34 are invalid/unmapped. Conventional H1 layout vt-8==COL and vt-4==TD is 0/954. The indirect chain vt-4==COL and COL+12==TD and TD+0==shared type_info_vftable 0x7f9594 holds for 866/954 (90.7757%). The residual 88 classes still satisfy COL+12==TD and TD+0==vftable but vt-4 points to another COL-shaped address, making all 954 classes COL-like at vt-4 and all 954 satisfy COL+12==TD and TD+0==vftable. TD+8 signature 0x56413F2E appears in 952/954. vt-8 equals COL, COL-4, COL+16 and TD+16 zero times; it lands in .text in 790/954 (82.8092%) and is zero in 4/954. Card H2 verdict is accepted with the refined universal-chain wording and explicit rejection of the earlier card subclaim that vt-8 often equals col-4.
- R365 task 2198 (HY4 free, 80 requested turns, 26 harness turns, 20 self-reported) delivered _r365/cardB; task 2200 was the same card forced rerun and reported [OVERTIME: 12.8 min vs 8 min] but completed with the same artifacts. Lead recompute _r365/lead/lead_recompute_cardB.txt passed 188/188 after correcting its provenance path. Independent full-text disasm_lite scan with 64 KB windows and 4 KB overlap reproduced 792 exact operand references to 0x7b46f0: call 766, jmp 25, push 1. All 25 jmps are E9 near jumps: 24 are thin mov ecx,global plus jmp stubs in at least five NOP bytes with no normal function tail setup, and one follows a ret/nop boundary. The single push at 0x7704aa passes 0x7b46f0 as an immediate argument to a call to a different address 0x40afd0, i.e. data-like. Fake controls 0xa5dee355 and 0xdeadbeef have zero hits. Byte windows and detail roundtrips match for all 26 sites. No strict tail-call continuation was found; verdict H2 thin-thunk/data-like.
- Hygiene: both card sets were regenerated from disk; no gamemd launch, no dynamic inference, no whole-text detail disassembly, no gate/FACT_INDEX edit, and no orphan forensic processes. Board was archived before the R365 append.
"""

GOAL = """

## §1699

- R365 静态本体主攻任务 2197（HY4 free，申请 80 轮，harness 17 轮，自报 15 轮）交付 _r365/cardA 判 H2；同卡强制重跑任务 2199（12/13 轮）复现相同产物。主会话独立复算 _r365/lead/lead_recompute_cardA.txt 69/69 PASS。988 条类记录中 954 条三个 VA 均可解析且 PE 可映射，34 条无效或未映射。常规 H1 布局 vt-8==COL 且 vt-4==TD 为 0/954；间接链 vt-4==COL 且 COL+12==TD 且 TD+0==共享 type_info_vftable 0x7f9594 为 866/954（90.7757%）。余下 88 类仍满足 COL+12==TD 与 TD+0==vftable，但 vt-4 指向另一个 COL 形态地址，因此全部 954 类的 vt-4 均为 COL 形态、COL+12==TD 与 TD+0==vftable 均为 100%。TD+8 签名 0x56413F2E 为 952/954。vt-8 等于 COL、COL-4、COL+16、TD+16 均为 0；落在 .text 790/954（82.8092%），为 0 者 4/954。接受 H2 但改写为精确的三链口径，显式否证卡片中 vt-8 常等于 col-4 的子说法。
- R365 任务 2198（HY4 free，申请 80 轮，harness 26 轮，自报 20 轮）交付 _r365/cardB；同卡强制重跑任务 2200 报 OVERTIME（12.8 分钟对 8 分钟预算）但完成同一产物。主会话独立复算 _r365/lead/lead_recompute_cardB.txt 188/188 PASS。64 KB 窗口加 4 KB 重叠的全段 disasm_lite 复现 0x7b46f0 精确操作数引用 792 条：call 766、jmp 25、push 1。25 个 jmp 全为 E9 近跳：24 个为 mov ecx,global 加 jmp 的薄跳板，位于至少 5 个 NOP 填充中且无正常函数尾设置；1 个位于 ret/nop 边界之后。唯一 push 位于 0x7704aa，把 0x7b46f0 作为立即数传给另一地址 0x40afd0 的调用，属数据型引用。假控 0xa5dee355 与 0xdeadbeef 均零命中；26 个站点的字节窗口与 detail 往返全匹配。未发现严格尾调用，判 H2 薄跳板/数据型。
- 卫生：全部数字实测；未启动 gamemd、未做动态推断、未对整段 .text 开 detail、未改门禁/FACT_INDEX、无孤儿取证进程。看板先归档再追加。
"""

LOCK = """

## ZF · R17 第 365 轮（2026-12-06）· RTTI 间接布局全量裁定与槽清除原语跳转分类
R365 静态主攻回答两个具体问题。其一，在 out/reverse/symbols.json 的 988 条类记录中，gamemd.exe 的 PE 字节是否实现常规 MSVC RTTI 布局，以及 vtable_va、col_va、type_descriptor_va 的精确字节关系为何；其二，对 0x7b46f0 的 25 个 jmp 与 1 个 push 精确操作数引用，能否由字节上下文区分为尾调用、薄跳板或数据型引用。免费 HY4 执行卡 2197（申请 80 轮，harness 17 轮，自报 15 轮）交付 _r365/cardA 判 H2；同卡强制重跑任务 2199（12/13 轮）复现产物。主会话独立复算 _r365/lead/lead_recompute_cardA.txt 69/69 PASS：954 条三 VA 可解析且 PE 可映射、34 条无效或未映射；H1 vt-8==COL 且 vt-4==TD 为 0/954；H2 三链 vt-4==COL 且 COL+12==TD 且 TD+0==0x7f9594 为 866/954（90.7757%）；余下 88 类仍满足 COL+12==TD 与 TD+0==vftable，只是 vt-4 指向另一个 COL 形态地址，故全部 954 类的 COL 链成立；TD+8 签名 952/954；vt-8 等于 COL/COL-4/COL+16/TD+16 均为 0，落 .text 790/954，为 0 者 4/954。主会话否证卡片中 vt-8 常等于 col-4 的子说法。免费 HY4 执行卡 2198（申请 80 轮，harness 26 轮，自报 20 轮）交付 _r365/cardB 判 H2；同卡强制重跑 2200 报告 OVERTIME 12.8 分钟对 8 分钟预算但完成同一产物。主会话独立复算 _r365/lead/lead_recompute_cardB.txt 188/188 PASS：0x7b46f0 精确操作数引用 792（call 766、jmp 25、push 1），25 个 jmp 全为 E9，24 个为 mov ecx,global 加 jmp 薄跳板且至少 5 个 NOP 填充，1 个位于 ret/nop 后；唯一 push 0x7704aa 把 0x7b46f0 作为立即数传给另一调用 0x40afd0，属数据型；假控 0xa5dee355/0xdeadbeef 零命中；26 站点字节窗口与 detail 往返全匹配。无严格尾调用，判 H2 薄跳板/数据型。看板先归档最早 2 段再追加 R365；未改门禁/FACT_INDEX，无 gamemd 启动、无整段 detail、无动态推断、无孤儿进程。
"""

BOARD = """## R365 (2026-12-06) RTTI 间接布局全量裁定与槽清除原语跳转分类
- 问题一：988 条类记录是否实现常规 MSVC RTTI 布局。任务 2197/2199（HY4 free，80 申请，17/12 harness 轮，15/12 自报轮）判 H2；主会话复算 69/69 PASS。954 条三 VA 可映射、34 条无效；H1 为 0/954；三链 vt-4==COL、COL+12==TD、TD+0==0x7f9594 为 866/954（90.7757%），余下 88 类仍为 COL 形态链，TD+8 签名 952/954，vt-8 为代码地址 790/954、为 0 者 4/954。
- 问题二：0x7b46f0 的 25 jmp 与 1 push 引用是否为尾调用。任务 2198/2200（HY4 free，80 申请，26/1 harness 轮，20/8 自报轮；2200 OVERTIME 12.8 分钟对 8 分钟预算）判 H2；主会话复算 188/188 PASS。精确引用 792=766 call+25 jmp+1 push；25 个 jmp 全为 E9，24 个薄跳板、1 个 ret/nop 后，push 为数据型立即数参数，假控零命中，26 站点字节/detail 往返全匹配。
- 卫生：看板先归档最早 2 段再追加；四件套写入使用 wx 备份和 sha/CR 断言；无启动、无整段 detail、无动态值、无孤儿进程，门禁/FACT_INDEX 未改。证据 _r365/。
"""

def read_check(key):
    path, expected_cr = TARGETS[key]
    original = path.read_bytes()
    original_sha = hashlib.sha256(original).hexdigest()
    cr = original.count(b"\r")
    assert cr == expected_cr, (key, "old CR mismatch", cr, expected_cr)
    if key == "BOARD":
        assert original.count(b"\n") <= 300, ("board line count", original.count(b"\n"))
    assert original.endswith(b"\n")
    backup = BACKUP / ("%s_R365.pre.%s.wx.bak" % (key, STAMP))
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
    print(key, "old_sha", original_sha, "new_sha", hashlib.sha256(readback).hexdigest(),
          "CR", readback.count(b"\r"), "LF", readback.count(b"\n"))

# Archive the earliest two board sections before appending R365.
arch_path, arch_old, arch_sha = read_check("ARCHIVE")
board_path, board_old, board_sha = read_check("BOARD")
board_lines = board_old.decode("utf-8").splitlines(keepends=True)
starts = [i for i, line in enumerate(board_lines) if line.startswith("## ")]
assert len(starts) >= 3
cut = starts[2]
archived = "".join(board_lines[:cut])
remainder = "".join(board_lines[cut:])
arch_new = arch_old + archived.encode("utf-8")
arch_path.write_bytes(arch_new)
assert arch_path.read_bytes().startswith(arch_old)
assert arch_path.read_bytes().count(b"\r") == TARGETS["ARCHIVE"][1]
board_path.write_bytes(remainder.encode("utf-8"))
assert board_path.read_bytes().count(b"\r") == 0
print("ARCHIVE old_sha", arch_sha, "new_sha", hashlib.sha256(arch_path.read_bytes()).hexdigest(),
      "CR", arch_path.read_bytes().count(b"\r"), "archived_lines", archived.count("\n"))
print("BOARD preappend lines", remainder.count("\n"))

append("R14", R14)
append("GOAL", GOAL)
append("LOCK", LOCK)
append("BOARD", BOARD)
