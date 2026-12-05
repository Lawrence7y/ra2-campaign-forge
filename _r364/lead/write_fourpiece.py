#!/usr/bin/env python3
"""R364 four-piece append with wx backups, sha/CR assertions, single write, readback."""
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
NAMES = {
    "R14": "R14_COMMON.md", "GOAL": "GOAL_THREE_TARGETS_20261018.md",
    "LOCK": "LEAD_LOCK", "BOARD": "STATUS_BOARD.md",
}

R14 = """

## 2.651

- R364 static main attack: task 2194 (HY4 free, 80 requested turns, 15 actual turns, harness counted 30) delivered _r364/cardA with VERDICT H0. Recomputed selection from out/reverse/symbols.json yielded 988 classes, 110 Blitter-excluded, 34 invalid-VA, 0 unmapped, 844 qualifying; after excluding R362/R363 sampled names, 840 remain. The next four lexicographic non-Blitter classes are B1 ?$DynamicVectorClass@H (vt=0x007E4E78, col=0x007FCFC8, td=0x0081C058), B2 ?$DynamicVectorClass@I (vt=0x007E37CC, col=0x007FBC80, td=0x00818798), B3 ?$DynamicVectorClass@K (vt=0x007F3728, col=0x00809BE8, td=0x00840AA8) and B4 ?$DynamicVectorClass@N (vt=0x007EDA6C, col=0x00805BA8, td=0x0082C068). In each 40-byte .rdata window vt-8 differs from col_va and vt-4 differs from type_descriptor_va; all five sampled vfunc words match. Exact operand xrefs to vt-8, vt-4, col, td, vfuncs, fake and DEADBEEF are all zero; vtable references are B1=26, B2=5, B3=1, B4=1, control=2. No sampled class realizes the conventional -8 COL and -4 type descriptor layout.
- R364 task 2195 (HY4 free, 80 requested turns, 17 actual turns reported) delivered _r364/cardB. Its final base_map.json records 792 exact-operand references to 0x7b46f0 (call 766, jmp 25, push 1), 791 decoded call/jmp sites, 15 distinct scale-4 global bases, and exactly one base resolved by exact symbol equality, 0x00b76988. No base besides 0x00b76988 resolves. Three unresolved bases have byte-consistent slices: 0x00b73700 at 0x0077c674 with call bytes e877800300, 0x00b73710 at 0x0077c854 with e8977e0300, and 0x00b73ab0 at 0x0077c914 with e8d77d0300; each call is preceded by lea ecx,[eax+esi*4], so these are count/base/scale-4-array call sites.
- Lead rejects the card H3 verdict and substitutes H2. The card per_row_byte_match false is a row-byte labeling defect while file_slice_match and detail_roundtrip are true and independent re-disassembly of all three sites is clean. The stale card report.md also claims 797 xrefs; the final base_map.json records 792, matching the R363 baseline. Lead recompute _r364/lead/lead_recompute.txt has CHECKS 150 PASS 150 FAIL 0, including byte-exact validation of 40-byte windows, all xref classes, 15 distinct bases, no class-VA equality with any base, and the three call/lea slices. The unchanged R363 lead recompute was re-run with 72/72 PASS. No gamemd launch, no dynamic inference, no whole-text detail disassembly, no gate or FACT_INDEX edit, no orphan forensic processes.
"""

GOAL = """

## §1698

- R364 业务主攻静态：任务 2194（HY4 free，申请 80 轮，实际 15 轮，harness 计 30 轮）交付 _r364/cardA，判 H0。可复算选择得到 988 类、110 个 Blit 排除、34 个 VA 无效、844 个合格类；排除 R362/R363 采样后余 840 类，字典序其后四个非 Blitter 类为 B1 ?$DynamicVectorClass@H（vt=0x007E4E78，col=0x007FCFC8，td=0x0081C058）、B2 ?$DynamicVectorClass@I（vt=0x007E37CC，col=0x007FBC80，td=0x00818798）、B3 ?$DynamicVectorClass@K（vt=0x007F3728，col=0x00809BE8，td=0x00840AA8）、B4 ?$DynamicVectorClass@N（vt=0x007EDA6C，col=0x00805BA8，td=0x0082C068）。四者 40 字节 .rdata 窗口均显示 vt-8 不等于 col_va、vt-4 不等于 type_descriptor_va，五个 vfunc 字全匹配；元数据槽、vfunc、假控制精确操作数引用均为 0，vtable 引用为 26/5/1/1，对照类为 2。
- R364 任务 2195（HY4 free，申请 80 轮，实际报告 17 轮）交付 _r364/cardB。最终 base_map.json 记录 0x7b46f0 精确操作数引用 792（call 766、jmp 25、push 1），解码 call/jmp 站点 791，scale-4 全局基址 15 个，精确符号相等命中仅 0x00b76988 一个；除它之外 0 个基址可解析。三个未解析基址有逐字节一致的指令切片：0x00b73700 在 0x0077c674（call 字节 e877800300）、0x00b73710 在 0x0077c854（e8977e0300）、0x00b73ab0 在 0x0077c914（e8d77d0300），三处调用前均有 lea ecx,[eax+esi*4]，属带计数与基址的数组调用点。
- 主会话拒绝 Card B 的 H3 判据并改判 H2：卡内 per_row_byte_match false 是行字节标注缺陷，file_slice_match 与 detail_roundtrip 均为真，且主会话独立反汇编三处站点全部干净；过期 report.md 所称 797 与最终 JSON 的 792 不符，以后者为准。主会话独立复算 _r364/lead/lead_recompute.txt：CHECKS 150 PASS 150 FAIL 0，含窗口字节、各 xref 分类、15 个基址、无类 VA 与基址相等、三处 call/lea 切片的逐字节校验；R363 复算脚本重跑 72/72 PASS。未改门禁/FACT_INDEX，无 gamemd 启动、无整段 detail、无动态推断、无孤儿进程。
"""

LOCK = """

## ZE · R17 第 364 轮（2026-12-06）· 非 Blitter 类 RTTI 布局再证伪与槽清除原语基址映射裁定
R364 业务主攻回答两个具体问题。其一，将字典序采样推进到 R363 的 A1 至 A3 之后的四个非 Blitter 类，检验常规 MSVC -8 COL 与 -4 type descriptor 布局是否成立；其二，对 0x7b46f0 的 15 个 scale-4 全局基址做符号解析与指令切片实证，判定是否有至少三个新基址可映射到具名符号。免费 HY4 执行卡 2194 申请 80 轮，实际 15 轮（harness 计 30 轮），交付 _r364/cardA 判 H0：合格类 844 个，排除 R362/R363 采样后余 840 类，B1 ?$DynamicVectorClass@H（vt=0x007E4E78）、B2 ?$DynamicVectorClass@I（vt=0x007E37CC）、B3 ?$DynamicVectorClass@K（vt=0x007F3728）、B4 ?$DynamicVectorClass@N（vt=0x007EDA6C）的 vt-8 均不等于 col_va、vt-4 均不等于 type_descriptor_va；五个 vfunc 字全匹配；元数据槽、vfunc、假控制 xref 全为 0，vtable 引用 26/5/1/1，对照类 2。免费 HY4 执行卡 2195 申请 80 轮，实际报告 17 轮，交付 _r364/cardB：最终 base_map.json 记录 0x7b46f0 精确操作数引用 792（call 766、jmp 25、push 1）、解码站点 791、scale-4 基址 15 个；精确符号相等仅命中 0x00b76988，其余 14 个全部未解析。三个未解析基址 0x00b73700、0x00b73710、0x00b73ab0 的调用点 0x0077c674、0x0077c854、0x0077c914 均有逐字节一致的 lea ecx,[eax+esi*4] 加 call 0x7b46f0 切片，调用字节分别为 e877800300、e8977e0300、e8d77d0300。主会话拒绝 Card B 的 H3 判据并改判 H2：其 per_row_byte_match false 属行字节标注缺陷，file_slice_match 与 detail_roundtrip 为真且主会话独立反汇编三处站点干净；过期 report.md 的 797 计数与最终 JSON 的 792 不符，以后者为准。主会话独立复算 _r364/lead/lead_recompute.txt CHECKS 150 PASS 150 FAIL 0，含 40 字节窗口、各 xref 分类、15 个基址、无类 VA 与基址相等、三处 call/lea 切片逐字节校验；R363 复算脚本重跑 72/72 PASS。产物均有项目根 _r364 副本；未启动 gamemd、未做动态推断、未对整段 .text 开 detail、未改门禁与 FACT_INDEX、无孤儿取证进程。
"""

BOARD = """
## R364 (2026-12-06) 非 Blitter 类 RTTI 布局再证伪与槽清除原语基址映射裁定
- 2194 HY4 free 申请 80 轮，实际 15 轮（harness 计 30）：_r364/cardA，H0。840 个排除后合格类中 B1 DynamicVectorClass@H、B2 @I、B3 @K、B4 @N 的 vt-8 均不等于 col_va、vt-4 均不等于 td；五个 vfunc 全匹配；元数据槽、vfunc、假控制 xref 均 0，vtable 26/5/1/1，对照类 2。
- 2195 HY4 free 申请 80 轮，实际报告 17 轮：_r364/cardB 最终 JSON 记录 792 精确引用、791 解码站点、15 个 scale-4 基址；精确符号相等仅 0x00b76988，其余未解析。三处未解析基址 0x00b73700/0x00b73710/0x00b73ab0 的 lea ecx,[eax+esi*4] 加 call 0x7b46f0 切片逐字节一致。
- lead 拒绝 H3 改判 H2：per_row_byte_match false 是行字节标注缺陷，独立反汇编干净；过期 report.md 的 797 与最终 JSON 792 不符。lead 复算 CHECKS 150 PASS 150 FAIL 0，R363 复算重跑 72/72 PASS。
- 卫生：归档最早 2 段后看板 251 行；CR 保持，门禁/FACT_INDEX 未改，无 gamemd 启动、无整段 detail、无动态推断、无孤儿进程。
"""

def append_one(key: str, addition: str) -> None:
    path, expected_cr = TARGETS[key]
    old = path.read_bytes()
    old_sha = hashlib.sha256(old).hexdigest()
    old_cr = old.count(b"\r")
    if old_cr != expected_cr:
        raise SystemExit(f"{key} old CR mismatch: {old_cr} != {expected_cr}")
    if "`" in addition:
        raise SystemExit(f"{key} addition contains backtick")
    add_b = addition.encode("utf-8")
    if b"\r" in add_b:
        raise SystemExit(f"{key} addition contains CR")
    backup = BACKUP / f"{NAMES[key]}.R364.pre.{STAMP}.wx.bak"
    with backup.open("xb") as f:
        f.write(old)
    if hashlib.sha256(backup.read_bytes()).hexdigest() != old_sha:
        raise SystemExit(f"{key} backup sha mismatch")
    with path.open("r+b") as f:
        f.seek(0, 2)
        f.write(add_b)
        f.flush()
    new = path.read_bytes()
    if not new.startswith(old) or new[len(old):] != add_b:
        raise SystemExit(f"{key} append verification failed")
    if new.count(b"\r") != expected_cr:
        raise SystemExit(f"{key} new CR changed")
    if key == "BOARD" and len(new.split(b"\n")) - 1 > 300:
        raise SystemExit(f"BOARD line limit exceeded")
    print(f"{key} old_sha={old_sha} backup={backup.name} new_cr={new.count(bytes([13]))} new_bytes={len(new)}")

for key, addition in [("R14", R14), ("GOAL", GOAL), ("LOCK", LOCK), ("BOARD", BOARD)]:
    append_one(key, addition)
