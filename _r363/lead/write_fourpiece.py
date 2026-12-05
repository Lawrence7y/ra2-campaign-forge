#!/usr/bin/env python3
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
NAMES = {"R14":"R14_COMMON.md","GOAL":"GOAL_THREE_TARGETS_20261018.md","LOCK":"LEAD_LOCK","BOARD":"STATUS_BOARD.md"}

R14 = """

## 2.650

- R363 static main attack: task 2191 (HY4 free, 80 requested turns, 7 actual turns) delivered _r363/cardA with VERDICT H0. Reproducible selection from out/reverse/symbols.json again yielded 988 classes, 110 Blitter-excluded, 34 invalid-VA, 844 qualifying; the next three lexicographic non-Blitter classes after the R362 control were A1 ?$CComObject@VCDownloadEventSink@@@ATL (vt=0x007F78E4, col=0x0080E9A8, td=0x0084D6F8), A2 ?$CComObject@VCNetUtilEventSink@@@ATL (vt=0x007F766C, col=0x0080E690, td=0x0084A7E0) and A3 ?$DynamicVectorClass@G (vt=0x007E3844, col=0x007FBD48, td=0x00818888). In each 40-byte .rdata window vt-8 differs from col_va and vt-4 differs from type_descriptor_va; all five sampled vfunc words match. Exact operand xrefs are vt-8=0, vt-4=0, col=0, td=0, vfuncs=0, fake=0 and DEADBEEF=0 while vtable=2 for A1/A2 and 3 for A3. Conventional -8 COL and -4 type descriptor layout is not realized by any of the sampled classes.
- R363 task 2192 (HY4 free, 80 requested turns, 13 actual turns) delivered _r363/cardB with final VERDICT H1. Independent recount found 792 exact operand references to 0x7b46f0 (766 call, 25 jmp, 1 push), 791 decoded call/jmp sites and 908 raw E8/E9 encodings whose computed target is 0x7b46f0. Among 791 classified sites, 21 are scale-4 index LEA with an identified global dword base spanning 15 distinct bases, 1 is scale-4 without identified base, 683 use stack addresses, 72 use register or local scalars and 14 are undecodable. Base 0x00b76988 appears once among scale-4 bases and 0x00b76980 zero times. The callee reads dword ptr [esi] at 0x7b46f3 and writes dword ptr [esi], 0 at 0x7b4702 before returning at 0x7b4709. Thus 0x7b46f0 is a generic slot-clear primitive reused across multiple object arrays, not a routine specific to the 0x00b76988 array.
- Lead recompute _r363/lead/lead_recompute.txt has CHECKS 72 PASS 72 FAIL 0, including an independent byte-level check of all 75 scale-4 support rows and 34 scale-4 LEA rows. Capstone 5.0.7 disasm_lite returns four-tuples; an intermediate Card B draft mis-unpacked them and produced a spurious H2 verdict, which the final card corrected and the lead recompute rejects. No gamemd launch, no dynamic inference, no whole-text detail disassembly, no gate or FACT_INDEX edit, no orphan forensic processes.
"""

GOAL = """

## §1697

- R363 业务主攻静态：任务 2191（HY4 free，申请 80 轮，实际 7 轮）交付 _r363/cardA，判 H0。再次按可复算规则从 symbols.json 得到 988 类、110 个 Blit 排除、34 个 VA 无效、844 个合格类；R362 控制类之后字典序最小的三个非 Blitter 类为 A1 ?$CComObject@VCDownloadEventSink@@@ATL（vt=0x007F78E4，col=0x0080E9A8，td=0x0084D6F8）、A2 ?$CComObject@VCNetUtilEventSink@@@ATL（vt=0x007F766C，col=0x0080E690，td=0x0084A7E0）、A3 ?$DynamicVectorClass@G（vt=0x007E3844，col=0x007FBD48，td=0x00818888）。三者的 40 字节 .rdata 窗口均显示 vt-8 不等于 col_va、vt-4 不等于 type_descriptor_va，五个 vfunc 字全匹配；精确操作数引用中元数据槽与假控制均为 0，vtable 为 2/2/3。抽样类均未实现常规 -8 COL 与 -4 type descriptor 布局。
- R363 任务 2192（HY4 free，申请 80 轮，实际 13 轮）交付 _r363/cardB，最终判 H1。独立复算得到 0x7b46f0 精确操作数引用 792 处（call 766、jmp 25、push 1），解码 call/jmp 站点 791 个，原始 E8/E9 目标为该 VA 的编码 908 处。791 个站点分类：21 个带全局 dword 基址的 scale-4 索引 LEA，跨 15 个不同基址；1 个无基址 scale-4；683 个栈地址；72 个寄存器或局部标量；14 个不可解码。0x00b76988 在 scale-4 基址中出现 1 次，0x00b76980 出现 0 次。被调用者在 0x7b46f3 读 dword ptr [esi]、在 0x7b4702 写 dword ptr [esi], 0，0x7b4709 返回。故 0x7b46f0 是跨多个对象数组复用的通用槽清除原语，而非专用于 0x00b76988 数组。
- 主会话独立复算 _r363/lead/lead_recompute.txt：CHECKS 72 PASS 72 FAIL 0，含 75 行 scale-4 支撑指令与 34 行 scale-4 LEA 的逐字节校验。capstone 5.0.7 的 disasm_lite 返回四元组，Card B 中间版本误按三元组解包产生过 H2 误判，最终卡已纠正且复算拒绝该误判。未改门禁/FACT_INDEX，无 gamemd 启动、无整段 detail、无动态推断、无孤儿进程。
"""

LOCK = """

## ZD · R17 第 363 轮（2026-12-06）· 非 Blitter 类 RTTI 布局再证伪与通用槽清除原语确认
R363 业务主攻回答两个具体问题。其一，将字典序采样推进到 R362 控制类之后的三个非 Blitter 类，检验常规 MSVC -8 COL 与 -4 type descriptor 布局是否成立；其二，独立复算 0x7b46f0 的引用总体并分类其调用点参数表达式，判定该例程是通用原语还是特定数组的专用清除函数。免费 HY4 执行卡 2191 申请 80 轮，实际 7 轮，交付 _r363/cardA 判 H0：合格类 844 个，A1 ?$CComObject@VCDownloadEventSink@@@ATL（vt=0x007F78E4，col=0x0080E9A8，td=0x0084D6F8）、A2 ?$CComObject@VCNetUtilEventSink@@@ATL（vt=0x007F766C，col=0x0080E690，td=0x0084A7E0）、A3 ?$DynamicVectorClass@G（vt=0x007E3844，col=0x007FBD48，td=0x00818888）的 vt-8 均不等于 col_va、vt-4 均不等于 type_descriptor_va；五个 vfunc 字全匹配；元数据槽、五个 vfunc 与假控制的精确操作数引用均为 0，vtable 引用 2/2/3。免费 HY4 执行卡 2192 申请 80 轮，实际 13 轮，交付 _r363/cardB 最终判 H1：0x7b46f0 精确操作数引用 792（call 766、jmp 25、push 1），原始 E8/E9 目标编码 908，解码 call/jmp 站点 791；其中 21 个带全局 dword 基址的 scale-4 索引 LEA 跨 15 个不同基址，另有 1 个无基址 scale-4、683 个栈地址、72 个寄存器或局部标量、14 个不可解码。0x00b76988 作为 scale-4 基址出现 1 次，0x00b76980 出现 0 次。被调用者在 0x7b46f3 读 dword ptr [esi]、在 0x7b4702 写 dword ptr [esi], 0，0x7b4709 返回，确认是跨对象数组的通用槽清除原语。主会话独立复算 _r363/lead/lead_recompute.txt CHECKS 72 PASS 72 FAIL 0，含 75 行 scale-4 支撑指令与 34 行 scale-4 LEA 的逐字节校验；Card B 中间版本因 capstone 四元组误解包产生的 H2 误判已被纠正并在复算中拒绝。产物均有项目根 _r363 副本，全 LF、零反引号；未启动 gamemd、未做动态推断、未对整段 .text 开 detail、未改门禁与 FACT_INDEX、无孤儿取证进程。
"""

BOARD = """
## R363 (2026-12-06) 非 Blitter 类 RTTI 布局再证伪与通用槽清除原语确认
- 2191 HY4 free 申请 80 轮，实际 7 轮：_r363/cardA，H0。844 个合格非 Blitter 类中 A1 VCDownloadEventSink、A2 VCNetUtilEventSink、A3 DynamicVectorClass@G 的 vt-8 均不等于 col_va、vt-4 均不等于 type_descriptor_va；五个 vfunc 全匹配，元数据槽、vfunc 与假控制 xref 均 0，vtable 2/2/3。
- 2192 HY4 free 申请 80 轮，实际 13 轮：_r363/cardB，最终 H1。0x7b46f0 精确操作数引用 792，原始 E8/E9 目标编码 908，解码 call/jmp 站点 791；21 个 scale-4 全局基址 LEA 跨 15 个基址，0x00b76988 出现 1 次；0x7b46f3 读、0x7b4702 清、0x7b4709 返回。中间版本因四元组误解包产生的 H2 误判已纠正。
- lead 独立复算 CHECKS 72 PASS 72 FAIL 0，含 75 行支撑指令与 34 行 scale-4 LEA 逐字节校验。
- 卫生：CR 保持，门禁/FACT_INDEX 未改，无 gamemd 启动、无整段 detail、无动态推断、无孤儿进程。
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
    addition_b = addition.encode("utf-8")
    if b"\r" in addition_b:
        raise SystemExit(f"{key} addition contains CR")
    backup_name = f"{NAMES[key]}.R363.pre.{STAMP}.wx.bak"
    backup = BACKUP / backup_name
    with backup.open("xb") as f:
        f.write(old)
    if hashlib.sha256(backup.read_bytes()).hexdigest() != old_sha:
        raise SystemExit(f"{key} backup sha mismatch")
    with path.open("r+b") as f:
        f.seek(0, 2)
        f.write(addition_b)
        f.flush()
    new = path.read_bytes()
    if not new.startswith(old):
        raise SystemExit(f"{key} append did not preserve prefix")
    if new[len(old):] != addition_b:
        raise SystemExit(f"{key} append bytes mismatch")
    if new.count(b"\r") != expected_cr:
        raise SystemExit(f"{key} new CR changed: {new.count(bytes([13]))}")
    print(f"{key} old_sha={old_sha} backup={backup.name} new_cr={new.count(bytes([13]))} new_bytes={len(new)}")

for key, addition in [("R14",R14),("GOAL",GOAL),("LOCK",LOCK),("BOARD",BOARD)]:
    append_one(key, addition)
