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

## 2.649

- R362 static main attack: task 2188 (HY4 free, 80 requested turns, 11 self-reported turns and 23 harness turns) delivered _r362/cardA with VERDICT H0. Selection from out/reverse/symbols.json followed a reproducible lexicographic rule over non-Blitter class records with valid VAs and mapped vtables: 988 total classes, 110 excluded by Blit/Blitter name, 34 excluded by invalid VA, 844 qualifying, chosen ?$CComObject@VCChatEventSink@@@ATL with col_va 0x0080E750, type_descriptor_va 0x0084A8C8 and vtable_va 0x007F76B4. The 40-byte window in .rdata at file offsets 0x003F76A4 through 0x003F76CB has vt-8=0x00000000 and vt-4=0x0080E750; vt-8 does not equal col_va and vt-4 does not equal type_descriptor_va. All five recorded vfunc words match at vt+0 through vt+16. Exact operand xrefs are vtable_va=2, vt-8=0, vt-4=0, col_va=0, type_descriptor_va=0, five vfuncs=0, fake=0 and negative control=0. Conventional -8 COL and -4 type descriptor layout is not realized by this non-Blitter class.
- R362 task 2189 (HY4 free, 80 requested turns, 22 self-reported turns and 32 harness turns) delivered _r362/cardB with VERDICT H1. The consumer at 0x77c960 loads the signed count from 0x00b76980, loads the base from 0x00b76988, computes ecx = eax + esi*4 at 0x77c971 and calls 0x7b46f0 at 0x77c974. The callee copies ecx to esi, reads dword ptr [esi] at 0x7b46f3 and writes dword ptr [esi], 0 at 0x7b4702. Thus the cleared value is a dword slot in the 4-byte-stride array, not a standalone handle. Exact operand xrefs are 30 for 0x00b76980, 12 for 0x00b76988, 791 for 0x7b46f0, 1 for 0x77c960 and zero for two fake controls. Control slices at 0x7c970c and 0x7c8b3d do not feed the same array-element expression.
- Lead recompute _r362/lead/lead_recompute.txt has CHECKS 77 PASS 77 FAIL 0. No gamemd launch, no dynamic inference, no whole-text detail disassembly, no gate or FACT_INDEX edit, no orphan forensic processes.
"""

GOAL = """

## §1696

- R362 业务主攻静态：任务 2188（HY4 free，申请 80 轮，卡内自报 11 轮、harness 记 23 轮）交付 _r362/cardA，判 H0。按可复算规则从 symbols.json 的 988 个类中排除 110 个 Blit/Blitter 命名类与 34 个 VA 无效类，得到 844 个合格类，字典序最小者为 ?$CComObject@VCChatEventSink@@@ATL：col_va 0x0080E750、type_descriptor_va 0x0084A8C8、vtable_va 0x007F76B4。.rdata 文件偏移 0x003F76A4 至 0x003F76CB 的 40 字节窗口给出 vt-8=0x00000000、vt-4=0x0080E750，分别不等于 col_va 与 type_descriptor_va；五个 vfunc 字全部匹配。精确操作数引用为 vtable 2、两个元数据槽与五个 vfunc 均 0、假目标与负控制均 0。此非 Blitter 类未实现常规 -8 COL 与 -4 type descriptor 布局。
- R362 任务 2189（HY4 free，申请 80 轮，卡内自报 22 轮、harness 记 32 轮）交付 _r362/cardB，判 H1。消费者 0x77c960 从 0x00b76980 读有符号计数、从 0x00b76988 读基址，在 0x77c971 以 lea ecx, [eax+esi*4] 计算元素地址并于 0x77c974 调用 0x7b46f0；被调用者把 ecx 复制到 esi，在 0x7b46f3 读 dword ptr [esi] 并在 0x7b4702 写 dword ptr [esi], 0。因此清除对象是 4 字节步长数组中的 dword 槽，而非独立句柄。精确操作数引用为 0x00b76980 计 30、0x00b76988 计 12、0x7b46f0 计 791、0x77c960 计 1，两个假控制均为 0；0x7c970c 与 0x7c8b3d 控制切片不喂同一数组元素表达式。
- 主会话独立复算 _r362/lead/lead_recompute.txt：CHECKS 77 PASS 77 FAIL 0。未改门禁/FACT_INDEX，无 gamemd 启动、无整段 detail、无动态推断、无孤儿进程。
"""

LOCK = """

## ZC · R17 第 362 轮（2026-12-06）· 非 Blitter 类 RTTI 布局证伪与数组槽清除语义确认
R362 业务主攻回答两个具体问题。其一，换用字典序最小的非 Blitter 派生类，检验常规 MSVC -8 COL 与 -4 type descriptor 布局是否成立；其二，沿 0x77c960 调用链判定 0x7b46f0 清除的是数组元素槽还是独立句柄。免费 HY4 执行卡 2188 申请 80 轮，卡内自报 11 轮、harness 记 23 轮，交付 _r362/cardA 判 H0：合格类 844 个，选中 ?$CComObject@VCChatEventSink@@@ATL，col_va 0x0080E750、type_descriptor_va 0x0084A8C8、vtable_va 0x007F76B4；40 字节窗口位于 .rdata 偏移 0x003F76A4 至 0x003F76CB，vt-8=0x00000000、vt-4=0x0080E750 均不等于对应元数据 VA，五个 vfunc 字全部匹配，精确操作数引用 vtable 2、其余目标与假控制均 0。免费 HY4 执行卡 2189 申请 80 轮，卡内自报 22 轮、harness 记 32 轮，交付 _r362/cardB 判 H1：0x77c960 以 [eax+esi*4] 索引 0x00b76988 指向的 dword 元素并在 0x77c974 调用 0x7b46f0，0x7b46f0 读 dword ptr [esi]、写 dword ptr [esi], 0 后返回；0x7c970c 与 0x7c8b3d 不喂同一数组元素表达式。精确操作数引用 30/12/791/1，两个假控制均为 0。主会话独立复算 _r362/lead/lead_recompute.txt CHECKS 77 PASS 77 FAIL 0。产物均有项目根 _r362 副本，全 LF、零反引号；未启动 gamemd、未做动态推断、未对整段 .text 开 detail、未改门禁与 FACT_INDEX、无孤儿取证进程。
"""

BOARD = """
## R362 (2026-12-06) 非 Blitter 类 RTTI 布局证伪与数组槽清除语义确认
- 2188 HY4 free 申请 80 轮，卡内 11 轮、harness 23 轮：_r362/cardA，H0。844 个合格非 Blitter 类中字典序最小者 ?$CComObject@VCChatEventSink@@@ATL 的 vt-8=0x00000000、vt-4=0x0080E750，不等于 col_va 0x0080E750 与 type_descriptor_va 0x0084A8C8；五个 vfunc 全匹配，vtable xref 2，其余与目标假控制 0。
- 2189 HY4 free 申请 80 轮，卡内 22 轮、harness 32 轮：_r362/cardB，H1。0x77c960 以 [eax+esi*4] 索引 0x00b76988 并在 0x77c974 调用 0x7b46f0；0x7b46f0 读 dword ptr [esi]、写 dword ptr [esi], 0。精确计数 30/12/791/1，两个假控制 0。
- lead 独立复算 CHECKS 77 PASS 77 FAIL 0。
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
    backup_name = f"{NAMES[key]}.R362.pre.{STAMP}.wx.bak"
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
