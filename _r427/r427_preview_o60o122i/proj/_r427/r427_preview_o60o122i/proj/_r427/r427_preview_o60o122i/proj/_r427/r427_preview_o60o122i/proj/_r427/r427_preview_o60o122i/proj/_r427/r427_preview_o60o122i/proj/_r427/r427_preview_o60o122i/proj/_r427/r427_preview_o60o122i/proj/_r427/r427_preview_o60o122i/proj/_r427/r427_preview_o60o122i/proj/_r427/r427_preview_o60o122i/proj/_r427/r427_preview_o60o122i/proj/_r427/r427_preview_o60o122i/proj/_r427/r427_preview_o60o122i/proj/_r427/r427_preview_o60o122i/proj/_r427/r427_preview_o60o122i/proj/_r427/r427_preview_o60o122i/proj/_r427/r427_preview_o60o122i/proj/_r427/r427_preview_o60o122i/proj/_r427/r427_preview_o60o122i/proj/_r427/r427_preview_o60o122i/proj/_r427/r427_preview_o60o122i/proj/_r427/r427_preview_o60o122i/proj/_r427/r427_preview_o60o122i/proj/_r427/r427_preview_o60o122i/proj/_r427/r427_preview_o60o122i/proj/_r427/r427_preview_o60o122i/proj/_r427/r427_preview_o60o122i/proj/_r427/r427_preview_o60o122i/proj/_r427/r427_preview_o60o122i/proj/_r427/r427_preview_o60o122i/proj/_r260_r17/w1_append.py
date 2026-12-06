#!/usr/bin/env python3
"""R260 四件套一次性追加（独占备份已由 shell 完成并核对 sha256）。
写入纪律：断言旧 sha256 + 旧 CR -> 一次性追加 -> 回读校验 sha256/CR/行数。
"""
import hashlib, io, sys

BASE = "/home/t628/projects/ra2-campaign-forge/"
FILES = {
    "R14": (BASE + "lead/next_re_20261117_r14/R14_COMMON.md",
            "751ca04666776c34fc7bed9e0a720cbc538a8477377bea0da4edeb3e72afb1ae", 1081),
    "GOAL": (BASE + "lead/GOAL_THREE_TARGETS_20261018.md",
             "64e033fc6f4643d1bfe7a74456e77011c491b25cbec1cd1d3c5f48f6f29d376f", 337),
    "LOCK": (BASE + "lead/LEAD_LOCK",
             "72775a43db532e03d10208144517d0a63e214b288be2485d346e8de8153ab48e", 137),
    "BOARD": (BASE + "lead/next_re_20261117_r14/STATUS_BOARD.md",
              "8a952355a7b53b203e5685ef2cda91033adaef1d989e9a97e51022d5dd428ee7", 0),
}


def sha(b):
    return hashlib.sha256(b).hexdigest()


def crc(b):
    return b.count(b"\r")


R14_ADD = """## 2.306 R260（2026-11-30）· 177 个 .data 绝对地址槽 = 静态全局对象地址：CRT 启动表 171/172 实证 + 槽地址被当 this（164/177，负控 0/177）+ 同一静态 MouseClass 的两个 MI 子对象 vptr（delta 0x5518 == voff 21784）

**(a) 写侧基数（双工具链）.** `c7 05 imm32` 形态 1934 条，imm32 ∈ 1214 虚表集合的 341 条，写 177 个 .data 目标槽，4 字节无间隔簇 171。每槽写点所落不同函数数直方图 1:28 / 2:148 / 7:1；同函数内最大写数 1:168 / 2:9；相邻写对 164，全部同表或 BCD 可比。主会话 m2/m17 与执行卡 A（hy4 免费 #859，8 轮 3.68 分）逐数相同。

**(b) 口径订正一：177 槽全在 BSS.** `.data` 的 SizeOfRawData = 0x6c000 远小于 Misc_VirtualSize = 0x367be4，177 个槽全部落在无文件后备区（m5_bss 实测 177/177）。m4_disk_init 报 disk_other=177 是 `off()` 返回 None 被当成非零磁盘值的口径错误，其结论作废。⇒ 这些对象在文件里没有任何 vptr 初值，vptr 完全由运行期构造写入。

**(c) 口径订正二：CRT 启动表边界与循环体（字节直证）.** `7cbdd3 call 0x7cbed3` 前 `push 0x812000` / `push 0x815da4`；`7cbdc4` 前 `push 0x815da8` / `push 0x815dbc`。`0x7cbed3` 循环体为 `mov eax,[esi] / test eax,eax / je +2 / call eax / add esi,4 / jmp`（`jae` 出口）。⇒ 表1 = [0x812000,0x815da4) 共 3944 项非零，表2 = [0x815da8,0x815dbc) 共 4 项。「函数地址出现在表内」==「CRT 启动时被调用」== 静态初始化。

**(d) 口径订正三：函数切分必须让 jmp 转发 thunk 单独成块.** 只按 ret 切块会把 `mov ecx,<静态对象> / jmp <析构>` 这类析构转发 thunk 并进后一函数。实测 `40e100 mov ecx,0x887208 / 40e105 jmp 0x5256f0` 与真正的 `40e110` CCINIClass 静态 ctor 被 m8 混为同一入口，导致「ctor 在启动表内」只有 152/177、随机负控虚高 37.85%。m16/m21 改为「ret 或（jmp + 后随 >=3 条 nop/int3）」切块并去前导填充后块数 31428，自测 `entry(0x40b587)=0x40b540`、`entry(0x40e100)=0x40e100`、`entry(0x40e191)=0x40e110` 全成立。

**(e) 静态性主结果与判据敏感性.** 清理写两判据：R = 写点所在函数被某函数 `push <入口> + call 0x7c978a` 注册为 atexit 目标；D = 函数体内含 `call 0x7c8b3d`（operator delete）。341 写点在 (D,R) 上四格：both 142 / R_only 12 / D_only 0 / neither 187。三档口径：U1（both 才算清理）175 槽有构造写、162 入口在启动表；**U2（R 才算清理）172 / 171**；U3（D 才算清理）175 / 162。⇒ 结论对判据选择基本不敏感，引 U2：**172 个槽有构造期绝对形态写，171 个的构造入口在 CRT 启动表内**；13 个例外本身仍是静态存储期对象（运行期/按需构造）。

**(f) 决定性证据：槽地址被当 this 传入.** 全库 `mov ecx,<槽地址>` 命中 **164/177 槽、5213 处站点**（146 个槽有 >=2 处）；把槽集合换成 177 个随机 .data 对齐地址，命中 **0/177**。字节样例 `40d190 mov ecx,0x87f7e8 / 40d195 call 0x5bda40`、`40d1f2 mov ecx,0x87f7e8 / 40d1f7 call 0x652c00`。⇒ 槽地址是对象地址（或子对象地址），不是「存放对象指针的字段」，R257 遗留的「177 个绝对地址槽宿主身份」定性完成。

**(g) 读取侧独立证据（#860 + m17 复算）.** 全库 `call/jmp DWORD PTR [reg+disp]` 18939 处；严格「同块内 `mov reg,ds:<真实槽>` 后经 reg 间接调用」站点 **457**、涉及 **127/177** 槽；disp 直方图 0x10:255 / 0x8:198 / 0x0:2 / 0xc:1 / 0x48:1；随机 177 槽负控 0 站点 0 槽；去掉窗口限制仍 457（×1.000）。执行卡 B（hy4 免费 #860，22 轮 23.18 分，OVERTIME 实测 23.18 vs 预算 8.0）报 457/127/disp 全同，主会话 m17 不复用其任何中间 json 独立复算一致。

**(h) 结构证据：同一静态 MouseClass 的两个 MI 子对象 vptr.** 判据「两槽差 == 某张被装表的 voff（RTTI COL）」。命中 1 对：`0x87f7e8 + 0x5518 = 0x884d00`，0x5518 = 21784 = m7[0x7e195c].voff，0x87f7e8 装 0x7e1964（voff=0）、0x884d00 装 0x7e195c（voff=21784），两表 BCD 首位同为 .?AVMouseClass@@。随机负控（随机槽对 + 随机表 voff）命中 0。

**(i) 对象簇与唯一可给出的结构布局.** 8 个 >=2 槽簇；其中 5 组同为 `CCINIClass` 模板实例，布局恒为 +0 CCINIClass / +12 List<INISection@INIClass> / +16 GenericNode ⇒ 静态 CCINIClass 实例 >=20 字节、三处 vptr。其余 0x6cf070@0xb0c110（SwizzleManagerClass +4/+28）、0x40b540@0x87f5d8（+0 VectorClass<BombClass>、+24 VectorClass<TechnoClass> 差 24）、0x49b390@0x89f518。

**(j) 未取得 / 已排除.** 未取得：24 槽的类名仍只能由被写虚表 BCD 首位间接给出，无独立 RTTI 实例指认；0xa83d24、0xac4f58 两槽构造走寄存器相对形态（m19 的 ecx 回溯在 3691 候选里 0 命中），构造路径未定。已排除：.data 磁盘初值线索（177/177 BSS）；「槽是对象指针槽」解释（164/177 负控 0/177）。

**(k) 防 OOM 与并发.** 全程 objdump 文本流单遍或 pefile 直读；未对整段 .text 开 capstone detail=True；长任务 timeout + nohup；收口确认无孤儿。子代理并发峰值 2 <= MAX_SUBAGENTS(3)。

"""

GOAL_ADD = """## §1357 R260（2026-11-30）· 177 个 .data 绝对地址槽 = 静态全局对象地址（CRT 启动表 171/172 + this 直证 164/177 负控 0/177 + MI 子对象 vptr delta 0x5518）

**问题.** R257 遗留「177 个绝对地址形 c7 05 存点的宿主静态全局对象身份未定」。本轮问：这些槽里装的是「对象指针」，还是「槽地址本身就是某个静态全局对象的地址」？能区分二者的是全库 `mov ecx,<槽地址>` 的存在与随机地址负控。

**写侧基数.** 1934 条 `c7 05 imm32`，341 条 imm32 ∈ 1214 虚表集合，写 177 个 .data 槽，171 个 4 字节簇；每槽不同写函数数 1:28/2:148/7:1，同函数内最大写数 1:168/2:9，相邻写对 164 全同链。主会话与执行卡 A（#859，8 轮 3.68 分）逐数一致。

**三条口径订正.** ①177 槽全在 BSS（.data RawSize 0x6c000 << VirtualSize 0x367be4），m4 的 disk_other=177 是 `off()` 返回 None 被当非零值的错误；②CRT 启动表边界由 `7cbdd3`/`7cbdc4` 两处 `call 0x7cbed3` 的 push 立即数确定 = [0x812000,0x815da4)（3944 项）+ [0x815da8,0x815dbc)（4 项），循环体 `mov eax,[esi]/test/je/call eax/add esi,4`；③纯 ret 切块会把 `mov ecx,<静态对象>/jmp <析构>` 转发 thunk 并进后一函数（实测 0x40e100 vs 0x40e110），必须让「jmp + 后随 >=3 条填充」也成块边界，订正后块数 31428。

**主结果与判据敏感性.** 清理写两判据 R（被 atexit 注册）/D（函数体内 call 0x7c8b3d）；四格 both 142 / R_only 12 / D_only 0 / neither 187。U1 175/162、**U2 172/171**、U3 175/162 ⇒ 结论对判据基本不敏感，引 U2：172 槽有构造期绝对形态写，171 槽构造入口在 CRT 启动表内。

**决定性直证.** `mov ecx,<槽地址>` 命中 164/177 槽、5213 站点，随机 .data 对齐地址负控 0/177 ⇒ 槽地址 = 对象地址（或子对象地址），不是对象指针槽。

**读取侧与结构证据.** 全库 `call/jmp [reg+disp]` 18939；严格经槽虚调用 457 站点 / 127 槽；disp 0x10:255、0x8:198；随机负控 0；去窗口仍 457（#860 与 m17 双实现一致）。两槽差 == 被装表 voff 的判据命中 1 对：0x87f7e8+0x5518=0x884d00（21784 = m7[0x7e195c].voff，BCD 首位同为 MouseClass），随机负控 0。5 组 CCINIClass 静态实例布局恒为 +0/+12/+16。

**未取得.** 24 槽类名只能由被写虚表 BCD 首位间接给出；0xa83d24/0xac4f58 构造走寄存器相对形态，m19 的 ecx 回溯 3691 候选 0 命中，构造路径未定。

**子代理.** #859（hy4 免费 / exec / 8 轮 / 3.68 分）、#860（hy4 免费 / exec / 22 轮 / 23.18 分 OVERTIME 实测 vs 预算 8.0）、#861（deepseek / audit / 见收口记录）。

"""

LOCK_ADD = """## R260 · 177 个 .data 绝对地址槽定性完成：槽地址即对象地址（this 直证 164/177，负控 0/177），CRT 启动表 171/172

**问题.** R257 的「177 个绝对地址槽宿主身份未定」。本轮判据改为「槽地址是否被当 this 传入」，并用随机地址做负控。

**三条口径订正.** ①177 槽全在 BSS（.data RawSize 0x6c000 << VirtualSize 0x367be4），磁盘无 vptr 初值；m4 disk_other=177 作废。②CRT 启动表 = [0x812000,0x815da4) 3944 项 + [0x815da8,0x815dbc) 4 项，边界来自 0x7cbdd3 / 0x7cbdc4 的 push 立即数，循环体 call eax。③函数切分必须让「jmp + 后随 >=3 条填充」成块边界，否则 `mov ecx,<静态对象>/jmp <析构>` 转发 thunk 会污染后一函数入口（0x40e100 vs 0x40e110）。

**主结果.** 1934 / 341 / 177 / 171 四数与执行卡 A 逐数一致。清理写判据 R（atexit 注册）与 D（call 0x7c8b3d）四格 both 142 / R_only 12 / D_only 0 / neither 187；U1 175/162、U2 172/171、U3 175/162 ⇒ 不敏感，**172 槽有构造写、171 槽构造入口在 CRT 启动表**。

**决定性直证.** `mov ecx,<槽地址>` 命中 164/177 槽、5213 站点；随机 177 个 .data 对齐地址 0/177。字节样例 0x40d190 → call 0x5bda40、0x40d1f2 → call 0x652c00。⇒ 槽地址 = 对象地址，不是对象指针槽。

**读取侧 / 结构.** 18939 处 `call/jmp [reg+disp]`；严格经槽虚调用 457 站点 / 127 槽 / disp 0x10:255、0x8:198 / 随机 0；去窗口仍 457。两槽差 == 被装表 voff 命中 1 对：0x87f7e8+0x5518=0x884d00（MouseClass 的两个 MI 子对象 vptr），随机负控 0。5 组 CCINIClass 静态实例布局 +0/+12/+16。

**未取得.** 24 槽类名仍只由被写虚表 BCD 首位间接给出；0xa83d24 / 0xac4f58 构造走寄存器相对形态未定（m19 的 ecx 回溯 3691 候选 0 命中）。

**子代理.** #859（hy4 免费 / exec / 8 轮 / 3.68 分）、#860（hy4 免费 / exec / 22 轮 / 23.18 分 OVERTIME）、#861（deepseek / audit）。

"""

BOARD_ADD = """## R260（2026-11-30）· 177 个 .data 绝对地址槽定性完成：槽地址 = 对象地址（this 直证 164/177、负控 0/177）、CRT 启动表 171/172、MouseClass 两个 MI 子对象 vptr 对上 voff 0x5518

**开局问题.** R257 的「177 个绝对地址形存点宿主静态全局对象身份未定」。判别观察：全库是否存在 `mov ecx,<槽地址>`（把槽地址当 this）——若普遍存在且随机地址负控为 0，则槽地址就是对象地址，不是对象指针槽。

**① 写侧基数（双工具链逐数一致）.** 1934 条 `c7 05 imm32`、341 条 imm32 ∈ 1214 虚表、177 个 .data 槽、171 个 4 字节簇；每槽写点不同函数数 1:28/2:148/7:1，同函数内最大写数 1:168/2:9，相邻写对 164 全同链或同表。执行卡 A（hy4 免费 #859，8 轮 3.68 分）与 m2/m17 全同。

**② 三处口径订正.** (a) 177 槽全在 BSS（.data SizeOfRawData 0x6c000 << VirtualSize 0x367be4），m4 的 disk_other=177 是 `off()` 返回 None 被当非零值的错误，作废；(b) CRT 启动表边界由 0x7cbdd3（push 0x812000 / push 0x815da4）与 0x7cbdc4（push 0x815da8 / push 0x815dbc）确定，0x7cbed3 循环体 `mov eax,[esi]/test/je/call eax/add esi,4`；(c) 纯 ret 切块会把 `mov ecx,<静态对象>/jmp <析构>` 转发 thunk 并进后一函数（实测 0x40e100 jmp 0x5256f0 与真正 ctor 0x40e110），订正后块数 31428、三条入口自测全过。

**③ 静态性主结果与判据敏感性.** 清理写判据 R（被 atexit 注册）与 D（体内 call 0x7c8b3d）四格 both 142 / R_only 12 / D_only 0 / neither 187；三档 U1 175/162、U2 172/171、U3 175/162 ⇒ **结论不敏感，引 U2：172 槽有构造期写，171 槽构造入口在 CRT 启动表内**。

**④ 决定性直证：槽地址被当 this.** `mov ecx,<槽地址>` 命中 **164/177 槽、5213 处**（146 槽 >=2 处）；随机 177 个 .data 对齐地址命中 **0/177**。字节样例 `40d190 mov ecx,0x87f7e8 / 40d195 call 0x5bda40`。⇒ R257 遗留项定性完成：槽地址 = 对象地址（或子对象地址）。

**⑤ 读取侧独立证据.** 全库 `call/jmp DWORD PTR [reg+disp]` 18939；严格经槽虚调用 **457 站点 / 127 槽**；disp 0x10:255、0x8:198、0x0:2、0xc:1、0x48:1；随机负控 0；去窗口仍 457。执行卡 B（#860，22 轮 23.18 分 **OVERTIME**）报同数，主会话 m17 不复用其中间产物独立复算一致。

**⑥ 结构证据.** 「两槽差 == 被装表 voff」命中 1 对：0x87f7e8 + 0x5518 = 0x884d00（21784 = m7[0x7e195c].voff，两表 BCD 首位同为 MouseClass）⇒ 同一静态对象的两个 MI 子对象 vptr；随机负控 0。5 组 CCINIClass 静态实例布局恒为 +0/+12/+16（>=20 字节、三处 vptr）。

**⑦ 未取得.** 24 槽类名仍只由被写虚表 BCD 首位间接给出，无独立 RTTI 实例指认；0xa83d24、0xac4f58 构造走寄存器相对形态（m19 ecx 回溯 3691 候选 0 命中）未定。

**防 OOM 与并发.** 全程 objdump 文本流 / pefile 直读，未对整段 .text 开 capstone detail=True；长任务 timeout + nohup；收口无孤儿；并发峰值 2 <= MAX_SUBAGENTS(3)。

"""


def append(key, text):
    path, old_sha, old_cr = FILES[key]
    b = open(path, "rb").read()
    assert sha(b) == old_sha, (key, "sha mismatch", sha(b))
    assert crc(b) == old_cr, (key, "cr mismatch", crc(b))
    if not b.endswith(b"\n"):
        b += b"\n"
    nb = b + text.encode("utf-8")
    open(path, "wb").write(nb)
    return path, old_sha, nb


def main():
    results = {}
    for key, text in (("R14", R14_ADD), ("GOAL", GOAL_ADD), ("LOCK", LOCK_ADD), ("BOARD", BOARD_ADD)):
        path, old, nb = append(key, text)
        b = open(path, "rb").read()
        assert b == nb, key + " readback mismatch"
        results[key] = dict(path=path, old_sha=old, new_sha=sha(b), cr=crc(b),
                            lines=b.count(b"\n"), added_lines=text.count("\n"))
    for k, v in results.items():
        print(k, v["new_sha"][:16], "cr=%d" % v["cr"], "lines=%d" % v["lines"],
              "added=%d" % v["added_lines"])
    # 不变量断言
    assert results["R14"]["cr"] == 1081, results["R14"]["cr"]
    assert results["GOAL"]["cr"] == 337, results["GOAL"]["cr"]
    assert results["LOCK"]["cr"] == 137, results["LOCK"]["cr"]
    assert results["BOARD"]["cr"] == 0, results["BOARD"]["cr"]
    assert results["BOARD"]["lines"] <= 300, results["BOARD"]["lines"]
    print("ALL INVARIANTS OK")


if __name__ == "__main__":
    main()
