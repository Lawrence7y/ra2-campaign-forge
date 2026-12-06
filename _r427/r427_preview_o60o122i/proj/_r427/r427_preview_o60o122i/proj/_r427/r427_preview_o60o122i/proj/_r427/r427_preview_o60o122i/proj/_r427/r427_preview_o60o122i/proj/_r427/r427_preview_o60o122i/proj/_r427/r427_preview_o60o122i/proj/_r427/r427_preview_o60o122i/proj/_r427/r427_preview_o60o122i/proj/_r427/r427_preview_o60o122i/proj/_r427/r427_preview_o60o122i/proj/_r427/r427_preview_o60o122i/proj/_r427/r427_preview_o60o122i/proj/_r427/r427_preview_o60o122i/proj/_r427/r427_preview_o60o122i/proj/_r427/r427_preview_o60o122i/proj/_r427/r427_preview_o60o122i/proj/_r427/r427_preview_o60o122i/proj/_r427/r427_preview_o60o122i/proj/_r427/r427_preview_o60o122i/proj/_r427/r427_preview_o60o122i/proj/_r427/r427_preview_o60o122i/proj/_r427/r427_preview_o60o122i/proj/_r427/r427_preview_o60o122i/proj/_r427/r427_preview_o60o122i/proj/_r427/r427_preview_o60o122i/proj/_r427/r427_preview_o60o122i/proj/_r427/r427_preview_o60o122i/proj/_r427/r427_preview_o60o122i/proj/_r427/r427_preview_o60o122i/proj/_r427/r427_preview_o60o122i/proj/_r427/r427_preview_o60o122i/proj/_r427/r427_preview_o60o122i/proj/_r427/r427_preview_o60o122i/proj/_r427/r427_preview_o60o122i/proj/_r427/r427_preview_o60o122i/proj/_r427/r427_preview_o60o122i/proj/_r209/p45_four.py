# -*- coding: utf-8 -*-
"""R209 第九段四件套：R14 §2.246 / GOAL §1296 / LEAD_LOCK QZO / STATUS_BOARD 第 209 轮。
写入纪律：R17_LEAD_BASELINE 下 wx 独占创建备份 -> 断言旧 sha256 与 CR -> 一次性写入 -> 回读校验。"""
import os,hashlib,re
R='/home/t628/projects/ra2-campaign-forge'; T=R+'/lead/next_re_20261117_r14'; BASE=R+'/R17_LEAD_BASELINE'
FILES={'R14':(T+'/R14_COMMON.md',1081,'R14_COMMON.md'),
       'GOAL':(R+'/lead/GOAL_THREE_TARGETS_20261018.md',337,'GOAL_THREE_TARGETS_20261018.md'),
       'LOCK':(R+'/lead/LEAD_LOCK',137,'LEAD_LOCK'),
       'BOARD':(T+'/STATUS_BOARD.md',0,'STATUS_BOARD.md')}
EXPECT_SHA={'R14':'ddac57bf6e34a49297a02c0c22b5817ff665f505a70e6e314c217c58a79fd323',
            'GOAL':'62d586b62ecb90809b8c26e38b948bbbb55bd58ae9493745d672037988879cb3',
            'LOCK':'220b9aa0cdbaa74ecd6f4ad805ce104eac2ef18ed309cb0c265721fd84dfb243',
            'BOARD':'a99ea51da9712e0cc071b2de198d6f0dcc1791fd92bbbfa74200776b60405c7c'}
fails=[]
def ck(n,c,d=''):
    if not c: fails.append(n)
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d!='' else ''))
def bak(path,name):
    b=open(path,'rb').read()
    base='%s/%s.before_r209s9_%s_20261129'%(BASE,name,name)
    for i in range(10):
        dst=base+(('_%d'%i) if i else '')+'.bak'
        if os.path.exists(dst):
            if open(dst,'rb').read()==b: return b,dst
            continue
        fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
        with os.fdopen(fd,'wb') as f: f.write(b)
        return b,dst
    raise SystemExit('bak exhausted')

S246 = '''## 2.246 · R209（2026-11-29）· 三容器拷贝赋值算子 0x512bd0/0x512fa0/0x513370 = 同一 42 条模板（2×ret 4）+ slot[3] 清 Items 三体 18 条 + 装载器四步往返（拷贝构造 → 改 TypeList 表 → 赋值 → 三连回填）+ 容器 +0x18 = 类外 4 字节间隙（回填为死存储）

本节承接 §2.245（House 三 Veteran 容器 = TypeList 三层链），把「装载器如何把源容器数据搬回容器」这一环展开：赋值算子是同一模板的三份拷贝，拷贝构造器负责深复制，装载器把两者串成四步往返，而往返尾部的 +0x18 回填被证明是死存储。

**A. 三赋值算子 = 同一模板 42 条 / 2×ret 4 / 跨度 108 B。** `0x512bd0` → `[0x512bd0,0x512c3c)`、`0x512fa0` → `[0x512fa0,0x51300c)`、`0x513370` → `[0x513370,0x5133dc)`：递归体各 **42 条**、各 **108 B**、各 **2 个 `ret 4`**（`c20400`，站点 `0x512c27`/`0x512c39`、`0x512ff7`/`0x513009`、`0x5133c7`/`0x5133d9`）。把立即数与位移抹成 `*` 且保留寄存器名后，三份模板 **逐条完全相同**（42/42/42，两两差异 0，模板 sha1 前缀 `ac449e4c`）；再抹掉寄存器名只留助记符仍完全相同。与同族构造器 `0x512dc0`（27 条 / `ret 8`）模板差异 **26/27** ⇒ 三函数不是构造器。

**B. 第 8 条指令固定为 slot[3] 虚调用。** 三条体第 7 条均 `mov eax,[esi]`（本对象 vfptr）、第 8 条均 `call dword ptr [eax + 0xc]`（站点 `0x512bde`/`0x512fae`/`0x51337e`）⇒ 调本对象 **vtable slot[3]**。实测三张表的 slot[3]：`0x7eac28` → **`0x512d30`**、`0x7eac48` → **`0x513100`**、`0x7eac68` → **`0x5134d0`**，三者均 **18 条 / 裸 `c3` / 跨度 39 B**，抹地址后逐条相同：`[this+4] 非空 && [this+0xd] 非 0 ⇒ call 0x7c8b3d([this+4])`，随后清 `+4=0 / +0xd=0 / +8=0`。⇒ slot[3] 是「释放自持 Items 缓冲」。

**C. 字段面：目标只写 3 个字段。** 三体对目标写 **+4 Items / +8 Count / +0xd IsAllocated**，对 **+0x10 / +0x14 / +0x18 零写**；对源只读 +4 / +8。正常路径：`mov eax,[edi+8]` → `mov [esi+8],eax` → `test` → `lea ecx,[eax*4]` → `call 0x7c8e17`（operator new[]）→ `mov [esi+4],eax` → `mov byte [esi+0xd],1` → `xor eax,eax` + `cmp/jl` 逐 dword 复制；源 Count 为 0 时走 `mov [esi+4],0` + `mov byte [esi+0xd],0`；`cmp esi,edi` 相等时直接跳共享尾 `mov eax,esi; pop edi; pop esi; ret 4`（不触碰任何字段）。

**D. 直接调用点双口径全等。** disasm_lite 线性表与纯字节 `E8`+rel32 两口径零差异：`0x512bd0` = **2**（`0x511de5` / `0x67bc00`）、`0x512fa0` = **4**（`0x511f1b` / `0x66f88d` / `0x66f990` / `0x67b810`）、`0x513370` = **2**（`0x512051` / `0x67b9e0`）。`0x67bxxx` 三处站点只有 `+0x10`/`+0x14` 两条回填、**无 `+0x18`**（与装载器路径不同）。

**E. 三拷贝构造器 51 条 / 单 ret 4 / 跨度 0x88（订正旧稿 0xc8）。** `0x513860` / `0x513740` / `0x5137d0`：各 **51 条**、唯一 `ret 4`（`0x5138e5` / `0x5137c5` / `0x513855`）、跨度 **0x88 = 136 B**（旧稿 `0xc8` 作废，见 J·E1）。行为：先装基类表（`0x7eac28` / `0x7eac48` / `0x7eac68`）→ `mov [esi+4],0 / [esi+8],0 / byte [esi+0xc],1 / byte [esi+0xd],0` → 源 Count 非 0 则 `shl eax,2` + `call 0x7c8e17` 分配 + 逐元素复制 → 复制源 **+0x10 与 +0x14** → **最后**装派生表（`0x7eac88` / `0x7eabe8` / `0x7eabc8`）。三体还各有一条 `call dword ptr [0x7eac34/0x7eac54/0x7eac74]`（表内 slot[3] 的间接取用，非直接 call）。

**F. 装载器四步往返 + 互斥双分支。** `0x511850`（684 条 / `[0x511850,0x512165)`）对三个容器各做一次同构往返：**(a)** 拷贝构造到栈临时（三容器各 **2 个**静态调用点，是**互斥两分支**：一支源为前一段已填好的栈容器、一支源为容器自身 `lea eax,[ebx+0x14c/0x168/0x184]`；站点 `0x511da4`/`0x511dcb`、`0x511ee6`/`0x511f09`、`0x51201c`/`0x51203f`）；**(b)** 把栈临时 vfptr 改写成 TypeList 表（`0x511dd0` 写 `[esp+0x10]=0x7eac08`、`0x511e5e` 写 `[esp+0x18]=0x7eabe8`、`0x511f94` 写 `[esp+0x18]=0x7eabc8`）；**(c)** 调赋值算子（`0x511de5` / `0x511f1b` / `0x512051`，各 1 个站点）；**(d)** **三连回填** `mov [edi+0x14] / [edi+0x10] / [edi+0x18]`（地址 `0x511df6`→`0x511dfd`→`0x511e02`、`0x511f2c`→`0x511f33`→`0x511f38`、`0x512062`→`0x512069`→`0x51206e`）。回填源实测：cont1 读 `[esp+0x20]/[esp+0x24]/[esp+0x28]`，cont2 与 cont3 读 `[esp+0x40]/[esp+0x44]/[esp+0x48]`（旧稿「前两处都是 0x28」作废，见 J·E2）。

**G. 容器 +0x18 = 类外 4 字节间隙，三处回填是死存储（本轮核心结论）。** 容器类字段到 **+0x14** 为止：构造器 `0x512dc0`/`0x513190`/`0x513560` 只写 `{+0xc,+0xd,+0x10,+0x14}`（字段集合实测），赋值算子只写 `{+4,+8,+0xd}`，拷贝构造器写 `{+4,+8,+0xc,+0xd,+0x10,+0x14}`，清 Items 体 `0x512d30`/`0x513100`/`0x5134d0` 只清 `{+4,+8,+0xd}`；而三容器间距 **0x1c** ⇒ **`+0x18..+0x1b` 是类外 4 字节间隙**。在全部 21 个容器族体（6 构造器 + 3 拷贝构造 + 3 赋值 + 3 清 Items + `0x512f20` + `0x513130` + `0x5116a0` + `0x511650` + 装载器）里，对 `[reg+0x18]` 的写点**只有装载器那 3 条**、读点 **0 条**；且这 3 条的源是栈临时对象的 `+0x18`，而栈临时对象自己也**没有任何函数写过 `+0x18`**（alias/槽号两口径扫描均为 0）⇒ 三处回填把未初始化栈槽写进类外间隙，属**死存储**（无消费者）。⇒ 装载器真正搬运的是 **+0x10 Count 与 +0x14 GrowthStep**（赋值算子按基类模板不搬这两项，故必须回填），`+0x18` 只是同一段三连代码的机械产物。**反控**：若把间距按 0x18 计，三容器会在 `+0x14` 处重叠，与构造器实测字段表直接矛盾；若把 `[edi+0x18]` 三条当读，与字节 `894718`（`mov [edi+0x18],ecx`）不符。

**H. 删除器 `0x5116a0` 的完整释放链。** 体 **75 条 / 单裸 `c3`**（`0x5117c1`）。顺序：先装自身 4 表（`0x7eab58`/`0x7eab3c`/`0x7eab34`/`0x7eab2c`）→ 从全局向量 `[0xa83c98]` 摘除自己（`call dword ptr [edx+0x10]` @`0x5116db`，`edx=[0xa83c98]`；随后 `dec` 计数并 `mov [0xa83ca8]`；前移覆盖循环 `0x5116f8..0x51170e`）→ 按 **0x184 → 0x168 → 0x14c** 顺序对三容器各做「Items 非空 且 该容器 `+0xd` 非 0 ⇒ `call 0x7c8b3d(Items)`」（站点 `0x51172f`/`0x511766`/`0x51179d`），再清 `+4`/`+8`/`+0xd`，并把 vfptr 改回 **0x7eac68 → 0x7eac48 → 0x7eac28**（站点 `0x51171a`/`0x51174f`/`0x511786`）→ 尾调 `0x4109c0`（34 条 / 裸 `c3`，`mov ecx,0xa8e968` 的类登记器）。静态直接调用点 **0**（唯一入口是虚表槽）。

**I. 三类型类构造器与分配链。** `0x41c8b0`（78 条）/`0x5236a0`（169 条）/`0x7470d0`（109 条），各 **单 `ret 4`**（`c20400` @`0x41c9e5`/`0x523976`/`0x7472b4`；旧稿「ret 0xc」作废，见 J·E3）。各装 **4 张同族 vfptr**：`[esi]`/`[eax]`/`[esi+8]`/`[esi+0xc]` 序，RTTI 分别 `. ?AVAircraftTypeClass@@`(`0x7e2868`/`0x7e284c`/`0x7e2844`/`0x7e283c`)、`.?AVInfantryTypeClass@@`(`0x7eb610`/`0x7eb5f4`/`0x7eb5ec`/`0x7eb5e4`)、`.?AVUnitTypeClass@@`(`0x7f6218`/`0x7f61fc`/`0x7f61f4`/`0x7f61ec`)（`0x5236a0` 另有 3 条 `[edi]` 侧写：`0x7eb6d4` ×2 + `TypeList<int>` 0x7e4dd8 ×1）。基类构造 `0x710af0`（652 条 / 单 `ret 8`）各 1 次。**分配链**（size → new → ctor，逐链两地址）：`0x41cef0` `push 0xe10`@`0x41cf46` → `call 0x7c8e17`@`0x41cf4b` → `mov ecx,eax` → `call 0x41c8b0`@`0x41cf5a`；`0x524cb0` `0xed0`@`0x524d06` → `0x524d0b` → `0x524d1a`；`0x7480d0` `0xe78`@`0x748126` → `0x74812b` → `0x74813a`。三构造器**直接调用点各 2**（第二处在 `0x6c2b51` / `0x6c2cd1` / `0x6c2851` 三个同形分配器桩里），双口径零差异。

**J. SideClass slot[6] / slot[8] 定性与自错。** 表 `0x7f2ec0` 共 **27 槽**，`slot[6]=0x6a48a0`、`slot[8]=0x6a4930`，静态直接调用点均 **0**（唯一入口虚表）。`0x6a4930`（55 条 / `ret 4`）：装 4 表 `0x7f2ec0`/`0x7f2ea4`/`0x7f2e9c`/`0x7f2e94` → `call 0x7258d0`（213 条 / 6×c3，全局对象注销器）→ 对 `[0x8b4120]` 全局向量 `call dword ptr [edx+0x10]` + `dec [0x8b4130]` + 前移覆盖（与 `0x5116a0` 的 `0xa83c98` 拓扑同构，但**是两个不同全局**）→ `[esi+0x98]=0x7e4db8` → 条件释放 `[esi+0x9c]` + 清 `+0x9c/+0xa0/+0xa5` → 尾调 `0x4109c0` ⇒ **析构器**。`0x6a48a0`（41 条 / `ret 0xc`）：`call 0x410320`（40 条 / 2×`ret 0xc`，返回 HRESULT，`jl` 判失败早退）→ 读 `[ebx+0xa8]` 存栈 → `call dword ptr [edx+0x10]`（**传 4 实参**：`push 0`/`push 4`/`push eax`/`push edi`）→ 按 `[ebx+0x9c]` 数组 Count 循环 `call dword ptr [ecx+0x10]` 逐个写回，成功返回 0 ⇒ **IPersistStream 风格的 Save 序列化器**。
- **E1（自错，已订正）**：三拷贝构造器跨度写成 `0xc8`，实测 **0x88**（`0x513860`→`0x5138e8`）。审计 A7 与 exec 独立同判。
- **E2（自错，已订正）**：三处 `+0x18` 回填源写成「前两处 `[esp+0x28]`」，实测 cont2/cont3 为 `[esp+0x48]`（`0x511f28`/`0x51205e`）。审计 A10 同判。
- **E3（自错，已订正）**：三构造器 `ret` 立即数写成 `0xc`，实测 **4**（`c20400`）。审计 A13 同判。
- **E4（口径订正）**：装载器里三拷贝构造器各 **2 个**静态调用点（互斥两分支），旧稿按「各一次往返」记；现按静态站点记 2、按语义记 1 次往返，两者须同时标注。

**K. 判据与落盘。** `_r209/m50_suite.py` **42 断言 0 FAIL**（含 12 条反控）、`_r209/m51_suite.py` **7 断言 0 FAIL**、`_r209/m52_suite.py` **12 断言 0 FAIL**（审计 5 条采纳项逐条复算）、`_r209/m53_suite.py` **5 断言 0 FAIL**（互斥双分支形态）。全程 `md.disasm(count=1)` 递归定体 + `disasm_lite` 64KB 分块逐字节重同步；`.text` 线性表 **1,394,134 条 / 97 次重同步**（口径相关量，见 §2.244 K）。跨家族：exec **#639**（hy4，26 回合 / 20.42 分 / **OVERTIME**，8/8 PASS，1 条 byte-scan 伪命中如实记录）、exec **#640**（hy4，34 回合 / 8.47 分 / **OVERTIME**，8/8 PASS，自主指出卡片尺寸-构造器配对顺序差异）、审计 **#641**（deepseek，38 回合 / 30.55 分 / **OVERTIME**）18 项 TRUE 14 / FALSE 0 / **PARTIAL 4**，4 条订正全部由主会话独立复算并采纳（即 E1/E2/E3/E4）。FACT_INDEX 升 **V613**（`357087 → 361409 B`，sha `90cabe6a…` → `721da801…`），先写版本目录后改指针；`facts_floors.py` 四值重钉（MASTER `cfaeec00…`→`41e916ef…`）、`gate_runner.py` 的 `LEDGER` 与 `FACT_INDEX_CURRENT.md` 同步。本节新增后 `C16_FLOORS` 未钉节 = {246} 共 **1** 条 ≤ `C16_UNPINNED_MAX=2` ⇒ 本轮**不重钉**。
'''

S1296 = '''## §1296 · R209 第九段（2026-11-29）· 三容器赋值算子同一 42 条模板 + slot[3] 清 Items + 装载器四步往返（互斥双分支）+ 容器 +0x18 = 类外间隙（死存储）+ 三类型类构造器分配链 + SideClass slot6/slot8 定性

- **三赋值算子**：0x512bd0 / 0x512fa0 / 0x513370 各 42 条 / 108 B / 2×`ret 4`，抹立即数保寄存器名后模板逐条相同（sha1 `ac449e4c`）；与 0x512dc0（27 条 / ret 8）差异 26/27 ⇒ 非构造器。第 8 条固定 `call [eax+0xc]`（eax=[esi]）⇒ slot[3]。
- **slot[3] 三体**：0x7eac28→0x512d30、0x7eac48→0x513100、0x7eac68→0x5134d0，均 18 条 / 裸 c3 / 39 B，行为 = Items 非空且 +0xd 非 0 则 `0x7c8b3d(Items)`，再清 +4/+0xd/+8。
- **字段面**：赋值只写 {+4,+8,+0xd}，对 +0x10/+0x14/+0x18 零写。调用点双口径全等 2/4/2。
- **拷贝构造器订正**：51 条 / 单 ret4 / 跨度 **0x88**（旧稿 0xc8 作废）；先基类表 → 深复制 → 复制源 +0x10/+0x14 → **最后**派生表。
- **装载器四步往返**：拷贝构造（每容器 **2 个互斥分支**站点）→ 改 TypeList 表（0x7eac08/0x7eabe8/0x7eabc8）→ 赋值（各 1 站点）→ 三连回填 [edi+0x14]/[edi+0x10]/[edi+0x18]。
- **+0x18 死存储（本轮核心）**：容器字段止于 +0x14，间距 0x1c ⇒ +0x18..+0x1b 类外间隙；21 个族体内对 `[reg+0x18]` 只有装载器 3 条写、0 条读，且栈临时 +0x18 无任何写者 ⇒ 三处回填无消费者；装载器真正搬的是 +0x10 Count 与 +0x14 GrowthStep。
- **删除器 0x5116a0**：75 条 / 裸 c3；先从 [0xa83c98] 摘除（call [edx+0x10] + dec [0xa83ca8]），再按 0x184→0x168→0x14c 释放 Items 并改回 0x7eac68/0x7eac48/0x7eac28，尾调 0x4109c0。
- **三构造器**：78 / 169 / 109 条、各单 `ret 4`（旧稿 ret 0xc 作废）；各装 4 张同族 vfptr（Aircraft/Infantry/Unit，RTTI 实测）；分配链 0x41cef0(0xe10)→0x41c8b0、0x524cb0(0xed0)→0x5236a0、0x7480d0(0xe78)→0x7470d0；直接调用点各 2（第二处在 0x6c2b51/0x6c2cd1/0x6c2851）。
- **SideClass slot6/8**：0x6a4930（55 条 / ret4）= 析构器（装 4 表 → 0x7258d0 → 从 [0x8b4120] 摘除 → [esi+0x98]=0x7e4db8 → 释放 +0x9c）；0x6a48a0（41 条 / ret0xc）= Save 序列化器（0x410320 HRESULT + jl 早退 + 4 实参 call [edx+0x10] + 按 [ebx+0x9c] 循环）。
- **判据**：m50 42 / m51 7 / m52 12 / m53 5 断言全 0 FAIL（反控 12+ 条）。
- **跨家族**：exec #639（hy4，26 回合 / 20.42′ OVERTIME，8/8）、exec #640（hy4，34 回合 / 8.47′ OVERTIME，8/8）、审计 #641（deepseek，38 回合 / 30.55′ OVERTIME）TRUE 14 / FALSE 0 / PARTIAL 4，4 订正全采纳。
- **落盘**：R14_COMMON §2.246 CR 保持 **1081**；本段 CR 保持 **337**；LEAD_LOCK QZN→**QZO** CR 保持 **137**；STATUS_BOARD 第 209 轮 CR 保持 **0**（开局 265 行 ≥ 260 ⇒ 归档最早 2 段，ARCH CR 保持 **2952**，归档后 239 行，追加后 ≤ 300）。FACT_INDEX 升 **V613**（357087→361409 B，sha `90cabe6a…`→`721da801…`）；facts_floors 四值重钉（MASTER `cfaeec00…`→`41e916ef…`）；C16 未钉节 1 ≤ 2 本轮不重钉。三门 exit 0。
'''

SLOCK = '''═════════════════════════════════════════════════════════════════════════════
QZO · R209（2026-11-29）· 三容器赋值算子同一 42 条模板 + slot[3] 清 Items + 装载器四步往返 + 容器 +0x18 死存储 + SideClass slot6/8
═════════════════════════════════════════════════════════════════════════════

**QZO1. 体界.** `0x512bd0` `[0x512bd0,0x512c3c)` / `0x512fa0` `[0x512fa0,0x51300c)` / `0x513370` `[0x513370,0x5133dc)`：各 **42 条 / 108 B / 2×`ret 4`**。三份模板（抹立即数保寄存器名）逐条相同，sha1 前缀 `ac449e4c`。

**QZO2. slot[3].** 三体第 8 条 = `call dword ptr [eax + 0xc]`（eax ← `[esi]`）。表映射：`0x7eac28`→`0x512d30`、`0x7eac48`→`0x513100`、`0x7eac68`→`0x5134d0`；三体均 **18 条 / 裸 `c3` / 39 B**，抹地址后逐条相同。

**QZO3. 字段面.** 赋值写 **{+4,+8,+0xd}**，对 **+0x10/+0x14/+0x18 零写**；源只读 +4/+8。调用点双口径 **2 / 4 / 2** 零差异。

**QZO4. 拷贝构造器.** `0x513860`/`0x513740`/`0x5137d0`：**51 条 / 单 `ret 4` / 跨度 0x88**（旧稿 0xc8 作废）。序：基类表 → Count=0/Items=0/`+0xc=1`/`+0xd=0` → `shl eax,2` + `0x7c8e17` → 逐元素 → 复制源 +0x10/+0x14 → **最后**派生表。

**QZO5. 装载器四步.** (a) 拷贝构造到栈临时，每容器 **2 个互斥分支**站点（`0x511da4`/`0x511dcb`、`0x511ee6`/`0x511f09`、`0x51201c`/`0x51203f`）；(b) 改表 `0x511dd0`/`0x511e5e`/`0x511f94`；(c) 赋值 `0x511de5`/`0x511f1b`/`0x512051`（各 1）；(d) 三连回填 `0x511df6..0x511e02` / `0x511f2c..0x511f38` / `0x512062..0x51206e`。

**QZO6. 🔴 +0x18 = 类外间隙、回填死存储.** 容器字段止于 **+0x14**（三构造器写 `{+0xc,+0xd,+0x10,+0x14}`），间距 **0x1c** ⇒ `+0x18..+0x1b` 类外。21 个族体内 `[reg+0x18]` **只有装载器 3 条写、0 条读**；栈临时 `+0x18` **无任何写者** ⇒ 三处回填无消费者。装载器真正搬 **+0x10 Count / +0x14 GrowthStep**。

**QZO7. 回填源.** cont1 = `[esp+0x20]/[esp+0x24]/[esp+0x28]`；cont2 & cont3 = `[esp+0x40]/[esp+0x44]/[esp+0x48]`（旧稿「前两处 0x28」作废）。

**QZO8. 删除器 0x5116a0.** **75 条 / 裸 `c3`**；先从 `[0xa83c98]` 摘除（`call [edx+0x10]`@`0x5116db` + `dec`→`[0xa83ca8]` + 前移 `0x5116f8..0x51170e`），再 0x184→0x168→0x14c 释放 Items（`0x51172f`/`0x511766`/`0x51179d`）改回 `0x7eac68`/`0x7eac48`/`0x7eac28`，尾调 `0x4109c0`。

**QZO9. 三构造器.** **78 / 169 / 109 条**，各单 **`ret 4`**（旧稿 0xc 作废）。各装 4 张同族 vfptr（Aircraft/Infantry/Unit，RTTI 实测；`0x5236a0` 另有 3 条 `[edi]` 侧写含 TypeList<int> 0x7e4dd8）。分配链：`0x41cef0`(0xe10)→`0x41c8b0`、`0x524cb0`(0xed0)→`0x5236a0`、`0x7480d0`(0xe78)→`0x7470d0`；直接调用点各 **2**。

**QZO10. SideClass slot6/8.** `0x6a4930`（55 条 / `ret 4`）= **析构器**（装 4 表 → `0x7258d0` → 从 `[0x8b4120]` 摘除 `dec [0x8b4130]` → `[esi+0x98]=0x7e4db8` → 释放 `+0x9c` → 尾调 `0x4109c0`）；`0x6a48a0`（41 条 / `ret 0xc`）= **Save 序列化器**（`0x410320` HRESULT + `jl` 早退 + 4 实参 `call [edx+0x10]` + 按 `[ebx+0x9c]` 循环）。静态直接调用点均 **0**。

**QZO11. 自错 4 条 0 进结论.** E1（拷贝构造跨度 0xc8 → 实 0x88）、E2（回填源「前两处 0x28」→ 实 cont2/3 为 0x48）、E3（构造器 ret 0xc → 实 4）、E4（装载器调用点「各一次」→ 静态各 2、语义 1 次往返，须双标）。

**QZO12. 判据与跨家族.** m50 **42** / m51 **7** / m52 **12** / m53 **5** 断言全 0 FAIL。exec **#639**（hy4 / 26 回合 / 20.42′ / **OVERTIME** / 8/8）；exec **#640**（hy4 / 34 回合 / 8.47′ / **OVERTIME** / 8/8）；审计 **#641**（deepseek / 38 回合 / 30.55′ / **OVERTIME**）TRUE 14 / FALSE 0 / PARTIAL 4（4 条订正全部采纳）。

**QZO13. 落盘.** R14_COMMON **§2.246** CR 保持 **1081**；GOAL **§1296** CR 保持 **337**；本段 **QZO** CR 保持 **137**；STATUS_BOARD 第 209 轮 CR 保持 **0**（开局 265 行 ⇒ 归档 2 段，ARCH CR 保持 **2952**，239→≤300）。FACT_INDEX 升 **V613**（357087→361409 B，sha `90cabe6a…`→`721da801…`）；MASTER `cfaeec00…`→`41e916ef…`；C16 未钉节 **1** ≤ 2 不重钉。三门 exit 0。

**QZO14. 未取得.** ① `0x67bxxx` 三站点（`0x67bbe6`/`0x67b9c6`/`0x67b810` 邻域）只写 `+0x10`/`+0x14`、无 `+0x18`，其宿主函数（0x67b8xx 段）类归属；② `0x66f88d`/`0x66f990` 两站点所在 0x66f8xx 函数体（源槽 `[esp+0x44]/[esp+0x48]/[esp+0x4c]`）与 0x513740 的关系；③ `0x412b26` / `0x7eab58` 的 slot0 体 `0x512ae0` 等 6 个 24 条 / 73 B 同构体的语义（TypeList 层的 add/clear/find）；④ `0x7e4db8` vs `0x7e4dd8` 两张 `?AVSideClass@@` 系表（215 / 101 处 imm 引用）的差别。
'''

SBOARD = '''## 🟢 R17 第 209 轮（2026-11-29）· 三容器赋值算子同一 42 条模板 + slot[3] 清 Items 三体 18 条 + 装载器四步往返（互斥双分支）+ 🔴 容器 +0x18 = 类外 4 字节间隙（三处回填死存储）+ 🟡 自错订正 4 条（跨度 0xc8→0x88 / 回填源 0x28→0x48 / ret 0xc→ret 4 / 调用点各 2）

- **三赋值算子同构**：`0x512bd0` / `0x512fa0` / `0x513370` 各 **42 条 / 108 B / 2×`ret 4`**（`c20400`）；抹立即数与位移、保留寄存器名后三份模板**逐条完全相同**（两两差异 0，sha1 `ac449e4c`），抹掉寄存器名后仍相同；与 `0x512dc0`（27 条 / `ret 8`）差异 **26/27** ⇒ 不是构造器。
- **slot[3] = 清 Items**：三体第 8 条均 `call dword ptr [eax + 0xc]`（eax ← `[esi]`）；表内 slot[3] 实测为 `0x7eac28→0x512d30`、`0x7eac48→0x513100`、`0x7eac68→0x5134d0`，三体均 **18 条 / 裸 `c3` / 39 B**、抹地址后逐条相同，行为 = `Items 非空 && +0xd 非 0 ⇒ 0x7c8b3d(Items)`，再清 `+4/+0xd/+8`。
- **字段面**：赋值对目标只写 **+4 Items / +8 Count / +0xd IsAllocated**，对 **+0x10/+0x14/+0x18 零写**；对源只读 +4/+8。调用点双口径（disasm_lite 线性表 / 纯字节 e8+rel32）**2 / 4 / 2** 零差异。
- **🟡 E1 拷贝构造跨度订正**：`0x513860`/`0x513740`/`0x5137d0` 实测 **51 条 / 单 `ret 4` / 跨度 0x88 = 136 B**（旧稿写 0xc8 作废）；序 = 基类表 → `+0xc=1`/`+0xd=0` → `shl eax,2` + `0x7c8e17` → 逐元素 → 复制源 **+0x10/+0x14** → **最后**派生表（`0x7eac88`/`0x7eabe8`/`0x7eabc8`）。
- **装载器四步往返**：`0x511850` 对三容器各做 (a) 拷贝构造到栈临时（每容器 **2 个互斥分支**站点 `0x511da4`/`0x511dcb`、`0x511ee6`/`0x511f09`、`0x51201c`/`0x51203f`）→ (b) 改 TypeList 表（`0x511dd0`/`0x511e5e`/`0x511f94`）→ (c) 赋值（`0x511de5`/`0x511f1b`/`0x512051`，各 1）→ (d) 三连回填 `[edi+0x14]/[edi+0x10]/[edi+0x18]`。
- **🔴 容器 +0x18 = 类外 4 字节间隙（本轮核心）**：容器类字段止于 **+0x14**（三构造器只写 `{+0xc,+0xd,+0x10,+0x14}`），间距 **0x1c** ⇒ `+0x18..+0x1b` 落在类外；在 21 个容器族体里对 `[reg+0x18]` 只有装载器 **3 条写、0 条读**，且栈临时对象的 `+0x18` **无任何写者**（alias 与槽号两口径均 0）⇒ **三处回填是死存储**；装载器真正搬运的是 **+0x10 Count 与 +0x14 GrowthStep**。
- **🟡 E2 回填源订正**：cont1 读 `[esp+0x20]/[esp+0x24]/[esp+0x28]`，cont2 与 cont3 读 `[esp+0x40]/[esp+0x44]/[esp+0x48]`（旧稿「前两处 0x28」把 cont2 读错槽）。
- **删除器 `0x5116a0`**：**75 条 / 裸 `c3`**；先从 `[0xa83c98]` 摘除（`call [edx+0x10]`@`0x5116db` + `dec`→`[0xa83ca8]` + 前移 `0x5116f8..0x51170e`），再按 0x184→0x168→0x14c 释放 Items 并把 vfptr 改回 `0x7eac68→0x7eac48→0x7eac28`，尾调 `0x4109c0`。
- **三类型类构造器**：`0x41c8b0`/`0x5236a0`/`0x7470d0` = **78 / 169 / 109 条**、各单 **`ret 4`**（🟡 E3：旧稿 0xc 作废）；各装 **4 张同族 vfptr**（`.?AVAircraftTypeClass@@`/`.?AVInfantryTypeClass@@`/`.?AVUnitTypeClass@@`，RTTI 逐表实测）；分配链 `0x41cef0`(0xe10)→`0x41c8b0`、`0x524cb0`(0xed0)→`0x5236a0`、`0x7480d0`(0xe78)→`0x7470d0`；直接调用点各 **2**（第二处 `0x6c2b51`/`0x6c2cd1`/`0x6c2851`）。
- **SideClass slot6/8 定性**：`0x6a4930`（55 条 / `ret 4`）= **析构器**（装 4 表 → `0x7258d0` → 从 `[0x8b4120]` 摘除 + `dec [0x8b4130]` → `[esi+0x98]=0x7e4db8` → 释放 `+0x9c` → 尾调 `0x4109c0`）；`0x6a48a0`（41 条 / `ret 0xc`）= **Save 序列化器**（`0x410320` HRESULT + `jl` 早退 + **4 实参** `call [edx+0x10]` + 按 `[ebx+0x9c]` 循环）；两者静态直接调用点均 **0**，唯一入口是虚表槽。
- **判据**：`_r209/m50_suite.py` **42 断言 0 FAIL**（12 反控）、`m51` **7**、`m52` **12**（审计 5 条采纳项逐条复算）、`m53` **5** 全 0 FAIL；`.text` 线性 **1,394,134 条 / 97 次重同步**（口径相关量）。
- **跨家族**：exec **#639**（hy4 / 26 回合 / 20.42′ / **OVERTIME** / 8:8 PASS）、exec **#640**（hy4 / 34 回合 / 8.47′ / **OVERTIME** / 8:8 PASS，自主指出卡片尺寸-构造器配对顺序差异）、审计 **#641**（deepseek / 38 回合 / 30.55′ / **OVERTIME**）18 项 **TRUE 14 / FALSE 0 / PARTIAL 4**，4 条订正全部由主会话复算并采纳（E1/E2/E3/E4）。
- **自错 4 条 0 进结论**：E1 跨度 0xc8→**0x88**；E2 回填源「前两处 0x28」→ cont2/3 为 **0x48**；E3 构造器 `ret` 0xc→**4**；E4 装载器调用点「各一次」→ 静态**各 2**（互斥分支）、语义 1 次往返，须双标。
- **落盘**：R14_COMMON **§2.246 CR 保持 1081**；GOAL **§1296 CR 保持 337**；LEAD_LOCK **QZN→QZO CR 保持 137**；本段 CR 保持 **0**（开局 **265 行 ≥ 260** ⇒ 归档最早 2 段到 BOARD_ARCHIVE，ARCH CR 保持 **2952**，归档后 **239** 行，追加后 ≤ 300）。FACT_INDEX 升 **V613**（`357087 → 361409 B`，sha `90cabe6a…` → `721da801…`），先写版本目录后改指针；`facts_floors.py` 四值重钉（MASTER `cfaeec00…`→`41e916ef…`）、`gate_runner.py` 与 `FACT_INDEX_CURRENT.md` 同步；`C16` 未钉节 **1** ≤ 上限 2 本轮不重钉。三门 exit 0。
- **下轮优先（业务）**：① `0x67bbe6`/`0x67b9c6`/`0x67b810` 三站点的宿主类归属（它们只写 `+0x10`/`+0x14`、无 `+0x18`）；② `0x66f88d`/`0x66f990` 所在 0x66f8xx 函数体（源槽 `0x44/0x48/0x4c`）与 `0x513740` 的关系；③ `0x7eab58` slot0 体 `0x512ae0` 等 6 个 24 条 / 73 B 同构体的语义（TypeList 层 add/clear/find）；④ `0x7e4db8` 与 `0x7e4dd8` 两张 `?AVSideClass@@` 系表（215 / 101 处 imm 引用）的差别。禁止元审计跑偏；已判死线继续禁投。
'''

BLOCKS={'R14':S246,'GOAL':S1296,'LOCK':SLOCK,'BOARD':SBOARD}
for k,(p,cr,name) in FILES.items():
    b=open(p,'rb').read()
    ck('%s 旧 sha 匹配'%k,hashlib.sha256(b).hexdigest()==EXPECT_SHA[k],hashlib.sha256(b).hexdigest()[:16])
    ck('%s 旧 CR==%d'%(k,cr),b.count(b'\r')==cr,b.count(b'\r'))
    blk=BLOCKS[k]
    ck('%s 追加块全 LF'%k,'\r' not in blk)
    print('   NOTE %s 追加块反引号 %d 处（四件套允许；仅调度卡禁）'%(k,blk.count('`')))
n0=len(open(FILES['BOARD'][0],'rb').read().split(b'\n'))-1
ck('BOARD 当前行数 < 260（本轮已在 p40 归档）',n0<260,n0)
if fails: print('[ABORT-before-write]',fails); raise SystemExit(1)
for k,(p,cr,name) in FILES.items():
    b,dst=bak(p,name)
    ck('%s 备份 wx 独占创建'%k,os.path.exists(dst),dst)
    ck('%s 备份与原文逐字节相等'%k,open(dst,'rb').read()==b)
    new=b+BLOCKS[k].encode('utf-8')
    tmp=p+'.r209s9tmp'
    with open(tmp,'wb') as f: f.write(new)
    os.replace(tmp,p)
    back=open(p,'rb').read()
    ck('%s 回读逐字节一致'%k,back==new)
    ck('%s 回读 CR 保持 %d'%(k,cr),back.count(b'\r')==cr,back.count(b'\r'))
    ck('%s 回读字节增长'%k,len(back)>len(b),(len(b),len(back)))
    print('   %s %d -> %d B'%(k,len(b),len(back)))
b=open(FILES['BOARD'][0],'rb').read()
ck('BOARD 总行数 <=300',len(b.split(b'\n'))-1<=300,len(b.split(b'\n'))-1)
for k,pat in (('R14','## 2.246 ·'),('GOAL','## §1296 ·'),('LOCK','QZO · R209（2026-11-29）'),('BOARD','R17 第 209 轮（2026-11-29）')):
    s=open(FILES[k][0],'rb').read().decode('utf-8')
    ck('%s 含新段标题'%k,s.count(pat)==1,s.count(pat))
print('FAILS=%d'%len(fails))
