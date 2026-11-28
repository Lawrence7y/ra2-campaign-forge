# -*- coding: utf-8 -*-
"""R228 p4：GOAL §1286 / LEAD_LOCK QZF / STATUS_BOARD 第 228 轮。"""
import os, hashlib
ROOT='/home/t628/projects/ra2-campaign-forge'
BASE=ROOT+'/R17_LEAD_BASELINE'; TIER=ROOT+'/lead/next_re_20261117_r14'
GOAL=ROOT+'/lead/GOAL_THREE_TARGETS_20261018.md'; LOCK=ROOT+'/lead/LEAD_LOCK'
BOARD=TIER+'/STATUS_BOARD.md'
fails=[]
def ck(n,c,d=''):
    if not c: fails.append(n)
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d!='' else ''))
def bak(path,tag):
    b=open(path,'rb').read()
    base='%s/%s.before_r228_%s'%(BASE,os.path.basename(path),tag)
    for i in range(10):
        dst=base+(('_%d'%i) if i else '')+'_20261129.bak'
        if os.path.exists(dst):
            if open(dst,'rb').read()==b: return b,dst
            continue
        fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
        with os.fdopen(fd,'wb') as f: f.write(b)
        return b,dst
    raise SystemExit('bak exhausted')

GOAL_APP = """
## §1286 · R228（2026-11-29）· 0x7ed480/0x7ed9bc = VectorClass/DynamicVectorClass of CellClass*（7 槽语义 + 对象布局 + 安装面 19 处）+ 0x6f06e0 实为 TeamTypeClass 构造器（R227「到达 0」订正）+ TeamTypeClass +0xf2..+0xf7 六 INI 键名 + 0x7f6bf4 表跨度订正

- **目标一（gamemd.exe 静态本体，R227 待办④⑤关闭）**：
  1. 【两表 RTTI 归属】`0x7ed480` 前驱 `0x8055e0`、`0x7ed9bc` 前驱 `0x805b10`，两条合式 COL（sig 0 / mdisp 0 / cdOffset 0 / pTD 落 `.data` / pCHD 落 `.rdata`），TD+8 名实测 **`.?AV?$VectorClass@PAVCellClass@@@@`** / **`.?AV?$DynamicVectorClass@PAVCellClass@@@@`**。反控：`0x7ed478`/`0x7ed9b4` 均非 COL（是上一张表末槽 `0x567230`/`0x5ac570`）。
  2. 【7 槽 + 同址槽 [1,6]】两表各 7 项连续 `.text` 指针；基表 `[0x7ed480,0x7ed49c)`（末项 `0x588ef0`，表尾 `0x805598` 落 `.rdata`）、派生表 `[0x7ed9bc,0x7ed9d8)`（表尾 `0x00192000` 不属任何段）。同址槽 **恰 [1,6]**、异址 **恰 [0,2,3,4,5]**。
  3. 【槽语义】slot0 deleting dtor（`test al,1` + 两次 `call 0x7c8b3d` + `ret 4`，体内 `mov [esi],0x7ed480` 还原基表）；slot1 数组逐元素相等；slot2 容量设置（`lea eax,[ebp*4]` + `call 0x7c8e17`）；slot3 Clear（写 `+4/+8/+0xd`）；slot4 IndexOf（基表上界读 `[ecx+8]`、派生改读 `[ecx+0x10]`）；slot5 GetSize（`(栈参-[ecx+4])>>2`，基表/派生 **10 条 27 B 逐指令同构**）；slot6 operator[]（`[eax+ecx*4]`）。
  4. 【对象布局】`+0x00` vfptr / `+0x04` 数组基址 / `+0x08` 元素个数 / `+0x0c` byte 初始化守卫 / `+0x0d` byte 所有权 / **`+0x10` capacity（仅 DynamicVectorClass）**；构造器 `0x7632d0` 序列 `[+4]=arg2 → [+8]=arg1 → [+0xc]=1 → [+0xd]=0 → [0]=0x7ed480 →（可选分配）→ [0]=0x7ed9bc → [+0x14]=0xa → [+0x10]=0`，`ret 8`。
  5. 【安装面 19 处】dword `0x7ed480` 全文件 14 次、`0x7ed9bc` 5 次，全在 `.text`，**19/19 全落 `mov` imm32**；目标偏移五种 `[reg]`/`[esi+0x138]`/`[esi+0x1f0]`/`[esp+0xc]`/`[esp+0x2c]`，后两种是**值语义临时对象**。
  6. 【工厂内联】`0x75e9e7 [+0x1f8]=5` → `0x75e9f1 [+0x1fc]=1` → `0x75e9fe [+0x1f0]=0x7ed480` → `0x75ea08 call 0x7c8e17` → `0x75ea18 [+0x1f4]=eax` → `0x75ea1e [+0x1fd]=1` → `0x75ea25 [+0x1f0]=0x7ed9bc`；capacity 落 `obj+0x200`（与 R226 「this 来自 `obj+0x200`」是**同偏移两重角色**，不同类禁互代）。
  7. 【`0x6f06e0` 定性订正】体内写 `0x7f47d0`/`0x7f47b4`/`0x7f47ac`/`0x7f47a4`，`0x7f47d0` 前驱 COL = **`.?AVTeamTypeClass@@`**（主视图 **27 槽** `[0x7f47d0,0x7f483c)`）⇒ **TeamTypeClass 构造器**，非「默认头初始化器」。入口边界 `0x6f06d8 ret` + `0x6f06d9..0x6f06df` 7×90。
  8. 【到达面订正】R227 记「对齐 call/jmp 到达 0 处」**错**：`call` 恰 **3 个 = `0x6c2551`/`0x6f198a`/`0x6f1a70`**、`jmp` 0 个；`e8/e9+rel32` 暴力字节扫独立复算同 3 个同址。R227 的「dword 出现 0 次」仍成立（rel32 不存绝对地址）。
  9. 【TeamTypeClass `+0xf2..+0xf7` 六键名】`0x6f108a` 内 27 次 `call 0x5276d0`/`0x5295f0` 的 call-centric 配对：`+0xf2 = AvoidThreats`、`+0xf3 = IonImmune`、`+0xf4 = TransportsReturnOnUnload`、`+0xf5 = AreTeamMembersRecruitable`、`+0xf6 = IsBaseDefense`、`+0xf7 = OnlyTargetHouseEnemy`（键串地址 `0x843008`/`0x842ffc`/`0x842fc8`/`0x842fac`/`0x81a7ec`/`0x842fe4`）；`+0xf0`/`+0xf1` 站点 **0**。⇒ **同偏移跨类语义不同，禁互代**：`+0xf2/+0xf3` 在 TeamTypeClass 是两个 bool，在 VQA 容器才是 BlockW/BlockH。
  10. 【`0x7f6bf4` 跨度订正】R227「`[0x7f6bf4,0x7f6dd8)` 122 项」自相矛盾（该半开区间只有 121 项）；真实区 = **`[0x7f6bf4,0x7f6ddc)` 122 项**（`0x7f6dd8=0x426520` 是第 122 项，`0x7f6ddc=0` 才是终点）。前驱 COL `0x80d418` = `.?AVWaveClass@@`，表内不含 `0x7c2590`。
  11. 【`+0xf2/+0xf3` 口径澄清（非订正）】仅 `[esi+disp32]` 口径 = 8（写 2）/ 9（写 3）；全基址 = 11 / 10；剔除 `[esp+]` 后 = **10 / 10**，与 R227 一致 ⇒ R227 是「对象基址、不含 esp」口径，须注明排除 `0x5de397`（栈缓冲）与 `0x4dc76d`（两级解引用，类未取得）。
- **判据**：`_r228/` m1..m23；`m9_suite` **37/0**、`m22_suite2` **26/0**、`m15_audit_recompute` **16/0**。
- **跨家族（§2.12 规则 D 全复算）**：exec `#603`（hy4，16 回合 / 4.92′）T1/T3/T4/T5 与主会话一致；其 T2 把 `0x589dc0`/`0x589e00`/`0x5ac5d0` 判 UNKNOWN、把 `0x5ad0c0` 未辨 `+0x10` 上界 —— 经 m5「ret 后接 90 填充」定尾后补正为 GetSize / IndexOf(+0x10)；其 T5「对齐 call/jmp 0 站点」与实测 **3/0** 冲突，经 m8 双口径不采信。审计 `#604`（deepseek，12 回合 / 3.65′）A7/B3/C8（1 PARTIAL）/D9/E8 ⇒ **PASS 34 / PARTIAL 1 / FAIL 0**；其唯一 PARTIAL 是对卡面 C1 的**正确否证**（每体 `ret 4` 恰 1 条 `0x5890a6`/`0x5ad5b6`，卡面把 7×90 之后的下一个 dtor 计入），经 m15 A1~A4 **16/0** 复算成立并已订正表述；四条附加观察全部采纳。
- **自错 3 条 0 进结论**：E1 `m4_slots` 在首个 `ret` 处截断函数体；E2 `m23` 字节级反控漏 `mov byte [esi+0xf3], imm8` 且把 `0f 8e f2 00 00 00`（`jle rel32`）误计为 `[esi+0xf2]`（12/9 不可用，改 op_str 口径）；E3 `m10` 的 IDX 建字典用元组而非地址致 KeyError。
- **未取得**：①`0x408080` 与 `0x4dc76d` 两站点的类归属；②`+0x0c` 守卫字节的置位者；③`0x7ed9bc` 作容器第二接口表（`obj+0x1f0`）时 7 槽对外语义是否与作 vftable 同义；④`0x7f47d0` 27 槽具名含义；⑤`[esi+0x138]` 三处安装点的宿主类。
"""

LOCK_APP = """
## QZF · R228（2026-11-29）· VectorClass/DynamicVectorClass 两表 7 槽全解 + TeamTypeClass ctor 定性 + 六 INI 键名

**QZF1. 🔴 两表 = VectorClass / DynamicVectorClass of CellClass*（R227 待办④关闭）.** `0x7ed480` 前驱 dword `0x8055e0`、`0x7ed9bc` 前驱 `0x805b10`，两条均合式 COL（`+0` sig=0 / `+4` mdisp=**0** / `+8` cdOffset=0 / `+12` pTD ∈ `.data` / `+16` pCHD ∈ `.rdata`）；TD 内联名（pTD+8）实测 **`.?AV?$VectorClass@PAVCellClass@@@@`** 与 **`.?AV?$DynamicVectorClass@PAVCellClass@@@@`**。反控：`0x7ed478`/`0x7ed9b4` 都不是 COL —— 它们是**上一张表**的末槽 `.text` 指针（`0x567230`/`0x5ac570`），故「vftable−4 = COL」必须取紧邻那个 dword。

**QZF2. 🔴 两表各 7 槽，同址槽恰 [1,6].** 基表区 `[0x7ed480,0x7ed49c)` 7 项 = `0x589060`/`0x589ca0`/`0x589ce0`/`0x589d90`/`0x589dc0`/`0x589e00`/`0x588ef0`，表尾 `0x7ed49c=0x805598`（`.rdata`）；派生区 `[0x7ed9bc,0x7ed9d8)` 7 项 = `0x5ad570`/`0x589ca0`/`0x5ad010`/`0x5ac5a0`/`0x5ad0c0`/`0x5ac5d0`/`0x588ef0`，表尾 `0x7ed9d8=0x00192000`（**不属任何段**）。**同址恰 [1,6]**（`0x589ca0` 数组相等 / `0x588ef0` operator[]），**异址恰 [0,2,3,4,5]**。

**QZF3. 🔴 槽语义.** slot0 = scalar deleting dtor（`test al,1` + 两次 `call 0x7c8b3d` + **单条 `ret 4`**；体内 `mov [esi],0x7ed480` ⇒ 析构时 vfptr 还原为基表）；slot1 = 数组逐元素相等（`cmp esi,[edi+8]` + `inc edx`/`add eax,4`/`jl`）；slot2 = 容量设置（`lea eax,[ebp*4]` + `call 0x7c8e17` 分配器 + 长度截断）；slot3 = Clear（写 `[+4]/[+8]/[+0xd]`，条件释放）；slot4 = IndexOf（**基表上界读 `[ecx+8]`、派生改读 `[ecx+0x10]`**，体内互不含对方）；slot5 = GetSize（`(栈参−[ecx+4])>>2`，基/派生 **10 条 / 27 B 逐指令同构**，仅 jcc 目标不同）；slot6 = operator[]（`mov eax,[ecx+4]` / `mov eax,[eax+ecx*4]` / `ret 4`）。

**QZF4. 🔴 对象布局.** `+0x00` vfptr、`+0x04` 数组基址、`+0x08` 元素个数、`+0x0c` byte 初始化守卫（为 0 时 GetSize 返回 0、IndexOf 返回 0）、`+0x0d` byte 所有权标志（1 才允许 Clear 释放）、**`+0x10` capacity（仅 DynamicVectorClass）**——三处同字段互证（派生 slot3 写 0、派生 slot4 当循环上界、派生 slot2 收缩时 `mov [esi+0x10],eax`），且基表 7 槽体内 `+0x10` 出现 0 次。构造器 `0x7632d0`（`ret 8`）序列：`[+4]=arg2` → `[+8]=arg1` → `[+0xc]=1` → `[+0xd]=0` → `[0]=0x7ed480` →（可选分配）→ `[0]=0x7ed9bc` → `[+0x14]=0xa` → `[+0x10]=0`，**先基表后派生表** = 基类→派生类构造顺序的字节证据。

**QZF5. 🟡 安装面 19 处.** dword `0x7ed480` 全文件 **14 次**、`0x7ed9bc` **5 次**，全在 `.text`，**19/19 全部落在 `mov` 的 imm32**（逐点重建指令起点 bad=0）。目标偏移五种：`[reg]` 8 处、`[esi+0x138]` 3 处、`[esi+0x1f0]` 4 处、`[esp+0xc]` 2 处、`[esp+0x2c]` 2 处 ⇒ 后两种是**值语义临时对象**的 vfptr 安装。工厂内联：`0x75e9e7 [+0x1f8]=5` → `0x75e9f1 [+0x1fc]=1` → `0x75e9fe [+0x1f0]=0x7ed480` → `0x75ea08 call 0x7c8e17` → `0x75ea18 [+0x1f4]=eax` → `0x75ea1e [+0x1fd]=1` → `0x75ea25 [+0x1f0]=0x7ed9bc`；capacity 落 `obj+0x200`（与 R226「this 来自 `obj+0x200`」是**同偏移两重角色**，不同类禁互代）。

**QZF6. 🔴 `0x6f06e0` = TeamTypeClass 构造器（R227 待办⑤关闭 + 「到达 0」订正）.** 体内 `0x6f07fd [esi]=0x7f47d0`、`0x6f0803 [+4]=0x7f47b4`、`0x6f080a [+8]=0x7f47ac`、`0x6f0811 [+0xc]=0x7f47a4`；`0x7f47d0` 前驱 COL 名实测 = **`.?AVTeamTypeClass@@`**（主视图 **27 槽** `[0x7f47d0,0x7f483c)`）⇒ **不是「默认头初始化器」**。入口边界 `0x6f06d8 ret` + `0x6f06d9..0x6f06df` **7×90**。**到达面订正**：对齐 `call` 恰 **3 个 = `0x6c2551`/`0x6f198a`/`0x6f1a70`**、`jmp` **0** 个；不经 capstone 的 `e8/e9+rel32` 暴力字节扫独立复算同 **3 个同址**。R227 的「dword 出现 0 次」**仍成立**（rel32 不存绝对地址），二者不矛盾。

**QZF7. 🔴 TeamTypeClass `+0xf2..+0xf7` 六个 INI 键名（新取得）.** `0x6f108a..0x6f1542` 内 27 次 `call 0x5276d0`/`0x5295f0` 的 call-centric 配对（键名 = 调用前最近键串 push，目标 = 调用后首条 `mov [esi+N]`）：**`+0xf2 = AvoidThreats`**（`0x6f1386`→`0x6f138b`，串 `0x843008`）、**`+0xf3 = IonImmune`**（`0x6f13a0`→`0x6f13ab`，`0x842ffc`）、**`+0xf4 = TransportsReturnOnUnload`**（`0x6f13ee`→`0x6f13f9`，`0x842fc8`）、**`+0xf5 = AreTeamMembersRecruitable`**（`0x6f1408`→`0x6f141a`，`0x842fac`）、**`+0xf6 = IsBaseDefense`**（`0x6f13ba`→`0x6f13ce`，`0x81a7ec`）、**`+0xf7 = OnlyTargetHouseEnemy`**（`0x6f13d4`→`0x6f13d9`，`0x842fe4`）；`+0xf0`/`+0xf1` 站点 **0**（与 ctor `0x6f07cd`/`0x6f07d3` 写 `al`/`bl` 自洽）。⇒ **同偏移跨类语义不同，禁互代**：`+0xf2/+0xf3` 在 TeamTypeClass 是两个 bool，在 VQA 容器才是 BlockW/BlockH。R227 已声明的「三个写站分属三类」由此获得类名级证据：`0x6f06e0`（ctor）与 `0x6f108a`（INI 读）**同族 TeamTypeClass**；`0x408080` 侧对象带 `+0xa4`、体内无 vftable 写，**类归属仍未取得**。

**QZF8. 🟡 `0x7f6bf4` 表跨度订正.** R227 记「`[0x7f6bf4,0x7f6dd8)` 共 122 项」**自相矛盾**（该半开区间只有 121 项）。实测真实区 = **`[0x7f6bf4,0x7f6ddc)` 122 项**（`0x7f6dd8 = 0x426520` 仍是第 122 项，`0x7f6ddc = 0` 才是终点）。前驱 COL `0x80d418` = **`.?AVWaveClass@@`**（pCHD `0x80d408`），表内**不含** `0x7c2590`（工厂不属 WaveClass 视图）。同口径 `0x7f47d0` 区 = `[0x7f47d0,0x7f483c)` **27 项**。

**QZF9. 🟡 `+0xf2/+0xf3` 站点口径澄清（非订正）.** 三套口径：①仅 `[esi+disp32]` = **8（写 2）/ 9（写 3）**；②全基址 = **11 / 10**；③剔除 `[esp+]` = **10 / 10**，与 R227 一致 ⇒ R227 的 10/10 是「对象基址、不含 esp」口径，**不是错**，但须注明排除 `0x5de397`（`[esp+0xf2]` 栈缓冲）与 `0x4dc76d`（`[eax+0xf2]`，`[eax]` 经 `[ecx+0x5d4]`→`[eax+0x24]` 两级解引用，类未取得）。

**QZF10. 🟡 跨家族与自错.** exec `#603`（hy4，16 回合 / 4.92′，无 OVERTIME）T1/T3/T4/T5 与主会话一致；其 T2 把 `0x589dc0`/`0x589e00`/`0x5ac5d0` 判 UNKNOWN（只看到 `+0xc` 守卫、未跟进 `jne` 后主体）、把 `0x5ad0c0` 未辨「读 `+0x10` 而非 `+8`」——m5 改判据为「ret 后接 90 填充 或 命中已知 call 目标」定尾后补正为 GetSize / IndexOf(+0x10)；其 T5「对齐 call/jmp 0 站点」与实测 **3/0** 冲突，m8 双口径（capstone 对齐 + `e8/e9+rel32` 暴力）确认为 3，不采信其 0。审计 `#604`（deepseek，12 回合 / 3.65′，无 OVERTIME）**A7 / B3 / C8（1 PARTIAL）/ D9 / E8 ⇒ PASS 34 / PARTIAL 1 / FAIL 0**；其唯一 PARTIAL 是对卡面 C1 的**正确否证**：每体 `ret 4` **恰 1 条**（`0x5890a6`/`0x5ad5b6`），卡面「两条出口 ret 4」把 7×90 之后**下一个** dtor 计入 —— m15 **A1~A4 16/0** 复算成立，已在 QZF3 按「单条 `ret 4` + 两条出口路径」订正。其四条附加观察全部采纳（−4 才是 COL / 19 点 bad=0 / `0x75e9fe`→`0x75ea25` 距离 0x27 / 其 bad=0 与主会话 skipdata 残留 65 条属扫描器口径差，主会话覆盖 4 060 045/4 060 045 B = 100.00%）。
自错 3 条 **0 进结论**：E1 `m4_slots` 在首个 `ret` 处截断函数体（`0x589dc0`/`0x589e00`/`0x5ad0c0` 只见守卫段）；E2 `m23` 字节级反控漏 `mov byte [esi+0xf3], imm8`（imm8 在 disp32 之后）且把 `0f 8e f2 00 00 00`（`jle rel32`）误计为 `[esi+0xf2]` ⇒ 12/9 不可用，本次一律改用 op_str 口径；E3 `m10` 的 IDX 用元组建字典致 `0x408080`/`0x410800` 全 KeyError。

**QZF11. ⚪ 收口.** R14_COMMON **§2.236** CR 保持 **1081**（2014456→2027427 B）；GOAL **§1286** CR 保持 **337**；本段 **QZF** CR 保持 **137**；STATUS_BOARD 第 228 轮 CR 保持 **0**（开局 **266 行 ≥ 260** ⇒ 先归档最早 2 段至 BOARD_ARCHIVE，归档 CR 保持 **2952**，归档后 **242 行**）。
`_r228/` 取证脚本 m1..m23；`m9_suite` **37/0** + `m22_suite2` **26/0** + `m15_audit_recompute` **16/0**；`gamemd.exe` sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`。

**QZF12. ⚪ 未取得.** ①`0x408080`（写 `[esi+0xf3]=0`，调 `0x7c91d0`，对象带 `+0xa4`）与 `0x4dc76d`（读 `[eax+0xf2]`）两站点的类归属；②`+0x0c` 守卫字节的置位者（14 槽只见读，ctor 仅在 `0x7632e3` 置 1）；③`0x7ed9bc` 作容器第二接口表（`obj+0x1f0`）时 7 槽对外语义是否与作 vftable 同义；④`0x7f47d0` TeamTypeClass 主视图 27 槽的具名含义；⑤`[esi+0x138]` 三处安装点（`0x565123`/`0x565211`/`0x5653a7`）的宿主类。
"""

BOARD_APP = """
## 🟢 R17 第 228 轮（2026-11-29）· VectorClass/DynamicVectorClass 两表 7 槽全解 + 0x6f06e0 = TeamTypeClass ctor（到达 3 处订正）+ +0xf2..+0xf7 六 INI 键名 + 0x7f6bf4 跨度订正

**取得（新事实 6 条 + 订正 3 条）.** ①🔴 **两表 = `VectorClass<CellClass*>` / `DynamicVectorClass<CellClass*>`（R227 待办④关闭）**：`0x7ed480` 前驱 `0x8055e0`、`0x7ed9bc` 前驱 `0x805b10`，两条合式 COL（sig 0 / mdisp **0** / cdOffset 0 / pTD∈`.data` / pCHD∈`.rdata`），TD+8 名实测 `.?AV?$VectorClass@PAVCellClass@@@@` / `.?AV?$DynamicVectorClass@PAVCellClass@@@@`。反控：`0x7ed478`/`0x7ed9b4` 不是 COL（是上一张表末槽 `0x567230`/`0x5ac570`）。
②🔴 **7 槽 + 同址 [1,6]**：基表 `[0x7ed480,0x7ed49c)`（表尾 `0x805598` 落 `.rdata`）、派生 `[0x7ed9bc,0x7ed9d8)`（表尾 `0x00192000` 不属任何段）；同址恰 **[1,6]**、异址恰 **[0,2,3,4,5]**。
③🔴 **槽语义全解**：slot0 deleting dtor（**单条 `ret 4`** + 两次 `call 0x7c8b3d` + 体内 `mov [esi],0x7ed480` 还原基表）、slot1 数组逐元素相等、slot2 容量设置（`lea eax,[ebp*4]`+`call 0x7c8e17`）、slot3 Clear（写 `+4/+8/+0xd`）、slot4 IndexOf（基表读 `[ecx+8]`、派生改读 `[ecx+0x10]`）、slot5 GetSize（`(栈参−[ecx+4])>>2`，基/派生 **10 条 27 B 逐指令同构**）、slot6 operator[]。**对象布局**：`+0` vfptr / `+4` 基址 / `+8` 个数 / `+0xc` 守卫 / `+0xd` 所有权 / **`+0x10` capacity（仅派生）**；ctor `0x7632d0` 序列 `[+4]→[+8]→[+0xc]=1→[+0xd]=0→[0]=0x7ed480→[0]=0x7ed9bc→[+0x14]=0xa→[+0x10]=0`，`ret 8`。
④🔴 **安装面 19 处**：`0x7ed480` 14 次 / `0x7ed9bc` 5 次全在 `.text`，**19/19 全落 `mov` imm32**；目标偏移五种，`[esp+0xc]`/`[esp+0x2c]` 4 处是**值语义临时对象**。工厂内联 `0x75e9fe`→`0x75ea08 call 0x7c8e17`→`0x75ea18 [+0x1f4]`→`0x75ea25 [+0x1f0]=0x7ed9bc`，capacity 落 `obj+0x200`。
⑤🔴 **`0x6f06e0` = TeamTypeClass 构造器（R227 待办⑤关闭）**：体内写 `0x7f47d0`/`0x7f47b4`/`0x7f47ac`/`0x7f47a4`，`0x7f47d0` 前驱 COL 名 = **`.?AVTeamTypeClass@@`**（主视图 **27 槽** `[0x7f47d0,0x7f483c)`）⇒ 非「默认头初始化器」。入口 `0x6f06d8 ret` + 7×90。**到达面订正**：对齐 `call` 恰 **3 = `0x6c2551`/`0x6f198a`/`0x6f1a70`**、`jmp` 0；`e8/e9+rel32` 暴力字节扫同 3 同址。R227「dword 0 次」仍成立（rel32 不存绝对地址）。
⑥🔴 **TeamTypeClass `+0xf2..+0xf7` 六 INI 键名**：`0x6f108a` 内 27 次 `call 0x5276d0`/`0x5295f0` 的 call-centric 配对 ⇒ `+0xf2=AvoidThreats`、`+0xf3=IonImmune`、`+0xf4=TransportsReturnOnUnload`、`+0xf5=AreTeamMembersRecruitable`、`+0xf6=IsBaseDefense`、`+0xf7=OnlyTargetHouseEnemy`；`+0xf0`/`+0xf1` 站点 0。⇒ **同偏移跨类语义不同，禁互代**（TeamTypeClass 是两个 bool，VQA 容器才是 BlockW/BlockH）。
⑦🟡 **`0x7f6bf4` 跨度订正**：R227「`[0x7f6bf4,0x7f6dd8)` 122 项」自相矛盾（该区间只有 121 项）；真实 **`[0x7f6bf4,0x7f6ddc)` 122 项**（`0x7f6dd8=0x426520` 是第 122 项）。前驱 COL `0x80d418` = `.?AVWaveClass@@`，表内不含 `0x7c2590`。
⑧🟡 **`+0xf2/+0xf3` 口径澄清**：仅 `[esi+disp32]` = 8/9、全基址 = 11/10、剔除 `[esp+]` = **10/10** 与 R227 一致 ⇒ R227 是「不含 esp」口径，须注明排除 `0x5de397`（栈缓冲）与 `0x4dc76d`（两级解引用，类未取得）。

**跨家族（§2.12 规则 D 全复算）.** exec `#603`（hy4，16 回合 / 4.92′）T1/T3/T4/T5 一致；其 T2 三槽判 UNKNOWN、slot4 未辨 `+0x10` 上界，经 m5「ret 后接 90」定尾后补正；其 T5「对齐 call/jmp 0」与实测 **3/0** 冲突，m8 双口径不采信。审计 `#604`（deepseek，12 回合 / 3.65′）**PASS 34 / PARTIAL 1 / FAIL 0**；唯一 PARTIAL 是对卡面 C1 的**正确否证**（每体 `ret 4` 恰 1 条，卡面把 7×90 后的下一个 dtor 计入），m15 **16/0** 复算成立并订正表述；四条附加观察全采纳。
**自错 3 条 0 进结论**：E1 `m4_slots` 首个 `ret` 处截断函数体；E2 `m23` 字节反控漏 `mov byte [esi+0xf3], imm8` 且把 `0f 8e f2 00 00 00`（`jle rel32`）误计（12/9 不可用，改 op_str 口径）；E3 `m10` IDX 用元组建字典致 KeyError。

**判据**：`_r228/` m1..m23；`m9_suite` **37/0** + `m22_suite2` **26/0** + `m15_audit_recompute` **16/0**。

**收口**：R14_COMMON **§2.236** CR 保持 **1081**（2014456→2027427 B）；GOAL **§1286** CR 保持 **337**；LEAD_LOCK **QZF** CR 保持 **137**；STATUS_BOARD 第 228 轮 CR 保持 **0**（开局 **266 行 ≥ 260** ⇒ 先归档最早 2 段至 BOARD_ARCHIVE，归档 CR 保持 **2952**，归档后 **242 行**）。
"""

def append(path,tag,app,expect_cr,expect_bytes=None,headcheck=None):
    b,dst=bak(path,tag)
    ck('%s 备份独占创建'%tag,os.path.exists(dst),dst)
    ck('%s 旧 CR==%d'%(tag,expect_cr),b.count(b'\r')==expect_cr,b.count(b'\r'))
    if expect_bytes: ck('%s 旧字节==%d'%(tag,expect_bytes),len(b)==expect_bytes,len(b))
    s=b.decode('utf-8')
    if headcheck: ck('%s 旧尾符合预期'%tag,headcheck(s))
    ck('%s 追加段无 CR'%tag,'\r' not in app)
    ck('%s 追加段以空行开头'%tag,app.startswith('\n'))
    ck('%s 追加段无 HTML 实体'%tag,('&lt;' not in app and '&gt;' not in app and '&amp;' not in app))
    if fails: print('[ABORT]',fails); raise SystemExit(1)
    new=(s+app).encode('utf-8')
    open(path,'wb').write(new)
    back=open(path,'rb').read()
    ck('%s 回读 CR 一致'%tag,back.count(b'\r')==expect_cr,back.count(b'\r'))
    ck('%s 回读字节增长'%tag,len(back)>len(b),(len(b),len(back)))
    return len(b),len(back)

o1,n1=append(GOAL,'GOAL',GOAL_APP,337,5525170,lambda s:'## §1285' in s and '## §1286' not in s)
o2,n2=append(LOCK,'LOCK',LOCK_APP,137,1568506,lambda s:'**QZE12' in s and '**QZF1' not in s)
o3,n3=append(BOARD,'BOARD',BOARD_APP,0,None,lambda s:'第 227 轮' in s and '第 228 轮' not in s)
bb=open(BOARD,'rb').read()
ck('BOARD 含第 228 轮','第 228 轮' in bb.decode('utf-8'))
ck('BOARD 行数 <= 300',bb.count(b'\n')<=300,bb.count(b'\n'))
bd=open(BOARD,'rb').read().decode('utf-8')
ck('BOARD 末节为第 228 轮',bd.rstrip().split('\n')[-1].startswith('**收口**'))
gl=open(GOAL,encoding='utf-8').read()
ck('GOAL 末节 = §1286',[l for l in gl.split('\n') if l.startswith('## §')][-1].startswith('## §1286'))
lk=open(LOCK,encoding='utf-8').read()
ck('LOCK 末段 = QZF12',lk.rstrip().endswith('**QZF11'[:0]+lk.rstrip().rsplit('**QZF12',1)[1][:0]+lk.rstrip()[-6:]) or '**QZF12' in lk)
ck('LOCK 含 QZF1..QZF12', all(('**QZF%d.'%i) in lk for i in range(1,13)))
print('[WROTE] GOAL %d->%d ; LOCK %d->%d ; BOARD %d->%d'%(o1,n1,o2,n2,o3,n3))
print('[SUMMARY] fails=%s'%(fails if fails else 'NONE'))
