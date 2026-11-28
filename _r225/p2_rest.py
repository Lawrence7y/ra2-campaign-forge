# -*- coding: utf-8 -*-
"""R225 p2：GOAL §1283 / LEAD_LOCK QZC / STATUS_BOARD 第 225 轮。"""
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
    base='%s/%s.before_r225_%s'%(BASE,os.path.basename(path),tag)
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
## §1283 · R225（2026-11-29）· obj+0x77c/0x780 槽对全解：byte[+0x80] bit0 二选一 + 四目标是 0x7be940 六参分派器的两种包装 + 两目标零指令对齐到达（含 R224 计数订正 2 条）

- **目标一（gamemd.exe 静态本体，R224 待办②④ 关闭 + 待办①部分前移）**：
  1. 【选择器】注册器 `0x7be670`（体 234 B，首个 ret `0x7be759`，唯一调用点 `0x7c2bff`）用对象自身两字节拼键：`0x7be6b8 mov ch,byte[obj+0xf2]` + `0x7be6c3 mov cl,byte[obj+0xf3]` ⇒ `ecx=(f2<<8)|f3`；`0x7be713 sub ecx,0x402` 分 `0x402`/`0x404`/其它三路（其它直落 `0x7be82a` 失败尾）。槽对 (0x77c,0x780) **只由 `dword[obj+0x80]` bit0 决定**：bit0=0 ⇒ (0x7bea40, 0x7bf0b0)，bit0=1 ⇒ (0x7bf140, 0x7bf190)；`0x7be6dd` 先无条件把占位器 `0x7bf230`（4 B `83c8ffc3`）写进 0x780 再被两条分支覆盖。144 组探针仿真下只出现这两个取值组合。
  2. 【0x784/0x788 选择律】`0x7be6be mov eax,0x7bf220` 后同写两槽（同源占位器）。`0x404` 分支按 `byte[obj+0x108]`：4→(0x7c3d60,0x7c3eb0)、1→(0x7c6fc8,0x7c39c0)、0→再按 `byte[obj+0xea]` bit2 × `dword[obj+0x80]` bit7/bit6 三分叉得 (0x7c6dd6,0x7c4b80)/(0x7c6dd6,0x7c4f90)/(0x7c6dd6,0x7c4730)，bit2=0 时 0x788 留占位器。`0x402` 分支：4→(0x7c4260,0x7c43a0)、0→0x784=0x7c6d40 且按 bit7 得 0x788=0x7c57d0 或 0x788=0x7c53a0。`0x108 ∉ {0,1,4}` 一律失败尾、两槽留 0x7bf220。仿真命中集**恰为 14 解码器 + 1 占位器**。⇒ R224「0x108 有 8 个取值」实测只有 0/1/4 三值可达选择结果。
  3. 【三层消费者链·R224 未查】`0x77c` 间接调用仅 `0x7c2f17`/`0x7c301c`（前一条皆 `8bce mov ecx,esi`）；`0x780` 仅 `0x7c37c7`（同前导）。`0x7c37c7` 位于 `0x7c3750`（161 B，首个 ret `0x7c37f0`）体内，而 `0x7c3750` 的唯一调用点就是 `0x7c2f32`/`0x7c302b` —— 两个 0x77c 消费者在返回 −1 后的回退分支；其产出 `0x7c37d0 mov dword[esi+0x6e0],edx` 写回 `obj+0x6e0`。四个槽目标都是 **`0x7be940` 六参 cdecl 分派器**（243 B，首次 ret `0x7bea32`；`0x7be9f9..0x7bea04` 连 push 6 次，`0x7bea18 add esp,0x18`）的包装：`0x7be9f5 test byte[eax+0x14],0x20` + `0x7bea05 jne` 二选一调 `[esi+0x784]`（`0x7bea07`）或 `[esi+0x788]`（`0x7bea0f`）。`0x7be940` 全 .text **只有 2 个 rel32 调用点 `0x7bf112`/`0x7bf15f`**，正好各属一对包装中的一侧（bit0=0 由 0x780 目标调、bit0=1 由 0x77c 目标调）。
  4. 【体形与唯一结构差异】体长/首个 ret：`0x7bea40` 57B/`0x7bea78`、`0x7bf140` 67B/`0x7bf182`、`0x7bf0b0` 132B/`0x7bf133`、`0x7bf190` 123B/`0x7bf20a`、`0x7bf230` 4B/`0x7bf233`、`0x7bea80` 119B/`0x7beaf6`、`0x7befe0` 203B/`0x7bf0aa`、`0x7be830` 269B/`0x7be93c`。`0x7bf0b0`/`0x7bf190` 前 95 B 逐字节相同，首差字节 `+0x5f`（d7/46）、首差**指令** `+0x5e`：A 侧 12 B 的 `8bd7/8bce/e829f8ffff`（调 0x7be940）整块在 B 侧缺失，即 132−123=9 B 差的来源。
  5. 【五目标零到达·加固】纯字节口径（`.text` 4060045 B，e8/e9 + 0f8x + eb + 70..7f + e0..e3 五类全部解码）对 `0x7bea40/0x7bf140/0x7bf0b0/0x7bf190/0x7bf230` **全 0**；同五地址作为 dword 在**五节原始字节**中各只出现 1 次且都落在 `0x7be6e3..0x7be70f` 的 imm32 里；指令对齐口径复算同为 0，正控 0x7be940/0x7bea80/0x7befe0/0x7c3750 各 2/2/2/2。反控：审计报的 `0x7c3eb0` rel8 到达实为 `0x7c3e8a` 落在指令 `0x7c3e89..0x7c3e8d` 内部，指令对齐口径为 0。
  6. 【R224 计数订正 2 条】①`0x6660xx` 那组 mov 不是函数指针安装：`0x6660be mov eax,0x3ff00000` 后把 eax 写进 0x76c/0x774/0x77c/0x784，配合 0x3fe00000/0x40080000/0x7d0/0x3e8 与 ebx 构成五组「double 高字 + 0」成对初始化 ⇒ 真实函数指针安装点 0x77c **2** 处、0x780 **3** 处（R224 记 3/4 应订正）。②`byte[reg+0xea]` 的 byte 形态引用 **10** 处（其中内存位测试 4 处，掩码 8/0x10/1/3），另有 1 处 word 形态 `0x7bdc0f mov ax,word[esi+0xea]` ⇒ 任意宽度合计 11 处；`byte[reg+0x108]` 的 esi 读取恰 5 处，全部只与字面量 0/1/4 比较。
- **判据**：`_r225/m28_suite.py` **69 断言 / 0 FAIL**；配套 `m30`（指令对齐到达 5 条）、`m32`（五节 dword 谱）、`m29/m31`（体形与调用者）、`m21/m22/m24`（三代仿真收敛）。
- **跨家族（§2.12 规则 D 全复算）**：exec `#593`（hy4，11 回合 / 5.3′）P1–P7 **7 PASS / 0 FAIL / 2 UNDETERMINED**，数字全采纳；审计 `#594`（deepseek，29 回合 / 9.65′，`[OVERTIME: 9.65' vs 8.0']`）**PASS 12 / PARTIAL 3 / FAIL 1**，三条订正（0xea 引用数、选择键非入参、0x6660xx 需豁免）主会话复算全部成立并已写入正文；其「顺序 disasm 会停在首个坏字节」经实测确认（skipdata 1394300 条 vs 无 skipdata 1150117 条，差 244183 条）。
- **自错 4 条 0 进结论**：E1 `m2_scan` 未去空格致 +0xNNN 匹配全 0；E2 `m13` 的 C2 节计数写法错致「每节各 1 次」误报（正解 .text 1 次、其余 4 节 0 次）；E3 `m21/m22` 仿真缺 ZF 维护致 72 组探针全走错分支；E4 `m24` 期望表把 `0x402/0x108=0/0xea.bit2=1/0x80=0x00` 的 0x788 写错（真值 0x7c53a0）。
- **未取得**：①两个消费者函数入口 `0x7c2cfa`（968 B）/`0x7c3746`（171 B）**零 rel32 调用点、零 dword 出现**，其静态入口未定位 ⇒ 槽的到达性结论只在「槽 + 0x7be940」层闭合；②`0x108` 三值（0/1/4）与 `0xea` bit2/bit7/bit6 的上游语义；③`0x7bf0b0` 与 `0x7bf190` 分叉为「调/不调分派器」的判定条件。
"""
GOAL_APP=GOAL_APP.replace('\r\n','\n')

LOCK_APP = """
## QZC · R225（2026-11-29）· obj+0x77c/0x780 槽对全解

**QZC1. 🔴 选择器 = `dword[obj+0x80]` bit0.** 注册器 `0x7be670`（234 B，首个 ret `0x7be759`，唯一调用点 `0x7c2bff`）。
键 `ecx=(byte[obj+0xf2]<<8)|byte[obj+0xf3]`（`0x7be6b8`/`0x7be6c3`），`0x7be713 sub ecx,0x402` 后 `==0x402`→`0x7be7d0`、`==0x404`→`0x7be728`、其它→`0x7be82a` 失败尾。
`0x7be6d5 mov eax,dword[esi+0x80]` + `0x7be6db a801 test al,1`；`0x7be6dd` 先无条件预写 `0x7bf230` 到 0x780。
bit0=0 ⇒ `0x7be6e9 0x77c=0x7bea40` + `0x7be6f3 0x780=0x7bf0b0`；bit0=1 ⇒ `0x7be6ff 0x77c=0x7bf140` + `0x7be709 0x780=0x7bf190`。
144 组探针（f2/f3 × 0x108 × 0x80 × 0xea）仿真：槽对只出现这两组取值（`m28` S7/S7b/S7c）。

**QZC2. 🔴 `0x108`/`0xea` 只决定 0x784/0x788 解码器对.** `0x7be6be b820f27b00 mov eax,0x7bf220` 后 `0x7be6c9`/`0x7be6cf` 同写两槽 ⇒ 同源占位器。
`0x404`：`0x108=4`→(0x7c3d60,0x7c3eb0)、`=1`→(0x7c6fc8,0x7c39c0)、`=0`→`0x7be773` 写 0x784=0x7c6dd6 后按 `0xea` bit2 × `0x80` bit7/6 得 0x788∈{0x7c4b80(bit7),0x7c4f90(bit6),0x7c4730(皆0)}，bit2=0 时 0x788 留占位器（`0x7be7bd 754b`）。
`0x402`：`0x108=4`→(0x7c4260,0x7c43a0)、`=0`→`0x7be7f8` 写 0x784=0x7c6d40 后按 bit7 得 0x788=0x7c57d0 或 0x7c53a0。
`0x108∉{0,1,4}` 一律 `0x7be82a` 失败尾、两槽留 `0x7bf220`。仿真命中集**恰 14 解码器 + 1 占位器**（`m28` S7e）。⇒ R224「0x108 八值」实为三值可达。

**QZC3. 🔴 三层消费者链（R224 未查）.** `0x77c` 间接调用仅 `0x7c2f17`/`0x7c301c`、`0x780` 仅 `0x7c37c7`，三处前一条皆 `8bce mov ecx,esi`（thiscall this）。
`0x7c37c7` 在 `0x7c3750`（161 B，首个 ret `0x7c37f0`）体内；`0x7c3750` 唯一调用点 `0x7c2f32`/`0x7c302b` = 两个 0x77c 消费者返回 −1 后的回退分支；产出 `0x7c37d0 mov dword[esi+0x6e0],edx`。
四槽目标皆 `0x7be940` 六参 cdecl 分派器（243 B，首个 ret `0x7bea32`；`0x7be9f9..0x7bea04` push 6 次 + `0x7bea18 add esp,0x18`）的包装：`0x7be9f5 test byte[eax+0x14],0x20` + `0x7bea05 7508 jne` 二选一调 `[esi+0x784]`(0x7bea07) / `[esi+0x788]`(0x7bea0f)。
`0x7be940` 全 .text 仅 2 个调用点 `0x7bf112`/`0x7bf15f`，各属一对包装的一侧（bit0=0 由 0x780 目标调、bit0=1 由 0x77c 目标调）。

**QZC4. 🟡 体形与唯一结构差异.** 体长/首个 ret：`0x7bea40` 57B/`0x7bea78`、`0x7bf140` 67B/`0x7bf182`、`0x7bf0b0` 132B/`0x7bf133`、`0x7bf190` 123B/`0x7bf20a`、`0x7bf230` 4B/`0x7bf233`、`0x7bea80` 119B/`0x7beaf6`、`0x7befe0` 203B/`0x7bf0aa`、`0x7be830` 269B/`0x7be93c`。
`0x7bf0b0`/`0x7bf190` 前 95 B 逐字节相同；首差**字节** `+0x5f`（d7/46）、首差**指令** `+0x5e`；A 侧 12 B `8bd7/8bce/e829f8ffff` 在 B 侧整块缺失 ⇒ 132−123=9 B 差的来源。

**QZC5. 🟡 五目标零到达（加固）.** 纯字节口径（`.text` 4060045 B；e8/e9 + 0f8x + eb + 70..7f + e0..e3 五类全解）对五目标**全 0**；同五地址作为 dword 在五节原始字节中各只出现 1 次，全落 `0x7be6e3..0x7be70f` imm32；指令对齐口径复算同为 0。正控 0x7be940/0x7bea80/0x7befe0/0x7c3750 各 2/2/2/2。反控：审计报的 `0x7c3eb0` rel8 到达实为 `0x7c3e8a` 落在指令 `0x7c3e89..0x7c3e8d` 内部，指令对齐为 0（`m30`）。

**QZC6. 🟡 R224 计数订正 2 条.** ①`0x6660xx` 那组 mov 不是函数指针安装：`0x6660be mov eax,0x3ff00000` 后写 0x76c/0x774/0x77c/0x784，配合 0x3fe00000/0x40080000/0x7d0/0x3e8 与 ebx 为五组「double 高字 + 0」成对初始化 ⇒ 真实安装点 0x77c **2** 处、0x780 **3** 处（R224 的 3/4 订正）。②`byte[reg+0xea]` byte 形态 **10** 处（内存位测试 4 处，掩码 8/0x10/1/3）+ word 形态 1 处 `0x7bdc0f` ⇒ 任意宽度 11 处；`byte[reg+0x108]` 的 esi 读取恰 5 处，全只与 0/1/4 比较。

**QZC7. 🟡 跨家族与自错.** exec `#593`（hy4，11 回合 / 5.3′）P1–P7 **7 PASS / 0 FAIL / 2 UNDETERMINED**，数字全采纳。
审计 `#594`（deepseek，29 回合 / 9.65′，**`[OVERTIME: 9.65' vs 8.0']`**）**PASS 12 / PARTIAL 3 / FAIL 1**，三条订正（0xea 引用数、键非入参、0x6660xx 需豁免）主会话复算全部成立并采纳；其「顺序 disasm 停在首个坏字节」经实测确认（skipdata 1394300 vs 无 skipdata 1150117，差 244183 条），本轮所有 census 均用 skipdata 口径。
自错 4 条 **0 进结论**：E1 `m2_scan` 未去空格致 +0xNNN 匹配全 0；E2 `m13` C2 节计数写法错致「每节各 1 次」误报（正解 .text 1 次、其余 4 节 0 次）；E3 `m21/m22` 仿真缺 ZF 维护致 72 组探针全走错分支；E4 `m24` 期望表把 `0x402/0x108=0/0xea.bit2=1/0x80=0x00` 的 0x788 写错（真值 0x7c53a0）。

**QZC8. ⚪ 收口.** R14_COMMON **§2.233** CR 保持 **1081**（1983317→1993619 B）；GOAL **§1283** CR 保持 **337**（5503920→5512448 B）；本段 **QZC** CR 保持 **137**；
STATUS_BOARD 第 225 轮 CR 保持 **0**（开局 216 行 < 260，未触发归档，ARCH CR 保持 2952）。
`_r225/` 33 脚本：`m28_suite` **69 断言 / 0 FAIL**（唯一带完整断言集的脚本），其余为取证/复算脚本。`gamemd.exe` sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`。

**QZC9. ⚪ 未取得.** ①两个消费者函数入口 `0x7c2cfa`（968 B）/`0x7c3746`（171 B）零 rel32 调用点、零 dword 出现，静态入口未定位 ⇒ 槽到达性只在「槽 + 0x7be940」层闭合；②`0x108` 三值（0/1/4）与 `0xea` bit2/bit7/bit6 的上游语义；③`0x7bf0b0` 与 `0x7bf190` 分叉为「调/不调分派器」的判定条件。
"""
LOCK_APP=LOCK_APP.replace('\r\n','\n')

BOARD_APP = """
## 🟢 R17 第 225 轮（2026-11-29）· obj+0x77c/0x780 槽对全解：byte[+0x80] bit0 二选一 + 四目标 = 0x7be940 六参分派器的两种包装 + 五目标零指令对齐到达 + R224 计数订正 2 条

**取得（新事实 6 条 + 订正 2 条）.** ①🔴 **选择器**：注册器 `0x7be670`（234 B，唯一调用点 `0x7c2bff`）用 `ecx=(byte[obj+0xf2]<<8)|byte[obj+0xf3]` 拼键，`0x7be713 sub ecx,0x402` 分 `0x402`/`0x404`/其它三路；槽对 (0x77c,0x780) **只由 `dword[obj+0x80]` bit0 决定**：bit0=0 ⇒ (0x7bea40,0x7bf0b0)、bit0=1 ⇒ (0x7bf140,0x7bf190)；`0x7be6dd` 先无条件把占位器 `0x7bf230`（4 B `83c8ffc3`）预写进 0x780 再被覆盖。144 组探针仿真只出现这两组取值。
②🔴 **0x784/0x788 选择律**：`0x7be6be mov eax,0x7bf220` 同写两槽（同源占位器）。`0x404` 按 `byte[0x108]`：4→(0x7c3d60,0x7c3eb0)、1→(0x7c6fc8,0x7c39c0)、0→按 `0xea` bit2 × `0x80` bit7/6 得 (0x7c6dd6, 0x7c4b80 / 0x7c4f90 / 0x7c4730)，bit2=0 时 0x788 留占位器；`0x402`：4→(0x7c4260,0x7c43a0)、0→0x784=0x7c6d40 且按 bit7 得 0x788=0x7c57d0 或 0x7c53a0。`0x108∉{0,1,4}` 一律失败尾。仿真命中集**恰 14 解码器 + 1 占位器**。⇒ R224「0x108 八值」实为三值。
③🔴 **三层消费者链（R224 未查）**：`0x77c` 调用于 `0x7c2f17`/`0x7c301c`、`0x780` 于 `0x7c37c7`，前一条皆 `8bce`（thiscall）；`0x7c37c7` 在 `0x7c3750`（161 B）体内，而 `0x7c3750` 唯一调用点 `0x7c2f32`/`0x7c302b` = 两 0x77c 消费者返回 −1 后的回退分支，产出写 `obj+0x6e0`。四槽目标都是 `0x7be940` 六参 cdecl 分派器（243 B，push 6 次 + `add esp,0x18`，`0x7be9f5 test byte[eax+0x14],0x20` 二选一调 0x784/0x788）的包装；`0x7be940` 全 .text **仅 2 个调用点 `0x7bf112`/`0x7bf15f`**，各属一对包装的一侧。
④🟡 **体形与唯一结构差异**：体长/首个 ret `0x7bea40` 57B、`0x7bf140` 67B、`0x7bf0b0` 132B、`0x7bf190` 123B、`0x7bf230` 4B；`0x7bf0b0`/`0x7bf190` 前 95 B 逐字节相同，首差字节 `+0x5f`、首差指令 `+0x5e`，A 侧 12 B `8bd7/8bce/e829f8ffff` 在 B 侧整块缺失 = 9 B 差的来源。
⑤🔴 **五目标零到达（加固）**：纯字节口径（`.text` 4060045 B，e8/e9+0f8x+eb+70..7f+e0..e3 五类全解）对 0x7bea40/0x7bf140/0x7bf0b0/0x7bf190/0x7bf230 **全 0**；五地址作为 dword 在五节原始字节中各只 1 次且全落 imm32；指令对齐口径同为 0。正控 0x7be940/0x7bea80/0x7befe0/0x7c3750 各 2/2/2/2。反控：审计报的 `0x7c3eb0` rel8 到达实为 `0x7c3e8a` 落在指令 `0x7c3e89..0x7c3e8d` 内部。
⑥🟡 **R224 计数订正 2 条**：`0x6660xx` 那组 mov 实为「double 高字 + 0」五组成对初始化（`mov eax,0x3ff00000` + 0x3fe00000/0x40080000/0x7d0/0x3e8/ebx）⇒ 真实安装点 0x77c **2** 处、0x780 **3** 处（R224 记 3/4）；`byte[+0xea]` byte 形态 **10** 处（内存位测试 4）+ word 形态 1 处 `0x7bdc0f` = 任意宽度 **11** 处，`byte[+0x108]` 的 esi 读取恰 5 处全只比 0/1/4。

**跨家族（§2.12 规则 D 全复算）.** exec `#593`（hy4，11 回合 / 5.3′）P1–P7 **7 PASS / 0 FAIL / 2 UNDETERMINED**，数字全采纳；审计 `#594`（deepseek，29 回合 / 9.65′，**`[OVERTIME: 9.65' vs 8.0']`**）**PASS 12 / PARTIAL 3 / FAIL 1**，三条订正（0xea 引用数、键非入参、0x6660xx 需豁免）经主会话复算全部成立并写入正文；其「顺序 disasm 停在首个坏字节」经实测确认（skipdata 1394300 vs 无 skipdata 1150117，差 244183 条）。
**自错 4 条 0 进结论**：E1 `m2_scan` 未去空格致 +0xNNN 匹配全 0；E2 `m13` C2 节计数写法错致「每节各 1 次」误报；E3 `m21/m22` 仿真缺 ZF 维护致 72 组探针全走错分支；E4 `m24` 期望表 0x788 值写错（真值 0x7c53a0）。

**判据**：`_r225/` 33 脚本，`m28_suite.py` **69 断言 / 0 FAIL**（S0 源校验 / S1 十字段 census / S2 选择器 11 条字节钉 / S3 体长 10 条 / S4 到达性 4 条 / S5 常量块 4 条 / S6 消费者 6 条 / S7 仿真 13 条）；配套 `m30` 指令对齐到达 5 条、`m32` 五节 dword 谱、`m29/m31` 体形与调用者、`m21/m22/m24` 三代仿真收敛。

**收口**：R14_COMMON **§2.233** CR 保持 **1081**（1983317→1993619 B）；GOAL **§1283** CR 保持 **337**（5503920→5512448 B）；LEAD_LOCK **QZC** CR 保持 **137**（1548599→1558160 B）；STATUS_BOARD 第 225 轮 CR 保持 **0**（216 行 < 260，未触发归档，ARCH CR 保持 2952）。`gamemd.exe` sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`。
"""
BOARD_APP=BOARD_APP.replace('\r\n','\n')

# ---------- GOAL ----------
b,dst=bak(GOAL,'GOAL')
ck('G1 GOAL 备份已独占创建',os.path.exists(dst),dst)
ck('G2 GOAL 追加段无 CR','\r' not in GOAL_APP)
ck('G3 旧 GOAL CR==337',b.count(b'\r')==337,b.count(b'\r'))
ck('G4 旧 GOAL 字节==5503920',len(b)==5503920,len(b))
s=b.decode(); 
ck('G5 旧 GOAL 末节为 §1282',[l for l in s.split('\n') if l.startswith('## §')][-1].startswith('## §1282'))
nb=(s+GOAL_APP).encode()
ck('G6 新 GOAL CR==337',nb.count(b'\r')==337,nb.count(b'\r'))
ck('G7 末节为 §1283',[l for l in nb.decode().split('\n') if l.startswith('## §')][-1].startswith('## §1283'))
ck('G8 净增==追加段长度',len(nb)-len(b)==len(GOAL_APP.encode()),(len(nb)-len(b),len(GOAL_APP.encode())))

# ---------- LOCK ----------
b2,dst2=bak(LOCK,'LOCK')
ck('L1 LOCK 备份已独占创建',os.path.exists(dst2),dst2)
ck('L2 旧 LOCK CR==137',b2.count(b'\r')==137,b2.count(b'\r'))
ck('L3 旧 LOCK 字节==1548599',len(b2)==1548599,len(b2))
s2=b2.decode()
ck('L4 旧末段为 QZB',s2.rstrip().rsplit('**QZ',1)[1][:2].startswith('B'),s2.rstrip().rsplit('**QZ',1)[1][:4])
nb2=(s2+LOCK_APP).encode()
ck('L5 新 LOCK CR==137',nb2.count(b'\r')==137,nb2.count(b'\r'))
ck('L6 新末段为 QZC',nb2.decode().rstrip().rsplit('**QZ',1)[1][:2].startswith('C'),nb2.decode().rstrip().rsplit('**QZ',1)[1][:4])
ck('L7 净增==追加段长度',len(nb2)-len(b2)==len(LOCK_APP.encode()),(len(nb2)-len(b2),len(LOCK_APP.encode())))

# ---------- BOARD ----------
b3,dst3=bak(BOARD,'BOARD')
ck('B1 BOARD 备份已独占创建',os.path.exists(dst3),dst3)
ck('B2 旧 BOARD CR==0',b3.count(b'\r')==0,b3.count(b'\r'))
ck('B3 旧 BOARD 行数==216',b3.count(b'\n')==216,b3.count(b'\n'))
s3=b3.decode()
nb3=(s3+BOARD_APP).encode()
ck('B4 新 BOARD CR==0',nb3.count(b'\r')==0)
ck('B5 新 BOARD 行数<=300',nb3.count(b'\n')<=300,nb3.count(b'\n'))
ck('B6 含第 225 轮标题','第 225 轮' in nb3.decode())
ck('B7 净增==追加段长度',len(nb3)-len(b3)==len(BOARD_APP.encode()),(len(nb3)-len(b3),len(BOARD_APP.encode())))

if fails:
    print('[ABORT-before-write]',fails); raise SystemExit(1)
open(GOAL,'wb').write(nb)
ck('G9 GOAL 回读一致',open(GOAL,'rb').read()==nb)
open(LOCK,'wb').write(nb2)
ck('L8 LOCK 回读一致',open(LOCK,'rb').read()==nb2)
open(BOARD,'wb').write(nb3)
ck('B8 BOARD 回读一致',open(BOARD,'rb').read()==nb3)
print('[GOAL] %d -> %d B CR=%d'%(len(b),len(nb),nb.count(b'\r')))
print('[LOCK] %d -> %d B CR=%d'%(len(b2),len(nb2),nb2.count(b'\r')))
print('[BOARD] %d -> %d B lines=%d'%(len(b3),len(nb3),nb3.count(b'\n')))
