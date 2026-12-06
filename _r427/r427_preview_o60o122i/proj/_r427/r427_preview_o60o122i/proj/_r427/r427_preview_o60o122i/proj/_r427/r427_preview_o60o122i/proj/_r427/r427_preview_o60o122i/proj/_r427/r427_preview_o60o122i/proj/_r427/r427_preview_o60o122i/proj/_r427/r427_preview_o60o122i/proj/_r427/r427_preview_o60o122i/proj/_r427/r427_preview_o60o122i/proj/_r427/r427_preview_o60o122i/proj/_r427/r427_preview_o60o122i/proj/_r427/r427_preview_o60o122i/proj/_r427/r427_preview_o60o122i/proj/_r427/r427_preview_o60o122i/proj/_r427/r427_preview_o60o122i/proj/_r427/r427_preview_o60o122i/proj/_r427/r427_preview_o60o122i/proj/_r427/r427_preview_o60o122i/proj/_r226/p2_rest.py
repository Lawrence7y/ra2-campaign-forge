# -*- coding: utf-8 -*-
"""R226 p2：GOAL §1284 / LEAD_LOCK QZD / STATUS_BOARD 第 226 轮。"""
import os, hashlib, re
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
    base='%s/%s.before_r226_%s'%(BASE,os.path.basename(path),tag)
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
## §1284 · R226（2026-11-29）· 消费者真实入口定位（0x7c2cfa/0x7c3746 是 NOP 填充，真入口 0x7c2d00/0x7c3750）+ 0x7c2590 = VQA 容器工厂（0x7dc 对象）+ this 来自容器 obj+0x200 + 0x108 上游取值器

- **目标一（gamemd.exe 静态本体，R225 待办①关闭 + 待办②部分关闭）**：
  1. 【入口订正】R225 记的「消费者 `0x7c2cfa`（968 B）/`0x7c3746`（171 B）零引用」实为**地址偏了 6 B/10 B，指向 NOP 填充**：`0x7c2cf9 c3` 后 6 个 `90`，真入口 **`0x7c2d00`**（`51 push ecx` 起，体 962 B，唯一 ret `0x7c30bf ret 4`，278 条）；`0x7c3745 c3` 后 10 个 `90`，真入口 **`0x7c3750`**（`56 push esi` 起）。双口径到达：`0x7c2d00` = **5**（`0x759ac8`/`0x759b47`/`0x759d2a`/`0x759dde`/`0x759e34`，全 `e8`）、`0x7c3750` = **2**（`0x7c2f32`/`0x7c302b`）；而 `0x7c2cfa`/`0x7c3746` 在 rel32/rel8/对齐三口径**恒 0**。⇒ 上一轮「零引用」是取错一位造成的假象。
  2. 【`0x7c2d00` 体内构成】直接 call 30 个（含 `0x7be660`/`0x7be4a0`/`0x7bd270`/`0x7c3910`/`0x7c3960`/`0x7bf470`/`0x7bd290`/`0x7bd2b0`/`0x7c3750`×2），间接 3 处（`0x7c2d93 call eax`、`0x7c2f17`/`0x7c301c` 各 `call [esi+0x77c]`，前置皆 `8bce`）。双段状态机：`0x7c2f1d mov edi,eax` + `cmp edi,-1` ⇒ −1 时 `test byte[esi+0x1a4],8` / `inc dword[esi+0x18]` / `call 0x7c3750` 回退，否则 `mov eax,[esi+0x150]` + `or al,6` 置完成位；第二段同形但前置 `or ecx,0x14` 并多 `cmp edi,-9` + `test al,4` + `or al,2` 第三分支。字段 17 个偏移，最密 `+0x150`(26)/`+0x1a4`(14)/`+0x7bc`(5)/`+0x84`(5)。
  3. 【`0x7c3750` 体长订正】R225 记 161 B 是「到首个 ret」口径；按可达性（含 jcc）枚举有**两个** ret `0x7c37f0`/`0x7c381f`，真实体长 **208 B**（71 条）。第二出口块 `0x7c37f1 test cl,0x10` → `0x7c37f6 or dh,8` → `0x7c37ff and ecx,0xffffffef` → `0x7c380e..0x7c3818 and ecx,0xfffffff7`，即对 `obj+0x1a4` 的 bit3/bit4 清理。字段 8 个（`+0x14` 来自另一对象 edi，11 处）。
  4. 【`0x7c2590` = 对象工厂】前边界 `0x7c2584 c3` + 11×`90`；首 `83ec10 sub esp,0x10`，末 `0x7c2c54 c2 04 00 ret 4`，可达体长 **1735 B**（579 条，16 ret）。`push 0x7dc` **恰 4 处**（`0x7c25e9`/`0x7c260a`/`0x7c2629`/`0x7c2685`）；`0x7c2635 mov ecx,0x1f7` + `0x7c2641 f3ab rep stosd` ⇒ 零填 `0x1f7*4 = 0x7dc` = 分配长度；`0x7c2643 mov ecx,0x22` + `0x7c2654 f3a5 rep movsd` ⇒ 从描述符 `esi` 复制 **136 B** 到 `ebx+0x40`，并 `0x7c264a mov dword[ebx+0x30],0x7dc` 把年龄大小写进对象；默认补丁 `[ebp+4]==0 ⇒ 0x7be5d0`（分配派发器）、`[ebp]==0 ⇒ 0x7bf240`（默认 I/O 处理函数）；尾部 `0x7c2c45 mov ecx,[esp+0x24]` + `0x7c2c4d mov [ecx],ebx` 回填出参（位移 `0x24 = 0x10 + 4×push + 4` 自洽），10 个失败出口全 `call 0x7c2c60` 走清理。
  5. 【this 来源闭合到容器】5 个调用站点前 14 B 一律含 `8b 8e 00 02 00 00`（`mov ecx,[esi+0x200]`）且均为指令起点；5 点分属 **3 个函数**（`0x759940`/`0x759c30`/`0x759e10`），可达性复算证明 `0x759d87`/`0x759da5`/`0x759db4` 是 `0x759c30` 的**块内 jcc 目标**（来向 `jl`/`jl`+`jne`/三条 `jne`）而非函数入口——仅按「ret+填充」切分会误切三段。`[reg+0x200]` 在 `[0x759000,0x760000)`∪`[0x7c0000,0x7e1000)` 内**只有 2 处写入** `0x75ea39`/`0x75eca4`（两份同形镜像，属 `0x75e950`/`0x75ebe0`），同一对象上紧挨 `mov dword[esi+0x1f0],0x7ed9bc`、`mov dword[esi+0x204],0xa`、`mov dword[esi],0x7f6bf4` ⇒ `esi` 是**带 vftable 的容器对象**（`0x7f6bf4` 在 `.rdata`，前 6 项全 `.text`；`+0x1f0` 指向第二接口表 `0x7ed9bc`），`obj+0x200` 是容器持有的子对象指针。⇒ `vt==[esi]` 模型新增一条独立证据线：容器 → `+0x200` 子对象 → `+0x77c/+0x780` 槽。
  6. 【`obj+0x108` 上游】`0x7c3710`（`ret 8`）是**三字节取值器**：依次取 `+0xf2`、`+0xf3`、`+0x108` 写三处出参；全 .text 仅 2 个调用点 `0x759996`/`0x759c78`，都在上面两个消费者函数内，且**调用者把第三个输出（`byte[+0x108]`）与 1 和 4 比较**（`0x75999f cmp eax,1`；`0x759c81 cmp eax,1` + `0x759c86 cmp eax,4`）——与注册器 `0x7be72a`/`0x7be7d0` 的 `0x108 ∈ {0,1,4}` 判据**同源**。同族 `0x7c35c0`（169 B，唯一 ret `0x7c3666`）是状态重置器（清 `+0x14/+0x18/+0x20/+0x24/+0x150/+0x124`，`+0x11c/+0x12c/+0x140 = word[+0xec]-1`，`+0x7bc and 0xfffff87f`，`+0x708/+0x70c/+0x710 = -1`），到达点 `0x759e89` 与 `0x7c29a4`（工厂体内，注册器调用前 6 条）。
  7. 【VQA 定性】`0x7c3740 mov eax,0x84e7c4` 返回 **`VQA playback 5.0 (Oct 30 2001 17:30:47)`**，`0x7c36c0` 返回 `0x84e7c0` = **`5.0`**，邻串含 `$VER$VQA playback 5.0 ...` 与 `$REQ$Support library 5.0 or better.`。工厂体内 8 条 FourCC 立即数全实测为 **`PINF`/`FINF`/`VQHD`/`CINF`/`LINF`/`MFCI`/`MSCI`/`CLIP`**，`0x7c2711` 另比 `FORM`（`0x4d524f46`）；`0x847b5c`/`0x847b80` 两条失败串被 `0x759b4c`/`0x759dea` 压栈。⇒ `0x7c2590` 是 **VQA 播放对象的构造/装载器**，`0x7dc` 即对象大小，`+0xc8` 存**传入路径末 32 字节**（`0x7c26b1 repne scasb` 求 L → `0x7c26b6 sub ecx,0x1f` 得 L−0x20，负则 0 → 二次扫描取子串 → dword+余字节两段复制）。默认分派器 `0x7bf240` 是 9 分支 switch（`0x7bf25c jmp dword[eax*4+0x7bf374]`，表 9 项全落 .text；case3 → `0x7bf263` 调 `0x7d5433` 打开文件，case9 → `0x7bf350` 调 `0x7ddf78`），装到 `obj+0x40+0`；`obj+0x40+4` 装 `0x7be5d0`（5 项跳转表 `0x7be620` 全落 .text，含 `0x7be5eb call 0x7c9430` 走 `push [0xb782c4]` 的 CRT 堆）。
- **判据**：`_r226/` 20 个取证脚本，四套断言 `m22_suite` **27/0**、`m55_suite2` **28/0**、`m56_chain2` **9/0**、`m46_adjudicate` **8/0**，合计 **72 断言 / 0 FAIL**（`m57_all.py` 汇总）。
- **跨家族（§2.12 规则 D 全复算）**：exec `#596`（hy4，17 回合 / 2.92′）P1–P6 **27 PASS / 0 FAIL**，其 P1 边界表（`0x759940` 长 0x280 首 ret `0x759baf`、`0x759c30` 长 0x1e0 首 ret `0x759d84`、`0x759e10` 长 0x40 首 ret `0x759e41`）与 P2（5 处 `mov ecx,[esi+0x200]`）经主会话复算采纳。审计 `#597`（deepseek，23 回合 / 4.67′，`[OVERTIME: 4.67' vs 4.0']`）**PASS 17 / PARTIAL 0 / FAIL 0**，三条流程性意见全部成立并采纳：`0x7c2590` 体上界应取 `0x7c2c54`、`0x759db4` 的 `0x85` 是函数内 jne 第二字节、`0x7c` 字节 capstone 不认作 jl/loop 族。
- **自错 3 条 0 进结论**：E1 `m22_suite` S3d 把「反控」写成 rel32 非 0（实际 rel32=0，假命中来自 rel8）；E2 S4c 站点前窗口取 10 B 过窄（`8b 8e 00 02 00 00` 起点在 11..14 B）致 5/5 全 False；E3 `m55_suite2` T3c 取 FourCC 立即数用了 `+2` 偏移（mov 与 cmp 操作码长度不同）致错读成 `INF\\x89` 等。
- **未取得**：①`obj+0xf2`/`obj+0xf3`（拼键两字节）的写入者仍未定位（全 .text 仅 25 条含 `+0xf2]`/`+0xf3]`，其中 `0x408095`/`0x6f07d9` 经线性重译码证伪为非指令起点）；②`0x7bf0b0` 与 `0x7bf190` 分叉为「调/不调分派器」的判定条件；③`+0x7d0` 尾部字段语义。
"""
GOAL_APP=GOAL_APP.replace('\r\n','\n')

LOCK_APP = """
## QZD · R226（2026-11-29）· 消费者真实入口定位 + 0x7c2590 = VQA 容器工厂

**QZD1. 🔴 入口订正（R225 待办①关闭）.** `0x7c2cf9 c3` 后 6 个 `90`、`0x7c3745 c3` 后 10 个 `90` ⇒ R225 记的消费者入口 `0x7c2cfa`/`0x7c3746` 是 **NOP 填充**，真入口 `0x7c2d00`（`51 push ecx`，体 962 B，唯一 ret `0x7c30bf ret 4`，278 条）与 `0x7c3750`（`56 push esi`）。
指令对齐与纯字节 rel32 双口径到达：`0x7c2d00` = **5**（`0x759ac8`/`0x759b47`/`0x759d2a`/`0x759dde`/`0x759e34`，全 `e8`）、`0x7c3750` = **2**（`0x7c2f32`/`0x7c302b`）；`0x7c2cfa`/`0x7c3746` 三口径恒 0。⇒ 「零引用」是取错一位的假象。

**QZD2. 🟡 `0x7c3750` 体长订正.** R225 的 161 B 是「到首个 ret」口径；可达性枚举（含 jcc）有**两个** ret `0x7c37f0`/`0x7c381f`，真实体长 **208 B**（71 条）。第二出口块 `0x7c37f1 test cl,0x10` → `0x7c37f9 or dh,8` → `0x7c3805 and ecx,0xffffffef` → `0x7c3815 and ecx,0xfffffff7`，是对 `obj+0x1a4` 的 bit3/bit4 清理。

**QZD3. 🔴 `0x7c2590` = VQA 容器工厂.** 前边界 `0x7c2584 c3` + 11×`90`；首 `83ec10`，末 `0x7c2c54 c2 04 00`，可达体长 **1735 B**（579 条，16 ret）。
`push 0x7dc` **恰 4 处**（`0x7c25e9`/`0x7c260a`/`0x7c2629`/`0x7c2685`）；`0x7c2635 mov ecx,0x1f7` + `0x7c2641 f3ab rep stosd` ⇒ 零填 `0x1f7*4 = 0x7dc` = 分配长度；
`0x7c2643 mov ecx,0x22` + `0x7c2654 f3a5 rep movsd` ⇒ 从描述符 `esi` 复制 **136 B** 到 `ebx+0x40`；`0x7c264a mov dword[ebx+0x30],0x7dc`；
默认补丁 `[ebp+4]==0 ⇒ 0x7be5d0`、`[ebp]==0 ⇒ 0x7bf240`；尾部 `0x7c2c45 mov ecx,[esp+0x24]` + `0x7c2c4d mov [ecx],ebx` 回填出参（`0x24 = 0x10 + 4×push + 4`），10 个失败出口全 `call 0x7c2c60`。

**QZD4. 🔴 this 来源闭合到容器对象（R225 待办②部分关闭）.** 5 个调用站点前 14 B 一律含 `8b 8e 00 02 00 00`（`mov ecx,[esi+0x200]`）且均为指令起点；5 点分属 **3 个函数** `0x759940`/`0x759c30`/`0x759e10`。
可达性复算：`0x759d87`/`0x759da5`/`0x759db4` 都是 `0x759c30` 的**块内 jcc 目标**（来向 `jl`/`jl`+`jne`/三条 `jne`），不是函数入口 —— 只按「ret+填充」切分会误切三段。
`[reg+0x200]` 在 `[0x759000,0x760000)`∪`[0x7c0000,0x7e1000)` 内**只有 2 处写入**：`0x75ea39`/`0x75eca4`（同形镜像，属 `0x75e950`/`0x75ebe0`）。同一对象紧挨 `mov dword[esi+0x1f0],0x7ed9bc`、`mov dword[esi+0x204],0xa`、`mov dword[esi],0x7f6bf4` ⇒ `esi` 是**带 vftable 的容器**（`0x7f6bf4` 在 `.rdata`，前 6 项全 `.text`；`+0x1f0` 指向第二接口表 `0x7ed9bc`），`obj+0x200` 是容器持有的子对象指针。⇒ `vt==[esi]` 模型新增独立证据线：容器 → `+0x200` 子对象 → `+0x77c/+0x780` 槽。

**QZD5. 🟡 `obj+0x108` 上游取值器 + VQA 语义.** `0x7c3710`（`ret 8`）是三字节取值器（依次取 `+0xf2`/`+0xf3`/`+0x108`），全 .text 仅 2 个调用点 `0x759996`/`0x759c78`，都在消费者函数内，且**把第三输出 `byte[+0x108]` 与 1 和 4 比较**（`0x75999f cmp eax,1`；`0x759c81 cmp eax,1` + `0x759c86 cmp eax,4`）⇒ 与注册器 `0x7be72a`/`0x7be7d0` 的三值判据**同源**。
`0x7c3740` 返回 `0x84e7c4` = **`VQA playback 5.0 (Oct 30 2001 17:30:47)`**，`0x7c36c0` 返回 `0x84e7c0` = **`5.0`**；工厂体内 8 条 FourCC 全实测 **`PINF`/`FINF`/`VQHD`/`CINF`/`LINF`/`MFCI`/`MSCI`/`CLIP`**，另比 `FORM`。`+0xc8` 存传入路径末 32 字节（`0x7c26b1 repne scasb` 求 L → `0x7c26b6 sub ecx,0x1f` → 二次扫描取子串 → 两段复制）。默认分派器 `0x7bf240` 是 9 分支 switch（表 `0x7bf374` 全落 .text，case3 → `0x7d5433` 打开文件、case9 → `0x7ddf78`），装到 `obj+0x40+0`；分配器 `0x7be5d0` 的 5 项表 `0x7be620` 全落 .text，`0x7be5eb call 0x7c9430` 走 `push [0xb782c4]` 的 CRT 堆。

**QZD6. 🟡 跨家族与自错.** exec `#596`（hy4，17 回合 / 2.92′）P1–P6 **27 PASS / 0 FAIL**，边界表与 5 处 `mov ecx,[esi+0x200]` 复算采纳。
审计 `#597`（deepseek，23 回合 / 4.67′，**`[OVERTIME: 4.67' vs 4.0']`**）**PASS 17 / PARTIAL 0 / FAIL 0**，三条流程性意见全采纳（`0x7c2590` 上界取 `0x7c2c54`、`0x759db4` 的 `0x85` 是 jne 第二字节、`0x7c` 非 jl/loop 族）。
自错 3 条 0 进结论：E1 S3d 把反控写成 rel32 非 0（实际假命中来自 rel8）；E2 S4c 窗口取 10 B 过窄致 5/5 全 False；E3 T3c 取 FourCC 用 `+2` 偏移（mov/cmp 操作码长度不同）致错读。

**QZD7. ⚪ 收口.** R14_COMMON **§2.234** CR 保持 **1081**（1993619→2004294 B）；GOAL **§1284** CR 保持 **337**；本段 **QZD** CR 保持 **137**；STATUS_BOARD 第 226 轮 CR 保持 **0**（开局 232 行 < 260，未触发归档，ARCH CR 保持 2952）。
`_r226/` 20 个取证脚本，四套断言合计 **72 断言 / 0 FAIL**。`gamemd.exe` sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`。

**QZD8. ⚪ 未取得.** ①`obj+0xf2`/`obj+0xf3` 写入者仍未定位（全 .text 仅 25 条含该偏移，`0x408095`/`0x6f07d9` 经线性重译码证伪为非指令起点）；②`0x7bf0b0` 与 `0x7bf190` 分叉为「调/不调分派器」的判定条件；③`+0x7d0` 尾部字段语义；④`0x7ed9bc` 这张第二接口表的实际用途。
"""
LOCK_APP=LOCK_APP.replace('\r\n','\n')

BOARD_APP = """
## 🟢 R17 第 226 轮（2026-11-29）· 消费者真实入口定位（0x7c2cfa/0x7c3746 是 NOP 填充）+ 0x7c2590 = VQA 容器工厂（0x7dc 对象）+ this 来自容器 obj+0x200 + 0x108 上游三字节取值器

**取得（新事实 5 条 + 订正 3 条）.** ①🔴 **入口订正**：`0x7c2cf9 c3` 后 6 个 `90`、`0x7c3745 c3` 后 10 个 `90` ⇒ R225 记的「消费者入口 `0x7c2cfa`/`0x7c3746` 零引用」是取错一位的假象；真入口 `0x7c2d00`（`51 push ecx`，体 962 B，唯一 ret `0x7c30bf ret 4`）与 `0x7c3750`（`56 push esi`）。指令对齐与纯字节 rel32 双口径到达：`0x7c2d00` = **5**（`0x759ac8`/`0x759b47`/`0x759d2a`/`0x759dde`/`0x759e34`）、`0x7c3750` = **2**（`0x7c2f32`/`0x7c302b`），而两个 NOP 地址三口径恒 0。
②🔴 **`0x7c2590` = VQA 容器工厂**：前边界 `0x7c2584 c3` + 11×`90`，首 `83ec10`，末 `0x7c2c54 c2 04 00`，可达体长 **1735 B**（579 条 / 16 ret）；`push 0x7dc` 恰 4 处（`0x7c25e9`/`0x7c260a`/`0x7c2629`/`0x7c2685`）；`mov ecx,0x1f7` + `rep stosd` 零填 `0x7dc` 字节（= 分配长度）；`mov ecx,0x22` + `rep movsd` 从描述符复制 **136 B** 到 `ebx+0x40`；默认补丁 `[ebp+4]==0 ⇒ 0x7be5d0`、`[ebp]==0 ⇒ 0x7bf240`；尾部 `mov [ecx],ebx` 回填出参（位移 `0x24` 自洽），10 个失败出口全 `call 0x7c2c60`。
③🔴 **this 来源闭合到容器**：5 个调用点前 14 B 一律含 `8b 8e 00 02 00 00`（`mov ecx,[esi+0x200]`）且均为指令起点；5 点分属 3 个函数 `0x759940`/`0x759c30`/`0x759e10`，可达性复算证明 `0x759d87`/`0x759da5`/`0x759db4` 是 `0x759c30` 的块内 jcc 目标而非入口。`[reg+0x200]` 在目标区只有 2 处写入 `0x75ea39`/`0x75eca4`（同形镜像），同对象上写 `[esi+0x1f0]=0x7ed9bc`、`[esi+0x204]=0xa`、`[esi]=0x7f6bf4` ⇒ **带 vftable 的容器**（`0x7f6bf4` 在 `.rdata`，前 6 项全 `.text`）。
④🟡 **`0x7c3750` 体长订正**：R225 的 161 B 是「到首个 ret」口径；可达性枚举有**两个** ret `0x7c37f0`/`0x7c381f`，真实体长 **208 B**，第二出口块对 `obj+0x1a4` 清 bit3/bit4。
⑤🟡 **`obj+0x108` 上游 + VQA 语义**：`0x7c3710`（`ret 8`）是三字节取值器（`+0xf2`/`+0xf3`/`+0x108`），全 .text 仅 2 个调用点 `0x759996`/`0x759c78`，且都把第三输出与 1/4 比较（`0x75999f`、`0x759c81`/`0x759c86`）⇒ 与注册器 `0x7be72a`/`0x7be7d0` 三值判据同源。`0x7c3740` 返回 `VQA playback 5.0 (Oct 30 2001 17:30:47)`、`0x7c36c0` 返回 `5.0`；工厂体内 8 条 FourCC 全实测 `PINF`/`FINF`/`VQHD`/`CINF`/`LINF`/`MFCI`/`MSCI`/`CLIP`，另比 `FORM`；`+0xc8` 存路径末 32 字节；默认分派器 `0x7bf240` 是 9 分支 switch（case3 → `0x7d5433`、case9 → `0x7ddf78`）。

**跨家族（§2.12 规则 D 全复算）.** exec `#596`（hy4，17 回合 / 2.92′）P1–P6 **27 PASS / 0 FAIL**，边界表（`0x759940` 0x280 / `0x759c30` 0x1e0 / `0x759e10` 0x40）与 5 处 `mov ecx,[esi+0x200]` 复算采纳；审计 `#597`（deepseek，23 回合 / 4.67′，**`[OVERTIME: 4.67' vs 4.0']`**）**PASS 17 / PARTIAL 0 / FAIL 0**，三条流程性意见全采纳（体上界取 `0x7c2c54`、`0x759db4` 的 `0x85` 是 jne 第二字节、`0x7c` 非 jl/loop 族）。

**自错 3 条 0 进结论**：E1 `m22_suite` S3d 反控写成 rel32 非 0（实际假命中来自 rel8）；E2 S4c 站点前窗口 10 B 过窄致 5/5 全 False；E3 `m55_suite2` T3c 取 FourCC 用 `+2` 偏移（mov/cmp 操作码长度不同）致错读成 `INF\\x89` 等。

**判据**：`_r226/` 20 个取证脚本，四套断言 `m22_suite` **27/0**、`m55_suite2` **28/0**、`m56_chain2` **9/0**、`m46_adjudicate` **8/0**，合计 **72 断言 / 0 FAIL**（`m57_all.py` 汇总）。

**收口**：R14_COMMON **§2.234** CR 保持 **1081**（1993619→2004294 B）；GOAL **§1284** CR 保持 **337**；LEAD_LOCK **QZD** CR 保持 **137**；STATUS_BOARD 第 226 轮 CR 保持 **0**（开局 232 行 < 260 未触发归档，ARCH CR 保持 2952）。
"""
BOARD_APP=BOARD_APP.replace('\r\n','\n')

def append(path,tag,app,expect_cr,expect_bytes=None,headcheck=None):
    b,dst=bak(path,tag)
    ck('%s 备份独占创建'%tag,os.path.exists(dst),dst)
    ck('%s 旧 CR==%d'%(tag,expect_cr),b.count(b'\r')==expect_cr,b.count(b'\r'))
    if expect_bytes: ck('%s 旧字节==%d'%(tag,expect_bytes),len(b)==expect_bytes,len(b))
    s=b.decode('utf-8')
    if headcheck: ck('%s 旧尾符合预期'%tag,headcheck(s))
    if '\r' in app: ck('%s 追加段无 CR'%tag,False); return b
    ck('%s 追加段以空行开头'%tag,app.startswith('\n'))
    new=(s+app).encode('utf-8')
    ck('%s 新 CR 保持 %d'%(tag,expect_cr),new.count(b'\r')==expect_cr,new.count(b'\r'))
    open(path,'wb').write(new)
    chk=open(path,'rb').read()
    ck('%s 回读 sha 一致'%tag,hashlib.sha256(chk).hexdigest()==hashlib.sha256(new).hexdigest())
    print('[WROTE] %s %d -> %d B sha=%s'%(tag,len(b),len(new),hashlib.sha256(new).hexdigest()[:16]))
    return new

g=append(GOAL,'GOAL',GOAL_APP,337,5509611,lambda s: s.rstrip().rsplit('\n## §',1)[1].startswith('1283'))
ck('GOAL 末节 = §1284',[l for l in g.decode('utf-8').split('\n') if l.startswith('## §')][-1].startswith('## §1284'))

l=append(LOCK,'LOCK',LOCK_APP,137,1554294,lambda s: 'QZC' in s.rsplit('## QZ',1)[1][:4])
ck('LOCK 末段 = QZD',l.decode('utf-8').rstrip().rsplit('**QZ',1)[1][:1]=='D')

bb=open(BOARD,'rb').read()
ck('BOARD 开局行数 < 260 不触发归档', bb.count(b'\n')<260, bb.count(b'\n'))
b2=append(BOARD,'BOARD',BOARD_APP,0,None,lambda s: '第 225 轮' in s)
ck('BOARD 含第 226 轮','第 226 轮' in b2.decode('utf-8'))
ck('BOARD 行数 <= 300',b2.count(b'\n')<=300,b2.count(b'\n'))
print('\nSUMMARY fails=%s'%(fails if fails else 'NONE'))
