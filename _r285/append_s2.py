# -*- coding: utf-8 -*-
import hashlib, os, sys
BASE='/home/t628/projects/ra2-campaign-forge'
def sh(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
def app(path, text, exp_cr, exp_lf_delta_proc=None):
    old=open(path,'rb').read()
    b0=sh(path); cr0=old.count(b'\r'); lf0=old.count(b'\n')
    assert cr0==exp_cr, (path,'CR',cr0,exp_cr)
    assert old.endswith(b'\n'), (path,'no trailing LF')
    new=old+text.encode('utf-8')
    open(path,'wb').write(new)
    back=open(path,'rb').read()
    assert back==new, (path,'readback mismatch')
    cr1=back.count(b'\r'); lf1=back.count(b'\n')
    assert cr1==exp_cr, (path,'CR changed',cr1)
    print('%-46s sha %s -> %s | CR %d->%d | LF %d->%d | +%d bytes'%(
        os.path.basename(path),b0[:16],sh(path)[:16],cr0,cr1,lf0,lf1,len(new)-len(old)))
    return sh(path)

S2 = """
## 2.329

**R285 · 0x5518 INoticeSink 视图对象的注册链闭合（R284 待办①作答）**

**A · 开局问题与答案.** R284 待办①问「+0x5518 子对象边界与字段语义」。本轮判别观察定为：该视图虚表在 +0x5518 写入之后是否被当作**有身份的指针**（而非数据字段）传递。答案：**是**，证据是函数尾部的 null 保护选取序列。

**B · 函数定界（自抓两处判据缺陷）.** `0x6cfe20` 的净函数体为 `0x6cfe20..0x6d024d`，389 条指令、1070 字节、函数内恰 1 条 ret。判据缺陷一：按「向前找最近 c3/c2/cc」回溯会得到 `0x6d0231` 等假入口，因为 `0xcb`（retf 首字节）大量出现在立即数字节中（`0x637060` 的 `ac 00` 区段即含之）；改用**序言/尾声镜像**判定：序言 `push ecx/ebx/ebp/esi` + `mov esi,ecx` + `push edi`，尾声 `pop edi/esi/ebp/ebx/ecx` + `ret`，且 `0x6cfe27` 把 this 存入 `[esp+0x10]`、`0x6d022a` 原样取回，二者构成同一次函数调用的保存/恢复对。判据缺陷二：`0x6d0200` 起的线性反汇编因未按指令边界对齐而把立即数字节解成指令（`0x6d0200 add al,[ebx-0x35c5fd3a]`），子代理 A 的 T1/T2 初版「NOT_FOUND」即源于此。

**C · 注册链（新事实）.** 函数尾部 `0x6d0233..0x6d0241` 为 null 保护选取 + 全局登记：

```
006d0233  mov  ecx, esi              ; this
006d0235  neg  ecx
006d0237  sbb  ecx, ecx              ; ecx = (this!=0) ? -1 : 0
006d0239  lea  eax, [esi + 0x5518]
006d023f  and  ecx, eax              ; ecx = this ? &this->view : NULL
006d0241  call 0x637060              ; setter
```

`0x637060` 是 `mov dword ptr [0xac4b80], ecx; ret`（全 .text 唯一 E8 调用点即 `0x6d0241`）。`and` 掩码只有把该值当**指针**才必要；若 +0x5518 是普通数据字段，直接存即可。故 +0x5518 是带身份的嵌入视图子对象。

**D · 消费者是通知分发（自证闭环）.** `0xac4b80` 全镜像仅 3 处访问：1 写 `0x637060`、2 读 `0x6379ec` 与 `0x637a80`。两处读取结构对称：

```
0x6379ec/0x637a80:  mov ecx,[0xac4b80]; test/cmp; je skip
                    mov edx,[ecx]; push 0; push 0x11c7|0x11c8; call dword ptr [edx]
```

即 `view->slot0(0x11c7, 0)` 与 `view->slot0(0x11c8, 0)`。`0x7edfac` 的槽 0 = `0x6d1770`，该函数 `mov eax,[esp+4]; cmp eax,0x11c7` 且以 `ret 8`（stdcall，2 参数）返回，与上面的 `push 0/push id/call [edx]` 严格对应。**「通知 ID + 槽 0 处理函数 + sink 指针」三者互证，INoticeSink 语义不再是命名推断。**

**E · +0x551c 是 0x10 字节嵌入成员.** `0x6cfe36 lea ecx,[esi+0x551c]` → `0x6cfe42 call 0x4a2350`；`0x4a2350` 为 leaf 零初始化 `[eax+0]/+4/+8/+9/+0xa/+0xc` 后 `ret`。最后触碰的是 `+0xc` 处的 dword ⇒ 成员占据 `[0x551c, 0x552c)`，**+0x552c 是成员之后的第一个独立字段**（与 C 段 `[esi+0x552c]` 写入相接，无空隙）。全 .text 中 `[reg+0x551c]` 的独立操作数只有 3 处且**全部是 `lea ecx`**（`0x6cfe36`/`0x6d0997`/`0x6d0bbe`），零标量读写。

**F · 位移碰撞（口径警告）.** `[reg+0x5528]` 9 处与 `[reg+0x553c]` 8 处**不属于** TabClass：这些站点的所属函数入口为 `0x4f528b`/`0x50303c` 等，与 `0x6cfe20` 无关。`0x5518..0x5546` 区间是多个类共用的位移段，任何「按位移聚合」的统计都必须同时绑定类名或函数，否则会把不同类混为一谈。

**G · 0xa8ed84 定性（独立复算，推翻子代理 B 的初版）.** 全 .text 中该全局：读 982 次、写 10 次、位运算/比较 15 次。对 982 次 GPR 读取检查后续 3 条指令内的**真实内存解引用**（`base == 该寄存器` 且非 lea）——命中 **0**。子代理 B 初版把 2 处 `lea edi,[ecx+...]` 计入解引用（lea 只做地址运算，不读内存），并据此判 H2，属判据错误；其终版已自行订正为 H1。另有 `test byte ptr [0xa8ed84], 3`、`test ...,0x7ff`、`cmp ...,8`、`mov [0xa8ed84], 0` 等特征 ⇒ 该全局是**位域计时/帧计数**，构造器把它的快照存入对象字段（`+0x552c`=第一份、`+0x5538`=第二份、基类 `+8`=第三份）。

**H · R284 结论独立复核.** `0x41b430` 在虚表 `0x7e22a4` 中恰出现 1 次，位于 0-based 槽 5（`0x7e22b8`）；槽 4 = `0x410450`。注意 `0x7e22a8 + 4*4 == 0x7e22a4 + 5*4` 是**同一个 dword**，不能当作独立反控；本条以「出现次数恰为 1」为正控。

**I · 子代理.** #954 hy4flash-free/exec 卡 R285-A-SUBOBJ（80 轮配额）实测 **20 轮 / 6.1 min（OVERTIME）**；#955 hy4flash-free/exec 卡 R285-B-PTRFIELD（80 轮配额）实测 **35 轮 / 6.43 min（OVERTIME）**；并发峰值 2 ≤ MAX_SUBAGENTS=3。主会话自抓缺陷 5 条：函数入口回溯被立即数字节 0xcb 误导、线性反汇编未对齐、`0xac4b84` 被误当第二注册槽（实为 `[reg*4+0xac4b84]` 索引数组）、`0x7e22a8` 反控是算术恒等式、`+0x5520` 归属误判（实为 +0x551c 成员的第 2 个 dword）。子代理 A 的 T1/T2 入口判据、子代理 B 的 T2 解引用判据均被主会话复算否证。

**J · 未取得.** ① `+0xac4b80` 之外，`0x11c7`/`0x11c8` 两个通知 ID 的语义（哪个方向对应「进入」、哪个对应「退出」）尚需从 `0xac4cf4` 标志的两个写入点上下文确定；② `0x6d1770` 在 `0x11c7` 分支里调用的 `0x723ea0` 未解；③ `+0x552c`/`+0x5538` 两份快照为何重复保存（是否分别对应主/次视图）。

**K · 复算入口.** `_r285/m12_verify.py`（39 项正反控，全 PASS）、`_r285/m7_whole.py`（整函数写/lea/call 分类）、`_r285/m14_a8ed84.py`（0xa8ed84 解引用判据）、`_r285/m16_member.py`（成员布局）、`_r285/m13_globalcensus.py`（注册池全窗普查）、子代理 `_r285/cardA.txt`/`cardA.py`/`cardB.txt`/`cardB.py`。
"""

LED = """
## §1382

**R285 · 0x5518 视图对象注册链闭合 + 0xa8ed84 定性 + 位移碰撞口径**

**取得.**（1）TabClass 构造器函数体定界 `0x6cfe20..0x6d024d`（389 条指令 / 1070 字节 / 单 ret），入口判据改为序言-尾声镜像 + `[esp+0x10]` 保存恢复对，否证「按最近 c3/c2/cc 回溯」的口径（`0xcb` 作为立即数字节导致假入口）。（2）新增事实链：构造器尾部 `neg/sbb/and` 生成 `this ? &this->view : NULL` 并存入全局 `0xac4b80`（setter `0x637060` 为 `mov [0xac4b80],ecx; ret`，全 .text 唯一调用点 `0x6d0241`）。（3）消费者闭合：`0xac4b80` 仅 2 个读者 `0x6379ec`/`0x637a80`，二者对称地以 `push 0; push 0x11c7|0x11c8; call [vtbl]` 分发；`0x7edfac` 槽 0 = `0x6d1770` 恰好 `cmp eax,0x11c7` 且 `ret 8`，与 `push 0/push id` 对应 ⇒ INoticeSink 语义由三元互证坐实，非命名推断。（4）`+0x551c` 为 `[0x551c,0x552c)` 的 0x10 字节嵌入成员（零初始化 `0x4a2350` 触碰 `+0/+4/+8/+9/+0xa/+0xc`），`+0x552c` 是其后第一个独立字段，全 .text 仅 3 处 `lea ecx` 取址、零标量读写。（5）`0xa8ed84` 定性为位域计时/帧计数全局：982 读 / 10 写 / 15 位运算比较，982 次 GPR 读取的真实内存解引用 **0** 次。（6）位移碰撞警告：`+0x5528`(9)/`+0x553c`(8) 属函数 `0x4f528b`/`0x50303c` 等，与 TabClass 无关。（7）R284 「`0x41b430` = `0x7e22a4` 槽 5」独立复算成立，但 `0x7e22a8` 起第 5 槽是同一 dword，不构成反控。

**否证.** ① 子代理 A 的 T1/T2 「入口 NOT_FOUND」：线性反汇编未按指令边界对齐；② 子代理 A 的「+0x5520 位于 +0x551c 成员内部、独立于该成员」表述自相矛盾（`0x551c+4 == 0x5520` 正是该成员第 2 个 dword）；③ 子代理 B 初版 T2 把 `lea` 计入解引用并据 0.2% 命中率判 H2，主会话复算得 0 次解引用，改判 H1；④ 主会话自身的 `0xac4b84` 第二注册槽假说（实为 `[reg*4+0xac4b84]` 索引数组）、`0x7e22a8` 反控有效假说（算术恒等式）。

**未取得.** ① `0x11c7`/`0x11c8` 的方向语义（进入/退出）待从 `0xac4cf4` 两个写入点上下文确定；② `0x6d1770` 的 `0x11c7` 分支调用的 `0x723ea0` 未解；③ `+0x552c`/`+0x5538` 两份快照重复保存的动因。

**复算.** `_r285/m12_verify.py`（39 项正反控全 PASS）、`_r285/m7_whole.py`、`_r285/m14_a8ed84.py`、`_r285/m16_member.py`、`_r285/m13_globalcensus.py`、`_r285/m3_scan_fix.py`（skipdata 覆盖率 11.1% -> 100.0%）；子代理 `_r285/cardA.txt`、`_r285/cardB.txt`。
"""

LOCK = """
**RI · R285.**

**A · 交付.** 0x5518 INoticeSink 视图对象注册链闭合：构造器 `0x6cfe20..0x6d024d` 尾部以 `neg/sbb/and` 选 `this ? &this->view : NULL` 存入全局 `0xac4b80`（setter `0x637060`）；两个读者 `0x6379ec`/`0x637a80` 对称分发 `slot0(0x11c7)` 与 `slot0(0x11c8)`；`0x7edfac` 槽 0 = `0x6d1770` 以 `cmp eax,0x11c7` + `ret 8` 对应。三处互证，INoticeSink 语义成立。+0x551c 为 `[0x551c,0x552c)` 的 0x10 字节嵌入成员，+0x552c 是其后的首个独立字段。0xa8ed84 定性为位域计时全局（982 读 / 10 写 / 真实解引用 0）。

**B · 否证.** 子代理 A 的入口回溯判据（`0xcb` 立即数字节致假入口）、子代理 B 初版把 `lea` 当解引用并判 H2、主会话的 `0xac4b84` 第二注册槽假说与 `0x7e22a8` 反控假说。

**C · 子代理.** #954 hy4flash-free/exec 卡 R285-A-SUBOBJ（80 轮配额）实测 20 轮 / 6.1 min（OVERTIME）；#955 hy4flash-free/exec 卡 R285-B-PTRFIELD（80 轮配额）实测 35 轮 / 6.43 min（OVERTIME）；并发峰值 2 ≤ MAX_SUBAGENTS=3；两卡结论均经主会话脚本复算，A 的 T1/T2 与 B 的 T2 被否证、其余采纳。

**D · 未取得.** ① `0x11c7`/`0x11c8` 的进入/退出方向语义；② `0x6d1770` 的 `0x723ea0` 调用目标；③ `+0x552c`/`+0x5538` 双份快照的动因。

**E · 复算.** `_r285/m12_verify.py` 39 项正反控全 PASS；`_r285/m7_whole.py`、`_r285/m14_a8ed84.py`、`_r285/m16_member.py`、`_r285/m13_globalcensus.py`、`_r285/m3_scan_fix.py`。
"""

BOARD = """
## R285（2026-12-01）· 0x5518 INoticeSink 视图对象注册链闭合：setter 0x637060 + 双读者 0x6379ec/0x637a80 分发 0x11c7/0x11c8 + 槽 0 处理函数 0x6d1770 三元互证；+0x551c 定为 0x10 字节嵌入成员
- 基准状态：R14_COMMON §2.329 (CR=1081) | 台账 §1382 (CR=337) | LEAD_LOCK RI (CR=137) | 看板 210 行 (CR=0) | 归档 CR=2952
- 开局问题：+0x5518 是真实子对象还是对象主体里的普通 POD 字段？判别观察：该位移的地址是否被当有身份指针做 null 保护后传出
- 答案：**是真实子对象**。构造器尾部 `0x6d0233..0x6d0241` 为 `neg/sbb` 生成掩码 → `and` → `call 0x637060`，即 `*(void**)0xac4b80 = this ? &this->view : NULL`。`and` 掩码只在当指针用时才必要
- 函数定界：`0x6cfe20..0x6d024d`，389 条指令 / 1070 字节 / 单 ret。判据改为序言-尾声镜像（`push ecx/ebx/ebp/esi` + `mov esi,ecx` + `push edi` ↔ `pop edi/esi/ebp/ebx/ecx`）+ `[esp+0x10]` 保存/恢复对；**否证**「向前找最近 c3/c2/cc」口径（`0xcb` 大量出现在立即数字节中，致假入口 0x6d0231 等）
- 注册池：`0xac4b80` 全镜像 3 处访问 = 1 写 `0x637060`（`mov [0xac4b80],ecx; ret`，全 .text 唯一 E8 调用点 `0x6d0241`）+ 2 读
- 消费者闭环：`0x6379ec`/`0x637a80` 对称地 `mov ecx,[0xac4b80]; test|cmp; je; mov edx,[ecx]; push 0; push 0x11c7|0x11c8; call dword ptr [edx]`；`0x7edfac` 槽 0 = `0x6d1770`，该函数 `mov eax,[esp+4]; cmp eax,0x11c7` 且 `ret 8`（stdcall 2 参数）⇒ 与 `push 0/push id/call [edx]` 严格对应。**通知 ID + 槽 0 处理函数 + sink 指针三元互证，INoticeSink 语义非命名推断**
- 对照：`0x7e1fbc`（INoticeSink 接口视图）槽 0 = `0x4c9150` = `xor eax,eax; ret`（空实现返回 0）
- `+0x551c` 成员：`lea ecx,[esi+0x551c]` → `call 0x4a2350`；后者 leaf 零初始化 `[eax+0]/+4/+8/+9/+0xa/+0xc` 后 ret，最后触碰 `+0xc` 的 dword ⇒ 成员 = `[0x551c,0x552c)`，**`+0x552c` 是其后的第一个独立字段**（与 `[esi+0x552c]` 写入相接无空隙）
- `+0x551c` 取址唯一性：全 .text 仅 3 处独立操作数且**全部是 `lea ecx`**（`0x6cfe36`/`0x6d0997`/`0x6d0bbe`，后两处分配调 `0x4a2600`/`0x4a2370`），零标量读写
- 位移碰撞警告：`[reg+0x5528]` 9 处、`[reg+0x553c]` 8 处属函数 `0x4f528b`/`0x50303c` 等，**与 TabClass 无关**；`0x5518..0x5546` 是多类共用位移段，按位移聚合的统计必须同时绑定类名或函数
- `0xa8ed84` 定性：全 .text 读 982 / 写 10 / 位运算比较 15；982 次 GPR 读取的真实内存解引用 **0** 次；含 `test byte ptr [0xa8ed84],3`、`test ...,0x7ff`、`cmp ...,8`、`mov ...,0` ⇒ **位域计时/帧计数全局**，构造器存其快照（`+0x552c` 第一份、`+0x5538` 第二份、基类 `+8` 第三份）
- R284 独立复核：`0x41b430` 在虚表 `0x7e22a4` 恰出现 1 次，位于 0-based 槽 5（`0x7e22b8`），槽 4 = `0x410450`；**订正**`0x7e22a8+4*4 == 0x7e22a4+5*4` 是同一 dword，不构成独立反控
- 子代理：#954 hy4flash-free/exec 卡 R285-A-SUBOBJ（80 轮配额）实测 **20 轮 / 6.1 min（OVERTIME）**，交付 `_r285/cardA.txt`+`cardA.py`（19 组 lea+call 成员构造模式、`[reg+0x551c]` 独立操作数 0）；#955 hy4flash-free/exec 卡 R285-B-PTRFIELD（80 轮配额）实测 **35 轮 / 6.43 min（OVERTIME）**，交付 `_r285/cardB.txt`+`cardB.py`（0xa8ed84 1007 条 detail 确认 + 虚表槽复核）；并发峰值 2 ≤ MAX_SUBAGENTS=3
- 否证 3 条 + 主会话自抓 5 条：A 的 T1/T2 入口 NOT_FOUND（线性反汇编未对齐）；A 的「+0x5520 在 +0x551c 成员内部且独立」自相矛盾（`0x551c+4 == 0x5520` 正是该成员第 2 dword）；B 初版 T2 把 `lea` 计入解引用（lea 不做内存读）并据 0.2% 命中率判 H2，主会话复算 0 次解引用改判 H1（B 终版已自行订正）；自抓：`0xac4b84` 误当第二注册槽（实为 `[reg*4+0xac4b84]` 索引数组）、`0x7e22a8` 反控是恒等式
- 自测：`_r285/m12_verify.py` **39 项全 PASS**（A 函数身份 6 / B 装表序列 6 / C 注册链 6 / D 双读者 6 / E 处理函数 6 / F 反控 5 / G 复核 4）
- 未取得：① `0x11c7`/`0x11c8` 的进入/退出方向语义；② `0x6d1770` 的 `0x11c7` 分支调用的 `0x723ea0` 未解；③ `+0x552c`/`+0x5538` 双份快照的动因
- 下轮待办：R286 继续 gamemd.exe 静态本体取证：(1)【最高优先】`0xac4cf4` 标志的两个写入点（`0x6379ce` 置 1、`0x637a64` 清 0）与两个读者所在的 `0x6379c0`/`0x637a10` 函数定界，据此定出 `0x11c7`/`0x11c8` 的进入/退出方向；(2) 解 `0x723ea0`（`0x6d1770` 的 `0x11c7` 分支唯一调用）；(3) 判定 `+0x552c` 与 `+0x5538` 是否分别对应主/次视图（判据：两字段的读者函数中 `[obj+0x5518]` 是否被取址）
"""

P=R14='/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14'
r1=app(P+'/R14_COMMON.md', S2, 1081)
r2=app('/home/t628/projects/ra2-campaign-forge/lead/GOAL_THREE_TARGETS_20261018.md', LED, 337)
r3=app('/home/t628/projects/ra2-campaign-forge/lead/LEAD_LOCK', LOCK, 137)
r4=app(P+'/STATUS_BOARD.md', BOARD, 0)
print('\nALL FOUR APPENDED OK')
