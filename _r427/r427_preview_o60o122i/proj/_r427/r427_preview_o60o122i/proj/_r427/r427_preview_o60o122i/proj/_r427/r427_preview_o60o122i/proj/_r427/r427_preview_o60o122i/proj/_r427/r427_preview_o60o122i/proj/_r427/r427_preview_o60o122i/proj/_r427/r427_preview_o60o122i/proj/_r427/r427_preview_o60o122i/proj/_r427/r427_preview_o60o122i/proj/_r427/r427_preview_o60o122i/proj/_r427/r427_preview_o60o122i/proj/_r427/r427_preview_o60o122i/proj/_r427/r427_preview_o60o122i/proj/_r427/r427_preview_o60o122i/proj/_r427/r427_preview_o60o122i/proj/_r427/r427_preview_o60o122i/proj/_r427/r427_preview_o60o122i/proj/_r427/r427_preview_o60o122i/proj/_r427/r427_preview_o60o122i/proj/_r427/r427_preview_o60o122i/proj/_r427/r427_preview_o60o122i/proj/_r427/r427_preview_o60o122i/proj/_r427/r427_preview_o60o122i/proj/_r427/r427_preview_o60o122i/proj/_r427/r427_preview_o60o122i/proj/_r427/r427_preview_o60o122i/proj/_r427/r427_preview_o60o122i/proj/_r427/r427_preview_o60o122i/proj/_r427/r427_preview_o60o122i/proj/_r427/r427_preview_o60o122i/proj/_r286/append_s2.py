# -*- coding: utf-8 -*-
import hashlib, os, sys, shutil, time
BASE='/home/t628/projects/ra2-campaign-forge'
BL=BASE+'/R17_LEAD_BASELINE'
def sh(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
def backup(path):
    ts=time.strftime('%Y%m%d_%H%M%S')
    dst=BL+'/'+os.path.basename(path)+'.before_r286_'+ts+'.bak'
    fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
    with os.fdopen(fd,'wb') as f: f.write(open(path,'rb').read())
    assert sh(dst)==sh(path)
    return dst
def app(path, text, exp_cr):
    b=backup(path)
    old=open(path,'rb').read(); b0=sh(path)
    cr0=old.count(b'\r'); lf0=old.count(b'\n')
    assert cr0==exp_cr,(path,'CR',cr0,exp_cr)
    assert old.endswith(b'\n'),(path,'no trailing LF')
    new=old+text.encode('utf-8')
    open(path,'wb').write(new)
    back=open(path,'rb').read()
    assert back==new,(path,'readback mismatch')
    cr1=back.count(b'\r'); lf1=back.count(b'\n')
    assert cr1==exp_cr,(path,'CR changed',cr1)
    print('%-46s bak=%s sha %s -> %s | CR %d->%d | LF %d->%d | +%d B'%(
        os.path.basename(path),os.path.basename(b),b0[:16],sh(path)[:16],cr0,cr1,lf0,lf1,len(new)-len(old)))
    return sh(path)

S2 = """
## 2.330

**R286 · TabClass 命令槽表 0xb0c1c0/0xb0cb78 与分发器 0x6d0680 闭合；0x11c7/0x11c8 方向语义定出（R285 待办①作答）**

**A · 开局问题与答案.** R285 待办①问「0x11c7/0x11c8 哪个方向对应进入、哪个对应退出」。判别观察定为：两分支各自要求 `[slot+0x2d]` 处于哪个值，以及被调函数对该字节做置位还是清位。答案：**0x11c7 = 进入**（分支要求 `[slot+0x2d]==0`，随后 `0x723ea0` 置 1）；**0x11c8 = 退出**（分支要求 `[slot+0x2d]!=0`，随后 `0x723eb0` 清 0）。两处被调函数体均为 `mov eax,[ecx]; mov byte [ecx+0x2d],<1|0>; jmp dword ptr [eax+0x48]`，是带状态位翻转的尾调用转发，不是空桩。

**B · 分发器定界（新事实）.** 完整函数体 `0x6d0680..0x6d09b3`，229 条指令，恰以 `ret 8` 收尾（stdcall 2 参数）。prologue 为 `push ebx/ebp/esi/mov esi,ecx/push edi`。`0x6d0680` 作为 dword 全镜像只出现 1 次，位于 `.rdata` 地址 `0x7edfdc`，即虚表 `0x7edfe0-4` 的 0-based 槽 0 ⇒ 该分发器是 TabClass 的虚函数入口，不是普通成员函数。

**C · 11 条命令名 → 11 个全局（新事实）.** 名字表在 `0x8427d0`，11 个指针，结束于 `0x8427fc`，哨兵 `0x8427cc = 0xffffffff`（查找失败返回值）。构造期一次性把 11 个名字查出下标并存入 11 个全局：

| 下标 | 名字 | 存放全局 | 站点 |
|---|---|---|---|
| 0 | Team01 | 0xb0cc20 | 0x6d012b |
| 1 | Team02 | 0xb0cc28 | 0x6d0180 |
| 2 | Team03 | 0xb0cd28 | 0x6d01d5 |
| 3 | TypeSelect | 0xb0cb38 | 0x6d022e |
| 4 | Deploy | 0xb0cb20 | 0x6cffd7 |
| 5 | AttackMove | 0xb0cd24 | 0x6cfed8 |
| 6 | Guard | 0xb0cb68 | 0x6d002c |
| 7 | Beacon | 0xb0cb3c | 0x6cff2d |
| 8 | Stop | 0xb0cb6c | 0x6d00d6 |
| 9 | PlanningMode | 0xb0cc1c | 0x6d0081 |
| 10 | Cheer | 0xb0c1b8 | 0x6cff82 |

每条站点前均有一条 `mov edi, 0x8427d0` 与一条 `mov esi,<该名字串 VA>`，站点本身是 `mov dword ptr [<全局>], eax`（`a3` 绝对寻址 5 字节）。11 个全局互异（排列）。分发器内恰好 8 处 `cmp eax, dword ptr [0xb0cbXX]`、3 处 `mov ecx, dword ptr [0xb0cbXX]`（其中 `0xb0fc58` 与本表无关），覆盖其中 10 个全局 —— **Team02（0xb0cc28）没有任何分发分支**，属写而不读。

**D · 槽数组与映射表规模（三独立口径同为 25）.** 槽数组 `0xb0c1c0..0xb0cb20 = 0x960 字节 = 25 × 0x60`，元素构造器 `0x69dcf0`（`mov [esi],0x7e8088` 装表，字段 `+0x34/+0x38/+0x3c/+0x40/+0x44/+0x48/+0x4c/+0x50/+0x55/+0x5c`），由 `0x6cfba0` 循环 `mov esi,0xb0c1c0; mov edi,0x19; add esi,0x60` 共 25 次。映射表 `0xb0cb78..0xb0cbdc = 0x64 = 25 dword`。消息 id 区间 `0x80d6..0x80ee` = 25 个。三者相等**不是巧合**：25 就是命令槽上限。

**E · 映射方向由写入者参数顺序定死（静态可定，反驳卡 A 的 NOT_DETERMINED）.** 三件套：
- setter `0x6cfd20`：`mov dword ptr [ecx*4+0xb0cb78], edx; ret`（ecx=名字下标，edx=槽号）。
- 读 `0x6cfd30`：`mov eax, dword ptr [ecx*4+0xb0cb78]; ret`。
- 解析 `0x6cfd40`：取值后 `test eax,eax / jl 0x6cfd5c / cmp eax,0x19 / jge 0x6cfd5c / lea eax,[eax+eax*2] / shl eax,5 / add eax,0xb0c1c0`，越界返回 NULL。
装载器 `0x6746..0x67471b`：先用 `0x8427cc`（-1）填满 25 项，再从 ini 读串（`0x528a10`，缓冲 `0x200`），以字面量 `0x817f70 = ","` 分隔循环切词（`0x7c9cc2`），每个词 `call 0x6cfcc0` 查名字下标（未命中得 -1 则跳过），命中时执行 `0x6746eb mov edx,esi`（槽号）+ `0x6746ed mov ecx,eax`（名字下标）+ `0x6746ef call 0x6cfd20`。**参数顺序即映射语义**：map[名字下标] = 槽号。BSS 里的值不可静态读，但写者的方向由寄存器赋值顺序唯一确定 —— 卡 A 把「BSS 无文件背书」误推为「映射语义不可定」，属判据越界。

**F · 11 个绑定分支各自的处理函数（实测，与卡 A 有 3 项出入）.** `0x6d073a [0xb0cb3c]→0x731a30`、`0x6d074c [0xb0c1b8]→0x730f30`、`0x6d075e [0xb0cb20]→0x730af0`、`0x6d0770 [0xb0cb68]→0x730d60`、`0x6d07c8 [0xb0cb6c]→0x730ea0`、`0x6d0827 [0xb0cb38]→0x732950`；PlanningMode 分支（`0x6d0782` 取 `[0xb0cc1c]`）先索引 `0xb0cb78` 再按 `[slot+0x2d]` 二选一 `0x731a50`/`0x731a70`；Team 区间 `0x6d07e4..0x6d0822` 走 5 条子分支 `0x730a10 / 0x731060 / 0x730990 / 0x7313a0 / 0x7311c0`。**卡 A 只报了后两条 + `0x7310d0`，漏 3 条**（`0x730a10`、`0x731060`、`0x730990`）；`0x7310d0` 的实际条件是 `0xb0cd28` 之后的公共尾段（`0x6d0990`），不是区间子分支。

**G · id 0x80ef 是空洞.** 区间门 `0x6d070d jl 0x6d083d` / `0x6d0718 jge 0x6d083d` 把 `[0x80d6,0x80ef)` 送进 11 分支链；`0x80ef` 本身 `jge` 跳出，随后仅 `cmp eax,0x80f0`（`0x6d083d`）、`cmp eax,0x80f1`（`0x6d08ee`）两条精确比，都不匹配 0x80ef，最终落到公共尾 `0x6d0995`。⇒ **0x80ef 是 25 个命令之外的保留/未用 id**，不是「第 26 个命令」。同一形状的第二段 `0xc0d6..0xc0ef`（`and ah,0x3f; sub eax,0xd6`）同理。

**H · 0xac4cf4 通知标志的 4 个写点与 2 个门（卡 B 复核）.** 全 .text 该 dword 原始命中 16 处，按指令边界锚定后真站点仍 16（假命中 0）：读 12、写 4。写点：`0x637074`（`mov byte [0xac4cf4],al`，函数 `0x637070` 的 `xor eax,eax` 批量清零序列）、`0x6370c7`（`mov [..],bl`，`0x6370b0` 的 `xor ebx,ebx` 清零序列）、`0x6379ce`（置 1）、`0x637a64`（`mov [..],bl`，bl=0）。`0x6379c0` 与 `0x637a10` 是幂等 token 门：前者已置位则 `jne` 到 `ret`，后者未置位则 `je` 跳过整个退出流程；重复调用无副作用且不发通知。**订正卡 B 的文字错误**：两函数尾声都是 `c3`（`ret`），不是 `ret 8`。

**I · 0x5544/0x5545/0x5546 生命周期（新事实，与卡 B 一致）.** 全 .text 操作数出现：`0x5544` 13 处（5 写 8 读）、`0x5545` 10 处（9 写 1 读）、`0x5546` 3 处（3 写 0 读）、`0x5547` 0 处、`0x5548` 9 处（属他类）。构造器 `0x6cfe74/0x6cfe7a/0x6cfe80` 三者清零；进入侧 `0x6d1610` 置 `0x5544=1`（`0x6d1639`）→ `call 0x6d1200` → 置 `0x5545=1`（`0x6d164b`）→ `call [vtbl+0x38]`；拆除侧 `0x6d1660` 先测 `0x5544` 为 1 才动作，末尾 `0x6d16eb` 清 `0x5544` → `call [vtbl+0x30]` → `0x6d175f` 置 `0x5545=1` → `call [vtbl+0x38]`。⇒ `0x5544` = 命令 UI 是否处于已装状态（guard），`0x5545` = 本次调用需要重绘的待办令牌（写主导，唯一读点 `0x6d0a6c`）。

**J · 自抓缺陷 4 条.** ① 首版按「目标地址落在哪」做全局普查时未做指令边界锚定，把 `0xb0cb78` 的 21 处原始命中全判为假命中（0 真），实际它们全是 `js rel8` 的立即数字节；改用锚定解码后 21 处全部为真操作数（15 读 + 1 写 + 5 立即数）。② 线性反汇编区间端点取 `0x6d09b5`，多出 2 字节把 `ret 8` 拆成两条假指令，导致「无 gap」断言假红；端点应为 `0x6d09b6`。③ 首版把 `0x6d0702..0x6d09b3` 当独立函数（沿用卡 A 结论），漏掉 `0x6d0680..0x6d0702` 的 prologue 与 15 条指令；实为同一函数体，证据是 `0x6d0680` 的单次 dword 引用落在虚表槽。④ 首版在页内做 `data.count` 时把「原始字节命中数」当成「真站点数」直接引用，正控（16/3/12/21）与反控（0xb0cb7c 得 0）都成立才敢落数。

**K · 未取得.** ① 5 条 Team 区间子分支各自的日期/编号语义（`0x730a10/0x731060/0x730990/0x7313a0/0x7311c0` 的入参含义）；② 0x80ef 空洞是否为历史残留或保留值；③ Team02（`0xb0cc28`）写而不读的用途（是否只供 ini 回写）；④ `0x723ea0/0x723eb0` 尾转发的 `[vtbl+0x48]` 具体实现者。

**L · 子代理.** #959 hy4flash-free/exec 卡 R286-A-DISPATCH（80 轮配额）实测 26 轮 / 2.08 min，交付 `_r286/cardA.py` + `_r286/cardA.txt`；#958 hy4flash-free/exec 卡 R286-B-LIFECYCLE（80 轮配额）实测 28 轮 / 11.33 min（OVERTIME），交付 `_r286/cardB.py` + `_r286/cardB.txt`。并发峰值 2 ≤ MAX_SUBAGENTS=3。两卡结论均经主会话脚本复算：卡 A 的「入口 0x6d0702」「槽表语义 NOT_DETERMINED」「区间仅 2 条子分支」三项被否证/修正，其余采纳；卡 B 的 16 站点、幂等门、字段语义采纳，其「ret 8」文字订正。

**M · 复算入口.** `_r286/m50_final.py`（22 项正反控全 PASS）、`_r286/m30_verify.py`（38 项全 PASS）、`_r286/m32_loader_verify.py`（8 项全 PASS）、`_r286/m19_sweep.py`（全 .text 64KB 分块 detail+skipdata 逐操作数分类器，1 394 248 条指令）、`_r286/m41_2d.py`（`[reg+0x2d]` 全镜像 109 站点普查）。
"""

LED = """
## §1383

**R286 · TabClass 命令槽基础设施（25 槽 + 名字表 + 映射表）与分发器 0x6d0680 闭包；0x11c7/0x11c8 方向定案**

**取得.**（1）分发器函数体 `0x6d0680..0x6d09b3`（229 条指令，`ret 8`），`0x6d0680` 作为 dword 全镜像唯一出现于 `0x7edfdc` = 虚表 0x7edfe0 槽 0，故为 TabClass 虚函数入口；否证卡 A 的「入口 0x6d0702」（该地址是函数体中段）。（2）命令名字表 `0x8427d0`（11 项：Team01/Team02/Team03/TypeSelect/Deploy/AttackMove/Guard/Beacon/Stop/PlanningMode/Cheer），结束 `0x8427fc`，哨兵 `0x8427cc = -1`；构造期 11 条 `mov [全局],eax` 站点各存一个名字的下标，11 个全局互异，形成完整对照表。（3）槽基础设施三口径同为 25：槽数组 `0xb0c1c0..0xb0cb20`（25 × 0x60，元素构造器 `0x69dcf0`，虚表 `0x7e8088`）、映射表 `0xb0cb78..0xb0cbdc`（25 dword）、id 区间 `0x80d6..0x80ee`（25 个）。（4）映射方向静态可定：setter `0x6cfd20` 为 `mov [ecx*4+0xb0cb78],edx`，装载器 `0x6746eb/0x6746ed/0x6746ef` 以 `edx=槽号、ecx=名字下标` 调用 ⇒ map[名字下标]=槽号；解析器 `0x6cfd40` 越界返回 NULL。装载器先以 -1 填满 25 项，再按字面量 `","`（`0x817f70`）切 ini 串（`0x528a10`，缓冲 0x200），未知名字跳过。**否证卡 A 的「槽表语义 NOT_DETERMINED」**：BSS 内容不可读 ≠ 语义不可定。（5）0x11c7=进入（要求 `[slot+0x2d]==0`，`0x723ea0` 置 1）、0x11c8=退出（要求 `!=0`，`0x723eb0` 清 0），两者均 `jmp dword ptr [eax+0x48]` 尾转发；此即 R285 待办①的答复。（6）11 个绑定分支的处理函数逐个实测：`0x731a30/0x730f30/0x730af0/0x730d60/0x730ea0/0x732950`（6 个直连）+ PlanningMode 的 `0x731a50/0x731a70`（按 `[slot+0x2d]` 二选一）+ Team 区间 5 条子分支 `0x730a10/0x731060/0x730990/0x7313a0/0x7311c0`；**卡 A 漏报 3 条**。（7）id `0x80ef` 是空洞（区间门 `jge` 后仅精确比 0x80f0/0x80f1，均不命中，落公共尾 `0x6d0995`），非第 26 个命令。（8）`0xac4cf4` 16 个真站点（12 读 4 写，假命中 0）：`0x637074/0x6370c7` 无条件清零、`0x6379ce` 门控置 1、`0x637a64` 门控清零；`0x6379c0`/`0x637a10` 为幂等 token 门，重复调用无副作用。（9）`0x5544`（13 站点，5 写 8 读）= 命令 UI 已装状态 guard；`0x5545`（10 站点，9 写 1 读）= 待重绘令牌；`0x5546` 3 写 0 读；`0x5547` 0 站点。

**否证.** ① 卡 A「入口 0x6d0702」（实为 `0x6d0680`，prologue + 229 条指令单 ret 8）；② 卡 A「槽表条目语义 NOT_DETERMINED」（BSS 无文件背书不能推出语义不可定，写者参数顺序即语义）；③ 卡 A「Team 区间仅 3 条子分支」（实为 5 条，`0x7310d0` 属公共尾段而非区间子分支）；④ 卡 B 的「两门函数以 ret 8 收尾」（实为 `c3`）；⑤ 主会话自抓 4 条：全局普查未锚定致 21 处全判假命中、线性区间端点 `0x6d09b5` 多 2 字节拆散 `ret 8`、沿用卡 A 入口漏 prologue、把原始字节命中数当真站点数直接引用。

**未取得.** ① 5 条 Team 区间子分支的入参语义；② 0x80ef 空洞的来历（保留值或历史残留）；③ Team02 全局写而不读的用途；④ `[vtbl+0x48]` 尾转发的实现者。

**复算.** `_r286/m50_final.py`（22 项正反控全 PASS）、`_r286/m30_verify.py`（38 项全 PASS）、`_r286/m32_loader_verify.py`（8 项全 PASS）、`_r286/m19_sweep.py`（64KB 分块 detail+skipdata 全 .text 操作数分类，1 394 248 条指令，无 OOM）、`_r286/m41_2d.py`（`[reg+0x2d]` 109 站点）；子代理 `_r286/cardA.txt`、`_r286/cardB.txt`。
"""

LOCK = """
**RJ · R286.**

**A · 交付.** TabClass 命令槽基础设施闭包：槽数组 `0xb0c1c0..0xb0cb20`（25 × 0x60，构造器 `0x69dcf0` 装 `0x7e8088`，循环 `0x6cfba0` `mov edi,0x19; add esi,0x60`）；映射表 `0xb0cb78..0xb0cbdc`（25 dword）；名字表 `0x8427d0`（11 项，结束 `0x8427fc`，哨兵 `0x8427cc=-1`）；id 区间 `0x80d6..0x80ee`（25 个）。三口径同为 25。

**B · 分发器.** `0x6d0680..0x6d09b3`（229 指令，`ret 8`）；`0x6d0680` 唯一 dword 引用在 `.rdata 0x7edfdc`（虚表槽 0）⇒ TabClass 虚函数。11 条命令名到 11 个全局的构造期绑定（`0x6d012b/0x6d0180/0x6d01d5/0x6d022e/0x6cffd7/0x6cfed8/0x6d002c/0x6cff2d/0x6d00d6/0x6d0081/0x6cff82`）逐个实测；Team02（`0xb0cc28`）写而不读。分支处理函数：`0x731a30/0x730f30/0x730af0/0x730d60/0x730ea0/0x732950` + PlanningMode 二选一 `0x731a50/0x731a70` + Team 区间 5 条 `0x730a10/0x731060/0x730990/0x7313a0/0x7311c0`。id `0x80ef` 是空洞，落公共尾 `0x6d0995`。

**C · 方向语义（R285 待办①闭合）.** 0x11c7 = 进入：`[slot+0x2d]==0` 时 `0x723ea0` 置 1；0x11c8 = 退出：`[slot+0x2d]!=0` 时 `0x723eb0` 清 0；两者均 `jmp dword ptr [eax+0x48]` 尾转发。

**D · 映射方向静态可定.** setter `0x6cfd20` `mov [ecx*4+0xb0cb78],edx`；装载器 `0x6746eb mov edx,esi`（槽号）+ `0x6746ed mov ecx,eax`（名字下标）+ `call 0x6cfd20` ⇒ map[名字下标]=槽号；解析器 `0x6cfd40` 越界返 NULL；装载器以 -1 预填 25 项，按 `,`（`0x817f70`）切 ini 串（`0x528a10`，0x200 缓冲）。

**E · 其它.** `0xac4cf4` 16 真站点（12 读 4 写）；`0x6379c0`/`0x637a10` 幂等 token 门（尾声为 `ret` 非 `ret 8`）。`0x5544` = 命令 UI 已装 guard（13 站点 5 写 8 读）；`0x5545` = 待重绘令牌（10 站点 9 写 1 读）；`0x5546` 3 写；`0x5547` 0 站点。

**F · 否证.** 卡 A 的入口 `0x6d0702`、槽表语义 NOT_DETERMINED、Team 区间仅 3 子分支；卡 B 的「ret 8」；主会话自抓 4 条（未锚定普查致 21 处全假、区间端点 `0x6d09b5` 拆散 `ret 8`、沿用卡 A 入口漏 prologue、原始命中数当真站点数）。

**G · 子代理.** #959 hy4flash-free/exec 卡 R286-A-DISPATCH（80 轮配额）实测 26 轮 / 2.08 min；#958 hy4flash-free/exec 卡 R286-B-LIFECYCLE（80 轮配额）实测 28 轮 / 11.33 min（OVERTIME）；并发峰值 2 ≤ MAX_SUBAGENTS=3。

**H · 未取得.** ① Team 区间 5 子分支入参语义；② `0x80ef` 空洞来历；③ Team02 写而不读的用途；④ `[vtbl+0x48]` 尾转发实现者。

**I · 复算.** `_r286/m50_final.py` 22 项、`_r286/m30_verify.py` 38 项、`_r286/m32_loader_verify.py` 8 项全 PASS；`_r286/m19_sweep.py`（1 394 248 指令分块分类）、`_r286/m41_2d.py`（109 站点）。
"""

BOARD = """
## R286（2026-12-01）· TabClass 命令槽基础设施闭包（25 槽 + 11 名字表 + 25 dword 映射表）与分发器 0x6d0680；0x11c7=进入 / 0x11c8=退出 定案
- 基准状态：R14_COMMON §2.330 (CR=1081) | 台账 §1383 (CR=337) | LEAD_LOCK RJ (CR=137) | 看板 (CR=0) | 归档 CR=2952
- 开局问题：TabClass 的 INoticeSink 处理函数 0x6d1770 在 id 0x11c7 时读 0xb0cc1c 索引 0xb0cb78 得小整数当槽号，这张表到底是什么、0x11c7/0x11c8 哪个方向是进入？判别观察：两分支各自要求 `[slot+0x2d]` 处于何值，以及被调函数对该字节置位还是清位
- 答案：**0x11c7 = 进入**（要求 `[slot+0x2d]==0`，`0x723ea0` 置 1）；**0x11c8 = 退出**（要求 `!=0`，`0x723eb0` 清 0）。两者均 `mov eax,[ecx]; mov byte [ecx+0x2d],<1|0>; jmp dword ptr [eax+0x48]`，是带状态位翻转的尾转发
- 分发器定界：`0x6d0680..0x6d09b3`，**229 条指令**，恰以 `ret 8` 收尾；prologue `push ebx/ebp/esi/mov esi,ecx/push edi`。`0x6d0680` 作为 dword 全镜像唯一出现于 `.rdata 0x7edfdc` = 虚表 `0x7edfe0` 槽 0 ⇒ TabClass 虚函数入口
- 三口径同为 25：槽数组 `0xb0c1c0..0xb0cb20 = 0x960 = 25 × 0x60`（元素构造器 `0x69dcf0` 装虚表 `0x7e8088`，循环 `0x6cfba0` `mov edi,0x19; add esi,0x60`）；映射表 `0xb0cb78..0xb0cbdc = 0x64 = 25 dword`；id 区间 `0x80d6..0x80ee` = 25 个
- 命令名字表：`0x8427d0` 11 项（Team01/Team02/Team03/TypeSelect/Deploy/AttackMove/Guard/Beacon/Stop/PlanningMode/Cheer），结束 `0x8427fc`，哨兵 `0x8427cc = 0xffffffff`（查找失败返回值）
- 构造期绑定（11 条站点逐个实测，每条前有 `mov edi,0x8427d0` + `mov esi,<该名字串>`，站点本身 `a3` 绝对寻址 `mov [全局],eax`）：Team01→0xb0cc20@0x6d012b、Team02→0xb0cc28@0x6d0180、Team03→0xb0cd28@0x6d01d5、TypeSelect→0xb0cb38@0x6d022e、Deploy→0xb0cb20@0x6cffd7、AttackMove→0xb0cd24@0x6cfed8、Guard→0xb0cb68@0x6d002c、Beacon→0xb0cb3c@0x6cff2d、Stop→0xb0cb6c@0x6d00d6、PlanningMode→0xb0cc1c@0x6d0081、Cheer→0xb0c1b8@0x6cff82；11 个全局互异
- 分发器分支：8 处 `cmp eax,dword ptr [0xb0cbXX]` + 3 处 `mov ecx,dword ptr [0xb0cbXX]`（含无关的 0xb0fc58），覆盖 10 个全局；**Team02（0xb0cc28）写而不读**。处理函数 `0x731a30/0x730f30/0x730af0/0x730d60/0x730ea0/0x732950`（6 直连）+ PlanningMode 按 `[slot+0x2d]` 二选一 `0x731a50/0x731a70` + Team 区间 5 条子分支 `0x730a10/0x731060/0x730990/0x7313a0/0x7311c0`
- id `0x80ef` 是空洞：区间门 `0x6d070d jl / 0x6d0718 jge →0x6d083d`，其后仅精确比 `0x80f0`（0x6d083d）/`0x80f1`（0x6d08ee），均不命中 ⇒ 落公共尾 `0x6d0995`。**不是第 26 个命令**。第二段 `0xc0d6..0xc0ef`（`and ah,0x3f; sub eax,0xd6`）同形
- 映射方向静态可定：setter `0x6cfd20` = `mov [ecx*4+0xb0cb78],edx; ret`；解析器 `0x6cfd40` = 取值 → `cmp eax,0x19/jge` 越界 → `lea eax,[eax+eax*2]; shl eax,5; add eax,0xb0c1c0` 否则 NULL；装载器 `0x6746..` 先用 -1 填满 25 项，再 `0x528a10` 读 ini（缓冲 0x200），按字面量 `0x817f70 = ","` 切词（`0x7c9cc2`），命中时 `0x6746eb mov edx,esi`（槽号）+ `0x6746ed mov ecx,eax`（名字下标）+ `0x6746ef call 0x6cfd20` ⇒ **map[名字下标]=槽号**
- `0xac4cf4` 通知标志：原始命中 16 处，锚定后**真站点仍 16（假命中 0）**= 12 读 + 4 写；写点 `0x637074`（`xor eax,eax` 批量清零）、`0x6370c7`（`xor ebx,ebx` 清零）、`0x6379ce`（门控置 1）、`0x637a64`（门控清零）。`0x6379c0`/`0x637a10` 是**幂等 token 门**（已置位/未置位各走早退分支，重复调用无副作用）
- `0x5544/0x5545/0x5546` 生命周期：`0x5544` 13 站点（5 写 8 读）= 命令 UI 已装 guard（构造清 `0x6cfe74`、进入置 1 `0x6d1639`、拆除清 0 `0x6d16eb`）；`0x5545` 10 站点（9 写 1 读）= 待重绘令牌（唯一读点 `0x6d0a6c`）；`0x5546` 3 写 0 读；`0x5547` **0 站点**
- 子代理：#959 hy4flash-free/exec 卡 R286-A-DISPATCH（80 轮配额）实测 **26 轮 / 2.08 min**，交付 `_r286/cardA.py`+`cardA.txt`；#958 hy4flash-free/exec 卡 R286-B-LIFECYCLE（80 轮配额）实测 **28 轮 / 11.33 min（OVERTIME）**，交付 `_r286/cardB.py`+`cardB.txt`；并发峰值 2 ≤ MAX_SUBAGENTS=3
- 否证 5 条：卡 A「入口 0x6d0702」（该地址是体中段，实为 `0x6d0680`）；卡 A「槽表条目语义 NOT_DETERMINED」（BSS 无文件背书 ≠ 语义不可定，写者参数顺序即语义）；卡 A「Team 区间仅 3 条子分支」（实 5 条，`0x7310d0` 属公共尾段）；卡 B「两门函数以 ret 8 收尾」（实为 `c3`）；主会话自抓 4 条（未锚定的全局普查把 21 处全判假命中、线性区间端点取 `0x6d09b5` 多 2 字节拆散 `ret 8`、沿用卡 A 入口漏 prologue、原始字节命中数当真站点数）
- 自测：`_r286/m50_final.py` **22 项全 PASS**、`_r286/m30_verify.py` **38 项全 PASS**、`_r286/m32_loader_verify.py` **8 项全 PASS**；`_r286/m19_sweep.py` 全 .text 64KB 分块 detail+skipdata 操作数分类（1 394 248 条指令，无 OOM）、`_r286/m41_2d.py`（`[reg+0x2d]` 109 站点）
- 未取得：① Team 区间 5 条子分支的入参语义；② `0x80ef` 空洞来历（保留值或历史残留）；③ Team02 写而不读的用途（是否仅供 ini 回写）；④ `[vtbl+0x48]` 尾转发的实现者
- 下轮待办：R287 继续 gamemd.exe 静态本体取证：(1)【最高优先】6 个直连处理函数 `0x731a30/0x730f30/0x730af0/0x730d60/0x730ea0/0x732950` 的函数体与它们对命令槽 `[slot+K]` 的读写集合，据此把 25 个槽字段语义钉到具体命令；(2) Team 区间 5 条子分支 `0x730a10/0x731060/0x730990/0x7313a0/0x7311c0` 的入参来源与 `0xb0cc20..0xb0cd28` 四个全局的关系；(3) `0x80ef` 与 `0xc0ef` 两个空洞是否在别处（非本分发器）被使用；(4) 次优先：C11 十二个永不 FAIL id 现态复测、C7 三死分支
"""

P='/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14'
r1=app(P+'/R14_COMMON.md', S2, 1081)
r2=app('/home/t628/projects/ra2-campaign-forge/lead/GOAL_THREE_TARGETS_20261018.md', LED, 337)
r3=app('/home/t628/projects/ra2-campaign-forge/lead/LEAD_LOCK', LOCK, 137)
r4=app(P+'/STATUS_BOARD.md', BOARD, 0)
print('\nALL FOUR APPENDED OK')
