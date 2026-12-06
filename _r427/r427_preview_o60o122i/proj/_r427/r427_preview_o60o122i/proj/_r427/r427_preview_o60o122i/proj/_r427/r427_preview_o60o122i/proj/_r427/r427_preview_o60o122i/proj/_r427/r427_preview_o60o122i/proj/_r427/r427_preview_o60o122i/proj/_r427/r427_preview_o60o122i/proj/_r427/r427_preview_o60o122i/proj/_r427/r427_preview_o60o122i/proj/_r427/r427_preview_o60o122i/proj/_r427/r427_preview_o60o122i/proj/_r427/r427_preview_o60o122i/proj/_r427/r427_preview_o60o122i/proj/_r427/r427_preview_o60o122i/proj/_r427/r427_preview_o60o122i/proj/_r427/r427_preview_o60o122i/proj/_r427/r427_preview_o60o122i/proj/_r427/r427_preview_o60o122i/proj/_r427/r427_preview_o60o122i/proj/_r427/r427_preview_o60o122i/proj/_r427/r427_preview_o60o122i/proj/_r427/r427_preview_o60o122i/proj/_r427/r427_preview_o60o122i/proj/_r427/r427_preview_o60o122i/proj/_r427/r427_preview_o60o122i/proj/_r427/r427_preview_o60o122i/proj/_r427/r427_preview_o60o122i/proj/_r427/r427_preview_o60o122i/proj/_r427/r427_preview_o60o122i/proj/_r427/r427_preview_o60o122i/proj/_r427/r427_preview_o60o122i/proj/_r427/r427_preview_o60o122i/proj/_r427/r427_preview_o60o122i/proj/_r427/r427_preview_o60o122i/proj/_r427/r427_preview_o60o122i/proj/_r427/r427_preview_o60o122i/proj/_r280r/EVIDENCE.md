# R280 · gamemd.exe 静态本体取证（第 6 轮）
## 待回答的游戏代码问题

R279 遗留待办①问「`0x52f60b` 的间接派发者是谁，从而判定 bit2 置位在常规启动下是否真不可达」。

本轮把它改写成一个可证伪的问题：**`0x52f60b` 到底是不是一个函数入口？** 区分观察：若它是函数入口，则必然满足 (a) 存在指向它的 call 或分支，(b) 其字节不落在前一条 `ret` 之后的 nop 填充里，(c) 文件里存在等于它的 4 字节指针。三条任一不成立即否证。

## A · 主结果：`0x52f60b` 是 nop 填充，不是函数入口

`0x52f60a c3` = `ret`；`0x52f60b..0x52f60f` 连续 **5 条 `90` nop**；`0x52f610 e87bb12200 call 0x75a790` / `0x52f617 e9b4b12200 jmp 0x75a7d0` 是导入桩；`0x52f61c..0x52f61f` 4 条 nop；`0x52f620 83ec28 sub esp,0x28` 才是函数入口。

三条判据全否证它：不是 call 目标、不是任何分支目标、全 `.text` 无任何指令把 `0x52f60b` 当操作数立即数、文件原始字节中不存在小端 dword `0x52f60b`。

⇒ **R279 的「`0x52f60b` 无任何直接调用点 ⇒ bit2 只能间接到达」是地址取错的产物**：`0x52f60b` 根本不是函数，谈不上有或没有调用点。

## B · 真实函数 `0x52f620` = 命令行/启动参数解析器

`0x52f620 sub esp,0x28; push ebx/ebp/esi/edi; mov edi,ecx; mov esi,edx`，函数体 `[0x52f620,0x52fb40]` 内 push 的 `.rdata` 字符串共 **25 个**开关：

`-jabber`(0x8265e8) `-str`(0x8265e0) `-nostr`(0x8265d8) `-noaudio`(0x8265cc) `-record`(0x8265c4) `-play`(0x8265bc) `/?`(0x8265b8) `-?`(0x8265b4) `-h`(0x8265b0) `/h`(0x8265ac) `-CD`(0x8265a8) `-DESTNET`(0x82659c) `.`(0x826598) `%x`(0x825bd4) `-SOCKET`(0x826590) `-MPDEBUG`(0x82657c) `-DROP=`(0x826574) `-SPEEDCONTROL`(0x826564) `-DLINK1`(0x82655c) `-NETGEAR`(0x826550) `-NOROUTER`(0x826544) `-STEALTH`(0x826538) `-MESSAGES`(0x82652c) `-ATTRACT`(0x826520) `-%dX%d`(0x826518) `-WIN`(0x826504) `-X`(0x8264fc)

匹配器两个：`0x7ca4b0`（三参，逐字符 `strstr` 式，体内 `mov ecx,[esp+8] / mov dl,[ecx] / ... / je 0x7ca52a`）、`0x7c8d20`（两参）。命中后写全局标志并 `jmp 0x52fb17` 跳出。

**全 `.text` 对 `0x52f620` 的直接 call 恰 1 处：`0x6bc08c`。** ⇒ R279 的「直接调用点 0 处」被直接推翻。

## C · 调用者链闭合到 PE 入口

`0x6bc08c e88f35e7ff call 0x52f620` 前面是 `0x6bc082 mov esi,ebx` / `0x6bc084 lea edx,[ebp-0x174]` / `0x6bc08a mov ecx,edi`，随后 `0x6bc091 test al,al` / `0x6bc093 je 0x6be0eb`（解析失败则中止启动）。

所在函数入口为 **`0x6bb9a0`**（`push ebp; mov ebp,esp; push -1; push 0x7f3718; push 0x7cc1d4; mov eax,fs:[0]` 的 SEH 序言），其唯一直接调用者是 **`0x7cd8ea`**；`0x7cd8ea` 位于 PE 入口函数内（PE 入口 VA = `0x7cd80f`）。

⇒ **命令行解析发生在进程启动的最前端，早于任何录像装载。**

函数边界判据（正控）：从 `0x6bc08c` 回溯，`0x6bbed3 ret 0x10` 的后继 `0x6bbed6` 是分支目标（`0x6bbe75 jne 0x6bbed6`），故**不断链**；`0x6bb9a0..0x6bc08c` 之间两个 `ret`（`0x6bbe53`、`0x6bbed3`）的后继均为分支目标，无不可达 fall-through 断点。

**R279 把入口判成 `0x6bbf93` 的根因**：`0x6bbf93` 与 `0x6bbfa0` 都是 **jmp 目标**（`0x6bbf71 jne 0x6bbf93`、`0x6bbf91 jmp 0x6bbfa0`）而非 call 目标。回溯算法若把分支目标当函数起点就会误判。本轮订正：只认 call 目标，`jmp`/`ret` 之后仅在无分支入边时才断开。

## D · 全局 `0xa8d5f8` 的完整位语义（6 写者全表，订正 R279 的错配）

直接写者恰 **6** 个（与 R279 数目一致）。但 **写指令全部是 `mov`；掩码 `or`/`and` 是写指令之前的那条**——R279 把掩码指令的地址当成了写指令地址。正确配对：

| 写者 | 前置掩码 | 效果 |
|---|---|---|
| `0x48cf9a` | `0x48cf92 and al,0xfd` | 清 bit1 |
| `0x52dc3b` | `0x52dc39 and al,0xfd` | 清 bit1 |
| `0x52dd10` | `0x52dd08 or edi,2` | 置 bit1 |
| `0x52dd2a` | `0x52dd28 and al,0xfd` | 清 bit1 |
| `0x52e96a` | `0x52e968 and al,0xfe` | 清 bit0 |
| `0x52f9f2` | **`0x52f9f0 or al,4`** | **置 bit2** |

全镜像 `0xa8d5f8` 的 `and` 掩码集合只有 `{al,0xfd}` 与 `{al,0xfe}` ⇒ **bit2 无任何清位点**；bit0 无任何置位点 ⇒ 恒 0（R279 结论保持）。

## E · bit2 置位唯一触发源 = 命令行开关 `-ATTRACT`

判定链（`0x52f9a3..0x52f9f7`，25 条指令）：

```
0x52f9bc push 0x82652c          ; "-MESSAGES"
0x52f9c1 push esi
0x52f9c2 call 0x7ca4b0
0x52f9c7 add esp,8
0x52f9ca test eax,eax
0x52f9cc je 0x52f9d9
0x52f9ce mov byte [0xa8d60d],bl  ; 命中 -MESSAGES
0x52f9d4 jmp 0x52fb17
0x52f9d9 push 0x826520          ; "-ATTRACT"
0x52f9de push esi
0x52f9df call 0x7ca4b0
0x52f9e4 add esp,8
0x52f9e7 test eax,eax
0x52f9e9 je 0x52f9fc
0x52f9eb mov eax,[0xa8d5f8]
0x52f9f0 or  al,4               ; 置 bit2
0x52f9f2 mov [0xa8d5f8],eax
0x52f9f7 jmp 0x52fb17
```

⇒ bit2 的**唯一**置位条件是命令行含 `-ATTRACT`。而 `-ATTRACT` 是红色警戒 2 的**演示/吸引模式**开关，正常启动（双击 `gamemd.exe` 或走启动器）不带此参数。

## F · 门控 B 测的是 bit1，不是 bit2（订正 R279 表述）

R279 称「门控 B `0x52db33 test byte [0xa8d5f8],2` 要求 bit2 已置位」——**掩码 2 是 bit1，不是 bit2**。bit2 的测试在 `0x52dce8 test byte [0xa8d5f8],4`，属 19 项跳转表的 case−1（idx0）。

⇒ R279 把「门控 B 要求 bit2」与「case−1 要求 bit2」混为一谈。

## G · 读块跳过的**真正机械原因**：esi，不是标志位

`0x52db09 mov eax,[0xa8b238]` → `0x52db0e cmp eax,ebx`（ebx=0）→ 相等则 `0x52db12 mov esi,0x12`；不等则 `0x52db19 xor ecx,ecx` / `0x52db1b cmp eax,4` / `0x52db1e sete cl` / `0x52db21 add ecx,0x10` ⇒ **esi ∈ {0x10, 0x11}**。

随后分发：`0x52dcd5 lea eax,[esi+1]` / `0x52dcd8 cmp eax,0x12` / `0x52dcdb ja 0x52e446`。
- `esi=0x12` ⇒ eax=0x13 > 0x12 ⇒ **ja 0x52e446**，读块整体跳过；
- `esi=0x11` ⇒ eax=0x12 ⇒ 不跳 ⇒ `jmp [eax*4+0x52eb58]` idx18 → `0x52e119`，**不进入读块**；
- `esi=0x10` ⇒ eax=0x11 ⇒ idx17 → `0x52e119`，**不进入读块**。

⇒ **三条路径无论 `a8b238` 取何值都到不了 `0x52db40` 的 7 次读块调用。** 读块要执行必须 `[0xa8b238]` 等于 `esi+1`（esi 由同一表达式派生，恒不成立），即该分支在常规启动下**结构上不可达**。

读块内 7 次 `call dword ptr [reg+0x24]` 实测站点：`0x52db78`、`0x52db8c`、`0x52dba9`、`0x52dbc7`、`0x52dbdb`、`0x52dbf0`、`0x52dc07`（块表 `4B→0x822cf4`、`4B→0xa8ed94`、`4B→[0xa8b230]+0x1254`、`0x104B→[0xa8b230]+0x125c`、`4B→0xa8ec90`、`4B→0xa8e960`、`0xb8→0xa8eb60`）。

`esi` 在 `0x52d9a0` 内被重写 30 次，包括函数极前段 `0x52d9a0 sub esp,0x110` 之后无入参依赖（`esi` 由 `0x52da3c mov esi,[0xa8ed84]` / `0x52db12` / `0x52db24` / case 内 `mov esi,<imm>` 决定）⇒ 与调用者寄存器无关。

## H · 结论与归属

1. **R279 的三条支撑理由全部作废**：①「`0x52f60b` 无直接调用点」= 地址取错（nop 填充）；②「bit2 置位点所在函数无直接调用者」= 同上，真实函数 `0x52f620` 有 1 个直接调用者；③「门控 B 要求 bit2」= 掩码误读（2 是 bit1）。
2. **R279 的结论（`0x48cd91..0x48cfcb` 那段 7 次读块整体跳过）仍然成立**，但机械理由完全不同：不是双重标志门控，而是**行号分发对 esi 的值域封闭**（esi ∈ {0x10,0x11,0x12} 三条路无一落入 `0x52db40`）。
3. **`0xa8d58c` 恒 0 的定性维持**（R279 定的「本镜像前置声明但从不构造的 CCFileClass 槽位」），但 R279 用来支撑它的门控论证需要替换为 G 节的 esi 值域论证。
4. **`0xa8eb60` 首 dword 常态值 = 构造 3 被 15 写者覆盖**（R279 结论维持），且因读块不可执行，`0xb8` 字节整体覆盖的路径在常规启动下不发生 ⇒ R289 的构造器初值归因**继续有效**（R278 的「需重判」不成立）。
5. `-ATTRACT` 一旦出现在命令行则 bit2 置位，`0x52dce8 test ...,4` 通过，进而 `0x52dd10` 置 bit1、`0x52dd2a` 清 bit1、`0x52e96a` 清 bit0 ⇒ 演示模式会走一条常规启动永不走的录像回放分支。这是**可动态证伪的预测**：以 `gamemd.exe -ATTRACT` 启动应触发录像读块。

## I · 仍缺的证据

1. `-ATTRACT` 触发后 `0x52db40` 读块是否真的执行（需 win-main 动态，t628 静态轮不自做；本节 G 只证常规启动不可达）。
2. `[0xa8b238]` 的 30 个写者中，哪些在启动早期把值置为 0（决定 esi=0x12 分支）。已实测 30 站点，其中 `0x48cf94` 就在录像装载调用者内写 0。
3. `0x52e119`（esi=0x10/0x11 的落点）业务语义未定。
4. `0x52eb58` 表另 17 项 case 的业务语义（R279 遗留③，本轮未动）。

## J · 复算与控制

`_r280r/m15_verify.py` → `_r280r/m15_verify.txt`，**32 项 PASS / 0 FAIL**，exit 0。覆盖 V1（`0x52f60b` 非函数入口 6 项）、V2（6 写者位语义 8 项）、V3（解析器与选项字符串 5 项）、V4（`-ATTRACT` 判定链 4 项）、V5（两处掩码 2 项）、V6（入口链 4 项）、V7（装载侧 3 项）。

正控：`0x52f3f0` 直接调用点 9 处、`0xa8d60e` 有写者、`0xa8d5f8` 6 写者全命中。反控：`0xa8d5a4` 全镜像 0 引用、`0x52f600`（不存在地址）0 调用点、`0x52f60b` 文件内 0 个 dword 指针、`0x52dd08 or edi,2` 为寄存器形态（不在 6 写者内）。

**自抓缺陷 2 条（保留订正轨迹）**：
- 首版 `m15_verify.py` 的 V2b/V2c 探针把「写指令地址」当掩码指令地址，`or`/`and` 恒查不到 ⇒ 3 项假 FAIL；改为「写指令前 8 条内最近一次 `or/and` 目标寄存器」后全 PASS。
- 首版 V6c 用「`0x6bb9a0..0x6bc08c` 之间无 `ret`」当判据过严（真实函数内可有多 ret），改为「每个 ret 的后继都是分支目标（不断链）」后 PASS。

全程复用 `_r281_lead/insn.tsv`，未重扫全段、未对 `.text` 开 `detail=True`。`m16_boundary.py` 因回溯循环写错被 `timeout` 截断（后台无孤儿残留），已由 `m17_term.py` 取代。
