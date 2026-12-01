# R274 证据汇总（主会话实测，全部可复算）

## 0 本轮问题与判别观察
问题：gamemd.exe 的 .detour 节里没有代码引用（R273 结论 F），那它到底服务谁？判别观察：
如果 .detour 是某个第三方 DLL 的私有通道，那么该 DLL 的代码里必然存在「按节名 .detour 找节 + 校验 magic + 遍历记录 + 改写被指向的代码」这条链；
如果它只是打包/注入器的死产物，则任何被加载的模块里都找不到读它的代码。二者互斥且都能静态判定。

## 1 XYR.dll 内存在 .detour 完整读侧（主结果）

| 环节 | 地址 | 实测字节/语义 |
|---|---|---|
| DllMain(reason==1) 派发 | 0x1002ad2d..0x1002ad35 | 8b 5d 10 / 53 / 56 / ff 75 08 / e8 56 0e fe ff → call 0x1000bb90(arg1=hInst, arg2=reason, arg3=reserved) |
| 第二调用点（回滚路径） | 0x1002ad4d | e8 3e 0e fe ff（同目标；全 .text 仅此 2 处） |
| 装配器 | 0x1000bb90 | 83 7d 0c 01 / 75 0a（reason!=1 跳过）/ e8 22 a4 01 00 → call 0x10025fc0 / e8 dd fe ff ff → call 0x1000ba80 / b0 01 / c2 0c 00 |
| 读侧入口 | 0x10025fc0 | 8d 45 fc / 50 / 68 c8 f3 03 10（push 0x1003f3c8 = 16 字节 key）/ e8 9c ff ff ff → call 0x10025f70；返回非 0 且 [ebp-4] 非 0 才 e8 10 00 00 00 → call 0x10026000 |
| 迭代器 | 0x10025f70 | push 0 / call 0x10025b30 得首记录；非 0 则 push [ebp+0xc] / push [ebp+8] / push rec / call 0x10025c80 得下一条；返回 0 时 push 0x7e + SetLastError |
| 模块枚举 + 外壳校验 | 0x10025b30 | VirtualQuery 循环（步长 AllocationBase，区间起点 +0x10000）→ 校验 MZ(0x5a4d) / e_lfanew>=0x40 / PE(0x4550) |
| 节名定位 | 0x10025910 | 参数为 0 时 ff 15 c0 f0 03 10（GetModuleHandleW）取宿主基址；节表 = pe + [pe+0x14](SizeOfOptionalHeader) + 0x18；0x28 步长逐节用 0x1002b680(strcmp) 比 0x1003f3e8 |
| 节名常量 | 0x1003f3e8 | 2e 64 65 74 6f 75 72 00 = ".detour" |
| 命中后追加条件 | 节项 +0xc != 0 && +0x10 != 0 | 即 VirtualAddress 与 SizeOfRawData 均非零 |
| 记录校验 | 0x10025c80 | 8b 45 e0 / 83 38 40（[rec] >= 0x40）/ 8b 4d e0 / 81 79 04 44 74 72 00（[rec+4] == 0x727444 = "Dtr\0"） |
| 记录遍历 | 0x10025d24..0x10025efe | cursor = base+[rec+8]，end = base+[rec+0xc]，stride = [cursor]；16 字节 key 比 cursor+8..cursor+0x17；命中 → *out = [cursor]-0x18、返回 cursor+0x18；未命中 → add ecx,[eax]（stride=0 时死循环，无边界检查） |
| 补丁器 | 0x10026000 | [rec] == 0x678 且 [rec] <= size 否则 SetLastError(0xc1) 返回 0；VirtualProtect([rec+0x10], [rec+4], 0x40=PAGE_EXECUTE_READWRITE)；memcpy(dst=[rec+0x10], src=rec+0x1c, n=[rec+4])；第二块 dst=[rec+0x14] src=rec+0x5c n=[rec+8]；第三块（可选，[rec+0x18] 非 0 才走）dst=[rec+0xc] src=rec+0x664 |
| memcpy 参数映射 | 0x1002ae00 | push edi; push esi; mov esi,[esp+0x10]; mov ecx,[esp+0x14]; mov edi,[esp+0xc] ⇒ arg1=dst, arg2=src, arg3=n |

## 2 两个宿主的 .detour 记录区间为空（读侧不产生任何改写）

| | gamemd.exe | game.exe |
|---|---|---|
| .detour RVA / raw / vsz / rsz | 0x793000 / 0x497000 / 0x2718 / 0x3000 | 0x743000 / 0x447000 / 0x26c8 / 0x3000 |
| 清单 [0] | 0x40（>=0x40 通过） | 0x40 |
| 清单 [1] | 0x727444（=="Dtr\0" 通过） | 0x727444 |
| 清单 [8] 记录起点 | 0x25c0 | 0x2570 |
| 清单 [0xc] 记录终点 | 0x25c0 | 0x2570 |
| 起点 == 终点 ⇒ 迭代 0 次 | 是 | 是 |
| 读侧返回 | 0（0x10025f03 push 6 → SetLastError(6)） | 同 |

⇒ 宿主代码里 0 处引用 .detour（R273 判据），而读它的代码在 xyr/xwis 里且**记录列表为空**——两侧同时成立，才解释得通「为什么导入 xyr 不产生可见改写」。

## 3 xyr 与 xwis 的读侧同源（字节级）

| 量 | 值 |
|---|---|
| 以 `81 79 04 44 74 72 00`（Dtr 比较）为中心的最长逐字节相同窗口 | XYR 0x10025a37..0x10025aa3 / xwis 0x10033be7..0x10033c53，共 **108 字节**（前 73 + 后 35） |
| 0x727444 在本镜像 .text 的出现 | XYR 2 处（0x10025a80 / 0x10025cfa），opcode 均 0x81（cmp），**无任何 mov/push 写点** |
| xwis 同项 | 2 处（0x10033c30 / 0x10033eac），同样全为 cmp |
| 结论 | 读侧同源可证；**生成侧（谁写出 .detour）静态不可证**——两边都没有写入点 |

## 4 16 字节 key 不是专属标记（负控）

key = ff a3 d7 2e 39 33 8d 4a 80 5c d4 98 15 3f c2 8f（XYR 0x1003f3c8）
ra2bench 268 个文件全扫：命中 4 个 —— XYR.dll(1)、xwis.dll(1)、xwis0.dll(1)、ddraw.dll(1)；gamemd.exe / game.exe / Blowfish.dll / Wolapi.dll 均 0。
ddraw.dll 该常量位于 .rdata（fileoff 0x428a8），代码零引用，且 ddraw 既无 ".detour" 节名（只有 .detourc/.detourd 两个诱饵名）、也无 "Dtr\0"。
⇒ key 只是同族代码库共享的常量，不能当「本工具指纹」用。

## 5 订正 R273 结论 F 的命中口径（本轮自抓错 1 条）

R273 报「对齐 13 命中，13/13 +2=0xb9、13/13 +3=0x00」。本轮把口径推到底：
- 区间 [0xb93000,0xb95718) 在 .text 的**逐字节**命中 59 处；59/59 满足 +2 字节 = 0xb9 且 +3 字节 = 0x00。
- 机制：这 59 处全部是 `mov ecx, imm32`（b9）指令**前 2 字节**的窗口。dword = 0x00b9_LLLL，其中高 16 位恒为 0x00b9 只因**下一条指令是 b9 且其 imm 高字节为 0**（imm < 0x10000）。
- 逐个复核 13 个对齐命中：10 个是 `b9 00 1b ac 00`（mov ecx,0xac1b00，全 .text 该指令 49 处）的窗口；另 3 个分别是 0x711b96 `b9 00 eb a8 00`（mov ecx,0xa8eb00）、0x7823ce `b9 00 79 b7 00`（mov ecx,0xb77900）、0x7ab792 `b9 00 02 00 00`（mov ecx,0x200）的窗口。**13/13 全部可由同一条 b9 规则解释**。
- .rsrc 的 2 处同形：`00 50 b9 00 67 00 20 00` / `00 50 b9 00 78 00 20 00`，同样是 b9 窗口。
- 结论加强：**gamemd.exe 全镜像内不存在任何指向 [0xb93000,0xb95718) 的立即数或指针**；R273 的「13 处」不是「13 个可疑引用」，而是「59 个巧合里 4 字节对齐的那 13 个」。
- 反控：R273 的「前 1 字节 0/13 属 imm32 操作码集」本轮复算仍成立（13 个前导字节 = 18/24/0c/00/20/14/14/14/14/28/74/11/50，无一属 {68,a1..a3,b8..bf}）——但该判据是**误打误撞**成立的：真正的解释是「命中点落在 b9 前 2 字节」，与前一字节无关。

## 6 12 处「宿主镜像范围」操作数的归属（判据 2 闭合）

XYR .text 全扫描得 33111 个带 0x 前缀的操作数，落在 [0x400000,0xb95718) 的 12 个：
- 0x1000168c `mov esi,[0x887310]`、0x10001698 `push [0x887308]`
- 0x10001f01 `mov [ebp-0x12c],0xb779d4`
- 0x1000ba40 `cmp [0xa8b238],4`、0x1000ba49 `mov eax,[0xa8ed84]`、0x1000baf4/bb15/bb30/bb4b `mov [ebp-4],0x48e0b0/0x49f620/0x52ddba/0x537bc0`
- 0x1000edf2 `mov [esp+0x18],0x807fff`
- 0x10025a80 / 0x10025cfa `cmp [ecx+4],0x727444`（magic，非地址）
判据：12 处**全部不在 .reloc 表内**（重定位条目 6233 个，无一命中这些 RVA），故它们不是可重定位的宿主指针；
调用图 BFS（根 = DllMain 入口 0x1002aca5 / 派发器 0x1002acc8 / TLS 回调 0x10029060，覆盖 551 个可达地址）显示：**仅 0x1000ba40 可达**，其余 11 处不可达。
0x1000ba40 体：`cmp ds:0xa8b238,4 / jne 0x1000ba65 / mov eax,ds:0xa8ed84 / mov ecx,0x1518 / cdq / idiv ecx / cmp edx,0x708 / jne / push 0 / call 0x10001660 / jmp [0x1004d44c]` —— 形态是「helper-process 分派器 + 尾跳本地跳板表项」，与读侧无关，且不构成对宿主 .text 的改写。
⇒ 结论：**XYR 静态不可证改写宿主 .text**（与 R273 B 卡结论一致，本轮补上可重定位性与可达性两条判据）。

## 7 与 R273 的衔接
R273 结论 H 说「导入 xyr 只为让它被加载」。本轮往前推了一步：被加载后它做的第一件事（reason==1）就是**找宿主的 .detour 节**；
在 gamemd/game 这两个具体构建里记录列表为空，所以动作即刻返回。因此 R273 的「只为被加载」应订正为「被加载后执行一次 .detour 读侧，因记录为空而无副作用」。

## 8 未取得
- 生成侧：谁写出 .detour、什么时候写（读侧可证、写侧零证据；无 PDB/Rich 可对）。
- 记录格式的字段语义（[rec+0x10]/[rec+0x14]/[rec+0x1c]/[rec+0x5c]/[rec+0x664]）：只能由代码反推，本两个宿主无样本，无法实测校验。
- 0x10025b30 的 VirtualQuery 循环上界与 0x1000168c 系列的固定基址来源（是否与 xyr 的固定装载基址 0x10000000 之外的第二镜像有关）。
