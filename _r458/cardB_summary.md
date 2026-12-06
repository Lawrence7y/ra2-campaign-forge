# S458-R458-B 结论摘要（HY4-free 独立检验）

## 对象与取证基线

EXE: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
大小: 4825360 字节
SHA-256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
ImageBase: 0x400000
.text VA: 0x401000 到 0x7E038D；RawOff 0x1000，RawSize 0x3E0000

三个 E8 调用点目标复算:
- 0x7C9406: e8dd630000, rel32 = +25565 (0x63DD), target = 0x7CF7E8, 匹配
- 0x7D0FD8: e80be8ffff, rel32 = -6133 (0xFFFFE80B), target = 0x7CF7E8, 匹配
- 0x7D101C: e8c7e7ffff, rel32 = -6201 (0xFFFFE7C7), target = 0x7CF7E8, 匹配

## 调用点栈深（线性 gap-free，以最近函数入口为 0）

- 0x7C9406 无标准 55 8bec 前序；从 0x7C93E8 push esi 起算到 call 净深 +3 dword（+12 字节）。进入 callee 时 2 个实参在栈顶：push esi (0x7C9404)、push eax (0x7C9405，来自叶子 0x7CF7BD)。call 后 0x7C940B push 9、call 0x7CDA56、0x7C9412 add esp,0xC 一次清 3 dword（push 9 + 2 实参），0x7C9415 pop esi 平栈、0x7C9416 ret C3。
- 0x7D0FD8 函数入口 0x7D0F45 (55 8bec)，到 call 净深 +9 dword（+36 字节）。进入 callee 时 2 个实参：push ebx (0x7D0FD4)、push dword ptr [ebp+0xC] (0x7D0FD5)。call 后 0x7D0FDD add esp,0x14 一次清 5 dword。
- 0x7D101C 同函数入口 0x7D0F45，到 call 净深 +12 dword（+48 字节）。进入 callee 时 2 个实参：push ebx (0x7D1018)、push dword ptr [ebp+0xC] (0x7D1019)。call 后 0x7D1021 add esp,0x14 一次清 5 dword。

调用前 0x80 字节内最后一次 ret/C3：0x7C9406 无（同函数线性段无 ret）；0x7D0FD8 与 0x7D101C 的最近 ret 为上一函数 0x7D0F44 (C3)，距离 0x94 与 0xD8 字节，均在本函数入口 0x7D0F45 之前，不构成同一函数边界。

## callee 0x7CF7E8 CFG 与栈平衡

CFG 窗口 0x7CF7E8 到 0x7CFB40（832 字节，远小于 64KB 分块限制），线性映射 281 条指令。
遍历结果：277 个可达状态，30 条 CFG 边，1 个 ret 站点（0x7CFB12），issues=0。

栈相关路径：
- 0x7CF7E8 push ebp；0x7CF7E9 mov ebp,esp（ebp 相对入口 -4）；0x7CF7EB sub esp,0x14（局部帧）
- 0x7CF7F4 push ebx；0x7CF7F5 push esi；0x7CF7F9 push edi（保存寄存器）
- 中途 0x7CF832/0x7CF835、0x7CF8B9/0x7CF8BB、0x7CF8D4/0x7CF8DA 的 push/pop 成对抵消
- 0x7CFA38 到 0x7CFAD5 的可变 push 序列（跨基本块）在 0x7CFADE add esp,0xC 与 0x7CFB0E 到 0x7CFB10 的 pop edi/esi/ebx 中被抵消
- 0x7CFB11 leave (mov esp,ebp; pop ebp) 恢复入口 esp；0x7CFB12 ret 字节 C3

ret 时 esp 相对函数入口为 0，即指向调用方压入的返回地址，栈平衡。callee 无 ret imm16、无 and esp 栈重对齐、无跨基本块未恢复的 esp 修改。callee 自清 = 0（cdecl）。

## 锚点与正反控

- e8dd630000: .text 命中 2 次、全镜像 2 次，期望地址 0x7C9406 命中 1 次；+1 错位命中 0 次。另一个命中 0x6BCF5E 反汇编为 call 0x6C3340（不同目标，非 callee）。
- e80be8ffff: .text 命中 1、全镜像 1，0x7D0FD8 命中 1，+1 错位 0。
- e8c7e7ffff: .text 命中 1、全镜像 1，0x7D101C 命中 1，+1 错位 0。
- 83c414: .text 与全镜像各 600 次，0x7D0FDD 命中 1；通用字节模式，不作唯一锚点。
- 83c40c: 各 2399 次；局部反汇编确认 0x7C9412 为 add esp,0xC (83c40c)，0x7C940B 为 push 9 (6a09)。通用字节模式，不作唯一锚点。
- 6a09: 各 112 次；5ec3: .text 1549 次、全镜像 1553 次；均为通用模式。
- 反控 deadbeef: .text 0、全镜像 0，扫描链正常。

## 结论

H1 成立。三个调用点进入 callee 时均为 2 个实参的 cdecl 栈布局，callee 入口相对函数入口的实参深度一致，差异全部由各自前序 call 的 push 数与延迟清栈合并造成：
- 0x7C9406 后 add esp,0xC = 3 dword（push 9 + 2 个 callee 实参），一次清完两个 cdecl 调用。
- 0x7D0FD8 与 0x7D101C 后 add esp,0x14 = 5 dword，其中前 3 dword 是前序 call 0x7D0A20（cdecl，ret C3 于 0x7D0B7E）遗留的 3 个实参，后 2 dword 是 callee 实参；该前序 call 后没有立即 add esp,0xC，清栈被延迟合并到 call 0x7CF7E8 之后。
- callee 0x7CF7E8 本体 ret C3 自清 0，leave 恢复入口栈，无 stdcall、无隐藏实参、无栈重对齐。

反证条件（若出现则 H1 被推翻、升格 H2）：
- callee 窗口内出现 ret imm16 或在某 ret 站点 leave 后 esp 不等于入口 esp；
- 某调用点进入时实参数不等于 2（例如存在第三个 push 未被前序自身清栈）；
- CFG 中出现 and esp 或跨基本块未由 leave/pop 抵消的 esp 修改；
- 第二实参并非同源于叶子 0x7CF7BD 返回值。

仍缺证据：本次为纯静态取证，未运行 gamemd.exe；运行期 ESP 绝对值、寄存器值与调用约定身份未动态采样。按卡片边界，不升格运行期身份。

轮次记录：共消耗 12 轮（含探测修正），未 OVERTIME（预算 80 轮）。产物仅写 _r458/cardB_evidence.txt 与本文件。
