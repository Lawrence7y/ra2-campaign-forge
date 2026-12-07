# S517-R517-B 取证结论

## 基础核验

EXE sha256 = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
EXE size = 4825360
ImageBase = 0x400000

节表：
- .text VA 0x1000，VirtualSize 0x3df38d，Raw 0x1000，RawSize 0x3e0000
- .rdata VA 0x3e1000，VirtualSize 0x30074，Raw 0x3e1000，RawSize 0x31000
- .data VA 0x412000，VirtualSize 0x367be4，Raw 0x412000，RawSize 0x6c000
- .rsrc VA 0x77a000，VirtualSize 0x18128，Raw 0x47e000，RawSize 0x19000
- .detour VA 0x793000，VirtualSize 0x2718，Raw 0x497000，RawSize 0x3000

槽 0xb077b0 落在 .data 的非 raw 区域，不能直接从文件读当前动态值；本轮只核验代码写点。
0x69e1fc 文件偏移 0x29e1fc，实际字节 891db077b000，与期望一致，精确地址命中 1，整文件出现 2 次，其中第二次是 0x69e205 的同一清零指令。
0x69e4bf 文件偏移 0x29e4bf，实际字节 8935b077b000，与期望一致，精确地址命中 1，整文件出现 1 次。
错锚全部归零：0x69e1fc 加 1 为 0，加 2 为 0，0x69e4bf 加 1 为 0，加 2 为 0，deadbeef 为 0。

## 全段线性扫描

64KB 分块 disasm_lite 扫描 .text 共 62 块，唯一地址指令 1197683 条。
对 E8 rel32 的独立原始扫描与 disasm_lite 结果一致：
- 调用 0x69e180 的直接站点：0x6be285，唯一 1 个
- 调用 0x69e430 的直接站点：0x5b421f，唯一 1 个
- 两目标均 lite_raw_match = true

## 直接调用站点与调用前上下文

站点 0x6be285 调用 0x69e180，字节 e8f6fefdff。
调用前 32 字节内指令：
- 0x6be265 push eax
- 0x6be266 call 0x7c8b3d
- 0x6be26b add esp, 4
- 0x6be26e mov dword ptr [0xb054d4], ebx
- 0x6be274 mov byte ptr [0xb054dd], bl
- 0x6be27a mov dword ptr [0xb054d8], ebx
- 0x6be280 call 0x534450

调用后 16 字节内指令：
- 0x6be28a call 0x69e210
- 0x6be28f call 0x5b4310
- 0x6be294 cmp dword ptr [0xabf3a0], ebx

ecx 有界回溯：
- 0x6be236 8bce mov ecx, esi，距调用 79 字节，类别经 esi 链解析为 object_field_disp
- 0x6be230 8b31 mov esi, dword ptr [ecx]，距调用 85 字节，类别 object_field_disp，偏移 0x0

结论：0x69e180 是直接由 this 式指针经对象字段 +0x0 加载后转入 ecx 的调用，但 0x69e180 本体是无参数清零/遍历函数，入口即用全局槽 0xb077b0 初始化 esi，并不使用这个 ecx 作为写值来源。这个 ecx 链路只说明调用者的对象容器上下文，不能等同于 0xb077b0 的写入值。

站点 0x5b421f 调用 0x69e430，字节 e80ca20e00。
调用前 32 字节内指令：
- 0x5b41ff jne 0x5b420e
- 0x5b4201 lea ecx, [esp + 0x20]
- 0x5b4205 call 0x4a3890
- 0x5b420a mov edi, eax
- 0x5b420c jmp 0x5b422a
- 0x5b420e push 0x24
- 0x5b4210 call 0x7c8e17
- 0x5b4215 add esp, 4
- 0x5b4218 cmp eax, ebx
- 0x5b421a je 0x5b4228
- 0x5b421c push ebp
- 0x5b421d mov ecx, eax

调用后 16 字节内指令：
- 0x5b4224 mov edi, eax
- 0x5b4226 jmp 0x5b422a
- 0x5b4228 xor edi, edi
- 0x5b422a mov dword ptr [esi + 0xc], edi
- 0x5b422d lea ecx, [esp + 0x78]

ecx 有界回溯：
- 0x5b421d 8bc8 mov ecx, eax，距调用 2 字节，类别 unknown
- 0x5b41e8 8d84248c000000 lea eax, [esp + 0x8c]，距调用 55 字节，类别 unknown

结论：调用点 ecx 由 0x7c8e17(0x24) 的分配返回 eax 经 mov ecx,eax 提供；回溯还出现同函数前段对 esp+0x8c 栈缓冲的 lea，但该值并未静态闭合到 eax 的同一来源。按卡面类别，此路径归为 unknown，而不是 global_slot、object_field_disp、stack_param、constant 或可证明的 call_return。0x5b421c 的 push ebp 仅作为被压入的栈参数，0x69e430 通过 ret 4 平衡，不改变 ecx 来源判断。

## 函数边界与二级调用者

两个目标函数本体：
- 0x69e180 入口，ret 0x69e204 与 0x69e20d，边界 0x69e20e，56 条指令
- 0x69e430 入口，ret 0x69e4f5，边界 0x69e4f8，59 条指令

直接调用站点所在函数：
- 0x6be285 所在函数入口 0x6be1c0，ret 0x6bed4e，边界 0x6bed4f
- 0x5b421f 所在函数入口 0x5b40b0，ret 0x5b4262，边界 0x5b4263

二级直接调用者：
- 0x6be1c0 的调用者集合：0x6bed48，共 1 个；0x6bed48 的字节为 e873f4ffff，即 call 0x6be1c0
- 0x5b40b0 的调用者集合：115 个站点，代表性站点包括 0x41caf7、0x41cb08、0x4279da、0x5d2eba、0x6ce89b、0x74d47d
- 两集合交集：空，common_count = 0

因此不存在二级共同调用者。0x6be1c0 是单一上层入口的清理函数，0x5b40b0 是被大量上层站点共享的对象创建/注册函数，二者角色明显不同。

## 来源类别比较

0x69e180 的调用点 ecx 类别：object_field_disp，object_field_disp。
0x69e430 的调用点 ecx 类别：unknown，unknown。

0x69e430 函数内部，0x69e4bf 的 esi 确实来自 0x69e43a mov esi,ecx；但再向调用者回溯，ecx 没有收敛到 0x69e180 调用点的对象字段 +0x0 链路，也没有收敛到与 0x69e1fc 清零同一对象容器的链表终止。0x69e1fc 的写值来自 0x69e188 xor ebx,ebx 的常量零，这是对全局链表头的终止写入；0x69e4bf 的写值来自入口对象指针 ecx，是新建对象挂入链表头的写入。

## 正反控自测

正控非零项 9 / 9：
- anchor_write_A_exact = 1
- anchor_write_B_exact = 1
- slot_va_nonzero = 1
- direct_call_sites = 2
- target_function_bodies = 2
- second_level_caller_sets_nonempty = 1
- category_conservation = 1
- lite_instruction_count = 1197683
- lite_raw_scan_agreement = 2

负控归零项 5 / 5：
- wrong_anchor_A_plus1 = 0
- wrong_anchor_A_plus2 = 0
- wrong_anchor_B_plus1 = 0
- wrong_anchor_B_plus2 = 0
- deadbeef = 0

分类守恒 = true。两个写点的到达类别均落在卡面允许集合内，且每个链项都有地址、字节、指令和到调用点距离记录。

## 判定表

- H1 同源容器 = false：两个直接调用站点分属不同函数，且没有二级共同调用者；0x69e180 的 ecx 来源为 object_field_disp，0x69e430 的调用点 ecx 未闭合到相同对象字段偏移。
- H2 异源角色 = true：两个直接调用站点分别位于 0x6be1c0 与 0x5b40b0，二级调用者集合无交集；一个写常量零终止全局链表头，一个写入调用者提供并复制到 esi 的入口对象指针。
- H3 静态边界 = false：虽然有 unknown 类别，但不存在共同上游；unknown 只影响 0x5b40b0 内部 eax 的精确来源，不影响两函数异源角色的判定。仍需 win-main 确认运行时对象身份。
- H4 反向证据 = false：0x69e180 是遍历后清零链表头，0x69e430 是新建对象挂链并写回链表头；两者语义相反，不归入同一对象指针回写。

静态结论：0xb077b0 的两处写源属于不同角色。0x69e1fc 的 ebx 由 0x69e188 xor ebx,ebx 决定，是常量零，语义是链表终止；0x69e4bf 的 esi 来自 0x69e43a mov esi,ecx，而该 ecx 在 0x5b421f 由 0x5b421d mov ecx,eax 提供，eax 来源于 0x7c8e17(0x24) 的分配路径，静态上未与 0x6be285 的对象字段来源闭合。两个直接调用者无共同上级。判定 H2 成立，H1、H3、H4 不成立。

仍缺 win-main 动态证据：需要在运行时确认 0x5b421f 传给 0x69e430 的 ecx 对象具体身份，以及 0x6be285 经对象字段 +0x0 取得的容器是否与 0xb077b0 当前链表头属于同一运行时容器；静态代码不足以证明运行时对象身份相同。

本轮只做 t628 本机静态取证，未启动 gamemd.exe，未做动态注入，未修改 EXE、FACT_INDEX、check_disc.py 或任何判据。
