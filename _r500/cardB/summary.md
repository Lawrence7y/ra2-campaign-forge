# S500-R500-B 取证结论：0x4aed70 返回值类型与 0x43ae50 后续 eax 语义

## 判定

H1 堆对象指针获得本机静态支持。0x4af27b 的 call 前一 eax 定义源为 lea 或内存装载，间接调用带内存操作数，0x43ae50 后续存在 eax 指针传播型消费。

返回值类型倾向：混合或标量。166 站点抽样中指针型消费 0 处，标量型消费 10 处。

## 取证对象与 PE 锚点

EXE：/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
size：4825360  sha256：73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
ImageBase：0x400000  EntryPoint：0x7cd80f

节表：
.text VA 0x401000 virtual_size 4060045 raw_ptr 4096 raw_size 4063232
.rdata VA 0x7e1000 virtual_size 196724 raw_ptr 4067328 raw_size 200704
.data VA 0x812000 virtual_size 3570660 raw_ptr 4268032 raw_size 442368
.rsrc VA 0xb7a000 virtual_size 98600 raw_ptr 4710400 raw_size 102400
.detour VA 0xb93000 virtual_size 10008 raw_ptr 4812800 raw_size 12288

0x4af27b 十二字节：ff108d8c2484000000e8c7bb opcode2 ff10 is_ff10 True is_ff50 False is_ff90 False
错锚 +1 于 0x4af27c 十二字节 108d8c2484000000e8c7bbf8 is_ff10 False
错锚 +2 于 0x4af27d 十二字节 8d8c2484000000e8c7bbf8ff is_ff10 False
0x4af292 二十字节：c2380090909090909090909090908b44241883ec first_byte 194 is_c3 False is_c2_imm16 True ret_imm16_le 0x38 is_ret_any True
实测 0x4af292 为 ret imm16（c2 38 00），并非调度卡文字所述 c3；函数尾 ret 性质由 is_ret_any 与单 ret 解码共同确认。
ret +1 is_c3 False ret +2 is_c3 False
0x43ae50 四十字节：568bf18a460884c0740b8b0650e8dbdc380083c404c70600000000c7460400000000c64608005ec3 deadbeef_in_40 0

## 0x4af27b 末段解码与 eax 来源链

函数范围 0x4aed70 至 0x4af292，detail 解码 368 条，ret 计数 1，ret 地址 ["0x4af292"]，入口 prologue 十六字节 81ec940000005356578bbc24a4000000，调用点位于函数体内 True
末段 0x4af240 至 0x4af292 共 26 条指令，逐条见 evidence.json 的 tail_segment。
调用点 0x4af27b 字节 ff10 解码 call dword ptr [eax] id 62 regs_read ["esp"] regs_write ["esp"]
前 30 条实际取 30 条，其中写 eax ["0x4af23e", "0x4af243", "0x4af24f", "0x4af272", "0x4af277"]，读 eax ["0x4af23e", "0x4af243", "0x4af24f", "0x4af269", "0x4af277"]
最后写 eax 者 0x4af277 字节 8b01 mov eax, dword ptr [ecx] id 460 regs_write []
间接操作数 base eax index None scale 1 disp 0 disp_hex 0x0
静态 dword 目标 0x13 值 None LE None

## 0x43ae50 后续 eax 消费

从 0x43ae50 detail 解码 14 条，到 ret True，eax 读站点 5 处。逐条见 evidence.json 的 a3_follow.insns。
读站点 0x43ae53 字节 8a4608 mov al, byte ptr [esi + 8] 用途 other
读站点 0x43ae56 字节 84c0 test al, al 用途 test_cmp
读站点 0x43ae5a 字节 8b06 mov eax, dword ptr [esi] 用途 other
读站点 0x43ae5c 字节 50 push eax 用途 push
读站点 0x43ae5d 字节 e8dbdc3800 call 0x7c8b3d 用途 call_arg
指针传播型读 1 处，标量分支型读 1 处。

## 166 站点抽样分类

E8 调用 0x4aed70 原始扫描 166 站点，lite 扫描 104 站点，交集 104 站点。调用后 15 条内读 eax/al 的站点 143 处。
分类计数 {"other": 133, "no_read": 23, "scalar": 10}
前 12 个读站点样例：
站点 0x4233e9 调用字节 e882b90800 读 0x4233ee 字节 8a8618010000 mov al, byte ptr [esi + 0x118] 类别 other
站点 0x4236f7 调用字节 e874b60800 读 0x423705 字节 8b442420 mov eax, dword ptr [esp + 0x20] 类别 other
站点 0x423827 调用字节 e844b50800 读 0x423832 字节 8a8272030000 mov al, byte ptr [edx + 0x372] 类别 other
站点 0x42389e 调用字节 e8cdb40800 读 0x4238b0 字节 8b442404 mov eax, dword ptr [esp + 4] 类别 other
站点 0x4302f6 调用字节 e875ea0700 读 0x4302ff 字节 e801a13900 call 0x7ca405 类别 other
站点 0x4306fa 调用字节 e871e60700 读 0x430713 字节 8bc5 mov eax, ebp 类别 other
站点 0x468374 调用字节 e8f7690400 读 0x468379 字节 8b86ac000000 mov eax, dword ptr [esi + 0xac] 类别 other
站点 0x47efb4 调用字节 e8b7fd0200 读 0x47efb9 字节 8a442413 mov al, byte ptr [esp + 0x13] 类别 other
站点 0x47f632 调用字节 e839f70200 读 0x47f641 字节 8a87b4020000 mov al, byte ptr [edi + 0x2b4] 类别 other
站点 0x47f80b 调用字节 e860f50200 读 0x47f810 字节 a184eda800 mov eax, dword ptr [0xa8ed84] 类别 other
站点 0x4b7741 调用字节 e82a76ffff 读 0x4b7746 字节 8b8424a0000000 mov eax, dword ptr [esp + 0xa0] 类别 other
站点 0x4b865f 调用字节 e80c67ffff 读 0x4b86a2 字节 8b8424b4000000 mov eax, dword ptr [esp + 0xb4] 类别 other

## 全段入站反查

反查范围 0x401000 大小 4060045，64KB 分块 lite 解码 1150117 条，chunk 65536
目标 0x4af27b lite 入站 0 前8 [] raw 入站 0 交集 0
目标 0x43ae50 lite 入站 245 前8 ["0x4014bb", "0x401556", "0x4019b3", "0x406c76", "0x411656", "0x428d76", "0x428dbc", "0x437272"] raw 入站 279 交集 245
目标 0x4aed70 lite 入站 104 前8 ["0x4233e9", "0x4236f7", "0x423827", "0x42389e", "0x4302f6", "0x4306fa", "0x43e8e6", "0x468374"] raw 入站 166 交集 104
目标 0xdeadbeef lite 入站 0 前8 [] raw 入站 0 交集 0
0x4af27b 所在函数入口以 0x4aed70 为候选：函数体单 ret 于 0x4af292，调用点位于其内，E8 到 0x4aed70 入站非零。

## 正反控自测

正控 {"call_eax_anchor_match": true, "eax_definier_found": true, "a3_eax_read_count_nonzero": true, "ret_is_ret_any": true, "function_single_ret": true, "call_sites_nonzero": true} 非零项 6
负控 {"call_plus1_not_anchor": true, "call_plus2_not_anchor": true, "ret_plus1_not_c3": true, "ret_plus2_not_c3": true, "deadbeef_lite_inbound_zero": true, "deadbeef_raw_e8_zero": true, "deadbeef_raw_dword_zero": true, "a3_deadbeef_zero": true} 全零 True
deadbeef 原始 dword 计数 0

## 结论限制与缺失证据

本次为 t628 本机静态取证，未启动 gamemd.exe，未做动态注入。call [eax] 的目标解析依赖运行时堆状态，静态 dword 读数不能证明虚表归属。0x43ae50 后续 eax 用途为线性反汇编观测，跨基本块的数据流未做完整支配分析。仍需 Ghidra GUI 或调试环境确认真实函数帧、vtable 布局与间接调用目标。全段 lite 分块在 64KB 边界可能有至多一处失步，raw 扫描作为独立交叉核验一并给出。
