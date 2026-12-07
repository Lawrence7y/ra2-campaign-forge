# S501-R501-A 取证结论

## 输入与锚点

- EXE: ra2bench/gamemd.exe
- SHA-256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- Size: 4825360
- ImageBase: 0x400000
- 0x4af277 字节: 8b016a01ff10 期望 8b016a01ff10 通过
- 0x4af292 字节: c23800 期望 c23800 通过
- 0x4aed70 入口字节: 81ec940000005356578bbc24a4000000
- 错锚 +1/+2 与 deadbeef 的 E8 入站计数均为 0；错锚字节匹配为 false。

## 候选判定

- H1 栈对象：否。目标 ecx 末次写入不是 lea 栈对象，目标函数内未见对该 ecx 的 C7 虚表立即数写入。
- H2 堆对象：否。0x4af240 到 0x4af277 没有 call 返回 eax 再 mov ecx,eax 的链。
- H3 参数透传：为主。目标 ecx 的最后定义为 0x4af26e 的 mov ecx,[esp+0x14]；这是调用者写入的栈槽。函数入口把入口 ecx/ebx/es 写入栈槽，调用者中 3 个站点对 ecx 加载全局字段 0x887314，符合对象指针由上游状态传入。
- H4 静态不可判定：部分保留。当前线性反汇编给出唯一末次定义，但跨基本块运行期真值无法在 t628 静态确认。

## ecx 来源链

0x4aed70: sub esp,0x94 / push ebx,esi,edi / mov edi,[esp+0xa4] / mov esi,edx / mov ebx,ecx / mov [esp+0x50],ebx / mov [esp+0x5c],esi
0x4af26e: mov ecx,[esp+0x14]
0x4af272: pop ebp
0x4af273: test ecx,ecx
0x4af275: je 0x4af27d
0x4af277: mov eax,[ecx]
0x4af27b: call dword ptr [eax]

进 0x4af277 的 ecx 来自栈槽 [esp+0x14]，链条长度 1；不是当前函数内 lea 出的栈对象，也不是当前函数内 call 返回的堆对象。

## 入站调用

全 .text 64KB 分块 disasm_lite 找到 E8 调用 0x4aed70 共 9 处：0x4233e9, 0x4236f7, 0x423827, 0x42389e, 0x4302f6, 0x4306fa, 0x43e8e6, 0x468374, 0x46841d
前 12 个站点实际只有 9 个；分类：lea_stack 0，mov_heap_return 0，param_passthrough 0，reg_or_field_load 3，其他 6。
reg_or_field_load 3 处：0x423896 ecx=[fs:0x887314]，0x43e8df ecx=[0x887314]，0x468415 ecx=[0x887314]。
这说明多数调用者把 ecx 作为既存对象指针供给，调用点附近没有稳定的 lea 栈构造或 new 返回模式。

## 虚表写入与对象初始化

严格卡面判据（imm32 在 0x3e1000-0x411074 且该地址 dword 在 0x401000-0x7df38d）命中 0。
扩展扫描口径（imm32 落在实测 image-backed 范围 0x401000-0x7df38d）找到 24 条 mov dword ptr [reg+disp],imm32；evidence.json 的 vtable_writes_total 记为 24，strict candidate_count 记为 0。示例：
- 0x402085 c7835c010000c0224000 dword ptr [ebx + 0x15c], 0x4022c0 imm32=0x4022c0 dword@imm32=0x57f18b56
- 0x40208f c7836001000030234000 dword ptr [ebx + 0x160], 0x402330 imm32=0x402330 dword@imm32=0x57f18b56
- 0x402099 c78364010000f0234000 dword ptr [ebx + 0x164], 0x4023f0 imm32=0x4023f0 dword@imm32=0xc7f18b56
- 0x402196 c7865c010000c0224000 dword ptr [esi + 0x15c], 0x4022c0 imm32=0x4022c0 dword@imm32=0x57f18b56
- 0x4021a0 c7866001000030234000 dword ptr [esi + 0x160], 0x402330 imm32=0x402330 dword@imm32=0x57f18b56
- 0x4021aa c78664010000f0234000 dword ptr [esi + 0x164], 0x4023f0 imm32=0x4023f0 dword@imm32=0xc7f18b56
- 0x4024c1 c7865c010000c0224000 dword ptr [esi + 0x15c], 0x4022c0 imm32=0x4022c0 dword@imm32=0x57f18b56
- 0x4024cb c7866001000030234000 dword ptr [esi + 0x160], 0x402330 imm32=0x402330 dword@imm32=0x57f18b56
这些写入位于 0x402085 至 0x43ce75，未落在 0x4aed70 函数体或 9 个入站站点的直接窗口内，不能证明它们初始化了 0x4af277 的目标对象。
结论：静态可以定位“ecx 的上游来源”，但不能唯一静态定位该对象的虚表初始化点。

## 虚调用本身

0x4af27b: ff 10 call dword ptr [eax]，detail 确认 op_str 为 dword ptr [eax]，disp0。
eax 来自 0x4af277 mov eax,[ecx]，因此调用目标依赖 ecx 指向对象的虚表首槽。
静态文件无法读取运行期 [eax]；判据是 ecx 必须绑定到具体对象后才能解析虚表指针。

## 控制与缺失证据

正控非零项：E8 入站数 9，ecx 定义链长度 1，虚表写入点数 24（正控非零计数 3）。
负控：错锚 +1/+2、deadbeef 的 E8 入站均为 0，错锚字节匹配均为 false。
仍缺证据：运行期 ecx/this 的真实对象类型、虚表首槽函数地址、对象构造点；这些需要 win-main 节点动态采样。

## 产物

- forensic.py：一次性取证脚本
- evidence.json：完整机器可读证据与分析结论
- forensic_results.json：脚本原始输出
- summary.md：本文件
