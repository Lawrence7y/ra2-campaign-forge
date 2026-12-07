# S499-R499-A 独立静态取证摘要

## 结论

- 字节来源判定：H1 成立，0x822cf1 的初 0x01 来自 .data 原始装入映像；文件偏移 0x422cf1 位于 .data，原始字节 01。
- 初始化写入判定：H2 未获支持；全 .text 精确指令边界上未发现直接写 0x822cf1 或覆盖该字节的 dword 窗口写。直接字节写 0 处，dword 窗口写 0 处。
- 外部覆写判定：H3 不能排除。静态证据只能确定装入初值与静态写入缺口，不能断言运行期永不改变。
- 0x4aed70 返回语义：H_POINTER。EAX 由内存指针或 LEA 地址装入，具备对象指针返回特征。 xor eax,eax 0 次，mov eax,imm 0 次，mov eax,reg 1 次，mov eax,mem 29 次，lea eax 4 次。
- 返回值消费面：边界确认的 E8 入站 166 处；call 后 6 条内读 eax 或 al 的站点 76 处；未读且直接流向下一站的站点 44 处；未读但遇 ret 或 jmp 的站点 46 处。多数调用更接近纯副作用或返回值不在此窗口消费。

## 取证要点

- EXE：size 4825360，sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，ImageBase 0x400000，节数 5。
- 四处 A0 读取：0x4d1c05, 0x705e15, 0x71c309, 0x71c47c；精确 5 字节模式 a0f12c8200 在 .text 命中 4 次；错锚 +1/+2 等于该模式的站点数为 0。
- 0x822cf1 原始 32 字节：0101000a000000ffffffff01000000496e73657274314275696c64324e756d62。
- .text 字面小端计数：0x822cf0 0，0x822cf1 4，0x822cf2 41，0x822cf3 0。
- 0x822cf2 的 41 处字面命中中，真实独立引用 41 处，反汇编对齐伪命中 0 处，其他内部非引用 0 处。
- deadbeef 字面命中 0；0x822cf0 与 0x822cf3 字面均为 0。
- 全 .text 使用 0x10000 分块 disasm_lite，重叠 32 字节，解码指令 1392593 条；仅对命中地址单独 detail。

## 0x4aed70 返回结构

- 入口线性 detail 解码 368 条，到达首 ret；首 ret：4af292: ret 0x38。
- push 53，pop 4，rep stos 0，rep movsd 0，mov 内存写 74，leave 0，ret 1。
- 直接 call 目标：0x69e090, 0x421b60, 0x69e7e0, 0x69e740, 0x4aec60, 0x43ad00, 0x69e7e0, 0x7c8e17, 0x69e740, 0x4aec60, 0x43ad00, 0x421b60, 0x69e900, 0x490e50, 0x437a10, 0x490b90, 0x4373b0, 0x43ae50。
- 首 8 条：
  4aed70: sub esp, 0x94
  4aed76: push ebx
  4aed77: push esi
  4aed78: push edi
  4aed79: mov edi, dword ptr [esp + 0xa4]
  4aed80: mov esi, edx
  4aed82: mov ebx, ecx
  4aed84: test edi, edi
- 末 8 条：
  4af27b: call dword ptr [eax]
  4af27d: lea ecx, [esp + 0x84]
  4af284: call 0x43ae50
  4af289: pop edi
  4af28a: pop esi
  4af28b: pop ebx
  4af28c: add esp, 0x94
  4af292: ret 0x38

## 调用站点采样

- 原始 E8 rel32 候选 166 处，指令边界确认 166 处，非边界 0 处。
- 前 8 个站点及其后续指令：
  0x4233e9 consumed=True direct_flow_unused=False
    4233ee: mov al, byte ptr [esi + 0x118]
    4233f4: xor ebp, ebp
    4233f6: test al, al
    4233f8: mov dword ptr [esp + 0x1c], ebp
    4233fc: je 0x4235d3
    423402: mov edx, dword ptr [esi]
  0x4236f7 consumed=True direct_flow_unused=False
    4236fc: test ebp, ebp
    4236fe: jge 0x423705
    423700: mov byte ptr [esp + 0x13], 1
    423705: mov eax, dword ptr [esp + 0x20]
    423709: mov ecx, dword ptr [esp + 0x14]
    42370d: sub ebp, eax
  0x423827 consumed=True direct_flow_unused=False
    42382c: mov edx, dword ptr [esi + 0xc8]
    423832: mov al, byte ptr [edx + 0x372]
    423838: test al, al
    42383a: je 0x4238a3
    42383c: mov edx, dword ptr [esp + 0x28]
    423840: xor ecx, ecx
  0x42389e consumed=False direct_flow_unused=False
    4238a3: pop edi
    4238a4: pop esi
    4238a5: pop ebp
    4238a6: pop ebx
    4238a7: add esp, 0x100
    4238ad: ret 8
  0x4302f6 consumed=True direct_flow_unused=False
    4302fb: lea esi, [ebx + 0xe]
    4302fe: push esi
    4302ff: call 0x7ca405
    430304: add esp, 4
    430307: test eax, eax
    430309: je 0x43056e
  0x4306fa consumed=False direct_flow_unused=True
    4306ff: mov ecx, dword ptr [esp + 0x10]
    430703: mov esi, dword ptr [esp + 0x14]
    430707: mov ebp, dword ptr [0x89c420]
    43070d: mov edi, dword ptr [0x89c424]
    430713: mov eax, ebp
    430715: cdq
  0x43e8e6 consumed=False direct_flow_unused=False
    43e8eb: pop ebx
    43e8ec: pop edi
    43e8ed: pop esi
    43e8ee: pop ebp
    43e8ef: add esp, 8
    43e8f2: ret 8
  0x468374 consumed=False direct_flow_unused=True
    468379: mov eax, dword ptr [esi + 0xac]
    46837f: mov ebx, dword ptr [0x87f6c4]
    468385: mov cl, byte ptr [eax + 0x2a8]
    46838b: test cl, cl
    46838d: je 0x468397
    46838f: mov ebx, dword ptr [0x87f6c0]

## 家族地址局部关系

- 0x7e8bc0：.text 字面 4 处；与四处读取站点 64 字节内共现 0 处。
- 0x7e8b38：.text 字面 8 处；与四处读取站点 64 字节内共现 0 处。
- 0x7e8b1c：.text 字面 8 处；与四处读取站点 64 字节内共现 0 处。
- 0x4d2db0：.text 字面 0 处；与四处读取站点 64 字节内共现 0 处。
- 0x8b3d10：.text 字面 15 处；与四处读取站点 64 字节内共现 0 处。

## 正反控自测

- 正控 four_A0_read_sites：4，通过。
- 正控 literal_0x822cf2_count：41，通过。
- 正控 E8_inbound_0x4aed70_boundary：166，通过。
- 负控 wrong_anchor_plus1_or_plus2_equals_expected：0，通过。
- 负控 deadbeef_literal_count：0，通过。
- 负控 literal_0x822cf0_count：0，通过。
- 负控 literal_0x822cf3_count：0，通过。
- 总控：全部通过。

## 仍缺证据

- 未启动 gamemd.exe，未做 Win32 或 DirectDraw 注入采样，不能观察外部库或运行期对 0x822cf1 的写入。
- 未跟踪 CRT 启动代码之外的控制流数据流；本轮只证明静态映像初值与静态写入缺口。
- 0x4aed70 的返回值是否由特定调用者按对象指针解释，需结合调用者类型状态或动态断点确认；本轮仅给出 EAX 构造与消费窗口的静态证据。
