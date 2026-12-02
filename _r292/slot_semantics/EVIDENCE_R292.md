# R292 静态本体证据 — 0x7b5230 构造路径排除与 slot2/slot0 语义定名

## 0 开局问题与判据

承接 R291B（0x5d79d0 call [edx+4] 源不可收敛；slot1 0x5d8550 = operator==）。本轮两问：

1. Q1：栈临时链 0x5d786d call 0x7b5230 是否写 vtable 0x7eed20 到其 this 对象，从而解析 [edx+4]？Q2：全局 0xabfda0 路径是否存在 +0x28 写站点？
2. slot2 0x5d8730 与 slot0 0x5d8900 的函数体语义是什么，是否分别为元素工厂或构造函数？

判据：0x7b5230 内是否有 mov [this],imm 且 imm 属于 0x7e0000..0x7f0000 虚表区，或深度2 callee 有此写；若有则可解析 V+4。slot2 有 allocator call 则 H1（按字面），否则 H2；slot0 写 this+0 虚表且初始化 Items/Count 则 H3 主证据成立，否则 H4。

## 1 子代理交付

- #1112 hy4flash-free/exec，卡 r292-a-ctor7b5230，申请 80 轮，实跑 23 轮（3.6 分，无 OVERTIME），交付 _r292/slot_semantics/cardA.py、cardA.txt（109 行，6027 字节，无反引号）。裁决 H2（Q1/Q2 均否）。
- #1113 hy4flash-free/exec，卡 r292-b-slot2-semantics，申请 80 轮，实跑 22 轮（3.43 分，无 OVERTIME），交付 cardB.py（365 行）、cardB.txt（308 行），无反引号。裁决 slot2 H1（按字面有 allocator call）但语义为容器级重新分配/深拷贝；slot0 H3 主证据成立但 Capacity 未写。
- #1114 deepseek/audit，卡 r292-c-audit，回收中；结论须主会话逐条复算后采纳。

## 2 主会话独立复算（不采信卡报告原文）

语料 sha 3677ef4c（1392706 行），gamemd.exe sha 73201cc0，symbols.json sha 4446f4f6，与 R297/R291B 一致。复算脚本 _r292/slot_semantics/m00_baseline.py、m01_independent_recalc.py、m02_targeted_recheck.py；所有全段扫描只读文本 insn.tsv，PE 只读小窗口（最大 48 字节），未对 .text 开 detail=True 全段反汇编。

关键实测：

- 0x7b5230 入口 32 字节：53558be956578b7d0085ff750433f6eb0c83c9ff33c0f2aef7d1498bf18bc64e。函数体 0x7b5230..0x7b532e 共 108 条指令（首 ret 即 0x7b532e）。mov [mem],imm 共 4 条：0x7b529e c60300 / 0x7b52ae c6043300 / 0x7b52cf c7450000000000 / 0x7b52f8 c60000，imm 全为 0；虚表区立即数写 0 条。直接 call 6 条：0x7caf30、0x7c8e17、0x7c91d0、0x7c8b3d、0x7c8e17、0x7c8b3d；按首 ret 定界的 6 个 callee（47/6/42/4 条及深度2 0x7c9442 16 条、0x7c93e8 20 条）内 mov [mem],0x7exxxx 均为 0。Q1 排除：0x7b5230 是字符串构造例程，this 对象 +0 写为 0x889f64 默认字符串指针或 allocator 返回值，不是虚表指针；无法解析 [edx+4]。
- 全语料 0xabfda0 引用 29 条；直接写 [0xabfda0+0x28] 0 条。0x5d5bba 895628 mov [esi+0x28],edx 是假阳性：0x5d5b6a mov esi,ecx 使 esi 为调用者 this，0x5d5bad mov edx,[esp+0x94] 为栈参数，与 0xabfda0 不同源，排除。Q2 排除。
- slot2 0x5d8730..0x5d87dd 共 73 条（0x5d87d4 与 0x5d87dd 两个 ret 出口），2 个直接 call：0x5d8752 call 0x7c8e17（按 ebp*4 分配缓冲区）、0x5d8799 call 0x7c8b3d（拥有标志置位时释放旧缓冲区），1 个间接 call：0x5d87be ff520c call [edx+0xc]（参数非空时走虚表 clear 分支）。写 Items(+4) 2 次、Count(+8) 1 次、标志 +0xc 2 次/+0xd 1 次、Capacity(+0x10) 1 次；+0x28 读写 0；虚表立即数写 0。语义：容器级重新分配/深拷贝赋值，非单元素工厂。
- slot0 0x5d8900..0x5d8946 共 24 条，1 个 ret（ret 4），2 个直接 call 均为 0x7c8b3d。0x5d8906 c70640ed7e00 mov [esi],0x7eed40；0x5d8920 mov [esi+4],0；0x5d8931 mov [esi+8],0；0x5d892b mov byte [esi+0xd],0；Capacity(+0x10) 未写（上游 0x5d86d0 才设 Capacity=10）；+0x28 读写 0。返回 this（0x5d8943 mov eax,esi）。语义：疑似重建/初始化或析构式重置方法，非确证 YRpp 函数名；条件 test al,1 + call 0x7c8b3d 与删除式析构形状相容，未被字符串/符号证据证实。
- slot1 正控 0x5d8550 31 条 / 2 ret / 0 call，与 R291B 一致。
- PE 48 字节窗口与 insn.tsv 逐字节一致：0x5d8730 前缀 53558b6c240c5685ed578bf1747c8b5c2418c6460c0085db75148d04ad0000000050e8c0061f0083c4048bf8eb028bfb；0x5d8900 前缀 568bf18b4604c70640ed7e0085c074178a4e0d84c9741050e820021f0083c404c74604000000008a442408c6460d00a8；0x5d8550 前缀与 R291B 相同。虚表 0x7eed1c 起 32 字节 286f800000895d0050855d0030875d0010815d00e0875d0040815d0060815d00，dword 顺序 0x806f28 / 0x5d8900 / 0x5d8550 / 0x5d8730 / 0x5d8110 / 0x5d87e0 / 0x5d8140 / 0x5d8160，PASS。
- 全语料直接 call 0x5d8730 / 0x5d8900 / 0x5d8550 均 0 条（纯虚表间接调用）。
- 正反控：T1 正控 0x5d8900 c70640ed7e00 命中、反控 imm=0 不命中；T2 全局引用 0x5d7bbd 命中；slot0 含 c70640ed7e00、slot1 不含，PASS；卡片声称 0x5d8731 非指令起点的反控无效（push ebx 为 1 字节，0x5d8731 确为 push ebp 起点），已由 B 卡自行发现并改用真正指令内部地址 0x5d8733，主会话复算确认）。

## 3 净结论

- 栈临时 0x7b5230 路径排除：不是 vtable 写入者，call [edx+4] 的目标仍不可静态解析。全局 0xabfda0 路径 +0x28 写站点仍为 0。待下一轮转 RTTI/COL 0x806f28 其他槽或留 win-main 动态取证。
- slot2 0x5d8730：首次从函数体正向定语义为容器重新分配/深拷贝赋值类方法（allocator + 逐元素拷贝 + 条件释放 + Capacity 收敛），排除"单元素工厂"。
- slot0 0x5d8900：首次定名为疑似重建/初始化或析构式重置方法（写 vtable 0x7eed40、Items/Count/flag 清零、条件 free、ret this），Capacity 未在函数体内写。
- 两个新函数体语义加上 R291B 的 slot1 operator==，七槽中已有三槽确定或半确定语义。

## 4 纪律与审计

产物四文件反引号 0、CR 0；全程未开整段 detail；无后台取证孤儿。审计 #1114 结论以主会话复算为准，见第 5 节（待回收后补订）。


## 5 审计补订（卡1114 deepseek/audit 18 轮 [OVERTIME]，主会话复算）

A3/A4 关键订正：卡 A 的『0xabfda0+0x28 写站点 0』是字面集合统计，漏掉绝对地址写 0x5d58ec dd1dc8fdab00 fstp qword ptr [0xabfdc8]（主会话复算确认：insn.tsv 原文与 PE 16 字节 dd1dc8fdab00c3909090909090909090 一致；0x5d5906 dc35c8fdab00 fdiv 为读侧）。该写覆盖 +0x28..+0x2f，故卡 A 的 NEG_CONTROL_OFFSET_0x2c=0 亦被证伪。语义上这是 double 标量写而非指针写，指针型 +0x28 写仍 0；Q2 由 False 降级为 INCONCLUSIVE，H2 的 Q1 支（0x7b5230 非 vtable 写者）证据充分不变。审计另指出卡 A SIZE 255 是跨度而非字节和（实际 257），虚表高亮窗口比 .rdata 窄；均不影响 Q1。B 卡各点主会话复算 PASS，审计所报 allocator set hits 4 为展示层重复计数（实际唯一 call 地址 2 个）。审计输出在 4000 字符处截断，B3..B5 以主会话独立复算为准。
