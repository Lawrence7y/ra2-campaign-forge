# R292-B — 虚表 slot2 0x5d8730 与 slot0 0x5d8900 函数体独立语义取证

## 身份与任务

你是 gamemd.exe 静态逆向执行员。输出实测地址、字节和计数，禁止预估。工作目录 /home/t628/projects/ra2-campaign-forge。只读语料：_r281_lead/insn.tsv（4 列制表符，p0=hex地址 p1=字节 p2=助记符 p3=操作数，1392706 行）；二进制 ra2bench/gamemd.exe（ImageBase 0x400000，.text 0x401000..0x7e038d）；out/reverse/symbols.json 可用。工具 python3 + pefile + capstone。

防 OOM 硬红线：严禁对整段 .text 开 detail=True 后 md.disasm；全段统计只用 insn.tsv 文本扫描；只有命中地址的小窗口（每个 <=64 字节）可用 objdump 或 capstone detail。所有后台命令带 timeout。

## 开局问题与判据

R291B 已定名 slot1 0x5d8550 = DynamicVectorClass 相等比较 operator==（ret 4、无 call、无 +0x28、无 allocator）。本轮对同一虚表 0x7eed20 的另外两个函数做正向语义取证：slot2 0x5d8730（约 67 条）与 slot0 0x5d8900（约 24 条，入口含 mov [esi],0x7eed40）。

问题：0x5d8730 的函数体语义是什么，是否为元素工厂/分配器？0x5d8900 是否为构造函数（写 vtable 0x7eed40 初始化对象），还是普通方法？

候选 H1：0x5d8730 内有 allocator 命中（call 0x7c8e17 / 0x7c9442 / 0x7c8b3d）或明确元素构造写；候选 H2：0x5d8730 是容器操作（如清空/拷贝/比较等）而非工厂。候选 H3：0x5d8900 是构造函数（在 this+0 写虚表 0x7eed40 且初始化 Count/Items/Capacity）；候选 H4：0x5d8900 是普通方法偶然写虚表。区分观察：逐条列出函数体指令、直接 call、间接 call、写 [this] 与 [this+off]、+0x28 访问、allocator 集合命中；若 slot2 有 allocator call 或 new 语义证据则 H1，否则 H2；若 slot0 同时写 vtable 与 Count/Items/Capacity 字段则 H3，否则 H4。

## 上游锚点

- 虚表 0x7eed20 七槽 [0x5d8900,0x5d8550,0x5d8730,0x5d8110,0x5d87e0,0x5d8140,0x5d8160]；-1 槽 0x806f28（DynamicVectorClass<MultiplayerGameMode>）。
- 对象初始化 0x5d86d0 写 vtable 0x7eed40、Items=0、Count=0、Capacity=10、allocator thunk 0x7c8e17。
- slot1 0x5d8550 = operator==（本轮不要重复验证，只作对照）。
- allocator 集合 {0x7c8e17, 0x7c9442, 0x7c8b3d}。

## 需要一次脚本算完并输出的事项

T1. 在 insn.tsv 分别定位 0x5d8730 与 0x5d8900，按首个 ret 给函数边界，输出完整函数体指令清单（地址+字节+助记符+操作数），统计指令条数、直接 call 数、间接 call 数、ret 出口数。正控：0x5d8550 operator== 应为 2 个 ret / 31 条，脚本应能正确界定；反控：用 0x5d8731（非指令起点）应定位不到函数入口行。

T2. 对两个函数体分别统计：写 this+0（mov [esi]/[edi]/[ecx] 等）、写 Count/Items/Capacity 对应偏移（+4/+8/+0xc，以 R297 布局为参考）、访问 +0x28（读和写分别计）、allocator 集合 {0x7c8e17,0x7c9442,0x7c8b3d} 命中、虚表立即数 0x7e0000..0x7f0000 引用。逐条给地址+字节+指令原文。

T3. 从 PE 原始字节按 RVA 读取两个函数入口各 48 字节，与 insn.tsv 前若干条逐字节比对；读取 vtable 0x7eed1c 起 32 字节验证七槽顺序。正控：0x5d8900 入口应含 c70640ed7e00；反控：0x5d8550 入口不含 c70640ed7e00。

T4. 全语料 insn.tsv 扫描所有直接 call 0x5d8730 与 call 0x5d8900 的指令，逐条给地址+上下文（前后各 5 行），统计条数；若 0 条明确写"纯虚表间接调用，无静态直接调用者"。正控：脚本对 call 0x5d8550 的统计（历史为 0）应同样为 0；反控：构造一条假 call 行应被正确计数。

T5. 依据 T1..T4 给 slot2 与 slot0 的语义裁决（H1/H2 与 H3/H4），明确哪些结论是正向证据、哪些只是"未发现"。对函数名给出谨慎建议（如"疑似 clear/拷贝构造"而非确证），不臆造具体 YRpp 函数名，除非有 PE 字符串/符号旁证。

## 纪律

- 一次脚本完成全部取证，脚本写 _r292/slot_semantics/cardB.py，输出写 _r292/slot_semantics/cardB.txt；报告必须含正反控、脚本自测；每个 T 项独立小节。
- 卡面与报告禁止反引号字符；数字先实测再填。
- 不碰门禁脚本，不读 harness/server.py/re_guardian.py/re-tool 源码，不做动态取证。
