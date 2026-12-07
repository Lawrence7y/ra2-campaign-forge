# S504-R504-A · 0x4af26e 栈槽 this 指针的 8 种写入路径与 5 个虚表写入点支配关系

## 取证口径

- 目标文件：ra2bench/gamemd.exe，sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，size 4825360，ImageBase 0x400000。
- 节表：.text 0x1000 / .rdata 0x3e1000 / .data 0x412000 / .rsrc 0x77a000 / .detour 0x793000。
- 全 .text 仅用 64KB 分块 disasm_lite；detail=True 只用于 0x4aed70..0x4af2a0 小区间与命中地址的单独解码。未启动 gamemd.exe，未做动态注入。
- 工作项 2 的 CFG 严格限定 0x4aed70..0x4af2a0；13 处虚表写入站点中 9 处位于 0x4af5xx/0x4af7xx，超出该上界，因此 C7 字节扫描单独扩展到 0x4af7c0，CFG 不变。该区间口径差异在 raw_results.json 的 vtable_scan_interval_note 中记录。
- 可达性算法：leader 基本块 + 直接 Jcc/JMP 与 fallthrough 区间内边，BFS 明确算法；支配者为前驱支配集迭代求交，入口为区间首块。

## 字节锚点与正反控

- 0x4af26e = 8b4c2414、0x4af277 = 8b01、0x4af27b = ff10、0x4af292 = c23800，四处全部匹配。
- 现场序列：0x4af26e mov ecx,[esp+0x14]；0x4af272 pop ebp；0x4af273 test ecx,ecx；0x4af275 je 0x4af27d；0x4af277 mov eax,[ecx]；0x4af279 push 1；0x4af27b call dword ptr [eax]；0x4af27d lea ecx,[esp+0x84]；0x4af284 call 0x43ae50；0x4af292 ret 0x38。
- 写 0 到 [esp+0x14] 会使 ecx=0，0x4af273 test ecx,ecx 后 0x4af275 je 0x4af27d 直接跳过 0x4af277 与 0x4af27b，虚调用被阻断。
- 正控全非零：[esp+0x14] 写入点 8、可达写者 4、虚表写入站点 13、区间指令 379、E8 入站 104。
- 负控全零：错锚 +1/+2 命中 0，deadbeef 入站命中 0，全 .text deadbeef 对齐 dword 计数 0。

## 8 个 [esp+0x14] 写者可达性表

CFG 48 块，0x4af26e 所在块入口为 0x4af26e，含 mov ecx,[esp+0x14]、pop ebp、test ecx,ecx、je 0x4af27d。BFS 目标是该块。

| 写入点 | 指令 | 源 | 所在块入口 | 区间内 | BFS 可达 | 访问块数 | 前 16 条内源定义 |
|---|---|---|---|---|---|---|---|
| 0x4aef7c | mov [esp+0x14],eax | eax | 0x4aef76 | 是 | 是 | 18 | 0x4aef52 mov eax,[eax+0xc]，类 stack_or_memory_load，距离 13 |
| 0x4aefbc | mov [esp+0x14],esi | esi | 0x4aefb6 | 是 | 是 | 16 | 窗口内无定义 |
| 0x4aefca | mov [esp+0x14],0 | 0 | 0x4aefc6 | 是 | 是 | 16 | 立即数，写 0 触发 je 跳过虚调用 |
| 0x4aefee | mov [esp+0x14],0 | 0 | 0x4aefd4 | 是 | 是 | 16 | 立即数，写 0 触发 je 跳过虚调用 |
| 0x4af2eb | mov [esp+0x14],edx | edx | 0x4af295 | 否 | 否 | 0 | 窗口内无定义，位于 0x4af292 ret 之后，属另一函数 |
| 0x4af843 | mov [esp+0x14],0 | 0 | 0x4af295 | 否 | 否 | 0 | 位于区间外，另一函数 |
| 0x4af86d | mov [esp+0x14],0 | 0 | 0x4af295 | 否 | 否 | 0 | 位于区间外，另一函数 |
| 0x4af889 | mov [esp+0x14],ebx | ebx | 0x4af295 | 否 | 否 | 0 | 0x4af28b pop ebx，类 stack_load，距离 13；位于区间外 |

区间内可达 4 个，其中寄存器源 2 个（eax、esi），立即数 0 源 2 个；非零即时数源 0 个；源来自固定 lea 或 E8 返回的 0 个；源来自栈或内存装入的 1 个（eax）。4 个不可达写者全部位于 0x4af292 ret 0x38 之后，按区间 CFG 口径属于后续函数，不能与 0x4af26e 建立区间内边。

## 5 个虚表写入点到 ecx 的静态流表

13 处站点：0x4aeee3、0x4aeefb、0x4aef92、0x4aefb6、0x4af5c2、0x4af5c8、0x4af5cf、0x4af5e3、0x4af5e9、0x4af5f0、0x4af7a3、0x4af7a9、0x4af7b0。

| 虚表首槽 | 写入站点 | 指令 | 区间内 | BFS 到 0x4af26e 块 | 到写者块 | 静态可流入 ecx |
|---|---|---|---|---|---|---|
| 0x7e2104 | 0x4aeee3 | mov [esp+0x7c],0x7e2104 | 是 | 是 | 4 块 | 是 |
| 0x7e2070 | 0x4aeefb | mov [esp+0x74],0x7e2070 | 是 | 是 | 4 块 | 是 |
| 0x7e2104 | 0x4aef92 | mov [esi],0x7e2104 | 是 | 是 | 1 块 | 是 |
| 0x7e2070 | 0x4aefb6 | mov [esi],0x7e2070 | 是 | 是 | 1 块 | 是 |
| 0x7e7f7c | 0x4af5c2 | mov [esi],0x7e7f7c | 否 | 不适用 | 不适用 | 区间内不可判定 |
| 0x7e7eb0 | 0x4af5c8 | mov [esi+4],0x7e7eb0 | 否 | 不适用 | 不适用 | 区间内不可判定 |
| 0x7e7e8c | 0x4af5cf | mov [esi+0x18],0x7e7e8c | 否 | 不适用 | 不适用 | 区间内不可判定 |
| 0x7e7f7c | 0x4af5e3 | mov [esi],0x7e7f7c | 否 | 不适用 | 不适用 | 区间内不可判定 |
| 0x7e7eb0 | 0x4af5e9 | mov [esi+4],0x7e7eb0 | 否 | 不适用 | 不适用 | 区间内不可判定 |
| 0x7e7e8c | 0x4af5f0 | mov [esi+0x18],0x7e7e8c | 否 | 不适用 | 不适用 | 区间内不可判定 |
| 0x7e7f7c | 0x4af7a3 | mov [esi],0x7e7f7c | 否 | 不适用 | 不适用 | 区间内不可判定 |
| 0x7e7eb0 | 0x4af7a9 | mov [esi+4],0x7e7eb0 | 否 | 不适用 | 不适用 | 区间内不可判定 |
| 0x7e7e8c | 0x4af7b0 | mov [esi+0x18],0x7e7e8c | 否 | 不适用 | 不适用 | 区间内不可判定 |

目标寄存器最近定义：0x4aeee3/0x4aeefb 的 esi 在 16 条窗口内最近定义为 0x4aeec7 call 0x4aec60（call_return，距离 5/8）；0x4aef92 的 esi 最近定义为 0x4aef5e mov esi,eax（register_transfer，距离 15），更早 0x4aef63 test esi,esi；0x4aefb6 窗口内无 esi 定义。

严格按工作项 2 的区间 CFG，可沿静态边流到 ecx 的虚表首槽为 2 个：0x7e2104、0x7e2070。0x7e7f7c/0x7e7eb0/0x7e7e8c 的 9 处写入位于 0x4af292 ret 之后的后续函数，不能沿本函数区间边到达 0x4af26e，故其能否流向 ecx 在本卡口径下为不可判定，而非静态否证。R503 B 卡提出 0x7e7f7c 首槽 0x4af720 与 0x4af277 同簇，这在本轮不构成区间内可达证据。

## 假设判定

- H1 单一支配写者：不支持。到达 0x4af26e 的写者有 4 个，不是单一；且没有任何可达写者的源寄存器在 16 条窗口内来自固定 lea 或 E8 返回。不存在单一支配写者能把 [esp+0x14] 固定为某对象或虚表候选。
- H2 多路对象选择：支持。区间内至少两个互斥路径写 [esp+0x14]，源类型不同（寄存器 eax、esi 与立即数 0），且 0x7e2104/0x7e2070 两种虚表写入都可沿区间静态边到达 ecx 块，静态不可唯一确定 this 对象类型。
- H3 参数透传：部分支持。可达写者中 1 个源来自栈或内存装入（0x4aef52 mov eax,[eax+0xc]），符合入参或栈槽搬移；但 8 个写者中仅 4 个在区间内可达，且 13 处虚表写入中有函数内固定立即数绑定，不能说多数为纯参数透传。104 个 E8 入站调用者（全 .text E8 总数 55424）确实说明 this 受调用者影响，但调用者数量本身不等于透传证明。
- H4 静态不可判定：支持。4 个可达写者无 lea 或 new 返回源，0x4aefbc 的 esi 与 0x4aefee/0x4aefca 的 0 均不能静态收敛到唯一对象；9 处虚表写入站点位于区间外，跨函数数据流不可判定。

## 与 R503 B 卡逐项对照

- 8 个 [esp+0x14] 写入点地址与源逐项一致：0x4aef7c eax、0x4aefbc esi、0x4aefca 0、0x4aefee 0、0x4af2eb edx、0x4af843 0、0x4af86d 0、0x4af889 ebx。
- 5 个虚表首槽与 13 处写入站点逐项一致：0x7e2104 两处、0x7e2070 两处、0x7e7f7c 三处、0x7e7eb0 三处、0x7e7e8c 三处。
- 字节锚点三处加本轮 0x4af26e 共四处一致；E8 入站 104 一致。
- 新增结论：R503 B 卡未做控制流可达性与支配分析；本轮证明区间内 4 可达 4 不可达，单一支配写者不存在，区间内可静态流向 ecx 的虚表首槽为 2 个而非 5 个。

## 仍缺证据

- 运行期 0x4af277 处 ecx 实际指向的对象类型、0x4af27b call [eax] 真正落点、0x7e7f7c 等后续函数虚表写入是否经调用链回流到本函数栈槽，均需 win-main 节点动态注入采样。
- 0x4af2eb/0x4af843/0x4af86d/0x4af889 所在后续函数与 0x4af26e 的跨函数帧节奏关系，静态区间 CFG 无法判定，留 win-main。

产物：forensic.py、evidence.json、raw_results.json、run_output.txt、summary.md。未修改 EXE、FACT_INDEX、check_disc.py 或任何判据。
