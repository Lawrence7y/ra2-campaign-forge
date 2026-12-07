# S510-R510-A 取证总结：0x7cfb13 缓存池与 0x7cd9f5 临界区数组的字段级结构边界

## 输入与方法

- 输入文件：ra2bench/gamemd.exe
- 文件大小：4825360；sha256：73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- ImageBase：0x400000；入口点：0x3cd80f
- 节表：.text RVA 0x1000 虚拟大小 0x3df38d 原始 0x3e0000；.rdata RVA 0x3e1000 虚拟 0x30074 原始 0x31000；.data RVA 0x412000 虚拟 0x367be4 原始 0x6c000；.rsrc RVA 0x77a000 虚拟 0x18128 原始 0x19000；.detour RVA 0x793000 虚拟 0x2718 原始 0x3000
- 方法：一次性本机静态取证，脚本 forensic.py 只运行一次产出 raw_results.json 与 evidence.json；全 .text 用 64KB 分块 disasm_lite，并对所有命中地址单独 detail 复核；未启动 gamemd.exe，未做动态注入。
- 扫描口径：disasm_lite 开启 skipdata，每 64KB 分块重置 VA 以规避 Capstone 5.0.7 rollover 截断；共扫描 1394300 个 lite 指令或跳过字节，得到 59 个六个目标全局的候选，detail 逐个确认 disp 或 imm 精确等于目标 VA。

## 锚点与负控

- 0x7cfb13、0x7cd9f5、0x7c9442、0x87c2a8、0x87c584 均落在文件原始字节内，8 字节签名在文件中各命中 1 次；错锚加减 1 和加减 2 合计 0。
- 0xb78b8c、0xb78b94、0xb78b98、0xb78b9c 的 RVA 分别为 0x778b8c、0x778b94、0x778b98、0x778b9c，均落在 .data 的 VirtualSize 内但超出 SizeOfRawData，对应文件偏移 0x778b8c、0x778b94、0x778b98、0x778b9c 无原始字节，是未初始化尾部全局。
- deadbeef_le4、deadbeef_be4、deadbeef8、deadbeef16、sentinel16 五种负控模式在文件中均为 0 命中。

## 全局原始字节

- 0x87c2a8 文件偏移 0x47c2a8，原始 16 字节 000000003882b7000000000000000000；小端 u32 为 0x0、0xb78238、0x0、0x0，小端 u64 为 0xb7823800000000、0x0。
- 0x87c584 文件偏移 0x47c584，原始 16 字节 f803000000000000000000009ac58700；小端 u32 为 0x3f8、0x0、0x0、0x87c59a，小端 u64 为 0x3f8、0x87c59a00000000。文件初值 1016 可由 0x3f8 直接验证。
- 0xb78b8c/94/98/9c 无文件字节，运行期初始值和缓存链指针不能从文件镜像还原。

## 函数体证据

### 0x7cfb13 函数体

函数体 777 字节，275 条 detail 指令；ret 前边界明确。目标全局引用共 4 条：

- 0x7cfb19：a1948bb700，mov eax, dword ptr [0xb78b94]，读。eax 随后参与 lea eax, [eax+eax*4] 和 lea edi, [edx+eax*4]，即当前块列表容量索引字段。
- 0x7cfb1e：8b15988bb700，mov edx, dword ptr [0xb78b98]，读。edx 是块列表基址字段，与 eax 共同形成 edi 当前尾指针。
- 0x7cfb63：a18c8bb700，mov eax, dword ptr [0xb78b8c]，读。ebx 接收该值后与 edi 比较，作为空闲链游标。
- 0x7cfc08：891d8c8bb700，mov dword ptr [0xb78b8c], ebx，写。函数内唯一一处对 b78b 全局的写回，作用是把扫描后的空闲游标或新空闲块头写回 0xb78b8c。

函数内没有对 0xb78b98、0xb78b94、0xb78b9c 的写回；没有引用 0x87c2a8；没有引用 0xb78b9c；没有对 0x87c584 的直接引用。两个直接 call 是 0x7cfbdf 到 0x7cfe1c 和 0x7cfbee 到 0x7cfecd，均非 IAT 同步原语。

尺寸路径在 0x7cfb2d 到 0x7cfb40：eax 是请求字节数，ecx=eax+0x17，ecx&=~0xf，ecx=ecx>>4-1，即按 16 字节对齐并以 32 个 slot 为一组计算 bitmap 字索引；cmp ecx, 0x20 只决定用低 32 位还是高 32 位字及移位量，不读取 0x87c584。0x87c584 的 1016 比较发生在调用方 0x7c946e：cmp esi, [0x87c584]，ja 走普通分配路径；否则 push 9 调用 0x7cd9f5 进入临界区保护，再调用 0x7cfb13 走 bitmap 快路径，最后 0x7cda56 离开临界区。也就是说 1016 是进入 bitmap 快路径的请求尺寸上界，而不是 0x7cfb13 内部再读取的字段；bitmap 本身按 16 字节粒度覆盖最多约 32 个尺寸等级，0x20 的字分裂比较只是 bitmap 位图布局内部的 32 位分界。

### 0x7cd9f5 与 0x7cda56 函数体

0x7cd9f5 函数体 97 字节，37 条指令：

- 0x7cd9fc：cmp dword ptr [eax*4+0x87c2a8], 0，读数组元素判空。
- 0x7cda04：lea esi, [eax*4+0x87c2a8]，读数组元素地址。
- 索引 eax 来自函数入参，代码中没有 cmp eax, 1016 或 cmp eax, [0x87c584]；0x7cd9f5 内三条比较只有数组元素判空、test edi, edi、cmp dword ptr [esi], 0。索引上界在静态代码内不可判，只能确认调用者习惯使用 index 9 作为临界区槽位。
- 0x7cda10 call 0x7c9430，0x7cda1e call 0x7cd917，0x7cda26 call 0x7cd9f5，0x7cda3c call 0x7c93e8，0x7cda44 call 0x7cda56；IAT 为 0x7cda32 KERNEL32!InitializeCriticalSection 和 0x7cda4d KERNEL32!EnterCriticalSection。

0x7cda56 函数体 21 字节，7 条指令：

- 0x7cda5c：push dword ptr [eax*4+0x87c2a8]，读同一数组元素并传给 0x7cda63 的 KERNEL32!LeaveCriticalSection。
- 无 0x87c584、无 b78b 全局引用。

## 全 .text 引用集合与交集

detail 复核后的引用站点和函数入口集合：

- 0xb78b8c：4 个站点，3 个入口，0x7cf77f、0x7cf7e8、0x7cfb13。
- 0xb78b94：16 个站点，7 个入口，0x7cf6b1、0x7cf77f、0x7cf7bd、0x7cf7e8、0x7cfb13、0x7cfe1c、0x7cffc8。
- 0xb78b98：13 个站点，7 个入口，与 0xb78b94 入口集合相同。
- 0xb78b9c：17 个站点，10 个入口，0x7c93e8、0x7c946e、0x7cf6b1、0x7cf77f、0x7cf7e8、0x7cfe1c、0x7cffc8、0x7d0f45、0x7d107d、0x7d3374。
- 0x87c2a8：4 个站点，3 个入口，0x7cd989、0x7cd9f5、0x7cda56。
- 0x87c584：5 个站点，4 个入口，0x7c946e、0x7cf6b1、0x7d0f45、0x7d3374。

关键交集：0xb78b8c、0xb78b94、0xb78b98、0xb78b9c 中每一个与 0x87c2a8 的函数入口交集都为空。0x87c584 与 b78b 全局有 4 个共现入口，主要是 0x87c584 作为尺寸上界 cmp 与 0xb78b9c 作为 API 句柄参数同时出现；其中 0x7c946e 正是分派器，它先 cmp esi, [0x87c584]，再 push 9 调用 0x7cd9f5，然后调用 0x7cfb13，最后 0x7cda56。0x7cf6b1 中 0x87c584 在 0x7cf762 和 0x7cf778 被读写，0xb78b9c 在 0x7cf6ca 被写为 VirtualAlloc 类 API 返回值，并在后续 push 作为句柄使用，静态角色不同。

## E8 入站复核

纯字节 E8 rel32 扫描与 disasm_lite 结果一致，均为：

- 0x7cfb13 入站 3
- 0x7cd9f5 入站 55
- 0x7cda56 入站 71
- 0x7c9442 入站 2
- 合计 131

本轮采用 skipdata 后 lite 与 E8 口径差异为 0；先前无 skipdata 时出现的差异来自线性扫描在数据字节处失同步，不是估计值。

## 正反控自测

正控全部非零：0x7cfb13 函数体指令数 275；全局引用站点合计 59；E8 入站合计 131；IAT 符号解析数 369；lite 指令数 1394300；detail 复核引用 59。

负控全部为零：错锚加减 1 和加减 2 合计 0；五种 deadbeef 或哨兵模式命中合计 0。

## 判定

- H1 同池共享元数据：部分表面支持但不能成立为同池判据。确实存在 0x87c584 与 b78b 全局的入口共现，且 0x7cfb13 内写回 0xb78b8c；但 b78b8c/94/98/9c 与 0x87c2a8 的入口交集为空，0x87c584 与 0xb78b9c 的共现是尺寸上界比较与 API 句柄传参两种角色，而非同一池元数据字段。
- H2 分池独立元数据：强支持。两条路径直接调用集合无交集；0x7cfb13 使用 b78b94 容量、b78b98 块基址、b78b8c 空闲游标，按 16 字节对齐与 32 位 bitmap 字布局扫描并写回 b78b8c，无同步 IAT；0x7cd9f5/0x7cda56 使用 0x87c2a8 的 4 字节索引数组，只做判空和地址传递，配合 InitializeCriticalSection、EnterCriticalSection、LeaveCriticalSection，写回目标不是 b78b 指针。1016 只约束短分配快路径分派，不在 0x7cd9f5 内约束临界区数组索引。
- H3 静态不可判：部分成立。0xb78b8c/94/98/9c 位于 .data 未初始化尾部，运行期对象字段只能由后续动态取证确认；0x7cd9f5 函数体内没有数组索引上界比较，索引上界静态不可判，需 win-main 动态证据。

综合结论：本轮进一步巩固 H2 分池判定；H1 的共现只是调用方分派与 API 句柄复用，不能推翻字段级分离；H3 仅限未初始化初值和临界区数组索引上界仍缺动态证据。

## 仍缺 win-main 动态证据

- 需要启动 gamemd.exe 并采样 0xb78b8c/94/98/9c 的运行期初值、容量与链指针，确认 b78b94 是块数、b78b98 是 20 字节块基址、b78b8c 是空闲游标或空闲块头。
- 需要观察 index 9 或真实调用参数下的 0x87c2a8 数组元素，确认 0x18 字节 CRITICAL_SECTION 对象写回位置和 0x87c584=1016 是否在其他调用点间接限制 index。
- 需要在临界区保护下采样 0x7cfb13 快路径的 bitmap 位、块分配和 b78b8c 写回序列，确认 bitmap 位与具体尺寸等级的映射。

## 产物

- forensic.py：一次性取证脚本
- evidence.json：结构化证据
- raw_results.json：完整原始结果
- forensic_run.log：脚本运行日志
