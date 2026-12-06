# R323I 静态本体证据：新增 rmcache 消费者虚表归因与低位全局数据流

## 待回答问题与区分判据

Q1（卡 A，任务 1953）：R323H 发现的七个新 rmcache 同族字符串体，是否真的写入 0x7ed94c 派生虚表或其他 DynamicVectorClass vptr，并通过同寄存器/同栈槽无覆盖留存的间接调用做槽分派？H1 要求至少一个 LINKED_TO_VPTR 行；H2 为零。区分观察是候选 vptr 精确 decoded/raw 命中与间接 call/jmp 的寄存器溯源，而不是仅凭 displacement +8。

Q2（卡 B，任务 1954）：对 0x87cb00/0x87cb08/0x87cb0c/0x87cb10/0x87cb14 的静态写入，是否在同一 ret 界体流入 0x87cba0/0x87cba4 设施？H1 要求同体且有同寄存器/同槽无覆盖数据流；H2 为零同体或零 FLOW。区分观察是严格体归属与保守 no-overwrite 追踪，而不是同一地址邻域。

## 语料完整性

三份语料 sha256 与调度卡一致：TSV 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e（1392706 行），PE 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，symbols 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688。主会话规则 D 28/28 PASS，见 _r323i/lead/verify.txt。未启动 gamemd.exe，未整段 detail 反汇编，未做动态工作，未改门禁、FACT_INDEX 或历史轮目录。

## Q1 判词 H2

- 以 symbols.json 中名称含 DynamicVectorClass 的 vfunc 为目标，按 PE 四字节对齐 dword 扫描得到 1884 个候选 vptr 地址；0x7ed94c 在候选集中。
- 七个严格体中的候选 vptr decoded 命中为 0、raw LE32 命中为 0；0x7ed94c 自身在七体内 decoded/raw 命中也为 0。PE 正控 0x7ed954 槽 +8 原始 e0cb5a00 仍指向 0x5acbe0。
- 七体内间接 call/jmp 共五条，全部在第一个体 0x595fa7..0x5962ff：0x5961bd ff12 call dword ptr [edx]，0x596249 ff1508127e00 call dword ptr [0x7e1208]，0x59625a ff1508117e00 call dword ptr [0x7e1108]，0x59626e ff1504117e00 call dword ptr [0x7e1104]，0x5962b0 ff10 call dword ptr [eax]。五条均 NOT_LINKED，无 LINKED_TO_VPTR。
- 因此七个新体只消费 rmcache 字符串族，不能被静态证据归为 DynamicVectorClass 槽分派消费者。主会话订正首轮输出中的临时正控显示差异：最终 result.txt 为 5/5 PASS。

## Q2 判词 H2

- TSV 全表精确操作数引用 18 行：低全局 12 行、设施 6 行。低全局写入包括 0x7cd65b 写 0x87cb14、0x7d4d3a 写 0x87cb08、0x7d5258/0x7d5283/0x7d5290/0x7d52a3 写 0x87cb00/0x87cb10、0x7d5262/0x7d52a8 写 0x87cb0c、0x7d52ae 写 0x87cb08；设施读取为 0x7d4892/0x7d48a9 读 0x87cba0 与 0x7d48de/0x7d4b96/0x7d5a32 读 0x87cba4。
- 严格体归属相离：低全局在 0x7cd65b..0x7cd661、0x7d4d24..0x7d4faa、0x7d4fcc..0x7d512f、0x7d5130..0x7d52b7；设施在 0x7d482c..0x7d4974、0x7d4b92..0x7d4bce、0x7d5a2e..0x7d5a67。BODIES_WITH_BOTH=0，SECTION 3 无 FLOW 链。
- 18 个引用地址、七个全局地址及体起点在 symbols.json 中精确命中与 0x400 邻近命中均为 0；设施仍为 UNNAMED。PE 字节核验 cited 18 / matched 18 / mismatched 0；.data 中 0x87cba0 原始 dword 为 0x78、0x87cba4 为 0x0a。

## 产物与轮次

- 免费执行卡 1953（magpie-anthropic / work/cn:hy4flash-free，请求 80 轮）：wait 报告 34 轮、14.68 分钟、[OVERTIME: 实测 14.68' vs 预算 8.0']；agent 自报实际轮次不可从静态脚本读取。交付 _r323i/cardA/evidence.py、result.txt、SUMMARY_A.md，report sha256 b9042e0e815d4a449d4c961344f300a7f5f45785f2a3370a3f90727d27858779，5/5 控制 PASS。
- 免费执行卡 1954（同模型，请求 80 轮）：wait 报告 8 轮、2.23 分钟、无 OVERTIME；agent 自报约 5 轮。交付 _r323i/cardB/evidence.py、result.txt、SUMMARY_B.md，report sha256 7290a721dd869b392541aaa3ea42c8d79badc153bca0fb161f133f7eae07b4e4，13/13 控制 PASS。两张卡的正文产物 CR=0、反引号=0；cardB 脚本自身含两个作为断言字面量的反引号，未写入卡面或摘要。
- 主会话复算：_r323i/lead/verify.txt 28/28 PASS，含语料哈希、候选数、五条间接指令、18 行低/设施引用体归属、两个伪全局零命中与控制计数。

## 排除与仍缺证据

- 已排除：七个新 rmcache 字符串体通过候选 DynamicVectorClass vptr 做 provenance-linked 分派；低全局写入经同一 ret 界体流入 0x87cba0/0x87cba4。
- 仍缺：七个体的精确函数命名与语义，0x7d482c 上层触发入口，以及任何运行期值；动态项继续留 win-main。本轮未提升任何 nearby anchor，未改门禁或 FACT_INDEX。
