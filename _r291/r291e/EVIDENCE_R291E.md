# EVIDENCE R291E — gamemd.exe 静态本体：间接调用收敛性 + RTTI COL 结构链

轮次：R291（main session 第 291 轮，R291E 子批）
日期：2026-12-02
取证范围：仅 t628 本机静态（PE 字节 + _r281_lead/insn.tsv 文本扫描）；无动态取证、无整段 detail 反汇编。

## 开局问题与判据

Q1：0x5d79d0 的 call dword ptr [edx+4] 能否静态收敛到唯一目标？
判据：若 edx 的静态定义路径给出 2 条以上不同 slot+4 值且皆可达 → 不可收敛（H2）；否则 H1。

Q2：0x806f28 是否为 std::type_info 风格的自定义 RTTI 节点？
判据：若存在稳定跨节点布局 + 基类链 + 类型识别路径的代码引用 → H1；无引用且布局不唯一 → H2；正控失败 → INCONCLUSIVE。

## 语料与正反面控制

- exe sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- insn.tsv sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，1392706 行
- ImageBase 0x400000；.text RVA/原始偏移 0x1000
- 正控：0x5d79d0 字节 ff5204 = call [edx+4]（已由 PE 与 TSV 双向确认）；0x7eed20 slot3/4/5/6 = 0x5d8110/0x5d87e0/0x5d8140/0x5d8160（与前轮一致）；0x806f28 +C=0x8307f0。
- 反控：0x5d8713 mov [esi],0x7eed20 是全局对象初始化，在调用点之后，不供给 edx；0x806ef0 首 dword 0x8307f0 与 0x806f28 结构不同；cardB T2 操作数级引用对已知锚点 0x806ef0/0x806f08 也为 0，正控失败，不得据无引用反推不存在。

## Q1 结论：H2 CONFIRMED（有界 6 元目标集，静态不可收敛）

调用点所在函数 0x5d7590（序言 81ec14010000 sub esp,0x114，末尾 ret 0x5d7cc8）。edx 数据流：
- 0x5d759a 8954246c mov [esp+0x6c],edx：保存入参 edx。
- 0x5d79b5 8b4c2478 mov ecx,[esp+0x78]：按 entry-relative 解析（含 push/ret-N 清理）为同一槽 -0xb0，正控 PASS。
- 0x5d79be 8b11 mov edx,[ecx]：edx 为对象虚表指针。
- 0x5d79d0 ff5204 call [edx+4]：间接调用 slot1。

六个可达调用者各写一个不同虚表常量，slot+4 由 PE 字节解析（小端四字节）：

| 调用者 | 虚表常量 | slot0 | slot+4 目标 |
|---|---|---|---|
| 0x5d7d5a | 0x7eeebc | 0x5d7ff0 | 0x5d8170 |
| 0x5d7d86 | 0x7eeeb0 | 0x5d8010 | 0x5d81b0 |
| 0x5d7db2 | 0x7eeea4 | 0x5d8030 | 0x5d81f0 |
| 0x5d7dde | 0x7eee98 | 0x5d8050 | 0x5d8230 |
| 0x5d7e0a | 0x7eee8c | 0x5d8070 | 0x5d8270 |
| 0x5d7e36 | 0x7eee80 | 0x5d8090 | 0x5d82b0 |

六个目标全部落在 .text 且为合法函数入口（push 0x40 等序言）。全语料 call dword ptr [edx+4]（字节 ff5204）共 187 处，0x5d79d0 在内；其他寄存器形态未混入。结论限定：目标集是有界且完全枚举的 6 元集合；静态不可收敛不等于运行时不存在；如需收敛到单一运行时目标须派 win-main 动态采样。

## Q2 结论：INCONCLUSIVE（结构弱支持自定义 RTTI，代码引用侧正控失败）

PE 原始字节（0x10 步长六节点布局）：

| 节点 | +0 | +4 | +8 | +C |
|---|---|---|---|---|
| 0x806ef0 | 0x8307f0 | 1 | 0 | 0xffffffff |
| 0x806f08 | 0x806ef0 | 0x806ed8 | 0 | 0 |
| 0x806f18 | 0 | 0 | 2 | 0x806f08 |
| 0x806f28 | 0 | 0 | 0 | 0x8307f0 |
| 0x806f38 | 0x806f18 | 0x806ed8 | 0 | 0 |
| 0x806f48 | 0 | 0 | 1 | 0x806f3c |

指针图仅有三条边：0x806f08 +0 → 0x806ef0；0x806f18 +C → 0x806f08；0x806f38 +0 → 0x806f18。0x806f28 与 0x806f18 之间无直接字段边。insn.tsv 全量扫描操作数级引用 0x806ec0..0x806f60 范围为 0 条，含已知锚点 0x806ef0/0x806f08 也为 0（正控失败：insn.tsv 不覆盖该引用形式或该段代码未被纳入语料）。偶发机器码字节模式命中为位移/immediate 巧合，已排除。

裁决：不能据无引用否定运行时使用；结构证据（sig=0、合法 +C 指针、0x10 步长重复布局、局部基类链）弱支持 H1，但缺类型识别路径证据，故 INCONCLUSIVE。缺证据类型：运行期 typeid 比较点、win-main 动态采样、周边初始化例程反编译、可能改写 dword 的重定位表。

## 主会话复算

独立脚本复算结果（不采信子代理结论）：
- exe/tsv sha256 双验一致。
- 六个虚表 slot+4 全部按 PE 字节重算一致（6/6）。
- call [edx+4] 操作数规范化后计数 187，唯一地址 187，含 0x5d79d0，字节全 ff5204。
- 0x806f28 及邻近节点字段、0 条操作数级引用、三条指针边全部重算一致。
- 语料 sha 与字节窗口逐字节一致；未开整段 detail=True；无遗留孤儿进程。

子代理用量：卡1124 hy4flash-free/exec 55/80 轮（报告和脚本 377/376 行），卡1125 hy4flash-free/exec 34/80 轮（报告 155 行）；审计卡1126 deepseek/audit 返回 cancelled（0 轮、35.12 分、[OVERTIME 35.12 与预算 30]），但报告文件 audit.txt 于 15:16 落盘（历史 card1122 同类模式：result killed、文件落盘）。主会话已对 P1..P8 全部 8 项逐条独立脚本复算（§2.12 规则 D），采纳其中 P5/P7/P8 的实质订正，见本文末尾"审计后订正"节。

## 产物索引

- _r291/r291e/cardA.py（376 行）、cardA.txt（377 行）
- _r291/r291e/cardB.py、cardB.txt（155 行）
- _r291/r291e/audit.txt（审计卡1126 result cancelled，报告文件已落盘并复算采纳）


## 审计后订正（card1126 报告落盘后主会话复算采纳）

审计卡1126 result 为 cancelled，但 audit.txt 已落盘。主会话独立复算后采纳以下订正；本文上文 Q2 及四件套 R14 §2.373 / 台账 §1426 / LEAD_LOCK AAE / 看板 R291E 中关于节点布局与"无直接边"的措辞以本节为准：

1. **撤回"六节点 0x10 等距"**：0x806ef0→0x806f08→0x806f18→0x806f28→0x806f38→0x806f48 相邻间隔实测为 0x18/0x10/0x10/0x10/0x10。0x806f38 不是独立节点，而是 COL 0x806f28 的 +0x10 字段 pCHD。
2. **撤回"0x806f28 与 0x806f18 无直接边"**：实测 dword[0x806f28+0x10]=0x806f18，dword[0x806f58+0x10]=0x806f48。两条 COL→CHD 直接字段边成立。
3. **Q2 裁决上调**：结构层面已确证为 MSVC 编译器 RTTI，不再称"自定义 RTTI 假设"。完整证据：COL 0x806f28 五 dword [0,0,0,0x8307f0,0x806f18]；pTD 0x8307f0 = {pVFTable 0x7f9594, spare 0, 内联名 .?AV?$DynamicVectorClass@PAVMultiplayerGameMode@@@@}；0x7f9594 slot0 0x7c8ab7 在 .text；虚表 0x7eed20 的 [-1] 槽 0x7eed1c = 0x806f28（另 0x7eed3c=0x806f58）。CHD 0x806f18 {numBase=2, pBCA=0x806f08}。insn.tsv 对 0x806000..0x806fff 全段操作数级引用 0 条、但对 0xabfda0=29 / 0x817f70=434 捕获正常，符合 [vftable-4] 隐式寻址的操作数级不可见性。**保留边界声明：运行时是否发生 typeid/dynamic_cast 比较在静态范围内不可判定，不得表述为运行时不存在。**
4. **cardA P3 附注**：cardA 报告第 115 行"esp at 5d79de (call)"地址标签笔误，调用点是 0x5d79d0，数值 -0x13c 不变；审计的绝对 ESP 线性模型在函数尾声不闭合（残差 0x28，cdecl memcpy 显式 add esp 与回边循环所致），但栈别名 -0xb0 的相对量 -0xc 位于无歧义直线区间内，P3 结论成立。
5. **cardB 证据卫生**：其第 80 行裸字节命中 insn=0x7892686 超出镜像可映射 VA，该条记录作废（本就未计入语义引用，对结论无影响）。

复算命令要点：pefile 直读 dword[0x806f28+0x10]=0x806f18、dword[0x7eed1c]=0x806f28；pTD 名称内联于 +8；TSV 单遍扫描 0x806xxx 操作数 0 条、对照 0xabfda0=29。审计 P1/P2/P4/P6 PASS 直接采信，P3 采信结论修笔误，P5/P7 撤回原误述，P8 证据强度上调。
