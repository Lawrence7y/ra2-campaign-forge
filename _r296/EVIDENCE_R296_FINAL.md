# R296 静态本体证据 — 0x7c8e17 调用面与 [ebp+0x18] 回调归属订正

## 0 开局问题与判据

承接 R295 round20 的未取得项：分配器薄壳 0x7c8e17 下面真实体 0x7c8e25 的 [ebp+0x18] 间接调用被描述为「调用方提供的回调」。本轮问两问：

1. 两个已知 setter 0x5d8730/0x5d8590 调用薄壳时，哪条指令提供最终落入 [ebp+0x18] 的回调？H1 为固定函数对，H2 为调用方相关值。判据是调用点前实参建立指令和目标栈槽映射。
2. 全程序还有多少直接调用 0x7c8e17，是否共享同一回调值？H1 为有额外调用者且回调异构，H2 为只有两个 setter。判据是语料中 E8/E9 精确解码命中集合和 12 指令前窗分类。

## 1 子代理交付

- #1497 hy4flash-free/exec，卡 R296-A-CALLBACK，申请 80 轮，实跑 21 轮（246 秒，无 OVERTIME），交付 _r296/cardA_callback/evidence.py、result.txt、SUMMARY_A.md，裁决 CALLBACK_VERDICT CALLER_DEPENDENT。
- #1498 hy4flash-free/exec，卡 R296-B-CALLERS，申请 80 轮，实跑 25 轮（371 秒，无 OVERTIME），交付 _r296/cardB_callers/evidence.py、result.txt、SUMMARY_B.md，裁决 CALLER_SET_VERDICT EXTRA_CALLERS。
- #1499 deepseek/audit，卡 R296-AUD，50 轮上限，实跑 31 轮（740 秒，带 OVERTIME），交付 _r296/audit/AUDIT.md，AUDIT_FINAL PARTIAL；审计结论一律按规则 D 由主会话脚本复算，不直接采信。

## 2 主会话独立复算

脚本 _r296/lead296b/lead_recompute.py 一次流式扫描 1392706 行 TSV 并对引用地址逐条 PE 原字节回读，20/20 PASS；输出 _r296/lead296b/lead_recompute_stdout.txt。语料与二进制 sha256 分别与 3677ef4c1fca8792、73201cc021497c95 匹配。

### 2.1 关键订正：0x7c9442 不是 0x7c8e25 的桥

- 0x7c8e17 六指令实测字节 6a01 ff742408 e820060000 59 59 c3，push 1、push caller dword，然后 call 0x7c9442。
- 0x7c9442 的 ret 边界 16 条指令中直接 call 目标只有 0x7c946e 与 0x7d06e8，零 E8/E9 指向 0x7c8e25。R295 round20 中「tail-call 到真实分配体 0x7c8e25」的表述没有字节支撑，本轮订正为「薄壳尾调通用分配/重试桥 0x7c9442；0x7c8e25 是另一个由自己调用方供参的 grow/realloc 类函数」。
- 0x7c8e25 从 prologue 到第二个间接调用共 57 条指令，ff5518 call dword ptr [ebp+0x18] 出现在 0x7c8e62 与 0x7c8ea1。该栈槽属于 0x7c8e25 自己的第五栈参数，不能从 0x7c8e17/0x7c9442 的 setter 实参推导。

### 2.2 两个 setter 的实参建立

- 派生 0x5d8730：8b6c240c mov ebp,[esp+0xc]，8d04ad00000000 lea eax,[ebp*4]，50 push eax，e8c0061f00 call 0x7c8e17 @0x5d8752。
- 基类 0x5d8590：8b6c240c mov ebp,[esp+0xc]，8d04ad00000000 lea eax,[ebp*4]，50 push eax，e85c081f00 call 0x7c8e17 @0x5d85b6。
- 基类初始化分支 0x5d86cb 另有第三调用点 0x5d8704：c1e002 shl eax,2，50 push eax，e80e071f00；它来自既有 eax 而非栈参。
- 因此 setter 向 0x7c8e17 压入的是 4 倍容量/尺寸，不是函数地址；两个 setter 不共享固定回调。A 卡把lea 值称作「回调」属标签沿用错误，主会话订正为「薄壳第 1 栈参数 capacity/byte-count」。

### 2.3 全程序直接调用面

- 精确解码 E8/E9 命中 0x7c8e17 共 2832 处，全部 E8；伪目标 0x7c8e18 命中 0。三个 setter 调用点 0x5d85b6、0x5d8704、0x5d8752 均在集合内，其余 2829 处属额外调用者。
- B 卡局部窗口分类：immediate 1957、register-eax-untracked 443、ecx 110、edx 98、caller-arg 61、this 43、edi 35、source-not-in-window 32、esi 27、ebx 9、global-memory-load 9、ebp 8。STEP 4 distinct immediate 源字符串 171 个、distinct 全局地址 6 个。
- 六个全局源：0xabc554、0xaa1068、0xabed14（两处不同寄存器）、0xb1d2a0、0xb1d2f0。
- 立即数候选中没有符号表命名函数；不主张运行期身份。B 卡 12 指令窗对寄存器来源标记 untracked 是静态局部口径，不能外推为全局唯一来源。

### 2.4 审计规则 D 复算与订正

- 审计脚本 _r296/lead296b/audit_recompute.py 9/9 PASS：V5「首次 ret 前只有一次 [ebp+0x18] 调用」、V8「0x5d8704 属独立函数 0x5d86d0 且 0x5d86cb 是 5 个 nop」、V11「171 是源表达式数，数值立即数 133/137」、V12「6 条全局源表达式只覆盖 5 个不同地址」、V16「B 卡 H1 confirmed 与 A 卡 H1 refuted 标签冲突」均复算成立。
- 审计 D2/D7 追加脚本 _r296/lead296b/followup_recompute.py 6/6 PASS：0x7c8e25 的两个静态直接调用者 0x4015d2/0x734e93 均在调用前 68 20 8d 7c 00 push 0x7c8d20；0x7c8d20 的入口为 55 8bec，是真实函数入口但 symbols.json 无名。因此 0x7c8e25 的第五参在这两个静态调用中是固定 0x7c8d20，薄壳 0x7c8e17 的容量实参是另一条数据流，二者不可混记。
- 主会话此前 20/20 脚本中 V5/V8/V11/V12 复现的是卡片局部计数口径；按审计订正后，A 卡 SUMMARY_A 的「0x7c8e25 通过 2 次间接调用」在函数整体范围成立，但「首次 ret 前 2 次」不成立；B 卡 SUMMARY_B 的「171 个不同立即数 / 6 个全局地址」应订正为「171 个源表达式（数值 133/137）/ 6 条全局源表达式覆盖 5 个地址」。
- B 卡引用行计数：STEP 3 共 2832 个 CALLER 段、36816 条带缩进指令行、33984 条纯窗口指令行；审计给出的 33839 与任一主会话口径都不同，不采用其 SELFCHECK 算术质疑，只保留逐字节 0 失配的实测结论。

### 2.5 控制与纪律

- 正控：0x7c8e17 首字节 6a01 与 TSV/PE 一致；两个 setter 的 E8 调用与第三调用点均精确命中。
- 负控：0x7c8e18 不作为函数入口、零解码调用。
- 主会话逐地址 PE 回读 16 个关键引用地址，零不一致；A 卡 SELFCHECK 105/0，B 卡 SELFCHECK 36236/0。
- 未启动 gamemd.exe，未对整段 .text 开 detail=True，未改门禁/FACT_INDEX/四件套，后台等待命令收口时确认无遗留取证脚本。

## 3 净结论

- 0x7c8e17 是高频通用分配入口，不是 MultiplayerGameMode 专属 helper；2832 处静态直接调用证明其通用性。
- 0x7c9442 不是 0x7c8e25 的调用桥，R295 round20 的尾调表述已订正。
- setter 压入的是 4 倍容量尺寸，0x7c8e17 侧无固定回调；0x7c8e25 第五参在两个已知静态调用者中固定为 0x7c8d20，二者属不同函数、不同数据流。不主张运行期回调身份。
- 未取得：171 个源表达式与 5 个全局地址是否对应同一组运行时函数；0x7c8e17 与 0x7c8b3d 的释放器配对关系；0x7c8d20 的符号语义与调用协议。
