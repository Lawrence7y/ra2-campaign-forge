# R293AL 延迟审计补充（R293 compact 之后收到）

说明：任务 1283 在 R293AL `compact_context` 收口后才完成回收，因此上一轮摘要中“审计无产物”的记录按当时状态成立，但已被本补充更新。四件套与 COMPACT_STATE 不再回改；后续引用以本补充为准。

## 1. 审计卡实际回收
- 任务 1283，角色 audit，family deepseek，provider/model `magpie-anthropic/work/cn:deepseek-v4.1-flash`，申请 50 轮，实跑 30 轮，耗时 9.98 分钟，**[OVERTIME: 9.98′ vs 8.0′]**。
- 产物：`_r293/r293al/audit/audit_report.txt`（290 行）、`_r293/r293al/audit/audit_summary.json`。
- 按 §2.12 规则 D，审计结论未直接采信；主会话另写 `_r293/r293al/audit_recalc.py` 独立复算，结果 **16 PASS / 0 FAIL**。

## 2. 主会话复算确认的审计要点
1. 审计产物存在，二进制/TSV 基线仍为 EXE `73201cc0…3476`、TSV `3677ef4c…d6e`、1,392,706 行。
2. `b9e8f78700` 原始字节出现 **3693** 处，`insn.tsv` 指令边界命中 **3691** 处；差值恰为 2 处，位于 `0x480ffe`、`0x4b0ffc`，两者在 TSV 中被切成 `.byte b9` / `.byte e8` 等解码失步形态。
3. `b9b8e88700` 原始字节与 TSV 命中均为 **28**。
4. 失步点前的真实序列为 `push ecx; mov ecx, 0x87f7e8`：审计指出的 `0x480ffd`、`0x4b0ffb` 是 `push ecx` 地址；后续 `mov` 指令本身在 `0x480ffe`、`0x4b0ffc`，TSV 未形成该 5 字节 `b9` 指令。
5. `0x4d42ec` 是 `0x4d42eb` 单字节 `c3` 后的真实下一条 TSV 指令，字节 `8d8e9c000000`（lea）；旧卡面“非 TSV 边界”负控假设错误，最终卡 B 已改为“非 ret 指令边界”负控 PASS。
6. 最终卡 B 目标集合为 10 处，`TRUE_BOUNDARY=10`；最近前驱 ret 分组仍为 1399/21 边界，交集 10 处且逐项计数与卡面一致。
7. 两全局对象地址 `0x87f7e8`、`0x87e8b8` 均落在 `.data` 的 BSS 区（超出 `SizeOfRawData`），因此不能用 `.data` 静态初值作为两族区分轴；此前若引用 `0x310030 / 0x409` 作为该轴，应撤回。

## 3. 对 R293AL 结论的影响
- 核心结论不变：六目标在 `.rdata` 的对齐出现仅固化虚表数据用途；10 处 ret 为真 ret 类指令边界但无 E8/E9 落点；两族画像按 TSV 口径 3691/28 与 c705 写 1/0 可区分但不完全互斥。
- 需要订正的表述：
  - “3691”应明确标注为 **TSV 指令边界口径**；原始字节口径是 **3693**。
  - 任何 `data_init_f7=0x310030 / data_init_b8=0x409` 的静态初值区分轴均不可再引用。
  - `AMBIGUOUS` 一类标签若继续使用，建议拆成二维：`BOUNDARY_TRUE / ENTRY_UNPROVEN`，避免被读成边界可疑。
- 未启动 gamemd.exe、未动态采样、未整段 detail 反汇编；无孤儿取证进程残留。
