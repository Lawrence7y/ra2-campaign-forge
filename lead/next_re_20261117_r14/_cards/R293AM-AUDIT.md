# 卡 R293AM-AUDIT · 跨家族只读复核：家族虚表窗口与两族 ecx 目标集合

## 角色
只读审计员（audit），申请 50 轮。只读取证据与现有产物，不写仓库文件，不派发子任务。

## 审计对象
- _r293/r293am/cardA/report.txt 与 summary.json（家族窗口 imm32 写点取证）
- _r293/r293am/cardB/report.txt 与 summary.json（两族 ecx E8 目标集合）
- _r293/r293am/lead_recalc/summary.json（主会话复算）
- _r293/r293al/cardA/summary.json 与 _r293/r293ak/cardA/summary.json（历史基线）

## 审计清单（一次命令给出全部）
1. cardA 的 12 窗口 payload 与 imm32 小端字节是否自洽（例如 0x7edff4 -> f4df7e00）；已知写点 0x5c197e00 四条是否与 insn.tsv 实际行一致。
2. cardB 结论 separate 是否可靠：其 P7/P8 模式字符串长度是否足以匹配完整 b9 imm32 五字节指令；load7/load8 全零与 TSV 实际 b9e8f78700=3691 条、b9b8e88700=28 条是否矛盾；若矛盾，判 cardB 结论 INVALID。
3. lead_recalc 的 S7=212、S8=5、交集=0、callers_42d170=18 是否与 0x7e195c 32 槽 dword 及 0x42d170 存在性自洽；独立抽样复算至少 2 条：从 insn.tsv 中验证 0x40afa0 的 b9b8e88700 及 0x40d190 的 b9e8f78700，并验证 0x4d3c9c 的 E8 rel32 解析到 0x42d170。
4. 检查 cardA 的 DATA ONLY 结论是否与 lead_recalc 不冲突（家族窗口无写点；0x7e195c 有四条写点）。
5. 对每项给 CONFIRMED / REFUTED / UNVERIFIABLE，附实测数字与来源文件:行号；不得只给结论。

## 纪律
只读，一次命令完成全部审计输出；不逐条磨预算。禁止照抄子代理结论，所有数字须独立复算。产物：仅 stdout 审计报告。最后一行 DONE。
