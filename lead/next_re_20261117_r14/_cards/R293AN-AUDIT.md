# 卡 R293AN-AUDIT · 跨家族只读复核：全局双 vptr 写链与 S8 caller ecx 来源

## 角色
只读审计员（audit），申请 50 轮。只读取证据与现有产物，不写仓库文件，不派发子任务。

## 审计对象
- _r293/r293an/cardA/report.txt 与 summary.json（0x40d1b2 全局 vptr 写点窗口）
- _r293/r293an/cardB/report.txt 与 summary.json（S8 五目标 caller ecx 来源）
- _r293/r293an/lead_recalc/summary.json（主会话独立复算）
- _r293/r293ah/EVIDENCE_R293AH.md 与 _r293/r293am/EVIDENCE_R293AM.md（历史基线）

## 审计清单（一次命令给出全部）
1. 验证 0x87f7e8+0x5518=0x884d00 的十六进制算术，及 insn.tsv 中 0x40d1b2 裸字节 c705e8f7870064197e00 与紧邻 0x40d1bc 裸字节 c705004d88005c197e00 是否真实存在；若存在，cardA 若判 0x40d1b2 后无第二 vptr 写则判 REFUTED。
2. 验证三处控制构造点 0x40d295、0x5bda4a、0x5be0ad 绝对裸字节 64197e00 与 0x40d29b、0x5bda68、0x5be0b4 的第二写 5c197e00 是否与报告一致；计数字节模式 c705/c703/c706/c745 各 1 条是否成立。
3. 独立复算 S8 五目标 E8 caller 数（注意 TSV 裸字节为十六进制字符串，E8 rel32 须按小端解析：disp=int.from_bytes(bytes.fromhex(raw[2:10]),'little')，目标=va+5+disp），核对 1/2/4/2/18 与总和 27；若报告使用大端解析导致零 caller，判 INVALID。
4. 对 27 个 S8 caller 中至少 4 个抽样（必含 0x40afa5、0x4d3c9c）验证前 12 条内最近 ecx 写者为 mov ecx,0x87e8b8（裸字节 b9b8e88700）；同时验证 S7 目标 0x5bda80 至少一个 caller 最近 ecx 写者为 b9e8f78700。
5. 对主会话 lead_recalc 的 EXE/TSV SHA256、1392706 行数、0x7e195c 32 槽 dword、槽 18/19/23/24/26/28 值逐项独立复算。
6. 每项给 CONFIRMED / REFUTED / UNVERIFIABLE，附实测数字与来源文件行号；不得只给结论。最终给全局裁决：全局实例是否与三处构造同型双 vptr、S8 是否可断言由 0x87e8b8 对象触发。

## 纪律
只读，一次命令完成全部审计输出；不逐条磨预算。禁止照抄子代理结论，所有数字须独立复算。产物：仅 stdout 审计报告。最后一行 DONE。
