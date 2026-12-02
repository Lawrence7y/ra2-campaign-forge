# 卡 R293AO-AUDIT · 跨家族只读复核：0x40d1b0 回调链与 0x7e1964 虚表槽

## 角色
只读审计员（audit），申请 50 轮。只读取证据与现有产物，不写仓库文件，不派发子任务。

## 审计对象
- _r293/r293ao/cardA/report.txt 与 summary.json
- _r293/r293ao/cardB/report.txt 与 summary.json
- _r293/r293ao/lead_recalc/report.txt 与 summary.json
- _r293/r293an/EVIDENCE_R293AN.md 与 _r293/r293am/EVIDENCE_R293AM.md 历史基线

## 审计清单（一次命令给出全部）
1. 独立复算 EXE/TSV SHA256、1392706 行数、pefile 段表，检查 0x40d1b2/0x40d1bc 裸字节按节表换算文件偏移是否唯一存在；若主会话或卡 A 使用错误固定偏移公式判 REFUTED。
2. 独立复算 0x40d1a5 至 0x40d1fe 窗口全部指令、直接 E8/E9 落入该窗口的 caller 数（应为 0）、0x40d1b0 作为 imm32 的全部出现（应只有 push 0x40d1b0 一处）、0x7c978a 直接 E8 caller 数。
3. 独立复算 0x7e195c 32 槽与 0x7e1964 16 槽原始 dword，16/16 是否落在 .text 虚拟范围；槽 18/19/23/24/26/28 六个目标 E8/E9 直接调用数是否为 0。
4. 独立复算 0x7e1964 16 项逐项直接 E8/E9 调用数，至少抽 2 项非零 caller 验证 TSV 裸字节小端 rel32 解析；对 0x42d170 正控应为 18 个 E8 caller。
5. 检查 cardA/cardB 是否把 push 0x40d1b0 误称为已证实的间接调用点，是否把 0x7e1964 的静态直接调用夸大为运行期虚调用路径。若有，判 REFUTED 并给正确措辞。
6. 每项给 CONFIRMED / REFUTED / UNVERIFIABLE，附实测数字与来源文件行号；不得只给结论。最终全局裁决：0x40d1b0 是否仅静态登记为回调指针、0x7e1964 是否为可部分静态解出的代码虚表。

## 纪律
只读，一次命令完成全部审计输出；不逐条磨预算。禁止照抄子代理结论，所有数字须独立复算。产物：仅 stdout 审计报告。最后一行 DONE。
