# R292-C — R292 两张执行卡结论的只读跨家族审计

## 身份与任务

你是只读跨家族审计员。工作目录 /home/t628/projects/ra2-campaign-forge。不要修改任何文件。一次命令完成全部审计，结论必须是逐条可复算的核对意见，不接受卡报告原文作为证据。

待审计产物：_r292/slot_semantics/cardA.py、cardA.txt、cardB.py、cardB.txt。只读语料：_r281_lead/insn.tsv；二进制 ra2bench/gamemd.exe。工具 python3 + pefile + capstone。防 OOM 硬红线同上，全段只用文本扫描，detail 只开小窗口。

## 待审计要点（逐条给 PASS/FAIL/INCONCLUSIVE 与实测值）

A1. cardA T1：0x7b5230 的 mov [mem],imm 是否仅 4 条且 imm 全为 0，虚表区立即数写为 0？函数 108 条、出口 0x7b532e 是否成立？用 insn.tsv 连续行独立计数。
A2. cardA T2：0x7b5230 内直接 call 是否确为 6 条且目标如报告所列？callee 深度2 有无 this+0 虚表写？
A3. cardA T4：全语料 0xabfda0 引用 29 条、+0x28 写站点 0、0x5d5bba 排除理由是否成立？给出你自己统计的数字。
A4. cardA Q1/Q2 的 H2 裁决是否从其证据充分推出？有没有把读/比较误当写、或把内存操作数当寄存器名的问题？

B1. cardB T1：slot2 0x5d8730 是否 73 条 / 2 直接 call / 1 间接 call / 2 ret？slot0 0x5d8900 是否 24 条 / 2 直接 call / 0 间接 / 1 ret？slot1 正控是否 31 条 / 2 ret？
B2. cardB T2：slot2 是否访问 +0x28 为 0、allocator 集合命中 2 个 call 地址；slot0 是否写 vtable 0x7eed40、Items/Count 为 0、Capacity 未写？
B3. cardB T3：PE 48 字节窗口与 insn.tsv 是否逐字节一致？虚表 8 dword 顺序是否与报告一致？
B4. cardB T4：call 0x5d8730 / 0x5d8900 / 0x5d8550 全语料是否均 0 条？卡片声称 0x5d8731 非指令起点的反控是否无效（push ebx 1 字节）？
B5. cardB T5：slot2 的 H1（按字面有 allocator call）与 slot0 的 H3（写 vtable + Items/Count）裁决是否过度声称？"疑似"措辞是否恰当？

## 纪律

- 不修改任何文件；一次命令输出全部审计点；卡面与输出禁止反引号。
- 不得追查 harness/server.py/re_guardian.py/re-tool 源码或历史轮次取消原因。
- 所有数字先实测再填，无法确认的点明确写 INCONCLUSIVE。
