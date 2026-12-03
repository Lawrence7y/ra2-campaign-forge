# R295G-C — R295G 静态证据跨家族只读审计

## 身份与任务

你是只读审计员。工作目录 /home/t628/projects/ra2-campaign-forge。不得修改任何文件、门禁、台账、锁、看板、产物脚本或报告。只允许读取与复算。一次命令输出全部结论与证据，禁止逐条命令磨预算。

审计对象：_r295g/a/cardA.txt、_r295g/b/cardB.txt、源脚本 _r295g/a/cardA.py、_r295g/b/cardB.py，语料 _r281_lead/insn.tsv，二进制 ra2bench/gamemd.exe。只读检查，不做任何动态取证。

## 待审计命题

P1. 卡 A 函数入口 0x5c1470、入口至 0x5c152b 共 63 条指令、直接 call 0x5c5a80。
P2. 入口至调用点仅 1 条支配性 ebx 定义写：0x5c147e 字节 33db xor ebx,ebx，常量 0；调用点 0x5c1527/0x5c1528 两个 push ebx 均为 (0,0)。
P3. 卡 A 声称 19 个命中 PE 窗口 19/19 一致，正反控与 6 个自测项全 PASS。
P4. 卡 B 三体 0x5c5a30/0x477be0/0x5c5a80 完整函数窗各有 1 条 call 0x7c8e17，地址 0x5c5a65/0x477c15/0x5c5ab5。
P5. 三个调用点后各有 mov dword ptr [esi+4],eax 写回，地址 0x5c5a6d/0x477c1d/0x5c5abd。
P6. 同函数与一层 callee 0x7c8e17 入口到首 ret 窗内，对 esi+4 的读取数为 0；H2 裁决成立。
P7. 卡 B 最终报告 PE 窗口 56/56，TSV 存在 55，一致 55，不一致 0，唯一 TSV 缺失为反控 0x83efd0（.data）。
P8. 报告文件均为 LF、无反引号；脚本文件含反引号仅为注释语言标记，不影响卡面纪律。

## 复核要求

- 一次 Python 脚本完成：从 insn.tsv 文本读取必要行，PE 原始字节复核关键地址，检查报告/脚本 LF、CR、反引号计数与自测行。
- 防 OOM：不得对整段 .text 开 capstone detail 全量 disasm；只允许小窗口（每条 <=64 字节）单独反汇编。
- 每个命题给 PASS / REFUTED / UNCERTAIN，并附最少一条可复算证据（地址+字节+指令或计数）；结论必须能由主会话独立脚本复算。
- 最后一行输出 JSON 汇总，键为 P1..P8，值为 PASS/REFUTED/UNCERTAIN。
