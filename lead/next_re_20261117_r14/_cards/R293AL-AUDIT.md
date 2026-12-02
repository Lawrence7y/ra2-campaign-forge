# 卡 R293AL-AUDIT · 跨家族只读审计：虚表数组与 ret 边界结论

## 角色
审计员（audit），申请 50 轮，只读复核，不得修改任何既有文件。

## 待审产物
- _r293/r293al/cardA/report.txt 与 summary.json
- _r293/r293al/cardB/report.txt 与 summary.json
- 调度卡 lead/next_re_20261117_r14/_cards/R293AL-A.md 与 R293AL-B.md

## 任务（一次命令完成）
1. 复核两卡的 EXE/TSV SHA256、TSV 行数、pefile 段表是否一致且与卡面基准相同。
2. 独立从 EXE 原始字节复算六个目标对齐 dword 出现计数与分布：0x6d0a20=3、0x4f45b0=9、0x5bdab0=1、0x565aa0=8、0x565bc0=8、0x693060=2，全部 .rdata、非对齐偏移 1/2/3 零命中；核对 0x7e195c 32 槽目标槽号 18/19/23/24/26/28 与 0x7edff4/0x7f10d4 家族表窗口。
3. 独立从 TSV 复算 0x87f7e8/0x87e8b8 的 b9 imm32 装载计数 3691/28、c705 全局写 1/0、写锚点 0x40d1b2 字节 c705e8f7870064197e00；复算最近前驱 ret 近似边界交集 10 个地址及逐项 f7/b8 计数。
4. 审查 cardB 的 13 个目标判定：是否全部为 TSV 中真实 ret 类指令边界，是否无直接 E8/E9 落点，是否 AMBIGUOUS 合理；特别复核负控 0x4d42ec 被标为 NOT_TSV_BOUNDARY 失败是否因卡面负控假设错误而非产物数据错误。
5. 结论用 CONFIRMED / PARTIAL / REFUTED 分类，逐条给出可复算数字；不得照抄子代理报告。所有产物只写 _r293/r293al/audit/audit_report.txt 与 audit_summary.json，最后一行 DONE。

## 纪律
只读静态取证，不启动 gamemd.exe，不修改仓库既有文件，不整段 detail 反汇编；一次 python3 here-doc 完成全部审计与正反控。数字实测，不预估。
