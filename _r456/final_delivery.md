# R456 最终交付摘要（2026-12-06）

## 主攻问题与可区分观察
问题：0x7CF821 写回 [ebp-0x10] 的 0x204/0x144 合成地址，经 0x7CF97A/0x7CF986 读出、0x7CF97D/0x7CF989 以 lea ecx,[ecx+edi*8] 二次索引后，写 [edx+4]/[edx+8] 是否构成 prev/next 双向链修补；二次索引的 ecx 和 edi 是否同源、同边界。
区分观察：0x7CF821..0x7CF97A 间 [ebp-0x10] 有无覆盖；目标链是否与同函数 0x7CF89A/0x7CF8A8、0x7CF959/0x7CF965 的严格交叉写同构。

## 三卡结果
- 任务 2507（work/cn:hy4flash-free，请求 80 轮、实 12 轮，无 OVERTIME）：判 H3 静态边界。目标链 0x7CF983/0x7CF98C 与 0x7CF98F/0x7CF995 不构成严格交叉写；同函数两组已知链修补成立；0x7CFA0C dec [eax] 仅字节层引用计数/对象头递减证据。交付 _r456/cardA_evidence.txt、cardA_summary.md。
- 任务 2508（work/cn:hy4flash-free，请求 80 轮、实 17 轮，无 OVERTIME）：判 H1 同源数组。0x7CF97A/0x7CF986 的 ecx 来自 0x7CF821 写回的 [ebp-0x10]；edi=clamp((ebx>>4)-1,0x3f)；8d0cf9 全 .text=4。交付 _r456/cardB_evidence.txt、cardB_summary.md、_cardB_forensics.py。
- 任务 2509（work/cn:deepseek-v4.1-flash 审计，请求 65 轮）：wait 超时未完成，未取得交付物；按免费模型优先规则以任务 2510（work/cn:hy4flash-free 审计，请求 65 轮、实 13 轮）同卡重跑并回收，无 OVERTIME。2510 确认：卡A H3 未被反证；卡B H1 主结论未被反证，但 +4 字段“可读取值且后续被当指针用”的双语义需风险注记；两者可同时成立，因判定层次不同。交付 _r456/audit_recheck.md。模式 A 字节统计口径 661/605/596 与卡A 自报 665 不一致，仅为统计口径差异，不升格语义。

## 主会话独立复算（规则 D）
- EXE SHA-256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476。
- 锚点 VA 对齐：894df0@0x7CF821、8b4df0@0x7CF97A/0x7CF986、8d0cf9@0x7CF97D/0x7CF989、891a@0x7CFA06、ff08@0x7CFA0C 均命中；错锚 VA+1/VA+0x10 为 0；DEADBEEF 与 894f05 反控命中 0。
- 字节统计：8d0cf9 .text=4（0x4565AD/0x45660D/0x7CF97D/0x7CF989）；8b4df0 .text=31；891a filewide=37/.text=35；ff08 filewide=173/.text=151；模式 A 按 0..12 闭区间独立复算=661（卡A 665 属口径差异）。
- 局部反汇编 0x7CF7E8..0x7CFB20 共 268 条指令；[ebp-0x10] 在 0x7CF821..0x7CF99C 仅 3 次触摸（1 写 2 读），无 call、无 push/pop 别名覆盖。
- 四组交叉写复核：0x7CF89A/0x7CF8A8 与 0x7CF959/0x7CF965 为严格交叉写；0x7CF983/0x7CF98C 与 0x7CF98F/0x7CF995 不满足。

## 裁定与边界
- 静态闭合：二次索引基址同源，edi 索引边界可追；步长 8 编码本函数两处、全 .text 四处，非本函数专有。
- 静态边界 H3：目标链是否为 prev/next 双向链修补未能静态区分；+4 字段具双语义风险（读值后续被当指针用）；运行期对象身份、节点大小、分配器与函数指针语义一概不升格。
- 转新目标：0x7CF821 二次索引链已取得新独立证据，下一轮转 0x7CF98F/0x7CF995 写回后一致性检查与 0x7CF9A0/0x7CF9AC 位图写入关系；连续两轮无新增独立证据即再转新目标。

## 纪律
- 四件套 wx 备份+旧 sha/CR 断言+一次性写入+回读校验；re-tool compact_context round=456 成功；五项 CR OK（1081/137/337/0/2952），看板 262 行。
- 未改 EXE/FACT_INDEX/DISC_RECHECK；未启动 gamemd.exe；未对整段 .text detail 反汇编；收口无孤儿静态取证进程。任务 2509 等待曾在后台残留，已停止对应 wait 包装任务；审计最终交付以 2510 为准。
