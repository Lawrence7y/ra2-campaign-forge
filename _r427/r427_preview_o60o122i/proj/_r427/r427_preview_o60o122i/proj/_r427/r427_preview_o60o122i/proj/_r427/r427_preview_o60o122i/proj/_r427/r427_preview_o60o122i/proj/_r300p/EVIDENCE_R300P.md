# R300P 静态本体证据 — 0x7c9442 两调用者入参来源与 0x87bf50 区间 PE 结构检验

## 0 问题与判据

问题 A：R300O 证明 0x7c9442 严格体的 E+4 是未修改入参。本轮追至该体的两个直达调用者 0x7c943a 与 0x7c8e1d，问 E+4 在各调用者处是体内物化值还是调用者自身的未修改入口参数。H1 表示至少一个调用者体内物化；H2 表示两者均传自身未改写入参。判据：严格 ret 边界体、逐指令栈深记账、槽内写入检查、PE 字节锚点。不推断运行期值或可达性。

问题 B：四个锁助手调用者用 cmp eax,0x87bf50 / cmp eax,0x87c1b0 界定 eax，再 sub ecx、sar eax,5、add 0x1c 导出索引；差值 0x260=19×0x20。问该地址区间在 PE 静态映像中是否有可见的重复初始化结构。H1 表示存在与 19 个 stride-0x20 元素一致的重复非零静态表；H2 表示基本为零填充、无静态表支撑。判据：PE 段映射、20 个 stride dword、0x260 跨度非零字节计数、TSV 代码引用。不推断运行期内容或分配行为。另记录静态与运行时的口径区别：0x7cb390 起有运行时初始化循环写入各 stride 槽，但这不改变静态 PE 字节裁定。

语料：TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，1392706 行；PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，ImageBase 0x400000。未启动 gamemd.exe，未对整段 .text 开启 detail 反汇编，无孤儿进程。

## 1 任务与轮次

| 卡 | 任务号 | 模型 | 实际轮次 | 交付物 | 判词 | 备注 |
|---|---|---|---|---|---|---|
| A | 1819 | work/cn:hy4flash-free | 8 | _r300p/cardA/{result.txt,SUMMARY_A.md} | H2 | 无 OVERTIME |
| B | 1820 | work/cn:hy4flash-free | 1 | _r300p/cardB/{result.txt,SUMMARY_B.md} | H2 | OVERTIME 12.27' 对 8.0' 预算；产出自早期后台探索完成，未重跑 |
| AUD | 1821 | work/cn:hy4flash-free | 18 | _r300p/audit/{AUDIT.txt,AUDIT_SUMMARY.md} | AUDIT_FINAL PASS | 无 OVERTIME |

审计 C1 至 C10 全 PASS，两判词与执行器一致；主会话规则 D 31/31 PASS（_r300p/lead/lead_recompute.py 与 lead_recompute.txt），审计结论经独立复算后才采信。

## 2 问题 A：两调用者均传未改写入参，H2

0x7c9442 有且仅有两个解码直达调用：0x7c8e1d(e820060000) 与 0x7c943a(e803000000)；负控 0x7c9443 零命中。PE e8 rel32 流式字节扫描在 .text 同样得到 2 命中与 0 命中。五个 PE 字节锚点全匹配：0x7c9430=ff35c482b700ff742408e803000000、0x7c8e1d=e820060000、0x7c9442=837c2404e0、0x7c945d=ff742404e88272000085c059、0x7c946d=c3。

调用者 0x7c943a 在严格体 0x7c9430..0x7c9441：0x7c9430 push [0xb782c4] 后深度 4；0x7c9436 push [esp+8] 在深度 4 处取值，等于体入口 [esp+4]；0x7c943a call 时深度 8，故被调 E+4 正是该入口参数。出口两次 pop 后深度归零。

调用者 0x7c8e1d 在严格体 0x7c8e17..0x7c8e24（前一体 0x7c8e16 ret 定界，全体 14 字节 6 行）：0x7c8e17 push 1 后深度 4；0x7c8e19 push [esp+8] 在深度 4 处取值，等于体入口 [esp+4]；0x7c8e1d call 时深度 8。出口两次 pop 后深度归零。两体内均无对该入口槽的写入，也无 load、算术链或 callee 返回参与物化。判 H2，不推断运行期值。

## 3 问题 B：静态 PE 区间无重复表，H2

PE 段表：.data VA 0x812000 raw 0x412000 size 0x6c000；0x87bf50 映射 raw 0x47bf50，0x87c1b0 映射 raw 0x47c1b0。0x87bf50 处 32 字节为 e08bb70000000000e08bb7000101000000000000000000000010000000000000；负控 0x87bf40 前导槽为字符串字节 2e3f4156...，0x87c1b0 全零。

从 0x87bf50 至 0x87c1b0 含端点的 20 个 stride-0x20 dword：仅 slot 0 非零（0xb78be0），slot 1 至 19 全零。0x260 字节跨度仅 13 个非零字节，全部落在首个 32 字节记录内。因此静态 PE 映像中不存在与 19 个元素一致的重复初始化表，判 H2。

TSV 精确引用：0x87bf50 三处（0x7cb392 mov eax、0x7cb3fd mov ecx、0x7cb44f mov ecx）；0x87c1b0 两处（0x7cb406、0x7cb458 的 cmp eax）；0x87c2a8 四处全部在锁助手体（0x7cd991、0x7cd9fc、0x7cda04、0x7cda5c）。两个校验调用者体均为 mov ecx,0x87bf50 / cmp eax,0x87c1b0 / sub ecx / sar 5 / add 0x1c。

运行时口径区分：0x7cb390..0x7cb3ab 有初始化循环，将 eax 从 0x87bf50 以 0x20 步进写入 dword [0xb78bc4]+ecx，写限 0x87c1d0，另有以 0x87bf60 为基址的置位循环。这是运行时初始化行为，解释静态零填充区间为何在运行期可被填充，但不改变本问的静态 PE 字节裁定。不推断运行期值与可达性。

## 4 审计与主会话复算

审计 1821 报 C1 至 C10 全 PASS、AUDIT_FINAL PASS；AUDIT.txt sha256=7bb8c1a7f70d6d356bdb3b059c6231a1d4978df513f1c35e6c109e44127f9395。主会话 _r300p/lead/lead_recompute.py 独立复算 31/31 PASS：两输入哈希与行数、六产物格式、两调用与负控、PE e8 扫描、五字节锚点、两函数体逐行与 push 槽、PE 段映射与 stride 计数、三引用计数、运行时初始化循环、两判词。所有审计结论经复算后才采信。

## 5 写入与边界

开局看板 255 行，未触发归档阈值。R14_COMMON §2.548、台账 §1598、LEAD_LOCK AY、STATUS_BOARD R300P 按 wx 独占备份、旧 sha256 与 CR 断言、一次性写入与回读校验追加。门禁与 FACT_INDEX 未改；未启动 gamemd.exe；无整段 detail；无孤儿进程。
