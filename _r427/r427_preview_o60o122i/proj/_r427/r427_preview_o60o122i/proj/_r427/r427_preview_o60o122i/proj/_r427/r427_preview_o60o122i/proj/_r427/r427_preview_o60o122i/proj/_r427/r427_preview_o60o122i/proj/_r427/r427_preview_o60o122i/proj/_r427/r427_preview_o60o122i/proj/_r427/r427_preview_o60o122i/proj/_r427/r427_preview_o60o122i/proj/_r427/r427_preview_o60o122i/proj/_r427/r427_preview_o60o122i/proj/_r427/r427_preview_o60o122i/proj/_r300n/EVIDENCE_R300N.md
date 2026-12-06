# R300N 静态本体证据 — 0x7d06e8 调用者结构与锁助手立即数分组

## 0 问题与判据

问题 A：0x7d06e8 的三个解码直达调用点是否共享同一压栈实参、同一调用后返回值消费，且每个严格 ret 界定体都带虚表字面写入或对象分配签名。H1 三项全成立；H2 至少一项不成立。判据为精确操作数 token、严格 ret 界体与 PE 字节锚点，不推断运行期可达性。

问题 B：锁助手 0x7cd9f5 与 0x7cda56 的非 9 前置立即数调用点，是否按立即数分组共享虚表字面写入或堆分配签名。H1 至少一个非 9 组有签名；H2 全无。判据为 8 行内有界回看最后可恢复立即数、严格体扫描与 PE 字节锚点。

语料：_r281_lead/insn.tsv（1,392,706 行，sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e）与 ra2bench/gamemd.exe（sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，ImageBase 0x400000）。未启动 gamemd.exe，未对整段 .text 开启 detail 反汇编，无孤儿进程。

## 1 任务与轮次

| 卡 | 任务号 | 模型 | 实际轮次 | 交付物 | 判词 |
|---|---|---|---|---|---|
| A | 1808/1811 | work/cn:hy4flash-free | 5/6 轮 | _r300n/cardA/{result.txt,SUMMARY_A.md} | H2 |
| B | 1809/1812 | work/cn:hy4flash-free | 20/40 轮 | _r300n/cardB/{result.txt,SUMMARY_B.md} | H2 |
| AUD | 1810/1813 | work/cn:hy4flash-free | 24/13 轮 | _r300n/audit/AUDIT.md | AUDIT_FINAL PARTIAL |

派单路径试验导致同一卡面被双次派发并写入同一产物目录，最终产物为最后一次写入（1811/1812/1813）。全部任务无 OVERTIME。审计 PARTIAL 原因：B4 自哈希不一致与 C2 evidence.py 缺失；主会话按规则 D 独立复算 22/22 PASS，并在备份与断言后修复 SUMMARY_B 的过期自哈希。审计 16 项检查中 14 项 PASS、B4 FAIL、C2 两项 MISSING，主会话复算确认 B4 为卡面自身写入时序问题而非数据错误。

## 2 问题 A：调用者不同构，H2

全 TSV 直达 0x7d06e8 调用恰 3 处：0x7c9461（e882720000）、0x7d1063（e880f6ffff）、0x7d33df（e804d3ffff）；负控 0x7d06e9 直达调用为 0。三处调用后紧接指令均为 test eax,eax。但压栈实参不一致：0x7c9461 前为 push dword ptr [esp + 4]，0x7d1063 与 0x7d33df 前为 push esi。严格 ret 界定体内虚表字面写入 0/3；Kernel32 HeapAlloc/HeapReAlloc IAT 调用数分别为 0、2、1。故 H1 三属性全同不成立，判 H2。

PE 正控 7/7：0x7c9461=e882720000、0x7d1063=e880f6ffff、0x7d33df=e804d3ffff、0x7d06e8=a1c882b70085c0740fff7424、0x7d06f1=ff742404ffd085c0597404、0x7d06f5=ffd085c05974046a0158c3、0x7d06f7=85c05974046a0158c333c0。result.txt sha256=61f2b296392833a840a6bb4e4edc732fbf2eb94daf1ad041d5cd501c2bca7465。

## 3 问题 B：非 9 立即数分组无签名，H2

直达调用共 126 处：0x7cd9f5 为 55、0x7cda56 为 71；负控 0x7cd9f6 为 0。按卡面 8 行回看规则复算直方图：0x13:35、0x9:15、0x19:15、none:11、0x8:10、0x2:8、0x1:6、0xb:6、0x11:6、0x3:4、0xc:3、0xd:2、0x12:2、0x1b:2、0x15:1。非 9 共 111 处，其中无恢复立即数 11 处；卡面沿用的上一轮 104/7 口径与本轮规则不符，已按实测订正，14 个具体非零桶计数与上一轮完全吻合。

按卡面定义 0x800000..0x8fffff 的虚表字面写入范围，所有非 9 分组的虚表写入体与 Kernel32 堆分配体计数均为 0，判 H2。PE 正控 0x7c8a93=c70694957f00、0x7c8d8e=6a13e8604c0000 等 6/6 匹配；其中 0x7c8a93 写入的 0x7f9594 在定义范围外，不计入。result.txt sha256=151d9c5488abdcad6cc5d2a54f9bcccfc4f5ca7b910c430bc91187ad17da2b09；SUMMARY_B 修复后 sha256=97475cb3f672f88827b1e804d3ac7b68b477c503c2ffbcc0e9eb0ff7b9dc506a。

## 4 审计与主会话复算

审计 1813 报 AUDIT_FINAL PARTIAL（B4 FAIL、C2 两处 MISSING、其余 14 项 PASS）。主会话脚本 _r300n/lead/lead_recompute.py 独立复算输入哈希、13 个 PE 锚点、两组调用计数与负控、完整立即数直方图、三个调用点的实参和返回消费、四个产物 CR/反引号、两个判词及审计状态共 22/22 PASS（修复 SUMMARY_B 自哈希前 21/22，唯一 FAIL 即 B4 对应问题）。所有审计结论经复算后才采信。

## 5 写入与边界

开局看板 260 行，已归档最早两段至 BOARD_ARCHIVE.md，看板降至 247 行。R14_COMMON §2.546、台账 §1596、LEAD_LOCK AW、STATUS_BOARD R300N 按 wx 独占备份、旧 sha256 与 CR 断言、一次性写入与回读校验追加。门禁与 FACT_INDEX 未改；未启动 gamemd.exe；无整段 detail；无孤儿进程。
