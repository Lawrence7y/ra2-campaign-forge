# R293 证据总表 · gamemd.exe 静态本体（虚表 0x7eed20 slot3/5/6/4 定名 + 全局 0xabfda0 +0x28 裁决）

## A · 开局问题与判据

问题一：虚表 0x7eed20 的 slot3 0x5d8110 / slot5 0x5d8140 / slot6 0x5d8160 函数体语义为何？区分观察：函数体的 allocator call、字段读写偏移、ret 形态、索引解引用。
问题二：全局对象 0xabfda0 的 +0x28（0xabfdc8）除已知 double 标量写外，是否存在指针型写？区分观察：全语料字面写站点按宽度分类，并对 mov reg,0xabfda0 后 [reg+0x28] 写做数据流探测。

## B · 执行卡与轮次

- 卡1116 hy4flash-free/exec 16/80 轮 [cardB.py/cardB.txt] 无 OVERTIME：+0x28 裁决 H2（仅 double 标量写，无指针写）。
- 卡1117 hy4flash-free/exec 18/80 轮 [cardA.py/cardA.txt] 无 OVERTIME：slot3 清空/释放式 reset（H1 方向）、slot5 非无参 size getter（H3 不成立）、slot6 operator[]（H5）、slot4 find/index-of（附带）。
- 卡1118 deepseek/audit 上限 50 轮 [audit.txt/audit2.txt/audit3.txt]：核心数字确认，三处订正经主会话复算采纳（见 F 段）；result 回传延迟，报告文件已落盘。

## C · 语料与哈希（主会话复算）

- insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e（1392706 行）
- gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- 主会话独立复算 _r293/recalc.py：29 项全 PASS；_r293/recalc_audit.py：12 项全 PASS。未开整段 detail 反汇编。

## D · 四槽函数体（卡1117，主会话复算确认）

| 槽 | 地址 | 条数 | 直接call | ret | 关键证据 | 语义 |
|---|---|---|---|---|---|---|
| slot3 | 0x5d8110 | 19 | 1 (0x7c8b3d@0x5d8126) | 1 | 写 [esi+4]=0 条件、[esi+8]=0、[esi+0xd]=0、[esi+0x10]=0；读 +4/+0xd；void ret | 清空/释放式 reset（Clear/ResetLike），非确证 YRpp 名 |
| slot5 | 0x5d8140 | 10 | 0 | 2 | ret 4；读 byte [ecx+0xc] 开关；关闭返回 0；开启返回 (arg−[ecx+4])>>2 | 地址转下标（ItemToIndexLike/PointerIndex），非 size getter |
| slot6 | 0x5d8160 | 4 | 0 | 1 | ret 4；mov eax,[Items+index*4] | 元素访问 operator[] |
| slot4 | 0x5d87e0 | 17 | 0 | 1 | ret 4；循环上界 [ecx+0x10]，逐项 cmp，命中返回下标，未命中 −1 | find/index-of by value（附带观察） |

四槽直接 call 全 0（纯虚表间接派发，静态未发现≠排除存在）。虚表 0x7eed1c 八 dword 全序经 PE 与主会话复算一致：0x806f28 / 0x5d8900 / 0x5d8550 / 0x5d8730 / 0x5d8110 / 0x5d87e0 / 0x5d8140 / 0x5d8160。slot 编号按此顺序约定（index 约定为假设，非字节证据）。正控 0x5d8550 = 31 条/2 ret/0 call；首 ret 口径会截成 26/1 是错的，采用 NOP 前最后 ret 定界。反控 0x5d8113/0x5d8115 非指令起点定位不到入口（卡面原称 0x5d8111 无效已纠正）。

## E · 全局 0xabfda0 +0x28（卡1116，主会话复算确认）

- 0xabfdc8 字面命中 2 条：写 0x5d58ec fstp qword ptr [0xabfdc8]（scalar-float），读 0x5d5906 fdiv qword ptr [0xabfdc8]。写站点唯一。
- PE 16 字节窗口 0x5d58ec 前缀 dd1dc8fdab00，与 insn.tsv 逐字节一致。
- 0x5d58ec 处叶子函数 0x5d58e0..0x5d58f2（唯一 ret、无栈调整）；函数体 fld [0xabfd58] / fdiv [0x7eed08] / fstp [0xabfdc8]。0xabfd58=BASE−0x48，0xabfd98=BASE−0x8，均为对象前独立全局槽位，不在对象 +0..+0x30 内。
- 0xabfda0 字面引用 29 条（历史一致）。

## F · 审计订正（卡1118，主会话逐项复算采纳）

- C5 常量解码（主会话 PE 独立确认）：0x7eed08=60.0、0x7eed10=0.017453292519943295（π/180）、0x7e1718=1.0。该 double = [0xabfd58]/60，语义为某种速率换算（不臆造 YRpp 名），较执行卡"比率/系数"更具体。
- C4/F5 数据流（主会话复算确认）：mov reg,0xabfda0 立即数载入 10 处（排除 2 处 mov reg,[0xabfda0] 解引用读），每处后 40 条内 [reg+0x28] 写 0。裁决措辞由"H1 证伪"降级为"H1 未发现（INCONCLUSIVE），窗口有限不构成排除"。
- F6（主会话复算确认）：slot3 无 +0xc 访问；slot5 +0xc 是 byte 标志；slot3 +0xd 两处均 byte。故 +0xc 不得标 Capacity，降级为 unknown-byte（与 R297 布局口径的差异登记，不改台账）。卡A 报告正文已自述"未发现 +0xc dword 写"，卡面 Capacity 标签仅出现在提问措辞，正式台账不采纳该标签。
- F1/F2/F3/F4 方法学瑕疵（数字在本语料成立，仅记录）：卡B T3 函数边界硬编码（主会话已独立走通 0x5d58e0..0x5d58f2）；T1 分类标签 other-memory-write 与"只读"并存；字面用子串匹配（本语料精确数与子串数一致）；movsd/movss 判写仅限非归因桶。
- A4 slot 编号约定为假设；F7 allocator 0x7c8b3d 未独立证明是 operator delete；F9 函数体内分支目标存在（slot3 0x5d8131、slot5 0x5d814c 等），与本轮"NOP 前最后 ret"定界一致，不推翻条数。

## G · 一致性检查与边界

- 卡A 报告 169 行、卡B 报告 88 行、审计三份报告均无反引号。
- slot4 循环上界 +0x10 与 R297 布局 +8 Count 的差异仅登记，不改写台账（单函数非布局证明）。
- 所有语义名均为谨慎建议（Clear/ResetLike / ItemToIndexLike / IndexedElementAccess / find-index-of），未臆造确证 YRpp 符号。
- 未做动态取证，未开整段 .text detail 反汇编，无孤儿取证进程。
