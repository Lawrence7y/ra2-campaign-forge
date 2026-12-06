# R296t 静态本体证据：0x7e2198 栈写 CFG 非互斥与操作数命中闭包

轮次 R296t。方法：单遍流式扫描 insn.tsv 加有界 PE seek；两张免费执行卡并行 + 一张 deepseek 只读审计，主会话独立规则 D 复算。未启动 gamemd.exe，未整段 .text detail 反汇编，未做动态取证。

## 本轮两问与判词

问题一：共享 290 行函数体 0x5ff413 至 0x5ff7f6 内两处写 0x7e2198 到 [esp+0x44] 的 0x5ff593 与 0x5ff715，是否分支互斥。
判词 H2：不互斥。区间 292 行，含入口与出口两个 ret；条件跳转 15 条、无条件 jmp 2 条，全分支目标分类 before-first-write 8、between-writes 5、at-or-after-second-write 4、outside-function 0，无跳转目标直接指向任一写地址。主会话 successor-graph BFS 证明 0x5ff590 可达 0x5ff715，而 0x5ff712 不可达 0x5ff593，非对称可达成立。

问题二：全 TSV 对 0x7e2198 的操作数引用是否恰好只有十处写入。
判词 H1：闭包成立。命中恰十行，全部 mov 立即数存储，load、register-transfer、call-or-jmp、other 均为 0；十写地址在全 TSV 的操作数引用均为 0。PE 虚表 0x7e2198 首槽 0x4115d0，其余七槽 0x4c9150；首槽落在 0x4115c2 至 0x4115ed 的 ret 界定体内，该体含 0x4115d9 写 c70698217e00 到 [esi]，一致于安装模式。

## 语料锚点

- TSV /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，行数 1392706。
- PE /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，ImageBase 0x400000。

## 卡 A：CFG 非互斥

- 免费执行卡 #1577 申请 80 轮，harness 回收 46 轮 333 秒，无 OVERTIME；卡内自计 29 次 assistant turns。
- 两写字节均 c744244498217e00，操作数 dword ptr [esp + 0x44], 0x7e2198。
- PE 16 字节锚点：0x5ff593 为 c744244498217e003d81000000894424，0x5ff715 为 c744244498217e00897424140f8f91fe；address+1 负控均不同。
- result.txt sha256 926f54aede0f6b63e0ee2ab970372a50a4dd9ff1254d2d3c88e57555ba3379de，423 行，LF 且 CR 0、反引号 0。

## 卡 B：操作数命中闭包

- 免费执行卡 #1578 申请 80 轮，harness 回收 7 轮 179 秒，无 OVERTIME；卡内自计 4 次工具调用。
- 十写地址：0x4115a9、0x4115d9、0x41165f、0x4aec70、0x4ba709、0x4c1b2b、0x5ff593、0x5ff715、0x753a3a、0x753aba。
- 分段信息：0x7e2198 位于 .rdata，raw_offset 0x3e2198；0x4115d0 位于 .text；0xb2d928 与 0xb2d7f0 位于 .data 且 raw_offset 分别 0x72d928 与 0x72d7f0，虚拟区超过 raw_size 的 BSS 尾部不推断文件字节。
- result.txt sha256 1507cacac3005a013da7a28228e7397cb290175275400ca2b9d4c7ef39110af5。

## 审计与主会话复算

- 审计 #1579 申请 50 轮，harness 回收 13 轮 102 秒，无 OVERTIME；P1 至 P7 全 PASS，audit_out.txt sha256 34e209cc9d05eff46fc64c8d1ea7c0b16f1c75d7848952f26518e8dc4029b099。
- 主会话规则 D 复算 _r296t/ruleD_result.txt，24 项全 PASS，result sha256 1d118315e8840b6ee1fff09cbcb5ea06bee4f028090e8a4e654d27b236b884aa。
- 门禁复测：canonical check_disc.py 在 lead/next_re_20261117_r14 下运行，仍仅 C16 与 C16b 两 FAIL；C11b 为 NOTE，非 FAIL。未改门禁与 FACT_INDEX。四件套已带独占备份追加，五项 CR 不变量复验 OK，看板 77 行。

## 边界与未决

- 两处栈写共享函数体但非互斥，真实进入哪条路径、调用者、对象身份、运行期落点均留 win-main 动态。
- BSS 尾部全局目标文件字节不可得，运行期内容不推断。
- 本轮未改门禁与 FACT_INDEX。
