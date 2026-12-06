# R296r 静态本体证据：安装器静态可达性与共享尾同族独立复核

轮次 R296r（当前轮次计数 296）。方法：单次流式扫描 insn.tsv 加有界 PE 小窗口读取；未启动 gamemd.exe，未使用整段 .text detail 反汇编，未做动态取证。

## 本轮两问与判词

问题一：0x499cc0 与 0x499da0 两个自引用虚表安装器在静态语料中是否可经直接调用、直接跳转或非 ret 落入前驱到达？
判词：H1。两个入口在 1392706 行 TSV 中操作数引用均为 0，直接 call/jmp 为 0；数值前驱分别是 0x499cbd 与 0x499d9d 的 c20400 ret 4，因此不是自身函数内的有效落入前驱。静态语料只显示它们经虚表首槽间接回来的自引用关系，实际触发者仍需动态或外部证据。

问题二：独立证据是否支持 0x7e2104 与 0x7e2070 为共享尾同族变体，而非无关类？
判词：H1。两张虚表前 12 个槽中仅 slot0 不同（0x4115a0 对 0x411650），slot1 至 slot11 全部相等；两次写 [esi] 的指令位于同一 ret 界定函数内，中间 0 条 ret；两个 slot0 函数体分别以 0x4115bd 与 0x411675 的 c20400 ret 4 结束，且都在 [esi] 写 0x7e2198。这比上一轮只检查 slot1 至 slot7 更强。

## 语料锚点

- TSV /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，行数 1392706。
- PE /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，ImageBase 0x400000。

## 卡 A：安装器入口静态可达性

- 写指令 c706885b7e00 在 0x499cc9，c706a05b7e00 在 0x499da9；两个函数体分别是 0x499cc0 至 0x499cdd 与 0x499da0 至 0x499dbd，均 c20400 ret 4 结束。
- 操作数引用 0x499cc0 共 0 行、0x499da0 共 0 行；直接 call 0、直接 jmp 0、其他助记符 0。对 0x7e5b88 与 0x7e5ba0 的操作数引用分别是 58 行与 52 行，全部为 mov。
- PE 虚表首槽 0x7e5b88 为 0x499cc0、0x7e5ba0 为 0x499da0，各自指回写函数入口，但静态语料中没有直接调用者，构成只在虚表中自引用的初始化器模式。
- 前驱检查：0x499cc0 的前一 TSV 行 0x499cbd 为 c20400 ret 4；0x499da0 的前一 TSV 行 0x499d9d 为 c20400 ret 4。两者都不是有效函数内落入。
- result.txt 全文 sha256 d1514d7d45ad74ded00f5bd20c511149c778729781a48d06c1770fe828c970ff。
- 免费执行卡 #1569 申请 80 轮，实际 17 轮 393 秒，无 OVERTIME。

## 卡 B：共享尾同族独立复核

- 写指令 c70604217e00 在 0x45eb78，c70670207e00 在 0x45eb9a；最近前 ret 0x45e961、最近后 ret 0x45ebb0，两条写之间 0 条 ret。
- PE 0x7e2104 前 12 槽：0x4115a0, 0x7bbaf0, 0x7bbb90, 0x7bbcf0, 0x7bb050, 0x7bb020, 0x7bbab0, 0x7bb340, 0x7bb350, 0x7baeb0, 0x7bae60, 0x7ba610。
- PE 0x7e2070 前 12 槽：0x411650，其余 11 槽与上者逐一相同。
- 0x4115a0 函数体：0x4115a9 c70698217e00 写 [esi], 0x7e2198；0x4115bd c20400 ret 4。0x411650 函数体：0x41165f c70698217e00 写 [esi], 0x7e2198；0x411675 c20400 ret 4。
- 操作数引用 0x7e2104 共 52 行全为 mov，0x7e2070 共 52 行全为 mov，0x7e2198 共 10 行全为 mov。
- result.txt 文件 sha256 08b48f08e98ceb4285b1566ef720307b60ca488aa98899319a6346c93de58ce5，evidence text sha256 8e539e72374fed9d863e3bd106bbd8285845804aedc93c279f771a71aa73eabd。
- 免费执行卡 #1570 申请 80 轮，harness 回收 25 轮 613 秒，带 OVERTIME 标记（10.22 分对 8 分预算）；卡内自计 20 轮。交付物在轮次预算截止前完成并通过复算。

## 主会话规则 D 复算

- lead_recompute.py 单次流式扫描 TSV 加有界 PE seek，结果 _r296r/lead_recompute.txt 共 42 行，sha256 f4ee2e37439885e4f95963f925894e14a742ac2a0917b523987784c3c12cfe60。
- 复算判定：P1 writer 字节与两函数体 ret 4 PASS；P2 两个入口操作数引用 0、直接 call/jmp 0、有效落入 0 PASS；P3 两张虚表首槽分别指回写函数 PASS；P4 两写同函数且中间无 ret PASS；P5 两张虚表仅 slot0 不同、slot1 至 slot11 全同 PASS；P6 两个 slot0 函数体都写 0x7e2198 且 ret 4 PASS；P7 四个代码锚点 PE 与 TSV 逐字匹配，八个锚点 +1 负控全部不同 PASS。
- 审计 #1571 申请 50 轮，harness 回收 18 轮 202 秒，无 OVERTIME；审计文件自报 14 轮。P1 至 P7 全 PASS，结论为两张卡均 sound。审计记录了一个中间态：cardB/result.txt 曾被早期采集 bug 写成 H2 的 345 行版本，随后被当前 H1 文件覆盖；主会话按当前交付文件复算，当前文件与 cardB/evidence.py 的累加逻辑一致，故采用 H1。

## 边界与未决

- 两个自引用安装器的真实触发者、间接调用运行期落点、对象身份与分配结果均属 win-main 动态，本静态轮不推断。
- .rdata 虚表锚点没有 TSV 行是语料域止于 0x7e038c 的构造性限制，不构成字节缺失。
- 门禁与 FACT_INDEX 本轮未改；check_disc.py 未作为本轮主攻目标重跑。
