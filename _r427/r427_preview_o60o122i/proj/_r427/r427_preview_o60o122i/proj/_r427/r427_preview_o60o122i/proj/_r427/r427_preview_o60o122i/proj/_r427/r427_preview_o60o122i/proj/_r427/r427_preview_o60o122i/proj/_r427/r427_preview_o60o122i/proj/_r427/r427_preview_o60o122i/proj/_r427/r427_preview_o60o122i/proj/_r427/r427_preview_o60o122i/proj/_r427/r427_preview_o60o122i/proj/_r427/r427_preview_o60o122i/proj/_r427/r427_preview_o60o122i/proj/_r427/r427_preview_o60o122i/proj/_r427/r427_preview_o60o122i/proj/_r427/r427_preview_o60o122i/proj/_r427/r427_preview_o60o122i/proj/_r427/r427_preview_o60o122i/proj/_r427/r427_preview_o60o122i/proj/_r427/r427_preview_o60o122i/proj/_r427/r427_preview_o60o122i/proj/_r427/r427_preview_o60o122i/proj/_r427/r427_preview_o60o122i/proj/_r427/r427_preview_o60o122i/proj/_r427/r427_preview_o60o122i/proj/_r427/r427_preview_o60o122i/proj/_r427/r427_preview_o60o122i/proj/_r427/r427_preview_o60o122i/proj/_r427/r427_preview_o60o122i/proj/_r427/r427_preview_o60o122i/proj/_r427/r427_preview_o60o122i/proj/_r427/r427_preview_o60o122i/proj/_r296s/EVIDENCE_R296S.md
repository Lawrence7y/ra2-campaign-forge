# R296s 静态本体证据：后继虚表 0x7e2198 的第三 slot0 安装器与十写入分族

轮次 R296s。方法：单遍流式扫描 insn.tsv 加有界 PE seek；两张免费执行卡并行 + 一张 deepseek 只读审计，主会话独立规则 D 复算。未启动 gamemd.exe，未整段 .text detail 反汇编，未做动态取证。

## 本轮两问与判词

问题一：0x7e2198 的 PE slot0 指向 0x4115d0。它是否是与 0x4115a0、0x411650 同族的第三个独立 ret 界定 slot0 安装器函数体？
判词 H1。0x4115d0 所在 ret 界为 0x4115c2（c3）至 0x4115ed（c20400 ret 4），函数体内 0x4115d9 写 c70698217e00 到 [esi] 即 0x7e2198，前 13 行是 0x4115c3-0x4115cf 的对齐 nop；与 0x4115a0 的 0x411592/0x4115bd 和 0x411650 的 0x41164d/0x411675 三对 ret 界两两不重叠，是三个独立函数体而非一段连续安装器。

问题二：全 TSV 十处写 0x7e2198 是否可分为静态可区分的多组，而非单一重复模式？
判词 H1。十处写入按目标与函数体分为：近 0x4115xx 三处 [esi] 写入（0x4115a9、0x4115d9、0x41165f，各为 24/24/15 行独立 ret 界函数）；0x4aec70 一处 [eax] 写入（14 行体）；0x4ba709 与 0x4c1b2b 两处 [esi] 写入（52/55 行体，但分别位于 0x4ba69e/0x4ba711 与 0x4c1ab2/0x4c1b3f 的 ret 界）；0x5ff593 与 0x5ff715 两处 [esp+0x44] 写入共享 0x5ff413/0x5ff7f6 的 290 行函数体；0x753a3a 与 0x753aba 两处全局写入分别指向 0xb2d928 与 0xb2d7f0，各 12 行体。四个代码锚点与 PE 字节一致，十个写地址的直接 call/jmp/其他引用均为 0。

## 语料锚点

- TSV /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，行数 1392706。
- PE /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，ImageBase 0x400000。
- 虚表 0x7e2198 前八槽：0x4115d0, 0x4c9150 x7；文件偏移 0x3e2198 字节 d015410050914c0050914c0050914c00。

## 卡 A：0x4115d0 第三 slot0 安装器

- 三个 ret 界：0x4115a0 体 0x411592（c3）/0x4115bd（c20400），24 行；0x4115d0 体 0x4115c2（c3）/0x4115ed（c20400），24 行；0x411650 体 0x41164d（c3）/0x411675（c20400），15 行。
- 三处写回行：0x4115a9、0x4115d9、0x41165f 均为 c70698217e00 mov [esi], 0x7e2198。
- 三个入口地址 0x4115a0/0x4115d0/0x411650 在 TSV 操作数文本中的引用计数均为 0，直接 call/jmp 均为 0。
- 正控：PE 首槽 0x4115d0；对齐字节与 address+1 负控全部不同；0x7e5b88 首槽 0x499cc0 与 0x7e2198 首槽不同。
- result.txt 全文 sha256 c3ccd8526c2a30e3604fcca14d4cd727e21eab47c0e9e7e89191221a04dffcce，16970 字节，文件 LF/CR=0/反引号=0。
- 免费执行卡 #1573 申请 80 轮，harness 回收 12 轮 214 秒，无 OVERTIME；卡内自计 9 轮。

## 卡 B：十写入分族普查

- 十处写地址及函数体：0x4115a9（24 行）、0x4115d9（24）、0x41165f（15）、0x4aec70（14）、0x4ba709（52）、0x4c1b2b（55）、0x5ff593（290）、0x5ff715（290）、0x753a3a（12）、0x753aba（12）。
- 五个 [esi] 写入：0x4115a9、0x4115d9、0x41165f、0x4ba709、0x4c1b2b；两个 [esp+0x44] 写入共享同一函数体；两个全局写入目标不同。
- 十地址操作数引用计数全为 0/0/0/0（direct call/direct jmp/other/total）。
- 全局目标 0xb2d928 与 0xb2d7f0 落在 .data 的 BSS 尾部（raw_size 0x6c000 之外），无文件字节，负控如实记为 UNAVAILABLE，未伪造零初始化内容。
- result.txt 全文 sha256 732b82a64a80254b6c4fa7ebcf99526c66a568ff45ace1ba8d17e9982eb0a5de，9300 字节。
- 免费执行卡 #1574 申请 80 轮，harness 回收 19 轮 410 秒，无 OVERTIME；卡内自计约 14 次工具调用。

## 审计与主会话复算

- 审计 #1575 申请 50 轮，harness 回收 13 轮 281 秒，无 OVERTIME；P1-P7 全 PASS，audit_out.txt sha256 4b5de6d7a9980eca135ed19d39a63e04ce39dc3ba4ae2ee00ffe57dc7c9fea00。
- 审计独立纠正审计卡 P4 的字面歧义：十处写入中 [esi] 写入共五处而非三处；"0x4115xx 三处" 表述仍成立。主会话采纳该订正。
- 主会话规则 D 复算 _r296s/ruleD_clean.py，单次流式扫描 TSV 加有界 PE seek，输出 _r296s/ruleD_result.txt，31 项全 PASS，sha256 7ca70185335ec1a9dabf47514b2f177ffddaa5be86807ddc362576ff1ae63b59。
- 门禁复测：canonical tools/check_disc.py 在 lead/next_re_20261117_r14/ 下运行，仍仅 C16（两 section 低于 pin）与 C16b（70 个未 pin section）两 FAIL；未改门禁与 FACT_INDEX。
- 轮末 ps 检查无 gamemd、无 disasm、无遗留取证脚本孤儿进程。

## 边界与未决

- 三个 slot0 安装器的真实调用者、间接调用运行期落点、对象身份与分配结果均属 win-main 动态，本静态轮不推断。
- 全局目标 BSS 尾部文件字节不可得，运行期内容不推断。
- 两处 [esp+0x44] 栈写入共享同一函数体但分支条件未展开；其静态可达性需要另行取证。
