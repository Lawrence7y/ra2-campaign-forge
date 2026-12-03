# R297DC — 跨家族只读审计（R297DA/R297DB）

身份：audit，provider deepseek，model work/cn:deepseek-v4.1-flash，上限 50 轮。只读审计，不写任何文件，不改任何代码。

工作目录：/home/t628/projects/ra2-campaign-forge
审查对象：_r297/r297da/cardA.py、_r297/r297da/cardA.txt、_r297/r297db/cardB.py、_r297/r297db/cardB.txt（若不存在则明确写未见），以及主会话随后提供的独立复算摘要。

## 审计事项（一次完成，输出 P1..P8）

P1. 两卡 T1..T5 是否都有实测数字/地址，还是存在预估或省略，逐项标注完整/缺失/疑似编造。
P2. A 卡写型指令判定是否与 insn.tsv 操作数语法一致（mov [reg+disp],imm 是写，mov reg,[mem] 是读）；抽查至少 3 条。
P3. A 卡函数边界用首个 ret 定界是否自洽，是否可能截断含多 ret 函数导致漏报，是否有 caveats。
P4. B 卡两入口的调用者数量/地址集合是否与 insn.tsv 原文一致，抽查至少 2 个调用点逐字节核对。
P5. B 卡“同函数配对”判据是否严格（同一宿主、有先后、非仅集合交集），是否过度归因。
P6. 两卡 PE 原始字节窗口 hex 串是否与 ra2bench/gamemd.exe 原始字节一致（用 pefile 定位 .text 后按 RVA 读至少 3 段）。
P7. 正反控是否齐全：A 卡 0x5c1470 写命中、随机反控；B 卡两集合交集统计、PE 窗口一致性；是否有脚本自测。
P8. 是否有越界表述：把静态地址称运行期对象身份、把静态相邻称运行期成对对象、把 +0x28 读称写、把未命名符号臆造为 C++ 类名。

## 纪律

- 一次完成全部审计，输出逐条 P1..P8 结论与证据地址/字节，禁止逐条命令磨预算。
- 卡面与报告禁止反引号；不得写文件；不得追查 harness/server.py/re_guardian.py/re-tool 源码、历史轮次取消原因、COMPACT_STATE 槽窗口、st_mtime_ns。
