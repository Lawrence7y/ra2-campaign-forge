# R295DC — 跨家族只读审计（R295A/R295B）

身份：audit，provider deepseek，model work/cn:deepseek-v4.1-flash，上限 50 轮。只读，不写任何文件、不改代码。
工作目录：/home/t628/projects/ra2-campaign-forge
审查对象：_r295/r295a/cardA.py、_r295/r295a/cardA.txt、_r295/r295b/cardB.py、_r295/r295b/cardB.txt（若缺失明确写未见），以及主会话随后提供的独立复算摘要。

## 审计事项（一次完成，输出 P1..P8）
P1. 两卡 T1..T6 是否都有实测数字/地址，还是预估/省略/编造，逐项标注完整/缺失/疑似编造。
P2. A 卡 esi 赋值链判定是否与 insn.tsv 操作数语法一致；抽查至少 3 条。
P3. A 卡“ecx 来自 esi 的子对象构造”判据是否严格，是否把全局函数误判为成员构造，指出反例风险。
P4. B 卡 IAT 名解析方法是否正确（pefile import table 的 name/address 对齐），抽查至少 2 个导入名。
P5. B 卡间接 call 目标槽地址计算是否正确（ModRM/SIB），抽查至少 2 条。
P6. 两卡 PE 原始字节窗口 hex 串是否与 ra2bench/gamemd.exe 原始字节一致，用 pefile 按 RVA 读至少 3 段复核。
P7. 正反控是否齐全，SELFTEST 是否真跑；是否有只靠 self-test 掩盖口径错误（参考 R297DB 教训）。
P8. 是否有越界表述：静态地址称运行期对象身份、静态相邻称运行期成对对象、把栈槽写称字段写、臆造 C++ 类名或 API 名。

## 纪律
- 一次完成全部审计，输出逐条 P1..P8 结论与证据地址/字节，禁止逐条命令磨预算。
- 卡面与报告禁止反引号，不写文件，不追查 harness/server.py/re_guardian.py/re-tool 源码、历史取消原因、COMPACT_STATE 槽窗口、st_mtime_ns、控制字符普查。
