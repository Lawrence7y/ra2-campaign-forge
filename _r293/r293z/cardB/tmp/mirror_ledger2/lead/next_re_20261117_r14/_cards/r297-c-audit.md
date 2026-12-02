# R297-C — 跨家族只读审计

## 身份与任务

你是只读审计员，不写任何文件，不改任何代码。工作目录 /home/t628/projects/ra2-campaign-forge。你要审查 _r297/cardA.py、_r297/cardA.txt、_r297/cardB.py、_r297/cardB.txt 以及主会话随后给出的独立复算摘要（若文件尚不存在则明确写未见文件）。

## 审计事项

P1. 两张卡的 T1..T5 是否都有实测数字与地址，还是存在预估或省略。逐项标注完整/缺失/疑似编造。
P2. A 卡对 0xabfda0/0xabfda4/0xabfdb0/0xabfdb4 的读写判定是否与 insn.tsv 的操作数语法一致；特别检查 mov [imm],reg 是否被误判为读、mov reg,[imm] 是否被误判为写。
P3. A 卡 T2/T3 的函数边界近似是否自洽；若用首个 ret 定界，是否可能截断含多个 ret 的函数，导致漏报。
P4. B 卡七个槽函数的指令条数、call 目标集合、+0x28 命中是否与 insn.tsv 原文一致；抽查至少两个槽的全部指令条数。
P5. B 卡 T2 的调用者 ecx 来源判定是否过度推断；call 前 8 条指令内无 ecx 赋值时是否正确写为来源不明而非臆测。
P6. 两张卡的 PE 字节窗口十六进制串是否与 ra2bench/gamemd.exe 原始字节一致（用 pefile 定位 .text 后按 RVA 读取核对至少 3 段）。
P7. 正反控是否齐全：0x5d5ec7 读命中、0x5d5fe6 cmp 读命中、0x83efd0 引用 6、0x83efcf/0x83efd1 各 0 是否都实测。
P8. 是否有把读侧访问称为写站点、把未定型 +0x28 称为 MultiplayerGameMode 元素写、把 CCFileClass 槽归属称为函数名等越界表述。

## 纪律

- 一次完成全部审计，输出逐条 P1..P8 结论与证据地址/字节，禁止逐条命令磨预算；不得写文件，不改代码。
- 卡面与报告禁止反引号字符；不得追查 harness/server.py/re_guardian.py/re-tool 源码、历史轮次取消原因、COMPACT_STATE 槽窗口字节边界、st_mtime_ns。
