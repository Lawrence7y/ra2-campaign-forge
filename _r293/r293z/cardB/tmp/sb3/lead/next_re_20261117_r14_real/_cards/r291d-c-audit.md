# R291D-C — 跨家族只读审计（A 卡 +0x28 数据流 / B 卡 RTTI COL）

## 身份与任务

你是只读审计员，不写任何文件，不改任何代码。工作目录 /home/t628/projects/ra2-campaign-forge。审查 _r291/r291d/cardA.py、_r291/r291d/cardA.txt、_r291/r291d/cardB.py、_r291/r291d/cardB.txt，以及下面给出的主会话独立复算摘要。一次完成全部审计，逐条给结论。

## 主会话独立复算摘要（用脚本 lead_recalc.py 复算，28/28 PASS）

语料 sha 3677ef4c 行数 1392706；exe sha 73201cc0；symbols.json sha 4446f4f6。
A 卡：10 处 mov reg,0xabfda0（1 eax + 9 ecx）；0x5d7d03 正控 ecx；0x5d5ec7 是从 [0xabfda4] 读值已排除。PE 16 字节窗口逐字节一致：0x5d58ec 以 dd1dc8fdab00 开头（fstp qword [0xabfdc8]，绝对地址、base=NONE、宽度 8）；0x5d5fe6 以 394828 开头（cmp 读）；0x5d7d03 以 b9a0fdab00 开头；0x5d8713 以 c70620ed7e00 开头。按卡 A 的边界方法（file start + direct call targets + first real insn after ret，span 内最后一个 ret 为终点）复算：raw_dest_mem28_writes_corpus=2488，10 个基址载入函数体内原始目的操作数含 +0x28 的写类指令 0，按 base_reg 匹配与 def-use 过滤后 0；0x5d7d03 所在体 0x5d7ce0..0x5d7e49 含 0x5d7d08 call 0x5d86d0；0x5d8713 在所有基址载入体外；叶子 0x5d58e0 体内无 mov reg,0xabfda0。
B 卡：0x806f28 起 20 字节 = 000000000000000000000000f0078300186f8000，五个 dword = 0/0/0/0x8307f0/0x806f18；首 dword 为 0，H1 条件失败。0x8307f0 处读到完整名字串 ?AV?$DynamicVectorClass@PAVMultiplayerGameMode@@@@（VA 0x8307fe）；0x806f28 位于 .rdata，名字串位于 .data。0x806f28 前后 ±0x100 内无 0x7eed20 或 0x7eed1c 的 dword；0x7eed1c 独立读到 -1 槽 0x806f28 与七槽 0x5d8900/0x5d8550/0x5d8730/0x5d8110/0x5d87e0/0x5d8140/0x5d8160。补充：0x806ef0 处有符合 pTD-first 布局的标准 COL（pTD=0x8307f0，sig=1，offset=0，cdOffset=0xffffffff），但 0x806f28 的字节中不含 0x806ef0，二者无 PE 字节链接。

## 审计事项

P1. A 卡 T1..T5 是否都有实测数字与地址，还是存在预估或省略。逐项标注完整/缺失/疑似编造。
P2. A 卡对写类助记符与目的操作数的判定是否与 insn.tsv 操作数语法一致；特别检查 cmp [eax+0x28],ecx 是否被误判为写、mov ecx,[esi+0x28] 是否被误判为写。
P3. A 卡函数边界方法是否自洽：以 span 内最后一个 ret 为终点、把多个连续函数合并成一个 span（如 0x5d6000..0x5d612f 含两个基址载入点）是否会造成漏报或误报；若有，明确影响哪条结论。
P4. A 卡 def-use 过滤是否过于保守：遇 call 就把 caller-saved 寄存器视为覆盖是否合理；0x5d58ec 被排除出对象成员访问路径是否依赖此过滤。
P5. B 卡 T1..T5 是否每个数字都可由 PE 原始字节复现；特别核对 0x806f28 的五个 dword、0x8307f0 处名字串、0x806ef0 补充 COL 的字节。
P6. B 卡裁决 H2 与「仍缺链接」表述是否严谨：是否存在从 0x806f28 到 0x806ef0 或到 0x7eed20 的合理间接链接（例如 RTTI hierarchy 结构、第二个 dword 作偏移），若有请给出具体地址+字节。
P7. 正反控是否齐全：0x5d7d03 命中、0x5d5ec7 排除、0x5d58ec 字节、0x5d5fe6 读非写、-1 槽 0x806f28 是否都实测。
P8. 是否有越界表述：把 0x5d58ec 写成对象成员写、把 0x806f28 称为标准 COL、把 symbols.json 标签当作 PE 字节证据、把「未发现」写成「证伪」。

## 纪律

一次完成全部审计，输出逐条 P1..P8 结论与证据地址/字节。不得写文件，不改代码。卡面与报告禁止反引号字符。不得追查 harness/server.py/re_guardian.py/re-tool 源码、历史轮次取消原因、COMPACT_STATE 槽窗口字节边界、st_mtime_ns。
