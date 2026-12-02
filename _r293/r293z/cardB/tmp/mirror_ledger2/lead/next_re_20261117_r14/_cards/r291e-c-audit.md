# R291E-C — 跨家族只读复核：R291E 两张执行卡结论

身份：audit，家族 deepseek，provider magpie-anthropic，model work/cn:deepseek-v4.1-flash。上限 50 轮，一次到位，逐条复核，禁止逐条命令磨预算。

工作目录：/home/t628/projects/ra2-campaign-forge
只读产物：_r291/r291e/cardA.txt、cardA.py、cardB.txt、cardB.py
只读语料：_r281_lead/insn.tsv、ra2bench/gamemd.exe（ImageBase 0x400000）

## 复核任务

逐条检查以下主张，按编号给出 PASS / FAIL / 存疑，并附可复算的字节或行号依据。禁止重新做执行卡的一手取证；只读核对现有产物与语料/PE 的一致性。

P1. cardA T4 全语料 call dword ptr [edx+4]（字节 ff5204）共 187 处，包含 0x5d79d0；不含其他寄存器形态。
P2. cardA T3 六个虚表常量 0x7eeebc/0x7eeeb0/0x7eeea4/0x7eee98/0x7eee8c/0x7eee80 的 slot+4 分别为 0x5d8170/0x5d81b0/0x5d81f0/0x5d8230/0x5d8270/0x5d82b0，且皆落在 .text。
P3. cardA T2 栈别名：0x5d759a 保存入参 edx 到 [esp+0x6c]，0x5d79b5 从 [esp+0x78] 读回 ecx，考虑 push 与 ret-N 后为同一 entry-relative 槽 -0xb0。
P4. cardA 结论 H2：edx 来自 6 个调用者的外部供给，至少 2 个不同 slot+4 目标，静态不可收敛到唯一目标。
P5. cardB T1 PE 布局：0x806f28 +0=0 +4=0 +8=0 +C=0x8307f0；0x806ef0 首 dword 0x8307f0，与 0x806f28 不同；六个节点以 0x10 步长排列。
P6. cardB T2/T4：insn.tsv 操作数级引用 0x806ec0..0x806f60 范围为 0 条，包括已知锚点 0x806ef0 与 0x806f08 也为 0；所以正控失败，无引用不能作为可靠反证。
P7. cardB T3 指针图仅有三条边：0x806f08 +0→0x806ef0、0x806f18 +C→0x806f08、0x806f38 +0→0x806f18；0x806f28 与 0x806f18 之间无直接字段边。
P8. cardB 结论 INCONCLUSIVE：结构证据弱支持 H1，但 T2 正控失败，无静态 RTTI 比较指令，不得表述为运行时不存在。

## 输出要求

报告写 _r291/r291e/audit.txt，逐条编号，含正反_control 核对。禁止反引号字符。所有结论必须能被主会话用独立脚本复算。
