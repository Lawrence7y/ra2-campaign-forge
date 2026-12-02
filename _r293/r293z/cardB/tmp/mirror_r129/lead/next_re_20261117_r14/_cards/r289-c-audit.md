# R289-C-AUDIT — 跨家族只读审计：0xa8eb60 对象化与分支 B 界 0x142 的独立复核

## 身份

你是只读审计员。不许写业务文件，只写 _r289/audit/ 下你自己的脚本与报告。目标：独立复算主会话 R289 的六条主结论，并给出 CONFIRMED / REFUTED / UNDETERMINED 判定。禁止信任主会话的结论，必须自己从二进制与指令转储重建。不要读主会话的 _r289/m0*.py 逻辑后再照着写；先自己设计判据，最后才可对照。

工作目录 /home/t628/projects/ra2-campaign-forge。二进制 ra2bench/gamemd.exe（ImageBase 0x400000）。指令转储 _r281_lead/insn.tsv（4 列，p[0] 地址 p[1] 字节 p[2] 助记符 p[3] 操作数，1392706 行）。段布局：.text VA 0x401000 raw 0x1000 vsize 0x3df38d；.rdata VA 0x7e1000 raw 0x3e1000 vsize 0x30074；.data VA 0x812000 raw 0x412000 rawsize 0x6c000 vsize 0x367be4。严禁对整段 .text 开 detail=True。

## 待复核的六条主张

A1. 0xa8eb60 落在 .data 的 BSS 部分（超出 .data 原始数据覆盖），因此其初值只能来自运行期初始化代码。分界：0x87dffc 仍在 raw、0x87e000 已越界。

A2. .data 静态构造表 0x812000 起 3945 个 dword 中恰有一项等于 0x4e7e20（index 1204），该地址字节为 mov ecx,0xa8eb60 后接 jmp rel32，跳转目标 0x5fa350。

A3. 0x5fa350 是 this=0xa8eb60 的构造器，把 [this+0x1c] 写成 1（dl 由 0x5fa352 mov edx,1 提供），把 [this+0x1e] 写成 1，[this+0x1f] 写成 0，[this+0x24] 与 [this+0x28] 写成 −1，[this+0x2c] = 0x320，[this+0x30] = 0x258。

A4. 0x5fa620 是同一个对象的 SUN.INI 装载器，由 0x52c62b / 0x52c630 以 ecx=0xa8eb60 调用，并在 0x5fa755 mov ebx,1 之后于 0x5fa7c3 写 [esi+0x1c]=bl=1。

A5. 全 .text 中对 [reg+0x1c] 的字节写中，只有上述两站（0x5fa377、0x5fa7c3）的基址来自 0xa8eb60，且写入值都是 1，故 [0xa8eb7c] 恒为 1，0x6a5130 的第三条路径（0x6a5144 je 0x6a51de）静态不可达。

A6. 由 A5，0x72ad90 的 ret[0] 恒 0，分支 B（0x6a5195..0x6a51d7）的界 [0x886f9c] = 0x142，不是 R288 记的 0xf2；0xf2 = 0x190 − 0x9e 是把面板默认高当成了运行期 H。

## 要求

T1. 对 A1..A6 逐条给判定与你的独立证据（地址 + 字节）。任一条你有不同数值，直接写 REFUTED 并给出你的实测值。

T2. 特别复核三处最容易出错的地方：
  (a) 0x5fa620 里 esi 是否真的等于 0xa8eb60（从 0x52c62b 的 ecx 一路传到 esi），以及 0x5fa755 到 0x5fa7c3 之间有无任何写 ebx 的指令。
  (b) 0x72ad90 的 ret[0] 判定：给出 0x72adab..0x72adb9 的实测字节，并说明 [0xa8eb7c]=1 时走哪条路径。
  (c) 分支 B 的界：给出 0x6a51ae..0x6a51d7 的实测字节，自己算 [0x886f9c]，并单独计算若 ret[0]=0xa8 会得到什么值。

T3. 给出你认为主会话**证据不足**或**结论过宽**的地方，至少两条。特别检查：A5 的「只有两站」是否只覆盖了直接寻址与寄存器基址两种形态，是否存在 rep stos / memset / memcpy 之类批量写把整段对象清零的可能性。

T4. 自检：脚本写 _r289/audit/auditC.py，输出写 _r289/audit/auditC.txt，末尾给 TOTAL/PASS/FAIL 与判定汇总表。

## 纪律

- 只读：不得修改 R14_COMMON.md、LEAD_LOCK、STATUS_BOARD.md、GOAL_THREE_TARGETS_20261018.md、FACT_INDEX*、check_disc.py、facts_floors.py。
- 不读 harness / server.py / re_guardian.py / re-tool 源码；不追查历史轮次取消原因。
- 一次命令出全部证据，禁止逐条试探。
- 卡面与报告中不要出现反引号字符。
