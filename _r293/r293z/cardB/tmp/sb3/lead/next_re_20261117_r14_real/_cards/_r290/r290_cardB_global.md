# R290 卡 B（执行 · hy4flash-free）· 0xa8022c 容器身份 与 0xa83d4c 生命周期

## 角色与边界
只读分析 + 写自己的产物目录，禁止修改仓库其它任何文件，禁止派发子代理，禁止追查 harness / server.py / re_guardian.py / re-tool 源码与历史轮次取消原因。轮次上限 80，一条命令取全证据，禁止逐条试探。产物只写 /home/t628/projects/ra2-campaign-forge/_r290b/。

## 可用输入
- 二进制 /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
- 指令索引 /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv（列：十六进制地址 TAB 字节 TAB 助记符 TAB 操作数，1392706 行）
- PE 辅助 /home/t628/projects/ra2-campaign-forge/_r287b/lib.py（rd / dis / r2o / sec_of / show）

## 防 OOM 硬红线
禁止对整段 .text 开 md.detail=True 一次性 disasm。一律读 insn.tsv 做全语料检索，只对命中地址用 lib.dis(addr, size<=256) 反汇编。

## 待独立复算的断言
P1. 全局 0xa8022c 是哪个容器：全语料对 0xa8022c 的写站点（mov dword ptr [0xa8022c], reg 形态）只有 0x4e6ce7 与 0x4e6d47 两处吗？逐处给地址、原始字节、前后 12 条上下文。0xa8022c 在 .data 中是 raw 内还是 BSS（判据：r2o 是否超文件长 4825360，rd 是否返 0 字节），如实报告。
P2. 0x4e6ce7 / 0x4e6d47 所在函数的身份：函数入口地址、第一条写 vptr 的指令（形如 mov dword ptr [reg], imm32），并把 imm32 当作 vtable 指针算出其 RTTI 名（vt-4 取 COL，COL+0xc 取 TD，TD+8 取名字符串）。给出该类的名字原文。同时给出 count 成员地址（与 0xa80238 的关系）。
P3. 0xa80238 与 0xa8022c 的差值是否等于该类 DynamicVectorClass 布局中 Count 与 Array 字段的标准间距（请从构造函数体里实测：构造器把 count 与 array 指针分别写到 this+多少）。给实测数字，不要猜。
P4. 0xa83d4c 的写站点全集：全语料 mov dword ptr [0xa83d4c], 形态共几处，逐地址给字节与所在函数入口（用「向上找最近的 push ebp / mov ebp,esp 序言」或最近的 ret 边界法，说明你用哪种判据）。
P5. 0x52d9de 与 0x685231 两处写 0（ebx）的上游条件：给出各自所在函数入口、在该写点之前最近的 3 条条件跳转（地址 + 条件码 + 目标），判定这两处是「每局初始化清零」还是「异常路径清零」。给出判据。
P6. 反控：若 0xa83d4c 是「当前本地玩家 HouseClass*」，则必有一处写点写入构造器返回值且同地址附近置 HouseClass+0x1ed 或 +0x1ec 为 1。请全语料检索 0xa83d4c 的四个非零写点（0x688109 等）附近 24 条指令内有无所述字节置 1，逐条如实报告。
P7. 0xa83d4c 在 .data 是 raw 内还是 BSS，rd 返几字节；若为 BSS 则说明初值只能来自代码。

## 交付
写 /home/t628/projects/ra2-campaign-forge/_r290b/B_REPORT.md 与可复算脚本 /home/t628/projects/ra2-campaign-forge/_r290b/b_probe.py，运行输出存 b_probe.txt。报告逐项列出：断言、你算出的值、判据、CONFIRMED / REFUTED / PARTIAL。若与主会话不一致，直接写不一致，不要迎合。卡面与产物不使用反引号字符。
