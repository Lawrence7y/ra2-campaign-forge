# R291I-B — 第7工厂来源与构造 0x5c93e0 调用链静态取证

身份：exec。provider magpie-anthropic，model work/cn:hy4flash-free。申请 80 轮，取得可复算结果即交付。

工作目录：/home/t628/projects/ra2-campaign-forge
语料：_r281_lead/insn.tsv（四列 制表符 分隔，p0=hex地址 p1=字节 p2=助记符 p3=操作数）；out/reverse/symbols.json；ra2bench/gamemd.exe。
工具：python3 + pefile + capstone。禁止整段 .text 开 detail=True 一次性反汇编；只对命中窗口开 detail。命令带 timeout。

## 问题与判据

R291F 已确认六 Initializer 工厂 0x5d8170/0x5d81b0/0x5d81f0/0x5d8230/0x5d8270/0x5d82b0 同构：push size、new 0x7c8e17、六参、构造、ret 0x18。R291H 发现第七条构造路径 0x5c93e0 调 0x5d5b60（0x5c9403）并装虚表 0x7ee5f4，但工厂来源未找。
问：0x5c93e0 是否有同构工厂，其入口参数、new size、调用者为何。
H1：存在与六 Initializer 同构的第七工厂，经 push size/new/构造/ret 0x18 调用 0x5c93e0。
H2：0x5c93e0 无同构工厂，由较大函数内部直接构造或被其他构造内联。
区分观察：在 insn.tsv 中枚举全部 call 0x5c93e0 的静态调用点，检查每个调用点所属函数边界、前序 push/new 模式、返回指令形态；若至少一个调用点形成 push imm、call 0x7c8e17、六参 push、call 0x5c93e0、ret 0x18 的同构链，H1；否则 H2。

## 一次脚本完成的事项

T1. 从 insn.tsv 解析所有 call 0x5c93e0 的记录，输出地址、调用者函数边界估算（向前最近 ret 或函数起点、向后最近 ret）、该调用前 24 条指令、后 8 条指令。正控：calls 总数至少1；反控：call 0x5c9403（共享基类调用）不属于本项，不得混入。
T2. 与六工厂同构比对：对每个调用点扫前 40 条指令内 push 立即数、call 0x7c8e17、push 数量、call 0x5c93e0 后的 ret imm。输出逐行同构矩阵。正控：六工厂的 push size 分别为 0x40/0x40/0x40/0x40/0x40/0x344 且 ret 0x18；反控：错误起点 0x5d8170 与 0x5c93e0 调用点不可混同。
T3. 反查 0x5c93e0 的函数体：输出起点到首个 ret 的指令数、写虚表 0x7ee5f4 的指令地址与原始字节、调用 0x5d5b60 的指令地址、入口参数寄存器/栈槽引用。正控：写虚表指令唯一且落在 0x5c9403 之前；反控：写入 0x7ee5f4+4 的指令不得被计入。
T4. 在 symbols.json 中枚举所有 vfuncs 含 005C9440 或 005C9430 的类，确认 Megawealth 的 slot0 与末段槽；与 PE 中 0x7ee5f4 起 dword 序列比对。正控：前7槽一致；反控：Initializer 七虚表 0x7eeebc 等不得含 005C9440。
T5. 输出 H1/H2/INCONCLUSIVE 裁决，并列出仍缺证据。禁止把静态推断写成运行时事实；无法确定处标注未定。

## 纪律

一次脚本写 _r291/r291i/cardB.py，输出 _r291/r291i/cardB.txt。卡面与输出禁止反引号。数字先实测再填，含正反控与自测。不改仓库既有文件，不碰门禁、不做动态取证。
