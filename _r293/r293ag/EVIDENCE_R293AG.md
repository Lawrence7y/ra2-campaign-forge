# R293AG 静态本体取证证据

轮次：R293 压缩接力第 AG 段
问题一：0x42d170 内 0x42d18e call [eax+0xc] 所在 3×0x18 数组（[this+0x74] 起）元素内哪些偏移被读写，能否追到初始化源？
区分观察：循环体 0x42d18a..0x42d195 只有 mov eax,[esi]、mov ecx,esi、call [eax+0xc]、add esi,0x18；若存在 [esi+disp≠0] 读写则元素内有字段；实测无，首 dword 是唯一静态可见分派入口。若调用方 this 恒为全局 imm，则元素区首地址可静态计算。
问题二：0x87f810 三 dword 数组尺寸的静态写链能否闭合？
区分观察：若全 TSV 无 mov [0x87f810],reg/imm 且落零填充区，则尺寸运行期外部注入；实测如此。若 0x42a624 由独立 E8 调用则另有 caller 链；实测全部 E8/E9→0x42a624 计数 0，唯一入口是 0x42a611 js 尾部分支。

## 权威输入
- gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- _r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，1392706 行
- ImageBase 0x400000；.text VA 0x1000/raw 0x1000；.data raw_end VA 0x87e000（raw 偏移 0x47e000）；仅单点 16 字节窗口与 TSV，无整段 detail；无孤儿进程。

## 一、0x42d170 内嵌数组元素与 this 恒定性
入口链：0x42d175 8bd9 mov ebx,ecx → 0x42d182 8d7374 lea esi,[ebx+0x74] → mov edi,3 → 循环 0x42d18a 8b06 mov eax,[esi]、0x42d18c 8bce mov ecx,esi、0x42d18e ff500c call [eax+0xc]、0x42d191 83c618 add esi,0x18、dec edi、jne。循环体内 [esi+disp≠0] 计数 0，[ebx+disp] 仅循环外 [ebx+0x38]（byte 标志）。全函数 64 条指令，除 [esi]/[eax+0xc]/[ebx+0x74] 外无该数组元素内偏移读写。
cardA 初报 14 imm + 4 caller-provided 被审计订正并由主会话复算：**18 个直接 caller 的最近 ecx 写者全部是 b9b8e88700 mov ecx,0x87e8b8**（imm=18，caller-provided=0）。4 处 0x587e76/0x587efc/0x587f6c/0x587fe4 是同基本块隔 push 的装载，cardA 的 prev-5 窗口漏覆盖。18 个 caller：0x4d3c9c/0x4d4401/0x4d4727/0x4d4828/0x4d48e3/0x4d4907/0x4d4a5e/0x4d679e/0x4d684a/0x4dcda8/0x504b6a/0x522314/0x587e84/0x587f0a/0x587f7a/0x587ff2/0x64d64b/0x7460dd。
推论：this 恒为 0x87e8b8，[this+0x74] 三元素首地址 0x87e92c/0x87e944/0x87e95c；这三地址及 0x87e928..0x87e93f 在 1392706 行 TSV 中字面引用均为 0，无静态写链，运行期对象类型须 win-main。
cardA task3 三数订正：严格形态 [reg32+0x74] 共 1050（其中 lea 190、非 esp mov 存储 126）；cardA 原报 479/118 是未公开过滤口径，118 含 3 条非写（idiv×2、push×1）且漏 11 条真实写。0x409c78 c7467403000000 mov [esi+0x74],3 是真实写，但不能证明与 0x87e8b8 的 [this+0x74] 是同一对象。

## 二、0x87f7e8 全局对象与写链
全 TSV 引用 3698：mov ecx,0x87f7e8 装载 3691、mov [0x87f7e8],imm 写 1、其它 6。唯一写 0x40d1b2 c705e8f7870064197e00 → 0x7e1964（.rdata 虚表，16 项全落 .text）；未见从 0x87f7e8 向 [this+0x74] 元素搬运的直接写链，只记为候选，不确认运行期类型。注意 0x87f7e8 与 0x87e8b8 是两个不同全局对象。

## 三、0x87f810 三数组尺寸源与 0x42a624 入口性质
全 TSV 0x87f810 引用恰 2：0x42a624 b810f88700 mov eax、0x42c1c3 bf10f88700 mov edi，均读；写链 0（语义写、裸字节写形态 c70510f88700 均 0）。imm32 裸字节 10f88700 出现 2 次全落 .text。VA 0x87f810 raw 偏移 0x47e8b8 > .data raw_end 0x47e000，落零填充区，静态初始不可判。
0x42a624 不是独立函数：E8/E9→0x42a624 计数 0，唯一入口是 0x42a611 7811 js 0x42a624（0x42a5b0 尾部条件分支）。0x42a62a 2bc1 sub eax,ecx 与 0x42c1cb 2bf9 sub edi,ecx 静态等价（imm-this）；实际尺寸槽为 [0x87f85c+n*4]（0x87f85c/860/864 全 virtual-only 且零引用），静态写链仍 0。
三数组结构：两函数均基 this+0x4c，数组偏移 this+0x40/0x4c/0x58，步长 4（0x42c278 83c604、0x42a675 83c504），元素宽 4（0x42c1e5 c1e002、0x42c21c c1e102、0x42c253 c1e202）。0x42c1c0 内 3 次 call 0x7c8e17 分配 + 3 次 call 0x7c8b3d 释放；0x42a624 侧 0 次分配、只清零。清零写：0x42c1fe/0x42c234/0x42c26c 与 0x42a653/0x42a65a/0x42a660 均 c70000000000 或 c704xx00000000。0x42c2a1 c1e005 在 0x42c285 ret 之后、属 0x42c290，不能归清零循环。

## 四、正反控与复算
主会话 lead_recalc.py 83 PASS/0 FAIL（锚点+负控+TSV/raw 双路+引用+caller+段表）；第二轮独立复算 12 PASS/0 FAIL（caller 双路集合相等、18 个 ecx 最近写者、0x87f810 无写、shl 字节、0x42a624 无直接 dispatch、0x42c2a1 在 ret 后）；第三轮订正复算 10 PASS（其中 lea 口径初算 195 后按严格 reg32+0x74 口径订正为 190），strict=1050/lea=190/非 esp mov 存储=126 全确认。审计 C1/C2/C4/C5/C6/C7/C8 CONFIRMED，C3/C9 PARTIAL；M1/M3/M4 实质订正均由主会话复算采纳。

## 五、子代理交付与轮次
- 免费执行卡 A，任务 1260，申请 80 轮，实跑 16 轮，**[OVERTIME: 12.83' vs 8.0']**；_r293/r293ag/cardA/report.txt（7009 行）+ summary.json。交付：0x42d170 循环元素布局、0x87f7e8 写链、caller 18、正反控。初报 0 caller 自修正为 18；14/4 分类与 479/118 口径被审计订正。
- 免费执行卡 B，任务 1261，申请 80 轮，实跑 9 轮，无 OVERTIME；_r293/r293ag/cardB/report.txt（215 行）+ summary.json。交付：0x87f810 引用/写链、0x42a624 入口性质、三数组结构、正反控。zero_loops 缺 2 条、0x42c2a1 region 标注错误由审计订正。
- 跨家族审计卡，任务 1262，申请 50 轮，实跑 44 轮，**[OVERTIME: 15.63' vs 8.0']**；_r293/r293ag/audit/report.txt（281 行）+ report.json。C1/C2/C4/C5/C6/C7/C8 CONFIRMED，C3/C9 PARTIAL；M1（18 imm）、M2（479/118 口径）、M3（zero_loops 补漏）、M4（区分两全局对象）全部由主会话复算采纳。
- 所有子代理未启动 gamemd.exe、未动态采样、未整段 detail，无孤儿进程。

## 六、未取得项
- 0x87e92c/0x87e944/0x87e95c 元素运行期对象类型、虚调用目标、[obj+8]/[obj+0xc] 字段名与值：须 win-main。
- 0x87f810/0x87f85c/0x87f860/0x87f864 运行期写入者与三数组尺寸、0x89c2dc 全局值：须 win-main。
- 次优先门禁：C7 三死分支自然真实行、C11 十二个永不 FAIL id 来历、哪份是当前版盲区判据；台账 F23/F35/F24/F29 未收口，coverage.tsv/function_atlas.tsv 不可读禁止预估回填。
