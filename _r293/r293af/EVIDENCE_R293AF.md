# R293AF 静态本体取证证据

轮次：R293 压缩接力第 AF 段
问题一：0x42d170 内两处 ff /2 间接调用的前置对象，静态能收敛到哪一层？
区分观察：若 esi 源自 [ebx+0x74] 且 ebx=ecx，则是 caller-provided this 内嵌数组元素；若源自全局 imm，则为全局对象。实测前者。
问题二：0x42c1c0 的 caller-provided ecx 与 [ecx+0x4c] 三数组，元素步长是多少？
区分观察：若循环增量是 4，则是三个平行的 dword 数组；若 0x18，则是对象数组。实测 4，审计订正了卡 A 的 0x18 归属。

## 权威输入
- gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- _r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，1392706 行
- ImageBase 0x400000；capstone 单点 16 字节窗口 detail=False，无整段 detail；无孤儿进程

## 一、0x42d170 对象来源链（主会话 84 PASS / 0 FAIL）
入口 0x42d170 `83ec08`；0x42d175 `8bd9` mov ebx,ecx（caller-provided this）；0x42d179 `c6433801` mov byte [ebx+0x38],1；0x42d17d e8→0x42a5b0；
0x42d182 `8d7374` lea esi,[ebx+0x74]，0x42d185 `bf03000000` mov edi,3，循环 0x42d18a mov eax,[esi]、0x42d18c mov ecx,esi、0x42d18e `ff500c` call [eax+0xc]、0x42d191 `83c618` add esi,0x18、0x42d195 jne 0x42d18a。
=> 第一处虚调用的 this 是 this+0x74 起始的 3 元素、步长 0x18 数组元素；eax=[esi] 是元素首 dword（虚表指针候选）；静态无全局对象源。
第二处：0x42d1be/0x42d1d5 两次 lea eax,[esp+0x24] 作调用 0x583180 的第 1 个出参指针；0x42d1d2/0x42d1e9 `8b08` mov ecx,[eax] 读的是 caller-owned 栈 out-struct 首 dword，非 callee 返回对象（审计 C3 订正，已复算）。0x42d1ce 实际 `8b54242c` mov edx,[esp+0x2c]（非 mov ecx,[eax]）。
0x42d204 `ff9284000000` call [edx+0x84]，前置 0x42d200 mov edx,[edi]、0x42d202 mov ecx,edi；edi=0x42d1ef [esp+0x24]。
0x42d170..0x42d222 共 64 条指令，2 处 ff /2（0x42d18e/0x42d204），末尾 0x42d222 e8→0x42c290。

## 二、0x42c1c0 与 0x87f810（审计 C4 订正）
0x42c1c0 入口 0x42c1c3 `bf10f88700` mov edi,0x87f810、0x42c1c8 `8d714c` lea esi,[ecx+0x4c]、0x42c1cd `bb03000000` mov ebx,3；读写 [esi-0xc]/[esi]/[esi+0xc] 各 2 次，77 条指令内无 ff /2。
0x42a624 同样 `b810f88700` mov eax,0x87f810、0x42a62d `8d694c` lea ebp,[ecx+0x4c]、0x42a634 存 3。两处循环增量实测 0x42a675 `83c504` add ebp,4 与 0x42c278 `83c604` add esi,4（步长 4，三平行 dword 数组，基址 ecx+0x40/0x4c/0x58）；0x42d191 `83c618` add esi,0x18 属于 0x42d182 的另一循环，不能归到 [ecx+0x4c]。
0x87f810 操作数引用恰 2 处（0x42a624/0x42c1c3）；imm 载荷 10f88700 裸字节 2 次；字面 b810f88700 仅 1 次。负控 0x87f811 零命中。

## 三、0x87e8b8 / 0x87f7e8 / 静态写链
0x87e8b8 TSV 28 条全部 mov ecx,imm（b9b8e88700），裸字节 28 次全在 .text；无 mov [0x87e8b8],imm（c705b8e88700 计数 0）。4 处 0x42c1c0 caller 的 E8 rel32 全部回算到 0x42c1c0（56721f/581f7c/584d8b/584e30）。
0x87f7e8 在 0x42d170 中被多次作为 ecx 装载（0x42d19c/1aa/1c4/1df），其内部对象类型静态未决。VA 0x87e8b8/0x87f810 均落在 .data raw_end 0x87e000 之外的零填充区，静态初始状态不可判。
cardB summary 的 va87e8b8_fileoff=0x2d18f/within_raw=true 是字段笔误，实测 fileoff=0x47e8b8、within_raw=False（已主会话复算）。

## 四、正反控与复算
主会话 lead_recalc.py 84 PASS/0 FAIL，覆盖 SHA、函数体字节、capstone 单点精解、rel32 回算、引用计数、写链、裸字节计数、段表、audit C3/C4 订正、两卡 summary 字段级交叉核验。
正控：0x42d175=8bd9、0x42d182=8d7374、0x42d18e=ff500c、0x42d204=ff9284000000、0x42c1c8=8d714c、0x42c1fe=c70000000000、0x42a624=b810f88700、0x583180=8a44240c、0x56721f E8→0x42c1c0，全 PASS。
负控：0x42d18f 非 ff500c 起始、0x87e8b9/0x87f811 操作数零命中、0x40af26=c3 非 call、0x42d205 非 ff92 起始，全 PASS。

## 五、子代理交付与轮次
- 免费执行卡 A，任务 1256，申请 80 轮，实跑 6 轮，无 OVERTIME；_r293/r293af/cardA/report.txt（356 行）+ summary.json。交付：0x42d170 对象链、0x87f810 引用、caller 与正反控。C3「返回对象首 dword」表述与 C4 0x18 步长归属被审计订正。
- 免费执行卡 B，任务 1257，申请 80 轮，实跑 5 轮，无 OVERTIME；_r293/r293af/cardB/report.txt（168 行）+ summary.json。交付：28 引用、0 写链、0x583180 六个 ret、0x42c1c0 77 条无 ff/2、正反控。cardB 的 fileoff/within_raw 字段与旧表行自相矛盾，已复算订正；审计期间产物由 v1 重写为 v2，v2 数字经复算正确。
- 跨家族审计卡，任务 1258，申请 50 轮，实跑 36 轮，**[OVERTIME: 实测 14.93' vs 预算 8.0']**；_r293/r293af/audit/report.txt（250 行）+ report.json。C2/C5 CONFIRMED；C1/C3/C4/C6/C8 PARTIAL；C7 PASS。C3/C4 两处实质订正均由主会话复算采纳；C6 字面计数差异、C8 cardB 字段矛盾已复算确认。
- 所有子代理未启动 gamemd.exe、未动态采样、未整段 detail，无孤儿进程。

## 六、未取得项
- 两处 ff /2 虚调用的运行期目标地址与对象身份、[obj+8]/[obj+0xc] 字段名与值：静态不可判，须 win-main。
- 0x87f7e8/0x87e8b8/0x87f810 运行期对象类型与零填充区初始值：须 win-main。
- 0x583180 出参结构的运行期内容：须 win-main。
- 门禁/台账：C7 三死分支自然真实行、C11 十二个永不 FAIL id 来历、F23/F35 grade 裁定与 F24/F29 正文精度审计为次优先；coverage.tsv/function_atlas.tsv 不可读，禁止预估回填。
