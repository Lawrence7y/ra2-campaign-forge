# R293AI 静态本体取证证据

轮次：R293 压缩接力第 AI 段
问题一：0x7e195c 是第二个代码虚表，还是数据对象/别名指针？其上轮与 0x7e1964 同写于四个构造点，若首 dword 落 .rdata 则可能是数据对象，若连续 dword 落 .text 则应是代码虚表。
区分观察：实测 0x7e195c 起 128 字节解 32 个 dword，31 项落 .text（slot1 落 .rdata），slot2..slot17 与 0x7e1964 的 16 项完全相同，slot18..31 为 14 个额外 .text 目标。结论：0x7e195c 是 32 项表、与 0x7e1964 共享前 16 个虚函数，另有 14 个扩展槽；初始踏勘把 raw 0x3e1960 的 0x7fab38 误读为首 dword 0x7fa9b8，两卡均已订正。
问题二：静态链能否确定 [0x884d00] 与 [this+0x5518] 对象类型，是否存在经第二 vptr 的分派？
区分观察：imm32 5c197e00 仅 4 处写、[0x884d00] 操作数引用仅 1 处（0x40d1bc 写）、无 mov reg,[0x884d00] 装载、[reg+0x5518] 无经该槽的间接调用。结论：静态不可确定对象类型，未发现经第二 vptr 的分派，运行期字段语义留 win-main。

## 权威输入
- gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476。
- _r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，1392706 行，ImageBase 0x400000。
- 段表：.text VA 0x401000 / raw 0x1000 / size 0x3e0000；.rdata VA 0x7e1000 / raw 0x3e1000 / size 0x31000。
- 全程只读 TSV 单次流式扫描与单点 raw 窗口，未对 .text 整段 detail 反汇编，未启动 gamemd.exe。

## 一、0x7e195c 的 32 项表结构
EXE raw 0x3e195c 起 128 字节：
70176d0038ab7f0040424f0030d2400040d24000d056560090d2400030df5b00b0424f0050df5b0070d2400020434f00c0dd5b00f0434f0010444f0050444f00f0424f0080444f00200a6d00b0454f0080da5b0080dc5b00a0da5b00b0da5b00a05a5600005b5600c05b56002079570060306900e0bb5600503f650090446500

32 槽（slot: 槽地址 -> 目标，段，raw 首 8 字节）：
0 0x7e195c -> 0x6d1770 .text 8b4424043dc71100
1 0x7e1960 -> 0x7fab38 .rdata 0000000000000000（非代码槽，TSV 无条目）
2 0x7e1964 -> 0x4f4240 .text 8b54240c5685d257
3 0x7e1968 -> 0x40d230 .text b801000000c20400
4 0x7e196c -> 0x40d240 .text b801000000c20400
5 0x7e1970 -> 0x5656d0 .text 51668b44240e8b4c
6 0x7e1974 -> 0x40d290 .text 538bd95657c70364
7 0x7e1978 -> 0x5bdf30 .text e82b231100badcf2
8 0x7e197c -> 0x4f42b0 .text 568bf18b06ff501c
9 0x7e1980 -> 0x5bdf50 .text 568bf1e8d8700e00
10 0x7e1984 -> 0x40d270 .text e92b312c00909090
11 0x7e1988 -> 0x4f4320 .text 83ec085556578bf9
12 0x7e198c -> 0x5bddc0 .text 83ec1053568bf157
13 0x7e1990 -> 0x4f43f0 .text 8b4c24048b01ff50
14 0x7e1994 -> 0x4f4410 .text 8b01568b74240856
15 0x7e1998 -> 0x4f4450 .text 8b01568b74240856
16 0x7e199c -> 0x4f42f0 .text a12473880085c074
17 0x7e19a0 -> 0x4f4480 .text 83ec08a11c738800
18 0x7e19a4 -> 0x6d0a20 .text 83ec3ca058cbb000
19 0x7e19a8 -> 0x4f45b0 .text a0f00d8a0081ecc0
20 0x7e19ac -> 0x5bda80 .text 8b4424048b11568b
21 0x7e19b0 -> 0x5bdc80 .text 8b44240483ec1053
22 0x7e19b4 -> 0x5bdaa0 .text 8b91645500008b01
23 0x7e19b8 -> 0x5bdab0 .text 83ec0c8a5424108a
24 0x7e19bc -> 0x565aa0 .text 568bf18d8e380100
25 0x7e19c0 -> 0x565b00 .text 53568bf133db33c9
26 0x7e19c4 -> 0x565bc0 .text 535556578be933ff
27 0x7e19c8 -> 0x577920 .text 53568b74240c8bd9
28 0x7e19cc -> 0x693060 .text 8a815a55000084c0
29 0x7e19d0 -> 0x56bbe0 .text a138b2a8005785c0
30 0x7e19d4 -> 0x653f50 .text 8b4424108b54240c
31 0x7e19d8 -> 0x654490 .text 83ec108b44241453

分类：.text 31、.rdata 1、零 0、OUTSIDE 0。slot2..17 与 R293AH 固化的 0x7e1964 16 项顺序全等；slot18..31 为 14 个额外 .text 目标，0x7e19a4 在 R293AH 曾作为负控（非 0x7e1964 第 17 项），本轮证明它是 0x7e195c 的 slot18 目标 0x6d0a20，两个结论不矛盾。

## 二、写链与对象归属
imm32 5c197e00 全部引用 4 处：
0x40d1bc c705004d88005c197e00 mov [0x884d00],0x7e195c（唯一全局写）
0x40d29b c783185500005c197e00 mov [ebx+0x5518],0x7e195c
0x5bda68 c786185500005c197e00 mov [esi+0x5518],0x7e195c
0x5be0b4 c785185500005c197e00 mov [ebp+0x5518],0x7e195c
imm32 64197e00 全部引用 4 处：0x40d1b2 写 [0x87f7e8]，0x40d295 [ebx]，0x5bda4a [esi]，0x5be0ad [ebp]。0x40d1bc - 0x40d1b2 = 0xa，两全局写相邻。
[0x884d00] 操作数引用仅 1 处（即 0x40d1bc 写），无 mov reg,[0x884d00] 装载、无经该全局的间接调用；cardB 的 load_count=0 / indirect_call_hits=0 可复算。cardB 文中以 0x40d1bf 举例，该地址是 c705 指令中间的 imm32 字节，不是 TSV 指令边界（TSV 零命中，raw 为 4d88005c197e00），属表述不准，无伪数据。
[reg+0x5518] 操作数引用 8 处：3 处写 0x7e195c、3 处写 0x7e1fbc/0x7edfac/0x7f108c、2 处 lea（0x6cfe30/0x6d0239）。divmod(0x5518,0x84)=商 0xa5 余 0x4，卡面初始算术声明 0x64 余 0x58 错，已由卡B与审计独立订正。0x5518 与 0x42d204 的 0x84 不是同一字段，静态不能把 [obj+0x5518] 定名为任何运行期字段名。

## 三、正反控与复算
主会话 lead_recalc.py 100 PASS/0 FAIL：覆盖两个 SHA256、TSV 行数、PE 段表、0x7e195c raw 128 字节与 32 项段分类、slot2..17 与 0x7e1964 16 项全等、8 个写链锚点的 TSV/raw 双路、负控 0x7e195d/0x884d01/0x87f7e9/0x7fa9b9。
审计复算脚本另 12/13 PASS（唯一 BAD 为主会话自行把 0x40d1bf raw 窗口算错 8 字节，随后重算确认 raw 4d88005c197e00 与 cardB 描述一致，不影响结论）：确认 cardA 报告散文中 0x7fa9b8 残留 3 处、summary 5 处（正确值 0x7fab38 在槽表与 task3 数据中并存），cardB summary 缺 DONE/final_line 键，cardA report.txt 第 208/216 行在 POSITIVE 段残留 FAIL 字样但紧随 POS total=17 PASS=17 FAIL=0，审计 C4 指称的 0x40d1bf 仅是 imm32 中间字节示例而非指令。上述均为报告文字质量瑕疵，核心数字与结构结论由 lead_recalc 和审计 C2/C3/C6/C8 独立复核一致。

## 四、子代理交付与轮次
- 免费执行卡 A，任务 1268，申请 80 轮，实跑 14 轮，无 OVERTIME；_r293/r293ai/cardA/report.txt（226 行）+ summary.json；独立订正卡面初始首 dword 误读。
- 免费执行卡 B，任务 1269，申请 80 轮，实跑 5 轮，无 OVERTIME；_r293/r293ai/cardB/report.txt（1846 行）+ summary.json；独立订正卡面初始算术误写。
- 跨家族审计卡，任务 1270，申请 50 轮，实跑 28 轮，**[OVERTIME: 8.03′ vs 8.0′]**；_r293/r293ai/audit/report.txt（160 行）+ report.json；C2/C3/C4/C5/C6/C7/C8 CONFIRMED，C1/C9/C10 PARTIAL（子代理产物文字瑕疵），所有结论经主会话复算。
- 所有子代理未启动 gamemd.exe、未动态采样、未整段 detail，无孤儿进程。

## 五、未取得项
- [0x884d00] 与 [obj+0x5518] 的运行期对象类型、字段名、第二 vptr 实际触发路径、32 项虚函数的运行期语义：须 win-main 动态取证。
- 次优先门禁 C7/C11、当前版盲区判据；台账 F23/F35/F24/F29 未收口，coverage.tsv/function_atlas.tsv 不可读禁止预估回填，86.19% 原值维持。
