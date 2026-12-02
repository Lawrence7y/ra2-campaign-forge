# R293AH 静态本体取证证据

轮次：R293 压缩接力第 AH 段
问题一：0x87f7e8 写入的 0x7e1964 虚表 16 项是否全部可固化为 .text 落点，且能否静态证实 0x87f7e8 通过虚表分派？
区分观察：从 EXE raw 0x3e1964 读 64 字节解出 16 个目标，全落 .text 且每项都有 TSV/raw 双路首指令，则虚表本体闭合；若 E8/E9 到 16 目标全 0 且无 ff51/ff91 的最近 ecx 写者为 b9e8f78700，则未发现从 0x87f7e8 经 vptr 分派到这些项的静态链。实测两项均成立。
问题二：0x42d204 call [edx+0x84] 的出参对象与 0x583180 出参写能否静态闭合？
区分观察：若 0x583180 只把结果写入错误分支 [ecx] 或本地 [esp+0x1c]，而 call 0x5835d0 内前 24 指令无写 caller 出参，则静态不可闭合；实测如此。若 0x84 超出 0x7e1964 的 16 项 disp 0..0x3c，则 0x42d204 分派对象不能直接等同于该 vptr；实测如此。

## 权威输入
- gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476。
- _r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，1392706 行，ImageBase 0x400000。
- 段表：.text VA 0x401000 / raw 0x1000 / size 0x3e0000；.rdata VA 0x7e1000 / raw 0x3e1000 / size 0x31000。
- 全程只读 TSV/单点 raw 窗口，未对 .text 做整段 detail 反汇编，未启动 gamemd.exe。

## 一、0x7e1964 虚表 16 项
raw 0x3e1964 起 64 字节：40424f0030d2400040d24000d056560090d2400030df5b00b0424f0050df5b0070d2400020434f00c0dd5b00f0434f0010444f0050444f00f0424f0080444f00。
小端解出 16 个目标，全落 .text：
slot0 0x7e1964 -> 0x4f4240，raw 首 16 字节 8b54240c5685d257750a5fb803400080
slot1 0x7e1968 -> 0x40d230，b801000000c204009090909090909090
slot2 0x7e196c -> 0x40d240，b801000000c204009090909090909090
slot3 0x7e1970 -> 0x5656d0，51668b44240e8b4c240c668944240266
slot4 0x7e1974 -> 0x40d290，538bd95657c70364197e00c783185500
slot5 0x7e1978 -> 0x5bdf30，e82b231100badcf2ab00b94c608200e8
slot6 0x7e197c -> 0x4f42b0，568bf18b06ff501c8b168bceff52205e
slot7 0x7e1980 -> 0x5bdf50，568bf1e8d8700e0033c088865c550000
slot8 0x7e1984 -> 0x40d270，e92b312c009090909090909090909090
slot9 0x7e1988 -> 0x4f4320，83ec085556578bf98b0d407688008b01
slot10 0x7e198c -> 0x5bddc0，83ec1053568bf1578b86605500008d0c
slot11 0x7e1990 -> 0x4f43f0，8b4c24048b01ff50188b1554efa80033
slot12 0x7e1994 -> 0x4f4410，8b01568b74240856ff502c84c0740632
slot13 0x7e1998 -> 0x4f4450，8b01568b74240856ff502c84c075045e
slot14 0x7e199c -> 0x4f42f0，a12473880085c07407c6807d0d000001
slot15 0x7e19a0 -> 0x4f4480，83ec08a11c738800558b2d1473880056
16 项均有 TSV 首指令且与 raw 前缀一致；0x7e19a4 非第 17 项，raw 值 200a6d00，TSV 引用 0。

imm32 64197e00 引用恰 4 处，不是单一引用：
0x40d1b2 c705e8f7870064197e00 mov [0x87f7e8],0x7e1964（唯一写全局 0x87f7e8）
0x40d295 c70364197e00 mov [ebx],0x7e1964
0x5bda4a c70664197e00 mov [esi],0x7e1964
0x5be0ad c7450064197e00 mov [ebp],0x7e1964
后 3 处写其它寄存器指向对象；不可把它们并入 0x87f7e8 写链。主会话补采 3 处上下文：0x40d290 push ebx / 0x40d291 mov ebx,ecx / 0x40d295 mov [ebx],0x7e1964 / 0x40d29b mov [ebx+0x5518],0x7e195c；0x5bda40 push esi / 0x5bda41 mov esi,ecx / 0x5bda4a mov [esi],0x7e1964 / 0x5bda68 mov [esi+0x5518],0x7e195c / 0x5bda75 ret；0x5be0a5 mov ecx,ebp / 0x5be0ad mov [ebp],0x7e1964 / 0x5be0b4 mov [ebp+0x5518],0x7e195c。三处均为以 this 为首字段的构造写，并与第二 vptr 0x7e195c 同写；因此 0x7e1964 是可复用的类 vptr，0x87f7e8 只是其中一个全局实例，不能把 4 处 immediate 都归于 0x87f7e8。
E8/E9 到 16 目标的计数：E8 共 163（0x4f42f0=113、0x4f4480=26、0x4f4410=10、0x4f4450=7、0x4f4320=4、0x5bdf50=2、0x5bdf30=1，其余 9 项 0），E9 全 0。这些是静态直接调用落点，只说明部分虚表目标同时有直接调用者，不证明 0x87f7e8 经虚表分派到它们；主会话第一版脚本曾把小端 rel32 当作大端导致误报全 0，已修正并复跑（116 PASS/0 FAIL）。

## 二、0x87f7e8 的虚调用检索口径
cardA 回收终版统计 ff5x/ff9x disp 0..0x3c 共 8416、ff51/ff91 共 1108、mov ecx,0x87f7e8 共 3691；主会话复算：前 12 条指令窗口内出现 b9e8f78700 的候选为 6 处（0x4d68d9、0x4dfa20、0x516eb0、0x63ffa1、0x742087、0x744081），6 处最近 ecx 写者全为 mov ecx,[reg]（0x4d68d6/0x4dfa1d/0x516ead/0x63ff9a/0x742084/0x74407e），以 b9e8f78700 为最近 ecx 写者的严格命中 0。cardA summary 初版曾报窗口口径 106，回收终版订正为 6；初版 67 是主会话另一种过滤口径，不作为最终数字。结论“未发现通过 vptr 分派到 0x7e1964 项的直接 ff51/ff91 索引调用”成立。

## 三、0x583180 出参与 0x42d204 的 0x84 槽
0x42d1be lea eax,[esp+0x24]、0x42d1c9 call 0x583180；0x42d1d5 lea eax,[esp+0x24]、0x42d1e4 call 0x583180；call 后读取点 0x42d1ce mov edx,[esp+0x2c]、0x42d1d2 mov ecx,[eax]、0x42d1e9 mov ecx,[eax]、0x42d1ef mov edi,[esp+0x24]。
0x583180 内 0x583180 8a44240c 与 0x583185 8b5c240c 读 [esp+0xc]；0x5831c7 e804040000 call 0x5835d0；0x5831cc 8b00 mov eax,[eax]；错误分支 0x5831d5 8944241c mov [esp+0x1c],eax；0x5831f0 8901 mov [ecx],eax；0x5831f5 c20c00 ret 0xc。0x5835d0 前 24 条指令无写 caller 出参，静态不可闭合。
0x42d1fc test edi,edi / 0x42d1fe je 0x42d212 是 edi=[esp+0x24] 的 NULL 保护；非空时 0x42d200 mov edx,[edi]、0x42d202 mov ecx,edi、0x42d204 ff9284000000 call [edx+0x84]。
0x84 disp 调用实测：ff90..ff97 + disp84 共 1502（其中 ff92/edx 833），ff92 + disp84 含 [edx+0x484] 等宽口径样本；仅取 ModRM 0x50..0x57/0x90..0x97 且 disp84 的口径为 1491，其中 [edx+0x84] 精确形态另计。cardB 报 1130 direct + 636 edx + 494 other，与 1491/1502 的口径不同，不能混用。0x7e1964 仅 16 项覆盖 disp 0..0x3c，0x84 超出该范围；因此 0x42d204 的分派对象不能直接等同于 0x7e1964 vptr。
[reg+0x84] 精确机器码写 6 处（例 0x50725c 898c84f4000000、0x6c75f6 89ac8488000000），但都是带 index 的 [esp+eax*4+disp] 形态，不等于 [obj+0x84] 字段写；cardB 回收终版 text 口径为 store89=145、storec7=1、semantic_store_total=146、read8b=186（summary 初版曾为 15/1/16/44，卡内已订正为 SIB 含 disp 口径）。146 条无一静态关联到 0x42d204 的 edi / 0x87e8b8 / 0x87f7e8 对象链。

## 四、正反控与复算
主会话 lead_recalc.py 116 PASS/0 FAIL，覆盖两个 SHA256、TSV 行数、段表、虚表 64 字节全等、16 目标 TSV/raw 双路、0x40d1b2/0x42d1ce/0x42d204/0x583180/0x5831f0 等锚点，以及指令中间地址负控 0x583181/0x42d205/0x42d1d3、虚表越界 0x7e19a4 和 0x87f7e9 零命中。
口径一致性复算：imm32 64197e00 4 处、call84 1491/1502 两口径、精确机器码写 6 处、ff51 最近写者为 imm 的命中 0。所有数字来自 TSV 单次流式扫描与单点 raw 读取，未做整段 detail 反汇编。

## 五、子代理交付与轮次
- 免费执行卡 A，任务 1264，申请 80 轮，实跑 10 轮，**[OVERTIME: 8.37' vs 预算 8.0']**；_r293/r293ah/cardA/report.txt（3941 行）+ summary.json。
- 免费执行卡 B，任务 1265，申请 80 轮，实跑 14 轮，无 OVERTIME；_r293/r293ah/cardB/report.txt（2874 行）+ summary.json。
- 跨家族审计卡，任务 1266，申请 50 轮；本轮预算内未交付审计产物，记为未完成审计，主会话 116 PASS/0 FAIL 复算结论独立有效。
- 所有子代理未启动 gamemd.exe、未动态采样、未整段 detail，无孤儿进程。

## 六、未取得项
- 0x87f7e8 运行期对象类型、0x7e1964 16 项虚调用的实际触发路径、0x42d204 [obj+0x84] 字段名与目标函数：须 win-main。
- 0x583180 出参对象类型与 0x5835d0 完整写链：静态不可闭合，须 win-main。
- 次优先门禁 C7/C11、当前版盲区判据；台账 F23/F35/F24/F29 未收口，coverage.tsv/function_atlas.tsv 不可读禁止预估回填。
