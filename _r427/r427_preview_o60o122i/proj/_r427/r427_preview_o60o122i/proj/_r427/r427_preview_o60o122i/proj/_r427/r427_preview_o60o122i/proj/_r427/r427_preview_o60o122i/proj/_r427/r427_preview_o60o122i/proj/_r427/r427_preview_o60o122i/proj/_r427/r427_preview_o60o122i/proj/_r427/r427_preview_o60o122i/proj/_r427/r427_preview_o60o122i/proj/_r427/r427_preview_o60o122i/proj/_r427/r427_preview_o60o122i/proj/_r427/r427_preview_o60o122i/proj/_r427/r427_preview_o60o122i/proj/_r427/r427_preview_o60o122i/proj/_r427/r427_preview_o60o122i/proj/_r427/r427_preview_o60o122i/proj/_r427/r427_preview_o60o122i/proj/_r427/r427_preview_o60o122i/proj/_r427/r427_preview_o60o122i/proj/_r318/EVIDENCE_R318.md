# R318 静态本体证据收口

## 待回答的问题与判据

1. Q1：0x595d04、0x595d78、0x595ddb 三处 push 0x140 是否是重试分配器 0x7c9442 的尺寸参数来源。判据：找出三处之后的直接调用目标，模拟 0x7c8e17 尾块两次压栈后到 0x7c9442 的栈映射。
2. Q2：0x7c9461 附近间接回调槽是否有静态立即数安装链。判据：解码 0x7c9461，追踪其目标 thunk 读取的全局槽，枚举该槽的全部 TSV 引用与原始字节引用，并判定唯一写操作的来源。

## 实测结论

- Q1：H1，但需订正参数位置。三处 68 40 01 00 00 分别经 0x595d11、0x595d7d、0x595de0 直接调用 A tail 0x7c8e17。A tail 先 push 1，再 push dword ptr [esp+8]，然后调用 0x7c9442。因 cdecl 调用压入返回地址，0x7c9442 入口栈图为 [esp+4] 是第二次压入的调用方值 0x140，[esp+8] 是第一次压入的立即数 1。所以 0x140 进入 0x7c9449 的 push dword ptr [esp+4] 与 0x7c946e 的尺寸链，不是 0x7c9457 所比较的 [esp+8]。
- Q2：H2。0x7c9461 字节为 e882720000，是直接 call 0x7d06e8，不是间接 call。0x7d06e8 读取全局槽 dword ptr [0xb782c8]，非空时 call eax。TSV 中 0xb782c8 共 4 处引用：0x7d06ca、0x7d06e2、0x7d06e8 为读，0x7d06d2 为唯一写 mov dword ptr [0xb782c8], eax。写入值来自 0x7d06c6 mov eax, dword ptr [esp+0xc]，即运行时调用方参数；没有 mov dword ptr [0xb782c8], imm 安装器。该槽位于 .data，RVA 0x7782c8，raw offset 0x7782c8，而 .data SizeOfRawData 为 0x6c000，因此是虚拟零填充，不是磁盘常量。

## 关键字节与行

| 地址 | 字节 | 指令 |
|---|---|---|
| 0x595d04 | 6840010000 | push 0x140 |
| 0x595d11 | e801312300 | call 0x7c8e17 |
| 0x595d78 | 6840010000 | push 0x140 |
| 0x595d7d | e895302300 | call 0x7c8e17 |
| 0x595ddb | 6840010000 | push 0x140 |
| 0x595de0 | e832302300 | call 0x7c8e17 |
| 0x7c8e17 | 6a01 | push 1 |
| 0x7c8e19 | ff742408 | push dword ptr [esp + 8] |
| 0x7c8e1d | e820060000 | call 0x7c9442 |
| 0x7c9430 | ff35c482b700 | push dword ptr [0xb782c4] |
| 0x7c9436 | ff742408 | push dword ptr [esp + 8] |
| 0x7c943a | e803000000 | call 0x7c9442 |
| 0x7c9449 | ff742404 | push dword ptr [esp + 4] |
| 0x7c9457 | 39442408 | cmp dword ptr [esp + 8], eax |
| 0x7c9461 | e882720000 | call 0x7d06e8 |
| 0x7d06e8 | a1c882b700 | mov eax, dword ptr [0xb782c8] |
| 0x7d06f5 | ffd0 | call eax |
| 0x7d06c6 | 8b44240c | mov eax, dword ptr [esp + 0xc] |
| 0x7d06d2 | a3c882b700 | mov dword ptr [0xb782c8], eax |

## 数量与交叉引用

- 三处 0x140 所在函数为 0x595ce0，上一 ret 在 0x595cd2。
- 0x7c9442 的 TSV 直接调用者恰为 0x7c8e1d 与 0x7c943a，三处 0x140 均非直接调用者。
- 0x7d06e8 的直接调用者为 0x7c9461、0x7d1063、0x7d33df；写入函数入口 0x7d06be 零直接调用者。
- 0xb782c8 的 4 个小端 dword 原始字节命中为 0x7d06cc、0x7d06d3、0x7d06e3、0x7d06e9，均嵌入四条引用指令内部，零指令起点命中。

## 子代理与规则 D

- 免费执行卡 1914（R318FA，magpie-anthropic/work/cn:hy4flash-free，申请 80 轮）实际 27 轮、199 秒，无 OVERTIME，交付 _r318/cardA/evidence.py、evidence.json、run_output.txt、AUDIT.md。结论 H1，控制全 PASS；主会话保留其参数位置订正。
- 免费执行卡 1915（R318FB，同模型，申请 80 轮）实际 25 轮、467 秒，无 OVERTIME，交付 _r318/cardB/evidence.py、evidence.json、run_output.txt、AUDIT.md。结论 H2；cardB 旧 run_output 中 POS3 FAIL 属报告口径产物，最终 AUDIT 与回收结果均列三正三负控制 PASS。
- 主会话规则 D 脚本 _r318/lead/ruleD.py 独立复算 PE/TSV 哈希、TSV 行数、字节、TSV 行、调用目标、栈映射、thunk、槽引用、原始字节命中、正负控制，共 50 项 PASS、0 FAIL；结果 _r318/lead/ruleD.out 与 _r318/lead/ruleD.json。

## 纪律

静态只读取证；未启动 gamemd.exe；未对整段 .text 开启 md.detail=True；未写动态值；未改门禁、FACT_INDEX 或既有仓库文件；收口时确认无孤儿进程。
