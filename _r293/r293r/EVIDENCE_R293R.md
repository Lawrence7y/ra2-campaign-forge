# R293R 静态本体取证报告

## 待回答的两问与判据

问一：0x5d8713 把 0x7eed20 写进新对象偏移 0 的函数边界、调用方与分配调用族是什么？判据是最近 ret + 对齐 nop 定入口、TSV 与原始 E8 双证交叉引用、函数体内直接 call 与紧邻 push 形态。
问二：0x5d5d59 至 0x5d5d64 的 +0x38 pointee 虚调用能否静态锁定为某个 RTTI 类？判据是逐字节寄存器数据流、同一形态的全局计数、0x7eed20 与 0x7eed40 的 slot0 是否相同。

## 交付

task 1186 hy4flash-free/exec 申请 80 实跑 16 轮无 OVERTIME，cardA.py/cardA.txt 35 PASS/0 FAIL；
task 1187 hy4flash-free/exec 申请 80 实跑 25 轮标 OVERTIME，cardB.py/cardB.txt 42 PASS/0 FAIL（lead 修复了两处脚本缺陷：O(n²) 线性查表改为 pos_by_addr、跳过非映像 VA 的 raw 字节读取后单遍运行完成）；
主会话 lead_recalc.py 48 PASS/0 FAIL（Card A）+ 12 PASS/0 FAIL（Card B 独立口径复算）。审计 1188 deepseek 申请 50 轮交付 audit.txt 13 CONFIRMED/3 PARTIAL/0 REFUTED；三条 PARTIAL 均为主会话提问侧措辞偏差，逐项复算后卡片结论成立。

## 问一实测结果

- 入口 0x5d86d0，前一 ret 0x5d86c8，五 nop 0x5d86cb..0x5d86cf，首 ret 0x5d872a，共 27 条指令；入口字节 8b442404，首 ret c20800。
- 0x5d86eb 字节 c70640ed7e00 与 0x5d8713 字节 c70620ed7e00 都在同一函数体内，都写 [esi+0]。
- 分支 0x5d86f1 je 0x5d8713 与 0x5d86fe jmp 0x5d8713（后者字节 eb13）两条路径汇聚。
- 交叉引用双证：TSV call operand 0x5d86d0 唯一在 0x5d7d08；TSV jmp 0；原始 .text E8 引用唯一在 0x5d7d08，字节 e8c3090000；原始 4 字节字面量 0x5d86d0 出现 0 次。
- 分配路径 test ecx,ecx 于 0x5d86f7 → je 0x5d8700 于 0x5d86f9 → shl eax,2 于 0x5d8700 → push eax 于 0x5d8703 → call 0x7c8e17 于 0x5d8704 → add esp,4 于 0x5d8709。
- symbols.json：007EED20 → ?$DynamicVectorClass@PAVMultiplayerGameMode@@，七槽 005D8900/005D8550/005D8730/005D8110/005D87E0/005D8140/005D8160；007EED40 → ?$VectorClass@PAVMultiplayerGameMode@@，七槽 005D88B0/005D8550/005D8590/005D8640/005D8670/005D86B0/005D8160。

- shl 常数 2 是字节可见的，push 的是寄存器 eax；不得据此断言运行时字节数。运行期分配地址/元素数语义留 win-main。

## 问二实测结果

- 析构序列 0x5d5d59=8b4e38、0x5d5d5c=3bcb、0x5d5d5e=7406、0x5d5d60=8b11、0x5d5d62=6a01、0x5d5d64=ff12；je 目标 0x5d5d66，ecx 为零时跳过间接调用。
- 向量元素析构循环 0x5d5d40=8b11、0x5d5d42=6a01、0x5d5d44=ff12，同一 deref/间接调用形态；loop bound [esi+0x18] 在 0x5d5d2f 读取、0x5d5d32 比较、0x5d5d49 inc edi、0x5d5d4c jl。
- RTTI：0x7eed1c COL=0x806f28 → TD=0x8307f0，name 以 DynamicVectorClass@@@@ 结尾；0x7eed3c COL=0x806f58 → TD=0x8307b8，name 以 VectorClass@@@@ 结尾。两 vtable 的 slot0 不同，析构字节本身不可在两者间选择。
- TSV [reg+0x38] 操作数共 1242，其中 mov 967、call 125；严格三指令 vptr 形态恰 4 处：0x490556、0x5d5d59、0x5d7f56、0x5f1966。四处的 seed 字节均为 8b4e38。

## 排除与未决

排除：0x5d5d59 的 +0x38 值本身就是第二 vptr（它先被 deref，首 dword 才当 vptr）；析构字节可静态锁定 0x7eed20 或 0x7eed40（slot0 不同，缺运行时 pointee 值）。
未决（须 win-main）：0x7c8e17 运行期返回地址、shl eax,2 实参的元素数/字节数语义、+0x38 pointee 运行期动态类型、其余 +0x38 调用点归属。
