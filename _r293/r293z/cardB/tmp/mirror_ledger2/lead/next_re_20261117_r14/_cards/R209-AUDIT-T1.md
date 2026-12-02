# R209-AUDIT-T1 只读跨家族审计：TeamTypeClass 33 键双向表与函数体边界（deepseek，只读，不改文件）

## 环境
- 工作目录 /home/t628/projects/ra2-campaign-forge，二进制 ra2bench/gamemd.exe。
- 可用 python3 + capstone + /home/t628/projects/ra2-campaign-forge/_r185/pe185.py（P.RAW / P.r2o(va) / P.cstr(va) / P.where(va) / P.dw(va)）。
- 只读审计：除临时脚本外不得修改仓库文件；一次性脚本跑完打印全部结论。

## 待审断言（逐条判 TRUE / FALSE，FALSE 必须给出实测反证字节或地址）
- A1：0x7f47d0+4*25 处的 dword = 0x6f1090；0x7f47d0+4*26 = 0x6f1550。
- A2：0x6f1090 函数体共 336 条指令，区间 [0x6f1090,0x6f1542)，两个 ret 均为 c20400。
- A3：0x6f1550 函数体共 247 条指令，区间 [0x6f1550,0x6f1861)，两个 ret 均为 c20400。
- A4：0x6f1090 中 push 的键名字符串去重后 33 个，0x6f1550 中 33 个，且两集合完全相等。
- A5：0x6f1090 中 mov byte/dword ptr [esi+off],reg 形式的写恰 33 条，且 33 个 off 互不相同。
- A6：0x6f1550 中以 [esi+off] 为写目标的 mov 恰 0 条（写回器不写对象）。
- A7：两函数的 33 个键在装载器与写回器中的对象偏移完全一致（逐键一致，0 例不一致）。
- A8：Loadable 在两个函数中都是 +0xa4，且两侧该写/读指令字节分别为 8886a4000000 与 8a86a4000000。
- A9：OnlyTargetHouseEnemy 在两侧都是 +0xf7，写指令字节 8886f7000000。
- A10：Waypoint 与 TransportWaypoint 在两侧分别是 +0xd4 与 +0xd8，且写回器侧这两个键的取值来自 call 0x763610（ecx 分别取自 [esi+0xd4] 与 [esi+0xd8]）。
- A11：0x5295f0 的 ret 立即数为 0xc（bool 读），0x5276d0 为 0x10（int 读），0x475540 为 0xc（house 读），0x529560 为 0xc（bool 写），0x5275c0 为 0x10（int 写）。
- A12：写回器中每个写出器 call 之前的连续 3 条 push 依次为 取值寄存器 / 键立即数 / edi（edi 由 lea edi,[esi+0x24] 在函数早期装载）。
- A13：0x6f1550 中 call 0x410b90 的结果 test al,al / je 0x6f185a 是早退分支，且早退路径返回 xor al,al。
- A14：0x6f1090 中 House 键的读入器是 0x475540，其落点写指令是 mov [esi+0xc8],ebp 在 0x6f10ee；此外 0x6f1112 还有一条 mov [esi+0xc8],0xffffffff（说明 +0xc8 有两类写，一类来自 INI，一类来自失败路径常量）。
- A15：两函数体内对 [esi+0xa2] / [esi+0xa3] / [esi+0xb2] / [esi+0xa1] 均零访问（反控）。

## 输出要求
- 每个 A 编号打印 TRUE/FALSE + 实测数字或字节；最后给 TRUE/FALSE 计数。
- 特别审 A4、A7、A8、A9、A14：给出你自己的独立解码结果，不要依据断言文本反推。
- 如果发现断言中的方法学问题（例如把助记符字符串比较当成独立证据），直接指出。
