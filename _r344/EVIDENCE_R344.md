# R344 静态取证：零直调移除体入口与 0x7cf7e8 三调用者写者归属

## 待回答的游戏代码问题与区分观察

问题 A：移除侧体 0x7d02be..0x7d038e 的 E8 直调为 0，它在静态 PE/语料中是否有表驱动入口指针；其入口读的 0xb78b90 是 CRT 初始化态还是游戏态守卫？区分观察：全 PE dword/TSV lea 是否命中入口地址，以及 0xb78b90 的全部写入落在哪类体。

问题 B：0x7cf7e8 的三个 E8 调用者 0x7c9406、0x7d0fd8、0x7d101c 中，谁在调用前写 0x14 步长数组字段或 0xb78b90 守卫？区分观察：三个 ret 边界体内对 0xb78b88/0xb78b90/0xb78b98 的读写集合与字段写集合。

## 基线与调度

语料 _r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，1392706 行，解析失败 0。PE ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，大小 4825360。开局 CR：R14 1081，台账 337，LEAD_LOCK 137，看板 255 行 CR 0，归档 CR 2952；MEM 1625 MB，MAX_SUBAGENTS=3（硬上限 4 由 get_goal 配额字段返回 3）。派发两张免费 HY4 执行卡：任务 2123（A）与 2124（B），均 provider magpie-anthropic、model work/cn:hy4flash-free、申请 80 轮、budget-min 8。卡面 LF、零 CR、零反引号。主会话独立复算 _r344/lead_recompute.py，ALL_LEAD_ASSERTIONS_PASS=True。

## A · 零直调移除体入口无静态指针，0xb78b90 是游戏态守卫

全语料引用 0xb78b90 共 21 行：4 次内存写（0x7cf79c、0x7cfb03、0x7cfe08、0x7d0387 都是 and/mov 到绝对地址），17 次读。0x7cf7e8 体写入顺序：0x7cf79c 清零守卫，数组基址 0xb78b98 在 0x7cf794 写入新值，游标 0xb78b88 在 0x7cfb08 写入 esi，守卫 0xb78b90 在 0x7cfb03 写回 eax；0x7cfe08 与 0x7cfe55 在另一体再次清零守卫并写回数组基址；0x7d0387 是移除体尾部清零守卫。所有写均位于 0x7cf7xx/0x7cfe/0x7d03 游戏代码体，未发现 CRT 体写入 0xb78b90，故判游戏态守卫而非 CRT 初始化态。

移除体 0x7d02bd..0x7d038e 的前一条 ret 是 0x7d02bd，尾 ret 是 0x7d038e，含 53 条指令。入口 0x7d02be a1908bb700 mov eax,[0xb78b90]；0x7d02c3 test eax,eax；0x7d02c5 je 0x7d038e。也就是守卫为 0 时整段移除逻辑不执行。体内有 2 条 IAT 间接调用（0x7d02e2 call dword ptr [0x7e1290]、0x7d034f call dword ptr [0x7e127c]）和 1 条直接调用 0x7ca090（0x7d0379），但入口本身没有任何静态调用边。

入口地址证据：全 PE 段 little-endian dword 0x7d02be 出现 0 次；TSV 中 operands 或 bytes 含 0x7d02be 的行 0 条；全语料 E8/E9 rel32 计算目标等于 0x7d02be 的边 0 条。主会话裁定 A：H3，当前静态材料不足以定位其 entry pointer，只能确认它是 register-indirect 或外部入口，并且受游戏态守卫 0xb78b90 控制；运行期落点继续留 win-main 动态待办，不在 t628 静态轮猜测。HY4 执行卡 2123 判 H2（无静态指针但体内有 2 条 IAT 间接调用，视为运行期入口候选）；两种口径的公共结论是静态 pointer 为 0、守卫为 GAME_STATE，主会话按更保守的 H3 收口，不把体内 IAT 调用误作入口边。

PE 字节锚点：0x7d02be 文件偏移 0x3d02be 为 a1908bb70085c00f84c30000008b0d88；0x7d02c5 偏移 0x3d02c5 为 0f84c30000008b0d888bb70068004000。伪地址 0x7d02bf、0x7d02c6 精确 TSV 行与 PE dword 命中均为 0。

## B · 三个调用者都没有直接数组字段写，写入归属被调用体

0x7cf7e8 全语料 E8 直调恰好三条：0x7c9406 e8dd630000、0x7d0fd8 e80be8ffff、0x7d101c e8c7e7ffff。三条 PE 12/16 字节窗与 TSV 原始字节逐字节一致，伪地址 0x7c9407、0x7d0fd9、0x7d101d 命中 0。

调用者体 0x7c93e8..0x7c9416（前一条 ret 为 0x7c93e5，21 行）：0x7c93f1 push 9 调 0x7cd9f5，0x7c93f9 调 0x7cf7bd 取得 eax，0x7c9404/0x7c9405 push esi/eax 后 0x7c9406 调 0x7cf7e8，随后 0x7c940d 调 0x7cda56。体内对 0xb78b88/0xb78b90/0xb78b98 的引用为 0，字段写为 0；它只是单对象插入包装。

调用者体 0x7d0f45..0x7d107c（前一条 ret 为 0x7d0f44，两条调用同体，126 行）：0x7d0fd8 与 0x7d101c 分别处于两个平行的分配分支。第一分支 0x7d0fb5 调 0x7cfb13、0x7d0fcf 调 0x7d0a20 后 0x7d0fd8 调 0x7cf7e8；第二分支 0x7d104d IAT 0x7e12a4 分配、0x7d1013 调 0x7d0a20 后 0x7d101c 调 0x7cf7e8。两处都在 push ebx 与 push dword ptr [ebp+0xc] 之后调用，并在返回后 add esp,0x14。该体同样没有对三个全局的引用，字段写为 0；它负责两路缓冲区分配和插入，不直接写 0x14 步长字段。

裁定 B：H2。三个调用者都不在调用点直接写 0xb78b98 数组字段或 0xb78b90 守卫；数组字段和守卫写入都落在 0x7cf7e8 被调用体及其相邻体 0x7cfe/0x7d03 中。0x7c9406 与 0x7d0fd8/0x7d101c 的差异是单对象包装对照两路分配包装，而不是字段写权限差异；不能据静态证据把某一个调用者判为唯一写者。

## 正反控与裁定汇总

正控：双哈希一致，语料 1392706 行解析失败 0；0xb78b90 21 引用、4 写精确复算；0xb78b88 8 引用、1 写；0xb78b98 13 引用、2 写；三条调用者 E8 边与五处 PE 锚点逐字节匹配。负控：0x7d02be 的 PE dword 与 TSV lea 均为 0；移除体入口直调 0；三个调用者体内全局引用与字段写均为 0；五个伪地址 TSV/PE 命中均为 0。lead_recompute 全部断言 PASS。

裁定：A 主会话 H3（静态入口指针不可得，守卫为游戏态，0 时跳过整个移除体）；HY4 2123 按“体内间接调用即运行期入口候选”口径记 H2，二者共享同一硬事实。B H2（三个调用者均不直接写数组字段，写者在被调体及相邻体）。未启动 gamemd.exe，未整段 detail 反汇编，未做动态推断，未改门禁或 FACT_INDEX。子代理任务 2123 实际 12 轮、2124 实际 25 轮，均申请 80 轮并成功回收，无 OVERTIME；两者结论已经主会话 _r344/lead_recompute.txt 规则 D 独立复算核对，以 lead_recompute 为最终依据。
