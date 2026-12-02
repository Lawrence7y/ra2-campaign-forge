# R278-B · SLOT-SEMANTICS（执行卡，只读静态分析）

## 允许工具
python3 + capstone + pefile。禁止 Ghidra GUI、禁止动态运行 gamemd.exe。
禁止对整段 .text 开 detail=True 一次性 disasm（会 OOM）。用 md.disasm_lite() 或 64KB 分块流式。
所有命令带 timeout 300，禁止逐条单点命令磨轮次，一次命令输出全部证据。

## 工作目录
/home/t628/projects/ra2-campaign-forge

## 已由主会话实测确认的前提（不要重复验证）
1. 反汇编台账 _r281_lead/insn.tsv 可直接用（TSV 四列：addr_hex, bytes_hex, mnemonic, op_str，小写十六进制）。
2. out/reverse/symbols.json 里 CCFileClass 的 vtable = 0x7e16b0，17 槽依次为
   槽0 004019A0  槽1 00401940  槽2 00473FC0  槽3 0065D150  槽4 0065D190
   槽5 00473C50  槽6 00473CD0  槽7 00473D10  槽8 00401980  槽9 00473B10
   槽10 00473BA0 槽11 00473C00 槽12 00473AE0 槽13 00473CE0 槽14 00473E50
   槽15 00473F00 槽16 00473AB0
   注意槽 8 是 00401980（不是 0x7e16b0 起始的 0x004019a0；0x4019a0 是槽 0）。
3. 全局 0xa8d58c 在 .text 里被 64 处引用。调用形态已经确认如下（这是你的起点，不是要你重新找）：
   - call 0x473ce0  (槽13) ：站点 0x48cf1c（唯一）
   - call 0x473c50  (槽5)  ：站点 0x52db46、0x52dcf7（共 2）
   - call 0x473d10  (槽7)  ：站点 0x52db59、0x52dd16、0x52e88c（共 3）
   - call 0x473ae0  (槽12) ：站点 0x55d949 等 11 处
   - call 0x473b10  (槽9)  ：站点 0x55da69 等 22 处
   - 其余 26 处引用是 mov edx/eax,[0xa8d58c] 后 call dword ptr [reg+0x24] 或 [reg+0x30]（间接虚调用，槽 9 与槽 12 的别名通路）
4. 关键调用点 0x55d940 起是 save/load 分发：0x55d90a and eax,1 / 0x55d90f test cl,2 决定走保存或读取分支，两条分支都对 0xa8d58c 这个 CCFileClass 反复调用 0x473ae0（写块）和 0x473b10（读块），常量 0xabcdfc 与 0xabce00 是两处 4 字节计数全局。

## 必须回答的唯一问题
**CCFileClass 的 17 个槽里，槽 5（0x473c50）/ 槽 7（0x473d10）/ 槽 9（0x473b10）/ 槽 12（0x473ae0）/ 槽 13（0x473ce0）各自在对象 +0x58 / +0x64 / +0x68 / +0x5c 上的读写语义是什么，以及全局实例 0xa8d58c 的 +0x58 句柄在 0xa8d5f8 位标志控制下由谁赋值？**

（这一问的判别价值：0xa8d58c 的 +0x58 是文件句柄槽；若静态可达的赋值者只有一条，就能确定该全局实例在启动序列里被绑定到哪个真实文件；若完全没有，说明该实例的绑定发生在 CRT 静态初始化阶段、静态不可见。）

## 必须产出（全部真实实测）
B1. 五个槽函数（0x473c50 / 0x473d10 / 0x473b10 / 0x473ae0 / 0x473ce0）的完整指令清单，逐条标注该指令是否读或写 this+0x58、this+0x5c、this+0x64、this+0x68，以及调用的虚槽号（把 call dword ptr [reg+0xNN] 换算成槽号 NN/4）。给出每个函数对这四个字段的净效果（只读 / 只写 / 读写 / 不碰）。
B2. 全 .text 中所有写 this+0x58 的指令（不限于这五个函数）：列出站点、所在函数入口、写入宽度与来源（寄存器/立即数）。若能在同一函数内回溯到来源是"打开文件的返回值"，明确写出该 call 目标。总数必须给。
B3. 全 .text 中所有把 0xa8d58c 作为 this 又同时出现 +0x58 偏移的指令对（即 mov ecx,0xa8d58c 之后 N 条内出现 [ecx+0x58] 或 [reg+0x58] 且 reg 来自该 ecx）。给出站点与偏移；若无，明确写 0 条。
B4. 0xa8d5f8 位标志的写者清单：列出所有写该 dword 的指令站点与写入的位值（or/and 立即数），并按位归纳谁置位。特别注意 0x52dd08 (or edi,2) 与 0x52dd10 的写入。
B5. 5 个 push 0xa8eb60 站点所在的三个函数（0x52d9a0 主体、0x5318b1、0x531953）对 0xa8eb60 这个 0xb8 字节结构体的 block-write 语义：结合 B1 的槽语义，判定这三个函数是在"保存状态到文件"还是"从文件恢复状态"，给出依据指令（含字符串引用 'Saving recording values' / 'Loaded recording values' 的地址）。
B6. 正反控自测各一条：正控——用同一脚本对已知确实读写 this+0x58 的 0x473ae0（其 0x473ae3 是 mov eax,[esi+0x58]）必须命中；反控——把偏移换成 +0x50 必须在该函数上 0 命中。

## 交付
写入 /home/t628/projects/ra2-campaign-forge/_r278/cardB_slots.py 与 cardB_slots.txt。
最后一段纯文本逐项答复 B1..B6 与全部数字。轮次预算 80，一次到位。
