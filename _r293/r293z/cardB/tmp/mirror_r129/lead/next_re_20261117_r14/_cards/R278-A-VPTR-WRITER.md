# R278-A · VPTR-WRITER CENSUS（执行卡，只读静态分析）

## 允许工具
python3 + capstone + pefile。禁止 Ghidra GUI、禁止动态运行 gamemd.exe。
禁止对整段 .text 开 detail=True 一次性 disasm（会 OOM）。用 md.disasm_lite() 或 64KB 分块流式。
所有命令带 timeout 300，禁止逐条单点命令磨轮次，一次命令输出全部证据。

## 工作目录
/home/t628/projects/ra2-campaign-forge

## 已由主会话实测确认的前提（不要重复验证，直接用）
1. 目标二进制 ra2bench/gamemd.exe，ImageBase 0x400000。
2. .text 虚拟区间 [0x401000, 0x7e038d)，raw 从 0x1000 起。可用现成反汇编台账 _r281_lead/insn.tsv（4 列 TSV：addr_hex, bytes_hex, mnemonic, op_str，1392706 行，全部小写十六进制）。
3. out/reverse/symbols.json 的 classes.CCFileClass 给出：vtable_va 007E16B0，17 个槽依序为
   004019A0 00401940 00473FC0 0065D150 0065D190 00473C50 00473CD0 00473D10 00401980 00473B10 00473BA0 00473C00 00473AE0 00473CE0 00473E50 00473F00 00473AB0
   基类链 CDFileClass -> CDFileClass/BufferIOFileClass -> RawFileClass，CDFileClass 自己的 vtable 在 007E1668。
4. CCFileClass 构造器 = 0x4739f0，函数体关键指令 0x473a12 是 c7 06 b0 16 7e 00（mov dword ptr [esi], 0x7e16b0），随后 0x473a1f call 0x47ae10。基类切换桩 0x4019a0 在 0x4019a6 做 c7 06 b0 16 7e 00、0x4019ba 做 c7 06 68 16 7e 00。
5. 已知存在"栈上临时对象"写法：0x4014ac 是 c7 44 24 20 b0 16 7e 00（mov dword ptr [esp+0x20], 0x7e16b0），随后 0x4014c4 改成 0x7e1668。
6. 目标全局 0xa8d58c：全 .text 里 64 处引用，形态只有 mov ecx,imm32(b9) 43 处、mov edx/esi,[imm](15) 12 处、mov eax,[imm](a1) 9 处。**没有任何一条指令以 0xa8d58c 为存储目标**（c705/a3/a2/c605/890d/8915/891d/8935/893d/892d/66a3 十一种锚点全 0 命中）。0xa8d58c 位于 .data 虚拟区间但超过 raw 末 0x87e000，即运行时零填，文件里读不到初值。

## 必须回答的唯一问题
**是否存在任何一条可达代码路径，把常量 0x7e16b0（或 0x7e1668）写到地址 0xa8d58c，或以 0xa8d58c 为基址加一个小偏移后再写？**

## 必须产出（全部用真实实测数字，禁止预估）
A1. 穷举全 .text 中所有把 0x7e16b0 写入内存的指令（含 c7 0X b0167e00 各寻址形式，以及先把 0x7e16b0 装入寄存器再 mov [reg],reg 的形态）。给出：站点地址、字节、目标操作数文本、目标寻址类别（栈 [esp+disp] / 立即数全局 [0x........] / 纯寄存器 [reg] / 基址加偏移 [reg+disp]）。总数必须给。
A2. 对其中"目标为立即数全局"的站点，列出该全局地址；判断是否有任何一个等于 0xa8d58c。
A3. 对"目标为纯寄存器或基址加偏移"的站点（即运行时才定址的原地构造器），逐个回溯该寄存器在前后 16 条指令内的来源：是由立即数 mov 装载、由 lea/add 从某全局派生、还是来自函数入参。给出每个站点可达的候选 this 地址集合；若候选集合只可能是栈或堆，明确写"不可能等于 0xa8d58c"。
A4. 反向搜索：是否存在 mov reg, 0xa8d58c 后紧跟 add/sub/lea reg, imm 再写入的形态（即 0xa8d58c 加偏移被写）。列出全部此类站点与偏移值。
A5. 结论：0xa8d58c 的 vptr 槽（+0x00 那 4 字节）是否存在可达写者？是/否 + 依据站点清单。若为否，指出按当前证据 0xa8d58c 只能是更外层对象的成员还是独立对象，并说明还缺哪条证据才能定论。
A6. 正反控自测各一条：正控——用同一脚本在已知确实会写 vptr 的 0x473a12 与 0x4014ac 上必须命中（证明检测器有效）；反控——把一个不存在的常量（例如 0x7e16b4）喂给同一检测器必须 0 命中。

## 交付
写入 /home/t628/projects/ra2-campaign-forge/_r278/cardA_vptr.py 与 cardA_vptr.txt（脚本 + 完整输出）。
最后一段用纯文本列出 A1..A6 的逐项答复与所有数字。轮次预算 80，一次到位。
