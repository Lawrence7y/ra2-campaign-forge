# R208 X1 执行卡（hy4flash-free 执行员，只做静态取证，禁止启动 gamemd.exe）

工作目录：/home/t628/projects/ra2-campaign-forge
只写：_r208/x1_exec.txt 一个输出文件。禁止修改仓库其它任何文件。
允许工具：python3 + capstone + pefile、i686-w64-mingw32-objdump、rg。禁止运行 gamemd.exe，禁止联网。

## 通用规则（必须遵守）
- 全段扫描只用 md.disasm_lite()；严禁对整段 .text(4MB) 开 detail=True。逐函数取指令时只对命中地址附近 <=64 条单独 detail=True（或直接用 disasm_lite 结果）。
- 内存纪律：不要把所有指令存成 list 保留 140 万条元组（会 OOM）。第一遍只存 array('I') 起点数组 + 需要的命中项。
- 公共解析：sys.path.insert(0,'_r227'); from lib_pe import DATA,f2o,sec_of,SECS,TEXT_VA0,TEXT_VA1,IMAGEBASE。读字节 DATA[f2o(va):f2o(va)+n]；读 dword struct.unpack_from('<I',DATA,f2o(va))[0]。
- 函数体尾部判定法：从函数起点顺序解码，遇到 ret/ret imm 后，若下一条是 nop 或 0xCC 填充或该地址是某个直接 call/jmp 的目标（对齐口径），即视为函数体结束。
- 一条 bash 命令完成全部取证并写 x1_exec.txt；输出里每个数字都要来自实测，不许预估、不许抄注释里的说法。

## 任务（按顺序，全部实测）

T1 函数体：分别对下面 8 个地址输出 起点 / 指令条数 / 字节区间 [start,end) / 逐条反汇编（hex 地址 助记符 操作数），以及函数体内全部 ret 的位置与形式：
  0x408092（先判定它是不是真实起点：看它前面 8 字节与是否有 call/jmp 指向它）
  0x408095 作为函数内指令
  0x408070 附近函数：请用「向上找最近的起点」法确定真实函数起点（方法：从 0x408095 向上逐字节回扫 512 字节，找出所有满足 ret+填充 或 直接 call 目标 的候选地址，全部列出并给出你最采信的那个，说明依据）
  0x6f07d9（同样先确定其所属函数的真实起点，向上回扫 512 字节）
  0x7c2654
  0x6f1371
  0x7bd6bb
  0x7be67e

T2 0x4080xx 区域语义：把 0x40807d 的函数体（含 0x408095 mov byte[esi+0xf3],0）完整列出；指出其中 call 0x7c11f0 型地址（0x40807d 附近的 e8 ?）的真实目标，以及 push 0x87e7f8 这个 .data 指针指向的字符串内容（cstring，最多 64 字节，打印可读字符与 hex）。同时给出 0x408095 之后 ret 之前的字节数。

T3 0x6f07d9 语义：完整列出 0x6f07d9 所属函数体。特别说明：函数体内有几处 mov dword ptr [esi+0xEC],9 型常量写（请把 0x6f07c4 附近的 c7 86 ec000000 09000000 定位到具体地址并核对立即数=9）；0xf0/0xf1/0xf2/0xf3/0xf4/0xf5 六个字节各自被写了什么值（bl 来自哪里：向上找 bl 的赋值）；函数体内是否出现 movzx/shl 8 型的两字节拼接读（若有给地址）。

T4 0x7c2654 语义：完整列出 0x7c2654 所属函数体；说明 f3 a5 的 rep movsd 之前 ecx 的来源与数值（给出计算链）、目标 edi 与源 esi 的来源（esi 是否来自参数/全局 .data，给出具体指令地址与解释）；该函数体内是否出现对 +0xf2/+0xf3 的直接读写（若没有明确写「没有」）。

T5 拼接面：全 .text 内查找对 obj+0xf2/+0xf3 两字节做 16 位合并读的指令（word ptr [reg + 0xf2]，以及 movzx ... byte ptr [reg+0xf2] 后紧跟 shl/or 的组合），列出全部命中地址与形态；并统计全 .text 内 '+ 0xf2]' 与 '+ 0xf3]' 的线性命中数（应为 25，若不同请报实测值与差异清单）。

T6 到达面：对 0x40807d 型起点（T1 确定的那个）与 0x408095、0x6f07d9 所属函数起点，分别统计「直接 call/jmp 指向它」的源地址（e8/e9 rel32 暴力口径 + 线性解码口径，两种口径分别报数与列表），并判断是否落在 vftable 槽里（.rdata/.data 中是否存在 dword 等于该地址）。

## 正反控（必须写进输出）
- 正控：T1 必须能列出 0x408095 所在函数体且其中含一条 mov byte ptr [esi + 0xf3], 0；T3 必须能定位到立即数 9 的那条指令地址。
- 负控：用同样的过滤在假地址 0x408096 / 0x6f07da 上取函数体必须得到「不是起点」或与真实体不同的结果，并打印对照。
- 反控：T5 的命中数统计若为 0，必须说明是你的过滤写错了（capstone 打印带空格形如 [esi + 0xf3]）而不是真的没有。

## 交付
输出文件 /home/t628/projects/ra2-campaign-forge/_r208/x1_exec.txt，末尾一行打印 EXEC_DONE。
回复正文只给 6 条结论摘要（每条 <= 3 行），不贴大段反汇编。
