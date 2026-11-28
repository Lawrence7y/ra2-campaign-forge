# R229 执行卡 EXEC1（只读取证，禁止修改仓库任何既有文件）

工作目录 /home/t628/projects/ra2-campaign-forge
二进制 ra2bench/gamemd.exe（sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476）
已有 PE 助手 _r227/lib_pe.py，提供 DATA(mmap) / f2o(va->文件偏移) / sec_of(va) / SECS / TEXT_VA0 / TEXT_VA1 / IMAGEBASE。

## 唯一目标（四项，全部字节实证，一次命令输出）
用 python3 + capstone 32 位写一个脚本 _r229/x1_exec.py，一次运行输出下列全部证据（禁止拆成多次单点命令）：

X1. 函数 0x408080 的完整指令序列（从 0x408080 起，直到 ret/填充为止），逐条打印 地址 字节 mnemonic op_str。
X2. 0x408080 的全部调用者：
    - 口径 A：对齐 call/jmp 目标等于 0x408080 的站点地址；
    - 口径 B：全 .text 暴力扫 e8 + rel32（以及 e9 + rel32），凡 callva+5+rel==0x408080 的站点地址（这一口径不需要 capstone 反汇编，直接读字节）。
    两个口径都要报数量与地址列表。对每个调用者站点，打印其前后各 6 条指令（含地址），标出调用前 ecx 是由哪条指令设置的。
X3. 函数 0x4dc760 的完整指令序列（到 ret），并同样给出它的两个口径调用者列表 + 每个调用点前 6 条指令（标出 ecx 来源）。
X4. 0x7c91d0 函数体前 60 条指令（地址 字节 mnemonic op_str），并列出体内所有直接 call 目标地址。
X5. 三个常量地址处的 C 字符串：0x844750、0x84667c、0x846688（长度上限 64，逐字节打印十六进制与可打印文本）。

## 硬约束
- 严禁对整段 .text 一次性 md.disasm(detail=True)；用 md.disasm_lite() 全段线性扫描，或 <=64KB 分块，只对命中地址用 md.disasm() 单点。
- 每个数字必须实测；无法确定的写 UNKNOWN，禁止猜测。
- 卡片要求：把输出写入 _r229/x1_exec.txt 并在最后打印一份 6 行以内的结论摘要（每个 X 一行）。
- 不得修改 lead/ 下任何文件，不得运行 re-tool。
