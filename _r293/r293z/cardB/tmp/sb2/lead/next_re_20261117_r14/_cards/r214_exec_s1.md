# R214 执行卡 S1：0x7d9729 与 0x7d10c2 两个 CRT locale helper 的入参语义定名（静态取证）

## 环境（严格）
- 工作目录 /home/t628/projects/ra2-campaign-forge
- 目标二进制 ra2bench/gamemd.exe（sha256 必须以 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 开头、4825360 字节；先自验，不一致立即停）
- 可用：python3 + capstone + pefile、i686-w64-mingw32-objdump、rg
- 复用主会话已有助手：sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
  其中 X.RAW 是全文件字节、X.r2o(va) 求文件偏移、X.md_d 是 detail=True 的 Cs、X.md_l 是 detail=False 且 skipdata=True 的 Cs、X.iatn(va) 查 IAT 名字。
- 硬红线：禁止对整段 .text（4MB）一次性开 detail=True 反汇编；全段扫描只能 md_l.disasm_lite 且按 <= 64KB 分块；只对命中地址单独开 detail。所有脚本必须 timeout 300 运行；不要留后台进程。
- 输出目录 _r214/s1_exec/：脚本 run.py + 日志 stdout.txt + 报告 report.txt。脚本必须自测正控与反控并打印 PASS 计数。

## 任务（一次取证，禁止一事实一命令地磨）
T1 定体与体界：对 0x7d9729 与 0x7d10c2 各自做有界 CFG 遍历（工作队列 + 访问集上限 8000、指令预算 6000，超限抛错退出而不是死循环），输出：可达指令数、指令字节和、最远可达末地址、跨度、ret 指令数与各自地址、E8 直接 call 站点列表、E9/EB 跳转目标集合、以及体内出现的全部 dword 立即数（形如 0x8xxxxx 的绝对地址）去重列表。

T2 入参使用矩阵：对两个函数，逐个列出对 [ebp+8]、[ebp+0xc]、[ebp+0x10]、[ebp+0x14]、[ebp+0x18]、[ebp+0x1c]、[ebp+0x20]、[ebp+0x24] 的每一次读/写，形式为 地址 指令文本。并给出结论：每个栈参数是「只读」「只写」「读写」。

T3 关键分支与全局槽：
- 0x7d9729 内 [0xb78568] 的读点与写点全部地址；取值比较常量（1 / 2）与两条分派路径各自的起始地址。
- 0x7d10c2 内 [0xb782cc] 的读点与写点全部地址；取值比较常量与分派路径起始地址。
- 两个函数内对默认 locale 槽的读取：确认是否存在 mov eax,dword ptr [0xb782b0] 且结果写入某个栈参数（给出该栈参数编号与 mov 地址）。

T4 import 定名调用：两个函数体内所有 call dword ptr [IAT 槽] 的地址与槽地址与 X.iatn 名字，按出现顺序列全（预期涉及 GetStringTypeW / GetStringTypeA / LCMapStringW / LCMapStringA / MultiByteToWideChar，但必须实测，不得照抄预期）。

T5 上游引用计数：对 0x7d9729 与 0x7d10c2 两个地址本身，统计全文件（不含文件头）的 (a) E8 相对调用站点数并给地址；(b) 4 字节小端立即数出现次数并给出现偏移（用于判断是否存在函数指针表引用）。给出反控：对 0x7d972b（函数体内非入口地址）做同样的 E8 统计，证明其为 0。

T6 mbcp_init 三处调用点的实参准备：在 0x7d36d5 起 389 字节内，给出 0x7d376f、0x7d3793、0x7d37bb 三处 call 之前 12 条指令的完整反汇编文本，并逐处列出被压栈的实参（push 顺序与立即数值）。

## 交付要求
- 一次命令跑完，把全部证据写进 _r214/s1_exec/stdout.txt，并把结论摘要写进 report.txt（纯文本、单行不超过 200 字符、不得使用反引号）。
- 数字全部实测，禁止预估或照抄本卡中的任何数字。
- 如发现本卡或主会话前提与实际不符，在 report.txt 末尾单列一节「与卡面不一致」，逐条写实测值。
