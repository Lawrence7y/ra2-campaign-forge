# R224 E2 · CRT 堆三函数（0x7cfb13 / 0x7cffc8 / 0x7cf7e8）逐支取证（只测不判，一次成稿）

## 环境
- 工作目录：/home/t628/projects/ra2-campaign-forge
- 二进制：ra2bench/gamemd.exe（sha256 应为 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476）
- 解析库：sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17'); import lib_r220 as L
  可用：L.SHA / L._insn(va) / L.stats(va) / L.bytes_at / L.dword / L.u16 / L.sec_of / L.find_e8_calls_all_text / L.refs_dword
- 内存红线：严禁对整段 .text 开 md.detail=True 一次性 disasm()。只用 L._insn 逐地址解码。所有命令带 timeout 300。

## 目标（三个函数，均为 push ebp 入口、单 ret）
1. 0x7cf7e8（264 条 / 811 B / ret @0x7cfb12）—— 已知有 3 个 E8 调用者：0x7c9406 / 0x7d0fd8 / 0x7d101c
2. 0x7cfb13（275 条 / 777 B / ret @0x7cfe1b）—— 已知 3 个 E8 调用者：0x7c9484 / 0x7d0fb6 / 0x7d33ab
3. 0x7cffc8（259 条 / 758 B / ret @0x7d02bd）—— 已知 1 个 E8 调用者：0x7d0fa5

## 必须输出（全部实测，禁止预估；不确定写 UNKNOWN）
A. 三函数 L.stats 逐字段（insns / bytes / ret / rets / first / last）。
B. 三函数完整指令清单（地址 + 字节 + mnemonic + op_str）。若单函数超过 300 条，先输出前 300 条，再按 100 条分段续（同一脚本内循环，不要开多次命令）。
C. 基本块切分：以"跳转目标 / 跳转指令之后 / ret / call 之后"为边界，列出每个基本块的起止地址、条数、出口类型（ret / jcc / jmp / 顺序落入）。打印总块数。
D. 结构化提取（这是本轮重点，必须精确）：
   D1. 函数体中所有 call dword ptr [slot] 的站点地址 + slot 地址；用 pefile 解析导入表给出 DLL!函数名。特别关注 HeapAlloc / HeapReAlloc / HeapFree / HeapCreate / HeapDestroy / HeapSize / HeapValidate / GetProcessHeap / VirtualAlloc / VirtualFree / RtlSizeHeap 等。
   D2. 函数体中所有直接 call rel32 的站点地址 + 目标地址 + 目标所在段。
   D3. 所有立即数比较（cmp 某操作数, imm32）的站点 + 立即数，尤其 0x204 / 0x144 / 0x20 / 0x3f / 0x80 / 0x7f 这类值。
   D4. 所有对 .data 簿记槽的访问：地址在 [0xb78b80, 0xb78bb0) 区间的 dword 读写站点，逐条列（站点 / 读或写 / 寄存器或立即数）。同时给这些槽的静态 dword 值与 L.sec_of。
   D5. 每个函数的返回路径清单：所有最终 ret 之前最后一条把值放入 eax 的指令地址与形态（如 mov eax,[ebp-8] / xor eax,eax / mov eax,[esi] 等）。
E. 调用者上下文：对上面 7 个调用者地址，各取前后 25 条指令窗口，标出调用点前后压栈实参个数与形态（只列 push/mov 相关行 + 调用行），用于判断各 caller 走哪一支。
F. 结论段只写实测事实。若给出 malloc/free/realloc 之类的语义判断，必须写成"结构特征描述 + 未定名"，不得直接命名。

## 自测（必须写进输出）
- 正控：L.SHA 打印且等于上面给的 sha256；三函数 stats.insns 分别 == 264 / 275 / 259，rets 分别 == 0x7cfb12 / 0x7cfe1b / 0x7d02bd。
- 反控：0x7cf7e9 / 0x7cfb14 / 0x7cffc9（各入口 +1）用 L._insn 解码首条并打印，说明与真入口首条不同（相同则如实记录）。
- 自洽：D1 的 call dword ptr 站点数 + D2 的直接 call 站点数 == 函数体内 mnemonic 为 call 的指令总数（不一致就打印差异清单）。

## 产物
- 脚本写 /home/t628/projects/ra2-campaign-forge/_r224_r17/e2/probe.py，输出到同目录 out.txt，末尾追加一行 CONCLUSION: <一句话>。
- 一条命令跑完，不要逐条试探。
