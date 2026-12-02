# R224 E1 · CRT Win32-locale 桥三函数取证（只测不判，一次成稿）

## 环境
- 工作目录：/home/t628/projects/ra2-campaign-forge
- 二进制：ra2bench/gamemd.exe（sha256 应为 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476）
- 解析库：sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17'); import lib_r220 as L
  可用：L.SHA / L._insn(va)（单地址 detail 解码，安全）/ L.stats(va)（有界 CFG，含 insns/bytes/ret/rets/first/last）/ L.bytes_at(va,n) / L.dword(va) / L.u16(va) / L.sec_of(va) / L.find_e8_calls_all_text(target) / L.refs_dword(v)
- 反汇编对照：i686-w64-mingw32-objdump -D -b binary -m i386 --start-address / --stop-address 不适用（PE），可直接用 python3-capstone；不要用 objdump 全段。
- 内存红线：严禁对整段 .text 开 md.detail=True 一次性 disasm()。只用 L._insn 逐地址解码 + L.find_e8_calls_all_text 流式字节扫描。所有命令带 timeout 300。

## 目标（三个函数）
1. 0x7daf28（123 条 / 312 B / 1 ret @0x7dafd4）
2. 0x7dc5dc（101 条 / 286 B / 1 ret @0x7dc6f9，body 内 0x7dc69b 处还有一组 pop eax;ret 属于 SEH 尾，统计时单独说明）
3. 0x7dc4c9（98 条 / 275 B / 1 ret @0x7dc5db，同上有 0x7dc582 SEH 尾）

## 必须输出（全部实测，禁止预估；不确定就写 UNKNOWN）
A. 三函数各自 L.stats 的 insns / bytes / ret / rets / first / last，逐字段打印。
B. 三函数的完整指令清单（地址 + 字节 + mnemonic + op_str），每条一行；用于任意读者复算。
C. 0x7daf28 的**全部 E8 调用点**（用 L.find_e8_calls_all_text(0x7daf28)，预期约 62 个）：对每个调用点，向前回溯最多 80 字节的反汇编窗口，判定该调用前压栈的 4 个实参：
   - arg1（最后压入、对应 callee [ebp+8]）：wide/string 标志，取值只可能是 0 或 1（如 push ebx，其中 ebx 由 pop ebx 从 push 1 得到，需回溯确认）
   - arg2（callee [ebp+0xc]）：LCID 来源，多为 push dword [ebp-4] 或 push eax，需回溯 [ebp-4] 的定义指令地址
   - arg3（callee [ebp+0x10]）：LCTYPE id 立即数（形如 push 0x31）
   - arg4（callee [ebp+0x14]）：目标缓冲表达式（形如 lea eax,[esi+4]; push eax），记录偏移量（+4 / +8 / +0x20 / 0 等）
   输出表格：call_site_va | arg1 | arg2_src | lctype | dest_expr
D. 由 C 汇总：LCTYPE id 全集（去重排序，十六进制）；每个 id 的调用次数；id → dest 偏移的映射是否单射（列出任何一对多或多对一）；arg1 取 0 的调用点清单（若无，明确写 0 个）。
E. 三函数体内引用的 IAT 槽：解析 PE 导入表（可用 pefile 的 DIRECTORY_ENTRY_IMPORT）给出 0x7e1338 / 0x7e130c / 0x7e124c / 0x7e11c4 / 0x7e1200 的 DLL!函数名；并把三函数体内每一次 call dword ptr [slot] 的地址与对应函数名列全。
F. 三函数体内引用的全局数据地址（mov eax, dword ptr [0x........] 形式）清单：地址 + 静态 dword 值 + 所在段（L.sec_of）+ 全镜像里该地址的 refs_dword 命中数与前 20 个站点。
G. SEH 表：0x7fa478 起 4 个 dword 与 0x7fa488 起 4 个 dword 的原始值（含 0xffffffff 与 handler 地址），说明 handler 落在哪个函数的哪条指令上。
H. 结论段：只写"实测到的事实"，不写推测命名。若你想给出 Win32 常量命名（如 LCTYPE 0x31 的含义），必须标注为"外部常量表待核，未在镜像内取证"，不得作为事实。

## 自测（必须写进输出）
- 正控：L.SHA 打印且等于上面给的 sha256；0x7daf28 的 stats.insns==123 且 rets==['0x7dafd4']。
- 反控：对 0x7daf29（非入口）用 L._insn 解码首条，打印其结果并说明与 0x7daf28 首条不同（或相同则如实记录）。
- 反控：L.find_e8_calls_all_text(0x7daf28) 的结果条数打印，并抽样 1 个调用点用 L._insn 验证其 mnemonic 确为 call。

## 产物
- 把脚本写 /home/t628/projects/ra2-campaign-forge/_r224_r17/e1/probe.py，输出重定向到同目录 out.txt，并在 out.txt 末尾追加一行 CONCLUSION: <一句话>。
- 一条命令跑完，不要逐条试探。
