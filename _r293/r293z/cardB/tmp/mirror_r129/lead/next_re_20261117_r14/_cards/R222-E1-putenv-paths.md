# 卡 R222-E1 · 静态取证：0x7da9cd (putenv 核心) 全路径 + 0x7d0f45 (realloc) 契约

你是 t628 本机静态逆向执行员。只做只读静态分析，禁止运行 gamemd.exe，禁止联网。

## 环境
- 二进制：/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
- 可复用库：/home/t628/projects/ra2-campaign-forge/_r220_r17/lib_r220.py
  提供：bytes_at(va,n) dword(va) u16(va) u8(va) cstr(va) sec_of off_of _insn(va) cfg(entry) stats(entry) find_e8_calls_all_text(target) refs_dword(val) imm_target
- 输出目录：/home/t628/projects/ra2-campaign-forge/_r222_r17/s1_exec/（自己 mkdir -p）

## 内存红线
- 严禁对整段 .text 开 detail=True 一次性 disasm。只用逐地址 _insn 或 disasm_lite 分块（<=64KB）。
- 所有命令 timeout 300；结束时 ps -eo pid,cmd 确认无孤儿进程，并把结果贴进报告。

## 任务（写一个 run.py，一条命令跑完全部证据，输出到 stdout.txt）
1. 线性反汇编 0x7da9cd..0x7dab54（到上界不含），逐条打印 地址 + 原始字节 + 助记符 + 操作数。给出 stats(0x7da9cd) 的 insns/bytes/ret/rets。
2. 基本块与分支表：列出体内所有 jcc/jmp 站点（地址、助记符、目标、是否条件跳），并按地址排序给出块首地址表。给出口径说明：leader = 入口 并 jcc 目标 并 jcc/jmp 的顺序后继（不含 jmp 目标）；同时给出「并入 jmp 目标」的块数，两个数字都报。
3. 出口路径：列出所有能到 0x7daa31（or eax,-1 / 返回 -1）的站点，以及所有能到 0x7dab4d（xor eax,eax / 返回 0）的站点，各给地址列表。
4. 全局槽读写分类：对 0xb781e4 / 0xb781ec / 0xb781e8 / 0xb78b9c / 0x7e132c / 0x7e1278，逐槽给出，静态初值 dword()，全 .text 的 refs_dword 站点数与地址列表（超 12 个只打前 12 并注明总数），再对落在 0x7da9cd..0x7dab54 体内的站点逐条判定读还是写（判据写出来：目标操作数是槽即写，源操作数是槽即读）。
5. 调用表：体内 14 个 call 全列（站点地址、目标；IAT 形态用 pefile 导入目录反查 目标地址 -> DLL!函数名）。对每个直接 E8 目标给 stats 三元组（insns/bytes/ret）。
6. 0x7d0f45 (realloc) 契约：线性反汇编 0x7d0f45..0x7d107c 全 125 条，重点标注：arg1/arg2 落哪个栈槽、arg1==0 走哪（是否转 malloc 0x7c9430）、arg2==0 走哪（是否转 free 0x7c93e8）、arg2 的上界比较常量（原始字节）、增长路径调用的 IAT 地址与其导入名、尺寸对齐常量（add/and 的立即数）。
7. 正反控 4 条（打印 PASS/FAIL 与实测值）：
   P1 stats(0x7c9430) 的 insns 与 bytes 打印出来，并断言其体内存在 push dword ptr [0xb782c4]（即带堆句柄的 malloc 包装）。
   P2 断言 0x7dab4f 处字节恰为 e9 e0 fe ff ff（5 字节 jmp，目标算出来写出来）。
   P3 反控：对不存在槽 0xb70000 调 refs_dword 断言返回空列表。
   P4 反控：对填充/非函数首地址 0x7da9ce 调 stats，断言其 insns 与 0x7da9cd 的不同（证明首地址敏感）。

## 交付
- s1_exec/run.py、s1_exec/stdout.txt、s1_exec/report.txt
- report.txt 必须含：断言 PASS/FAIL 计数、上面 1..7 每项的实测结论（每条结论都附地址 + 原始字节），无法取得的写 UNKNOWN，禁止预估数字。
