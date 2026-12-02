# 卡 R221-E2 · 静态取证：0x7c9b72(atoi) / 0x7d1311 / 0x7d461e 环境表 / 0x7dab6c

你是 t628 本机静态逆向执行员。只做只读静态分析，禁止运行 gamemd.exe。

## 环境
- 二进制：/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
- 可复用库：/home/t628/projects/ra2-campaign-forge/_r220_r17/lib_r220.py（bytes_at / dword / u16 / u8 / cstr / sec_of / off_of / _insn / cfg / stats / find_e8_calls_all_text / refs_dword / imm_target）
- 输出目录：/home/t628/projects/ra2-campaign-forge/_r221_r17/s2_exec/（自己 mkdir -p）

## 内存红线
- 严禁对整段 .text 开 detail=True 一次性 disasm；逐地址 _insn 或 disasm_lite 分块。所有命令 timeout 300，结束 ps 确认无孤儿进程。

## 任务（一条命令输出全部证据）
1. ntdll 风格 _atoi 0x7c9b72：逐条线性反汇编 0x7c9b72..0x7c9bfd，打印全部指令。给出 insns/bytes/ret。识别：首空白跳过用到的字节常量（如 0x20 / 0x9）、符号处理、isdigit 判据常量（cmp eax,0x30 / cmp eax,0x39 或等价）、乘 10 形态（imul 或 lea）、溢出/上溢界限（0xccccccd / 0x7fffffff 之类魔数）。逐项给出地址 + 原始字节。
2. 0x7d1311：逐条线性反汇编 0x7d1311..0x7d1386（两个 ret），打印全部指令。给出 insns/bytes/两个 ret 地址。列出体内所有 call（E8 直接调用给目标 + stats 三元组；IAT 形态用 pefile 导入目录反查 地址 -> dll!name）。列出所有全局槽读写站点（槽 -> 站点地址列表，读/写区分）。
3. 0x7d461e：逐条线性反汇编 0x7d461e..0x7d468b，打印全部指令。若体内有 E8 调用，给出目标 stats。列出所有全局槽引用。
4. 环境表普查（关键）：给出下列槽在整个文件（.text 段内）中的 dword 引用站点数与地址列表（用 refs_dword）：0xb781e4、0xb781ec、0xb781f0、0xb781f4、0xb781f8、0xb78200、0xb78bb4、0xb78a64、0xb78840。每槽打印：静态初值 dword()、引用站点数、站点地址（若超过 12 个只打前 12 个并注明总数）。
5. 0x7d461e 体内是否读 0xb781e4/0xb781ec（第 4 项结果里应能看出）；再判定 0x7d461e 与 0x7cbc32（getenv 核心，首条 cmp dword ptr [0xb78bb4],0）是否同族：打印 0x7cbc32 的 E8 调用者列表，并打印 0x7d461e 的 E8 调用者列表，给出交集。
6. 0x7dab6c：先打印 0x7dab60..0x7dabaa 的线性反汇编（判断真实入口是 0x7dab66 还是 0x7dab6c，给出判据如函数前导填充字节），再给 stats 的 insns/bytes/ret，列出体内 call 站点与全局槽引用。
7. 反控 3 条（打印 PASS/FAIL）：
   N1 用不存在的槽 0xb70000 调 refs_dword，断言返回 0。
   N2 断言 0x7c9b72 的 ret 恰 1 条且地址被实测打印。
   N3 对 0x7c9b72 做一次「不跳过首空白」的反控假设检验：打印 0x7c9b72 附近是否存在 test/cmp 类首字符判定，若不存在就写 PASS 并给出实际首次比较的地址与常量。

## 交付
- 代码 s2_exec/run.py，输出 s2_exec/stdout.txt，总结 s2_exec/report.txt：断言 PASS/FAIL 计数 + 四项功能号 1..6 的实测结论（每条结论附地址与原始字节）。数字全来自实测，无法取得写 UNKNOWN。
