# R227 e1 · LC_CTYPE 0x7d6aa2 逐支定体 + 三槽语义

工作目录：/home/t628/projects/ra2-campaign-forge
目标二进制：ra2bench/gamemd.exe（PE32，ImageBase 0x400000，.text VA 0x401000 raw 0x1000 rawsz 0x3e0000）。
参考库：_r227_r17/lib_r227.py（已封装 off_of/bytes_at/body/fmt/dis/one/build_endmap，禁止整段 .text 开 detail=True）。
可用工具：python3 + capstone + pefile，i686-w64-mingw32-objdump。

## 任务（只读静态取证，禁止运行 gamemd.exe）
1. 定体 0x7d6aa2（R225 报 197 条，函数指针来自 .data 表项 0x87c4a0，LC_CTYPE 类别函数）。
   - 给出：入口首条字节、线性反汇编条数、所有 ret 地址、函数最大地址（以最后一条 ret 为准）。
   - 用 disasm_lite 全段流式 endmap 判断 0x7d6aa2 是否也是任何 E8/E9 直接目标（是否只在表里出现）。
2. 逐支列出体内所有条件跳转（助记符+地址+目标），并对每个条件跳转给出两侧首个可判定的比较条件（比较的操作数与立即数）。
3. 全量列出体内对全局地址（0x87cxxx / 0xb78xxx）的每一次读/写：地址、指令地址、宽度（byte/word/dword）、写还是读。
   特别注意 0xb78518 / 0xb7851c / 0xb7852c 三槽，逐一给：写入者指令地址与存储宽度、读取者指令地址。
4. 体内所有 call 目标（E8 直接目标 + FF15 间接槽），每个目标给出目标地址与（若能确定）被调者前 12 条反汇编。
5. 断言级自测：写一个脚本 e1/m1_lctype.py，输出每条结论并自带至少 12 条断言（含正控与负控，例如对 0x7d6aa2 的条数、ret 数、某个全局引用计数的正控，以及对不存在地址的负控），跑通打印 PASS/FAIL 计数，要求 0 FAIL。
6. 把全部输出落到 _r227_r17/e1/ 下（脚本 + 输出文本 + 一份 VERDICT.md 汇总表）。

## 纪律
- 每一条数字先实测再写，禁止预估；不确定的写 UNKNOWN 并说明为何不确定。
- 一次命令输出全部证据，禁止把一个事实拆成多次单点命令。
- 所有命令带 timeout；不得对整段 .text 开 detail=True；收口前确认无孤儿进程。
- 卡面与产物中不要出现反引号。
