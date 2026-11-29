# 卡 r220_s1_tzchain（执行员 · hy4flash-free）

## 环境
- 工作目录 /home/t628/projects/ra2-campaign-forge
- 二进制 ra2bench/gamemd.exe（PE32 i386，ImageBase 0x400000）
- 可用 lib：/home/t628/projects/ra2-campaign-forge/_r219_r17/lib_r219.py，提供 bytes_at/dword/cstr/cfg/stats/find_e8_calls_all_text/refs_dword/_insn
- 只用 capstone + pefile，禁止 md.detail=True 跑整段 .text；用 disasm_lite 或 <=64KB 分块，仅命中地址开 detail
- 产物写 /home/t628/projects/ra2-campaign-forge/_r220_r17/s1_exec/（run.py + stdout.txt + report.txt）

## 任务（每条都要同时给「实测值」与「断言」）
目标 A：函数 0x7cda90 定名与定体
1. stats(0x7cda90)：条数 / 字节跨度 / ret 条数 / 全部 ret 地址。
2. 完整反汇编（线性，到第一个不属于本函数的边界为止），打印每条。
3. 断言：存在 0x7cda94 mov ecx,[esp+8]、0x7cda98 test edx,3、0x7cdad4 sbb eax,eax / 0x7cdad6 shl eax,1 / 0x7cdad8 inc eax（即返回 -1/0/1 三值）。
4. 断言：函数只读 [esp+4] 与 [esp+8] 两个入参（列出所有对 [esp+N] 的访问及 N 值）。
5. 断言：全函数内 no call（E8 站点 0）、有 2 个 ret（列地址）。
6. 反控：stats(0x7cda91) 的条数不等于 stats(0x7cda90) 的条数；并说明为何这是反控。

目标 B：函数 0x7c91d0 定名与定体
1. stats(0x7c91d0)：条数 / 字节 / ret 条数 / 全部 ret 地址。
2. 断言：入参用的是 [esp+0xc]、[esp+0x10]、[esp+0x14]（三个入参），逐个给出读取该槽的指令地址与完整操作数。
3. 断言：函数体含魔数 0x7efefeff 与 0x81010100 各 1 处（给地址与完整操作数）。
4. 断言：三个 ret 之前的返回值为 [esp+0x10] / [esp+8]，逐个给地址与指令。
5. 关键语义判定：请依据 0x7c9232..0x7c924f（零填充环）与 0x7c92b7..0x7c92bf 的字节证据，判定本函数在「源串短于 n」时是否把目标缓冲剩余字节填 0，并给出支撑指令地址。要求引用具体指令，不得只写结论。
6. 反控：给出一个与你的判定相反的假设，并用字节证明它不成立。

目标 C：TZ 链两处的锁 id
1. 0x7cd9f5 是 _lock(int id)。用字节证明它的实参来自 [ebp+8]，并给出索引表地址与表项步长。
2. 0x7d4d24 体内唯一的 call 0x7cd9f5 站点地址是多少？其 push 的立即数是多少（十六进制）？
3. 0x7d4ce0 体内唯一 call 0x7cd9f5 站点地址与立即数是多少？
4. 断言这两个立即数不相等，并说明这意味着同一临界资源还是不同临界资源。
5. 反控：给出 0x7cd9f5 内第二处 call 0x7cd9f5（递归）站点的地址与立即数。

## 纪律
- 每条断言给出 PASS/FAIL，最后输出汇总 PASS=n FAIL=m。FAIL 不得隐藏、不得改写断言去凑 PASS。
- 一次命令输出全部证据，不要一条一条试。
- 数值必须先实测再填，禁止预估。
