# 卡 r220_s2_tzenv（执行员 · hy4flash-free）

## 环境
- 工作目录 /home/t628/projects/ra2-campaign-forge
- 二进制 ra2bench/gamemd.exe（PE32 i386，ImageBase 0x400000）
- 可用 lib：/home/t628/projects/ra2-campaign-forge/_r219_r17/lib_r219.py，提供 bytes_at/dword/cstr/cfg/stats/find_e8_calls_all_text/refs_dword/_insn
- 只用 capstone + pefile；禁止 md.detail=True 跑整段 .text；仅命中地址开 detail
- 产物写 /home/t628/projects/ra2-campaign-forge/_r220_r17/s2_exec/（run.py + stdout.txt + report.txt）

## 任务（每条都要同时给「实测值」与「断言」）
目标 A：0x7cbc32 是不是 getenv 包装器
1. stats(0x7cbc32)：条数 / 字节 / ret 条数 / ret 地址；完整线性反汇编并打印。
2. 断言：函数体首条为 cmp dword ptr [0xb78bb4],0。
3. 断言：0xb78bb4 在整个 .text 里的 dword 小端出现站点全部列出（地址 + 所属函数入口需你自己判定，给出判定依据）。
4. 断言：0xb781e4 与 0xb781ec 两槽在 0x7cbc32 体内的读取站点地址逐个列出。
5. 断言：函数体调用的子函数入口全部列出（E8 站点地址 + 目标地址）。
6. 判定：0xb781e4 槽的语义是什么（给出字节证据：它被当作什么用、与哪个 helper 配合）。要求引用具体指令。
7. 反控：给出一个「0x7cbc32 不是 getenv 而是别的」的候选假设，并用字节证明它不成立。

目标 B：0x7d4e62 起的 TZ 名比较分支
1. 断言：0x7d4e62 起的基本块首条是 cmp byte ptr [esi],0，且其 jcc 落点地址与目标地址各是多少。
2. 断言：0x7d4e76 call 0x7cda90 之前两条 push 的实参是什么（给完整操作数）；此调用的返回值被 0x7d4e7c..0x7d4e7f 如何处理（引用指令）。
3. 断言：0xb783a4 槽在 0x7d4e62..0x7d4fab 区间内的全部站点（地址 + 读/写判定 + 完整操作数）。
4. 断言：0x7d4e98 call 0x7c9430 的实参是什么（含 0x7d4e96 inc eax 的上游）；0x7d4ea0..0x7d4ea2 把返回值写到哪里。
5. 断言：0x7d4ed3 and byte ptr [eax+3],0 与 0x7d4ec3 call 0x7c91d0 的实参（三条 push 的完整操作数）。
6. 断言：0x7d4ed7 cmp byte ptr [esi],0x2d 之后对 [ebp-8] 的写点与写值。
7. 断言：0x7d4ef5、0x7d4f24、0x7d4f4c、0x7d4f67 四处的目的槽名（十六进制）与写入值来源。
8. 断言：0x87ca64 在整个 .text 的 dword 引用站点全部列出（地址 + 完整操作数）。
9. 断言：0x7d4f6d movsx eax,byte ptr [esi] 之后 0x87ca64 被写入的值表达式是什么（引用两条指令）。
10. 反控：给出一个「0x87ca64 写入的是 DST 名称指针」的假设，并用字节证明它不成立（提示：看写入值是指针还是字节符号扩展整数）。

## 纪律
- 每条断言给 PASS/FAIL，最后汇总 PASS=n FAIL=m。FAIL 如实保留。
- 一次命令输出全部证据，不要一条一条试。
- 数值必须实测再填。
