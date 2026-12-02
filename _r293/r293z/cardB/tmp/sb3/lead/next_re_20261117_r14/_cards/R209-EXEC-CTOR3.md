# R209 EXEC B · 三名字解析器未命中分支产物的构造函数 (0x41c8b0 / 0x5236a0 / 0x7470d0) 与 SideClass slot6/slot8

你是执行员，只读 gamemd.exe，用一条命令输出全部证据（脚本 + JSON + 摘要一次完成）。
工作目录 /home/t628/projects/ra2-campaign-forge，产物写 _r209/x3_ctor.json 与 _r209/x3_ctor.py。
口径：全 .text 用 capstone disasm_lite 64KB 分块 + 逐字节重同步（坏字节必须 cur+=1 重试）；
函数体用 md.disasm(RAW, addr, count=1) 递归可达（遇 ret 停）。禁止对整段 .text 开 detail=True。

## 必须实测并输出的项
B1. 0x41c8b0 / 0x5236a0 / 0x7470d0 三函数递归体条数、区间、全部 ret 地址与 ret 立即数。
B2. 三函数首段：基类构造 call 目标（已知 0x710af0）的确切实参压栈序列（push 常量 / push this / push arg1），
    并给出该 call 前的寄存器约定（ecx 是否等于 this）。
B3. 三函数对 [esi+off] 的写点全表：偏移、值（立即数或寄存器）、地址。按偏移排序，标出 +0xdf8 / +0xdfc /
    +0xe00 附近连续字段的初始化值（0xffffffff / 1 / 7 / 0 等）与写序。
B4. 三函数体内是否安装 vfptr（mov dword ptr [esi], 常量 且常量为 .rdata 内地址）：列出常量与
    其 RTTI 修饰名（COL 在 vt-4，TD 在 COL+0xc，名字串在 TD+8，按 std::type_info 口径解析）。
B5. 三函数的直接调用点枚举，双口径（disasm_lite 表 + 纯字节 e8/rel32），给差异数；每个调用点给前 10 / 后 6 条上下文。
B6. 与三名字解析器的分配链对齐：0x41cef0 / 0x524cb0 / 0x7480d0 三个解析器体内未命中分支 push 的尺寸
    （已知 0xed0 / 0xe78 / 0xe10）与随后 call 0x7c8e17 的地址；判定 0x41c8b0 / 0x5236a0 / 0x7470d0 是否
    正是这些分配对象所调用的构造函数（用「分配点地址 → 紧接着的 call/写入」链接，给证据地址）。
B7. SideClass slot6/slot8：0x6a48a0（41 条 / ret 0xc）与 0x6a4930（55 条 / ret 4）的体全表；
    0x6a48a0 内 call 0x410320 的返回值判据（jl 分支）与 [ebx+0xa8] 字段读取语义；0x6a4930 的
    0x8b4120 全局向量追加（call dword ptr [edx+0x10]）与 0x7258d0 的关系。静态调用点计数各为多少。
B8. 反控（必做）：把 0x710af0 故意替换成 0x710b00 重跑 B2，应得到 FAIL；把 0x7c8e17 替换成 0x7c8e18
    重跑 B6，应得到 FAIL。两条反控结果原样写进 JSON 的 controls 字段。

## 输出纪律
- 一条命令跑完（timeout 900），退出码 0 且 stdout 末尾打印：断言 8 项 / PASS n / FAIL m。
- 严禁反引号；后台命令带 timeout，收口确认无 pgrep 残留进程。
