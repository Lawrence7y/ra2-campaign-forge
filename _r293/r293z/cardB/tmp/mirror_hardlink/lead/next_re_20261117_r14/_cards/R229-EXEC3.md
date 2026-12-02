# R229 执行卡 EXEC3（只读取证；只允许新增 _r229/x3_*.py 与 _r229/x3_exec.txt）

工作目录 /home/t628/projects/ra2-campaign-forge
二进制 ra2bench/gamemd.exe；PE 助手 _r227/lib_pe.py 提供 DATA(mmap) / f2o / sec_of / SECS / TEXT_VA0 / TEXT_VA1 / IMAGEBASE。
已知实测（主会话已算出，请独立复核，不要直接采信）：
- 函数 0x4dc760 = mov eax,[ecx+0x5d4] ; test eax,eax ; je 0x4dc77e ; mov eax,[eax+0x24] ; mov dl,[eax+0xf2] ; test dl,dl ; je 0x4dc77e ; fld qword [0x7e1718] ; ret ; 0x4dc77e: fld qword [ecx+0x530] ; ret。0x7e1718 = double 1.0。
- 0x4dc760 的调用者：0x42b50e / 0x42bec3 / 0x42c2ba。
- 全文件 mov byte ptr [reg+0xf2], ... 只有两处：0x6f07d9（TeamTypeClass 构造器 0x6f06e0 内）与 0x6f138b（TeamTypeClass INI 读取 0x6f108a 内）。

## 目标：确定 0x4dc760 的宿主类（四项，一次运行全部输出）
U1. 复核上面三条已知事实，逐条给 PASS/FAIL 与实测值（含 0x4dc760 完整 9 条指令的地址/字节/助记符）。
U2. 判定 [ecx+0x5d4] → +0x24 → byte +0xf2 三段链中**中间对象**的类：
    - 给出全部 mov reg, dword ptr [reg+0x5d4] 的读站点（地址+指令），对每个站点打印其后 6 条指令，看是否都走 +0x24；
    - 给出 +0x24 这个偏移在「TeamTypeClass 实例」上的含义证据：TeamTypeClass 构造器 0x6f06e0 体内是否有 [esi+0x24] 或把某指针写入 +0x24？请给出实测（有/没有，附指令）。
    - 结论只能写「有字节证据支持」「无字节证据支持」「UNKNOWN」三者之一。
U3. 判定宿主类（ecx 所指对象）：0x4dc760 体内访问 [ecx+0x5d4] 与 [ecx+0x530]。
    - 列出同时访问 +0x5d4 与 +0x530 的函数（两偏移都在同一函数体内出现），每个函数给出体内全部 vftable 安装项（vftable 判定同 EXEC2 卡 T2 的规则，表基址 = COL 指针的下一个 dword）；
    - 对 0x42b420 / 0x42be20 / 0x42c290 三个直接调用者：给函数起始地址、长度、体内 vftable 安装项、以及它们各自的调用者列表（两口径：对齐 call/jmp 与 e8+rel32 暴力扫）。
U4. [ecx+0x530] 的语义：列出全部 mov reg, dword ptr [reg+0x530] 读站点与 mov [reg+0x530], reg/imm 写站点（各上限 20 条，给地址+指令+所属函数起点）；并判断它被当作 double 还是 dword 使用（依据：是否被 fld / fstp / movsd 访问、是否与 0x3f19999a 之类浮点立即数配对）。

## 硬约束
- 严禁对整段 .text 开 detail=True；用 disasm_lite + 单点 disasm。
- 线性扫描可能失步：涉及关键结论时同时用 e8/e9+rel32 暴力字节扫口径复核。
- 每个数字实测；不确定写 UNKNOWN。
- 输出写 _r229/x3_exec.txt，最后给 6 行以内摘要。
- 不得修改 lead/ 任何文件，不运行 re-tool。
