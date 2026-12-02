# R292P 静态本体证据：+0x38 双路径归属、0x7c8e17 分配器包装与 cdecl 实参清理

## A 两问与判据
问题一：MultiplayerGameMode +0x38 的两处 CCINIClass 虚表安装 0x5d5c23 / 0x5d6826 之外是否还有 +0x38 写入点，各自调用方是谁，惰性路径判空分支的上游条件是什么。判据为区间内全部 [reg+0x38] 存储、调用方精确操作数引用与惰性路径逐指令序列。
问题二：0x7c8e17 的函数体边界与实参传递方式，能否静态区分 cdecl 与 stdcall，以及 push 0x58 是否仅为字节数。判据为最近 ret 边界、callee 尾部 ret 形态、两调用点 call 后的栈调整与 callee 内部参数清理。

## B 核心实测
EXE SHA256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，ImageBase=0x400000，5 段；insn.tsv=1392706 行严格升序。

+0x38 写站点订正（推翻 R291P 表述）：0x5d5c23 字节 c707f41a7e00 写的是 mov [edi],0x7e1af4（对象 slot 0 虚表安装），0x5d6826 字节 c706f41a7e00 写的是 mov [esi],0x7e1af4；两处都不是 +0x38 存储。真正的 +0x38 存储每个函数各两处：构造路径 0x5d5bde mov [esi+0x38],ebx（清零）与 0x5d5c32 mov [esi+0x38],edi（安装指针）；惰性路径 0x5d681d mov [esi+0x38],ebx（清零）与 0x5d6839 mov [edi+0x38],esi（安装指针）。区间内 [reg+0x39] 存储为 0。

调用方全表（TSV call/jmp 精确操作数与 PE E8 rel32 双重一致）：构造路径 0x5d5b60 有 7 处 0x5c0df3 / 0x5c1494 / 0x5c5d03 / 0x5c6173 / 0x5c9403 / 0x5ca653 / 0x5cb3c3；惰性路径 0x5d67b0 有 2 处 0x668ba0 / 0x679dc6。两区间分别为 135 与 71 条指令。

惰性路径门控：0x5d67b0 sub esp,0x70；0x5d67b5 mov edi,ecx（edi=this）；0x5d67b7 xor ebx,ebx；0x5d67b9 mov [esp+8],edi；0x5d67bd cmp [edi+0x38],ebx；0x5d67c0 jne 0x5d6885（非空直接返回已有指针）；为空则 0x5d67c6 push esi、0x5d67c7 push 0x58、0x5d67c9 call 0x7c8e17、0x5d67ce mov esi,eax、0x5d67d0 add esp,4、0x5d67d3 cmp esi,ebx、0x5d67d5 je 0x5d682f，随后 0x5d67d8 lea edi,[esi+0x10] 等初始化。全表同型模式命中 3 处：0x438ea3、0x5d67bd、0x5f1710；仅 0x5d67bd 伴随 0x58 与 0x7e1af4，另两处用 0x5c 与 0x54。CCINIClass 特定模式全表仅 0x5d5b60 / 0x5d67b0 两处。

0x7c8e17 真身（订正 R291P 把它当作未知分配器）：仅 6 条指令，字节 6a01ff742408e8200600005959c3，即 push 1 / push [esp+8] / call 0x7c9442 / pop ecx / pop ecx / ret。最近前 ret 0x7c8e16，下一条 0x7c8e25 push ebp 是相邻另一函数。0x7c9442 为堆分配包装：cmp [esp+4],-0x20 / ja 0x7c946b / push [esp+4] / call 0x7c946e / test eax,eax / pop ecx / jne 0x7c946d / cmp [esp+8],eax / je 0x7c946d / push [esp+4] / call 0x7d06e8 / test eax,eax / pop ecx / jne 0x7c9449 / xor eax,eax / ret。故 0x7c8e17 实为 operator new(size, flag) 风格包装，第二实参 [esp+8] 在 push 1 之后正是调用方压入的 0x58。

调用约定：callee 0x7c8e17 以无操作数 ret 结束，自身两个 pop ecx 只清内部 push 的 2 个实参；两调用点 0x5d5bf9 与 0x5d67c9 均在 mov reg,eax 后执行 add esp,4 清理自己压入的 0x58 ⇒ cdecl caller-clean 形态成立。静态只能确定 0x58 是传入的 32 位立即数，不能证明它是字节数或运行期地址。0x7c8e17 精确 call 引用 2832 处；0x7c8e18 与 0x7e1af5 精确操作数均 0。

## C 子代理与复算
task 1173 hy4flash-free/exec 申请 80 实跑 15 轮 4.37 分，交付 cardA.py / cardA.txt（33 PASS / 0 FAIL），无 OVERTIME；task 1174 hy4flash-free/exec 申请 80 实跑 11 轮 2.87 分，交付 cardB.py / cardB.txt，无 OVERTIME；task 1175 deepseek/audit 申请 50 实跑 23 轮 11.58 分，交付 audit.txt 306 行，结论 8 CONFIRMED / 2 PARTIAL / 0 REFUTED，标 OVERTIME。主会话 lead_recalc.py 17 PASS、lead_recalc2.py 8 PASS、card_verify.py 29 PASS、audit_recalc.py 18 PASS，共 72 项全 PASS；首版 lead_recalc.py 两处断言误把 vptr 安装当 +0x38 存储、lead_recalc2.py 一处指令数断言误写，均已备份订正并复跑全绿。

## C2 审计采纳与订正
审计 Claim 8 PARTIAL 成立：两调用点单次调用的实参由调用方 cdecl 清理（callee 裸 ret 且自身两个 pop ecx 抵消内部 push），但完整调用者栈平衡含 push esi（0x5d67c6）至 0x5d684d pop esi，中间另有 4 次 push 与约定不明调用，静态不可闭合 ⇒ 表述收窄为「单次调用实参 cdecl caller-clean」。Claim 10 PARTIAL 成立：两区间无编码 [reg+0x39] 操作数（135 指令 448 字节 / 71 指令 222 字节无空洞），但四处 dword store（895e38/897e38/895e38/897738）覆盖字节 +0x38..+0x3b 含 +0x39。审计额外发现成立：cardB.py 的 push58_raw 误用 imm32 编码 6858000000，实际为 imm8 6a58，致 cardB.txt E5 报 RAW_PUSH58_THEN_CALL_COUNT 0 与 SITE_5D67C9_IN_E5 False；主会话复算实测 11 对（push 地址 0x48be97/0x52cbfb/0x52ccdb/0x52cdf1/0x52cf46/0x59820a/0x5d67c7/0x6c103c/0x6c14bc/0x6f4134/0x7274e2，call 地址为审计所列），0x5d67c9 在列，构造路径 push 0x58 在 0x5d5bd9 距 call 9 指令超窗口故不在列。已备份 cardB.py（R17_LEAD_BASELINE/cardB.py.auditfix_e5.20261202_191508.bak）并改用 push_operand 判据，订正两条自检为 E5_eleven_pairs / E5_lazy_site_present / E5_ctor_site_outside_window，重跑 cardB.txt 32 PASS / 0 FAIL，格式 LF-only / 零反引号。审计卡自身把 push 地址标成 call 地址（如 0x48be9c 实为 call，push 为 0x48be97），属标注口径差，实质计数一致，主会话以 TSV push 地址为准。

## C3 门禁复测
check_disc.py exit 1，唯一 FAIL 为 C16b unpinned sections 10 > 2（ids 376 至 383），系 R291 各轮新增节未重钉 C16_FLOORS 的历史欠账，非本轮引入。C11 十二冻结 id 现态 ok=0/fail=0/frozen-unverifiable=12/claims-none=19，C12/C12b/C13/C14/C15/C16d/C17/C18/C19/C20 全绿，C19 指向 R17_R131_FACTINDEX_V654（sha 116dc637 / 566686 B），C20 三路一致。本轮不修改门禁脚本（最小改动原则），把 C16 重钉列为下轮待办。

## D 产物与格式
产物位于 _r292/r292p/ 下：lead_recalc.py/.txt、lead_recalc2.py/.txt、card_verify.py/.txt、cardA/（子代理）、cardB/（子代理）、audit/（审计）。全部 LF-only、零 CR、零反引号；py_compile 通过。

## E 未取得
+0x38 对象的运行期分配地址、new size 的运行期值、是否同一对象实例、其他调用者对应的源码类/函数名、0x7c946e 的 free-list 分配细节，均须 win-main 动态取证；t628 静态轮不自行做动态取证。次优先业务未取得仍为门禁 C11 十二永不 FAIL id 现态复测、C7 三死分支自然真实行、台账 F24/F29 正文精度跨家族审计与 F23/F35 禁止预估回填。
