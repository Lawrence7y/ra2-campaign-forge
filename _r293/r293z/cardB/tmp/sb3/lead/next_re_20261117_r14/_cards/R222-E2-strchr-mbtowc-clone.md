# 卡 R222-E2 · 静态取证：0x7dc378 (strchr) / 0x7d1311+0x7d9729 返回契约 / 0x7dabac 克隆块字节数

你是 t628 本机静态逆向执行员。只做只读静态分析，禁止运行 gamemd.exe，禁止联网。

## 环境
- 二进制：/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
- 可复用库：/home/t628/projects/ra2-campaign-forge/_r220_r17/lib_r220.py
  提供：bytes_at(va,n) dword(va) u16(va) u8(va) cstr(va) sec_of off_of _insn(va) cfg(entry) stats(entry) find_e8_calls_all_text(target) refs_dword(val) imm_target
- 输出目录：/home/t628/projects/ra2-campaign-forge/_r222_r17/s2_exec/（自己 mkdir -p）

## 内存红线
- 严禁对整段 .text 开 detail=True 一次性 disasm。只用逐地址 _insn 或 disasm_lite 分块。
- 所有命令 timeout 300；结束 ps -eo pid,cmd 确认无孤儿进程并贴进报告。

## 任务（写一个 run.py，一条命令跑完全部证据）
1. 线性反汇编 0x7dc378..0x7dc40f（62 条全打印，地址+原始字节+助记符+操作数）。给 stats 三元组。
2. 0x7dc378 语义三段：给锁 id（push 立即数，原始字节）、加锁站点、解锁站点全列；判定每个 ret 路径前是否都已解锁（逐路径列）；给定快路径判定条件（哪个全局槽 == 0）。
3. 快路径目标 0x7caf30：给 stats 与首 20 条反汇编。判定其返回契约（返回值是 0 还是指针；找 0x7caf20 lea eax,[edx-1] 这类站点并说明 edx 从哪来）。
4. 慢路径的双字节处理：标注 test byte ptr [表+下标],4 的字节与表基址、shl 8 / or 组合的两个字节来源、比较用的 arg 是哪个栈槽；再定位返回匹配指针的站点（形如 lea eax,[esi-1]），说明为什么减 1（esi 在之前哪条被 inc）。
5. 0x7d1311 与 0x7d9729：线性反汇编 0x7d1311..0x7d1386，列出两个 ret 地址；对慢路径 call 0x7d9729 完整还原实参：把 0x7d1344..0x7d1374 的 push/pop/add esp 全列，算出压栈总字节数（add esp,0x1c = 多少 dword），逐个给出实参值来源（寄存器/栈槽/立即数）。给 0x7d9729 的 stats 三元组与体内所有 ret 地址列表。
6. 0x7dabac 克隆块（环境表数组深拷贝）精确字节数：线性反汇编全 49 条并打印；算出：计数循环统计的条目数口径（是否含哨兵）、分配尺寸表达式（原始字节 + 立即数）、每个条目的复制调用目标与其尺寸来源（找 call 前 inc eax 的那条）、哨兵写入站点与写入宽度、返回寄存器。分配失败分支调用的目标与立即数全给。
7. 正反控 3 条（打印 PASS/FAIL）：
   P1 断言 0x7dabac 的两个 ret 地址为实测值，并断言两条 ret 前 eax 分别为 0 与 ebp（贴地址）。
   P2 断言 0x7d5408（条目复制函数）体内存在 call 0x7c9430（malloc）与 call 0x7d4bf0（strcpy），贴站点地址。
   P3 反控：对填充地址 0x7dc379 调 stats，断言 insns 与 0x7dc378 不同。

## 交付
- s2_exec/run.py、s2_exec/stdout.txt、s2_exec/report.txt
- report.txt 含断言 PASS/FAIL 计数与 1..7 每项实测结论（结论附地址+原始字节），无法取得写 UNKNOWN，禁止预估。
