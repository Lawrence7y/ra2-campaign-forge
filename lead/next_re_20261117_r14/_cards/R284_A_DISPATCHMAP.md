# R284-A-DISPATCHMAP · TabClass 命令分发器 0x6d0680 的 id 到处理函数完整映射表

## 目标
只做一件事：把 0x6d0680..0x6d09b3 这个分发器体内每一条「id 判定 -> call 0x73xxxx」的对应关系打成一张表，并给出每条处理函数的调用约定（ecx 是 this 还是整数 id、栈参数来源）。禁止动态。

## 已确认前提（主会话实测，直接使用，不要重测）
1. 镜像 ra2bench/gamemd.exe，ImageBase 0x400000，sha256 前 16 位 73201cc021497c95。
2. 归段必须按 RVA：VA = 0x400000 + RVA。用 VA 直接比段会把 .text 地址误归 .data。
3. 分发器入口 0x6d0680，体 0x6d0680..0x6d09b3，末条 ret 8。前置 6 字节为 90 90 90 90 90 90。
4. 主会话已读到以下片段（可作正控）：0x6d073a 比 [0xb0cb3c] 后 call 0x731a30；0x6d074c 比 [0xb0c1b8] 后 call 0x730f30；0x6d075e 比 [0xb0cb20] 后 call 0x730af0；0x6d0770 比 [0xb0cb68] 后 call 0x730d60；0x6d07c8 比 [0xb0cb6c] 后 call 0x730ea0；0x6d083d 起 cmp eax,0x80f0 / 0x80f1 / Team 区间 0xc0d6..0xc0ef。
5. 已从 46 个命令类槽 8 体反推出 23 个处理函数（每类恰好一个）：0x730af0、0x730d60、0x730ea0、0x730f30、0x730fe0、0x731060、0x7311c0、0x7313a0、0x7314c0、0x7315a0、0x7318f0、0x731a10、0x731a30、0x731a70、0x732280、0x732cc0、0x733380、0x7336c0、0x734120、0x7342a0、0x7342b0、0x7350c0、0x735120。

## 具体任务
1. 完整反汇编 0x6d0680..0x6d09b3（体长约 0x334 字节），用 detail=True 单点反汇编这一段即可（不要全段 .text 扫描）。
2. 产出表一「立即数 id 分支」：每条 cmp eax,<立即数> 或 cmp eax,0xXXXX / jl / jge 判定后的 call 目标，按出现顺序列出：判定地址 / 判定形态（cmp 立即数 或 cmp 全局或区间）/ 立即数或全局地址 / call 目标 / 命中后是否 jmp 0x6d0995。
3. 产出表二「全局变量 id 分支」：所有 cmp eax,dword ptr [0xb0cXXX] 形式，列出全局地址、该全局当前是否在别的函数里被写入（只做 dword 常量出现次数统计：搜索该 4 字节小端在整镜像出现的次数，以及其中落在 .text 内且能被单指令对齐覆盖的处数）。不要试图判定全局内容，只报地址与引用数。
4. 产出表三「23 个处理函数的入口约定」：对第 5 条列出的 23 个地址，逐个给出前 6 条指令，并判定 ecx 在入口后被怎么用（是否 mov reg,ecx 保存为 this、是否直接当整数比较、是否完全不读 ecx）。同时给出该函数体首条到首个 ret 的指令数。
5. 判定：23 个处理函数里，哪些在分发器体内有直接 call 站点（列出站点地址），哪些没有（没有的必须明说「分发器体内无直接 call 站点」）。
6. 反控：
   - 正控：表一必须包含 0x6d073a -> 0x731a30、0x6d075e -> 0x730af0 两条。
   - 正控：0x6d0995 必须是公共尾起始地址。
   - 反控：若某 call 前面其实是 mov ecx,edi 之类的寄存器传递而非 id 判定，必须单独标注，不得计入 id 分支。
   - 反控：确认分发器体内不存在 call dword ptr [reg+0xNN] 形式的间接调用；若有，如实列出。

## 输出与交付
- 脚本写 /home/t628/projects/ra2-campaign-forge/_r287b/A_dispatchmap.py，输出 _r287b/A_dispatchmap.txt
- 一条命令完成：cd /home/t628/projects/ra2-campaign-forge && timeout 480 python3 _r287b/A_dispatchmap.py > _r287b/A_dispatchmap.txt 2>&1
- 脚本末尾打印 PASS/FAIL 汇总行。
- 不得修改 _r287b/ 以外任何文件；绝对不要写 _r284、_r286、lead/ 下任何文件。
- 带 timeout，不得对整段 .text 开 detail=True。

## 交付格式
最终回答给出：脚本与 txt 路径、表一表二表三全文、第 5 条的直接 call 站点归属、四项正反控结果、PASS/FAIL 汇总。
