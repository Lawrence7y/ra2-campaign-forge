# R209 第 15 段 执行卡 B：注册例程 0x7cbed3 / 宿主 0x7cb550 的启动时机 + 四个整表重建器的触发者 + ftol 5 个 jmp 站点来源

角色：exec / executor（work/cn:hy4flash-free）
预算：8 分钟。必须一条命令出全部证据，禁止把同一事实拆成多次单点命令。

## 环境
- 二进制：/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
- PE 映射助手：/home/t628/projects/ra2-campaign-forge/_r185/pe185.py（RAW、r2o、dw、where、cstr、B[段名]）
- 段表：.text 0x401000-0x7e1000、.rdata 0x7e1000-0x812000、.data 0x812000-0x87e000、.rsrc 0xb7a000-0xb93000、.detour 0xb93000-0xb96000
- 可用库：python3 + capstone + pefile
- 产物写 /home/t628/projects/ra2-campaign-forge/_r209/x_s15_startup.json 与 x_s15_startup.txt

## 防 OOM 硬红线（违反即作废）
- 严禁对整段 .text 开 capstone detail=True 一次性 md.disasm()；全段扫描用 disasm_lite 或 <= 64 KB 分块流式，仅命中地址 count=1 定体。
- 每条命令带 timeout，结束前 ps 确认无孤儿进程。

## 已知前提（直接使用，不要重新取证）
- PE 入口（AddressOfEntryPoint）= 0x7cd80f。
- 注册宿主 = 0x7cb550，其 7 个直接调用站点：0x59605a、0x596077、0x777e82、0x77dc40、0x77dc54、0x7b4b2b、0x7b5847。
- 注册例程 = 0x7cbed3（12 条 / 26 B），由 0x7cb550 内 0x7cbdba..0x7cbddb 处调用。
- 四个整表重建器：0x4caf20（sqrt）、0x4cb0e0（sin）、0x4cb200（asin）、0x4cb2c0（tan）；已知 .text 内零调用、非 .text 段零 dword 指针。
- ftol = 0x7c5f00；全镜像 call 2029 + jmp 5。

## 要做的事（一次跑完）

### T1 建全镜像直接调用图
用 disasm_lite 分块线性扫描 .text，收集所有 call/jmp 直接目标（操作数以 0x 开头）。
输出：总指令数、call 站点数、jmp 站点数、去重目标数。

### T2 PE 入口可达性（主问题）
从 0x7cd80f 做 BFS，深度上限 10，沿 call 边（以及 jmp 直接目标）。
输出：可达函数数；0x7cb550 是否可达（若可达给最短路径）；0x7cbed3 是否可达；
0x4caf20 / 0x4cb0e0 / 0x4cb200 / 0x4cb2c0 各自是否可达（给深度或「不可达」）。
反控 1：同样 BFS 从 0x7cb550 出发，必须能到达 0x7cbed3（若不能，说明边表有问题，要报出）。
反控 2：从 0x7cd80f 出发应可达 .text 中相当比例的地址；给出可达指令地址占比，若 < 20% 说明图残缺要报出。

### T3 7 个调用站点的上游
对 0x59605a、0x596077、0x777e82、0x77dc40、0x77dc54、0x7b4b2b、0x7b5847 这 7 个站点，
各自往上找 3 级「谁 call 我」（用最近的前置 call 目标 + 边界检查），输出调用链，并标注链上每个函数是否在 1214 张 vtable 的任何槽里（RTTI 规则：
.rdata 中 dword == COL 地址的位置 +4 即 vtable 首槽，槽内指向 .text 的 dword 即槽函数）。

### T4 四重建器的所有可能触发者
(1) 全镜像（.text/.rdata/.data/.rsrc/.detour）逐个 4 字节对齐 dword 扫，找值等于 0x4caf20/0x4cb0e0/0x4cb200/0x4cb2c0 的位置，报告位置与所在段。
(2) 扫 .rdata/.data 里所有指向 .text 的 dword，检查其值是否落在四个重建器的函数体范围内（0x4caf20-0x4cb050、0x4cb0e0-0x4cb150、0x4cb200-0x4cb256、0x4cb2c0-0x4cb31a），报告命中。
(3) 结论：这四个函数只能被谁触发，列出全部可能通道或明确写「静态不可达」。

### T5 ftol 的 5 个 jmp 站点
列出 target == 0x7c5f00 的所有 jmp 站点地址，并判断每个站点的形态：若站点前一条指令是 ret/ret N，则记为尾调用；否则给出前 3 条指令文本，判断是否薄封装。

## 输出格式
JSON：{insn_total, call_sites, jmp_sites, reach:{entry_reach_count, host_0x7cb550:路径或null, reg_0x7cbed3:..., reb:[...], ratio}, chains:{...}, dword_hits:{...}, ftol_jmps:[...], notes:[口径]}
txt：人读摘要。诚实要求：静态做不到的写 static_undetermined，不许猜。
