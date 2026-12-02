# R291 卡 B（执行 · work/cn:hy4flash-free）· 0x687f10 建屋双循环与 HouseClass +0x1EC 的置位/清零归属

## 角色与边界
只读加只写本卡指定产物目录。禁止修改仓库其它文件，禁止派发子代理，禁止追查 harness / server.py / re_guardian.py / re-tool 源码，禁止追查历史轮次取消原因。轮次申请 80，一条命令输出全部证据，禁止逐条单点命令。产物只写 /home/t628/projects/ra2-campaign-forge/_r291b/。

## 可用输入
- 二进制 /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
- 指令索引 /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv（列：十六进制地址 TAB 字节 TAB 助记符 TAB 操作数）
- PE 辅助 /home/t628/projects/ra2-campaign-forge/_r287b/lib.py（rd / dis / r2o / sec_of）。VA = 0x400000 + RVA，段归按 RVA。

## 防 OOM 硬红线
禁止整段 .text 开 detail 一次性 disasm。读 insn.tsv 做检索，命中地址才用 lib.dis(addr, size<=512)。脚本带 timeout 200。

## 待核命题
P1. 0x687f10 是建屋主体，内含两个循环。请给出两循环的：头地址、循环计数全局、元素数组全局、步长、上界比较指令与字节、循环体范围。判定第一个循环的数组是 0xa8da78（元素）、计数 0xa8da84；第二个循环的数组是 0xa8b29c（元素）、计数 0xa8b274，且数组上界常量 0xa8b2bc 对应 8 个槽位。
P2. 两循环里各有一处写 HouseClass +0x1EC 字节：0x6880ad 写 1、0x6881b1 写 0。请给出字节与所属循环，并判定「场景房（第一个循环建的）置 1、槽位房（第二个循环建的）清 0」是否成立。
P3. 0x687f10 里 [esp+0x10] 这个局部槽：初值是什么、被谁写、0x6880f8 到 0x68810f 这段的门控含义是什么（用你自己的话描述，不要抄）。该门控与 [0xa83d4c]（玩家本位 HouseClass*）以及 +0x1ED=1 的关系是什么。
P4. 0xa8da78 / 0xa8da84 / 0xa8b274 / 0xa8b29c / 0xa8b25c / 0xa8b27c / 0xa8b2bc 这七个全局：各自在文件映像里的初值是什么，各有多少个写站点，写站点里能确定元素类型（HouseType* 还是索引整数）的依据是什么。特别核 0xa8b29c 是否有写站点（主会话测得 0 处直接 mov 写）。
P5. 0x4f54a0 的参数：0x687fa8 call 0x7c8e17 分配 0x160b8 字节，0x687fc3 call 0x4f54a0，此前 0x687fb4 读 [ebx+0x4b] 后 0x687fbd 取 [0xa83c9c + idx*4] 并 push。请判定 0x4f54a0 的第 2 个参数是 HouseType*（即 HouseClass ctor 收 HouseType*），并给出该函数栈帧里读该参数的位置。

## 交付
写 /home/t628/projects/ra2-campaign-forge/_r291b/B_REPORT.md，逐项列出：命题、实测值、判据、CONFIRMED / PARTIAL / REFUTED、口径风险。附 b_probe.py 与 b_probe.txt。卡面与产物不使用反引号字符。
