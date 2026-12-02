# R286-A-DISPATCH · TabClass 消息分发表 0xb0cb78 与分发器 0x6d0720 的完整分支清单

工作库：/home/t628/projects/ra2-campaign-forge
二进制：ra2bench/gamemd.exe（32 位 PE，.text VA 0x401000 大小 0x3df38d）
输出目录：/home/t628/projects/ra2-campaign-forge/_r286/

## 开工问题
TabClass 的 INoticeSink 处理函数 0x6d1770 在消息 id 0x11c7 时读 0xb0cc1c 作为下标，从
0xb0cb78 索引出一个小整数（0..0x19），把该整数当作某种槽号在使用。本轮要回答：
0xb0cb78 这张表的条目到底对应哪些消息 id，分发器 0x6d0720 是如何把 id 映射到这些处理分支的？

判别观察：若 0x6d0720 附近的 if-else 链里出现 cmp eax,[全局K] 且全局 K 的地址落在一个连续数组
0xb0cbXX 内，并且同一链中每命中一次就 call 一个不同的 0x73XXXX 处理函数，则该链就是分发器本体，
全局地址序列就是消息 id 表。

## 已知事实（主会话已实测，作为你的输入，不要重复测）
- 0x6d1770（INoticeSink slot0，stdcall ret 8）：id==0x11c7 分支 0x6d177b..0x6d17a9，
  读 [0xb0cc1c]，按 eax 索引 0xb0cb78 得 eax，若 0<=eax<0x19 则 ecx = 0xb0c1c0 + eax*0x60，
  再检 [ecx+0x2d]，为 0 时 call 0x723ea0；id==0x11c8 分支镜像，[ecx+0x2d] 非 0 时 call 0x723eb0。
- 0x723ea0 = mov eax,[ecx]; mov byte [ecx+0x2d],1; jmp [eax+0x48]（置位并转发）。
- 0x6d0720 附近已见：cmp eax,[0xb0cb3c] -> call 0x731a30；cmp eax,[0xb0c1b8] -> call 0x730f30；
  cmp eax,[0xb0cb20] -> call 0x730af0；cmp eax,[0xb0cb68] -> call 0x730d60；
  cmp eax,[0xb0cc1c] -> 索引 0xb0cb78 得槽后按 [槽+0x2d] 选 call 0x731a50 或 call 0x731a70。
- 0x731a90 = jmp 0x637aa0（即"读 0xac4cf4 标志"的薄包装）。
- 0x6379c0 = 进入通知（置 0xac4cf4=1，调 0x750920(ecx=[0x8871e0]+0x1d4, edx=0x2000, push 0x3f800000, push 0)，再 push 0/push 0x11c7/call [[0xac4b80]]）。
- 0x637a10 = 退出通知（清 0xac4cf4=0，调 0x750920(ecx=[0x8871e0]+0x1e0,...)，再 push 0/push 0x11c8/call [[0xac4b80]]）。

## 任务（每条一次取证，一条命令出全部证据）
T1 定出包含 0x6d0720 的整个函数：向后从 0x6d0700 往前与向后各扫到 ret 边界，给出入口 VA、出口 VA、
   总指令数、全部 cmp eax,<全局> 站点（地址、全局地址、紧接着的 jne/je 目标、该分支内的 call 目标）。
T2 把 T1 得到的分支 call 目标逐个定出函数体（入口+前 0x40 字节），并逐个给出它自己的 ret 形态
   （ret N 或 ret）与是否落在 .text。
T3 对 0xb0c1b8..0xb0cc30 区间按 4 字节对齐 dump 全部 dword 值，标出哪些值落在 .text（0x401000..0x7df38d）、
   哪些是 0 或 .rdata/.data。给出 0xb0cb78..0xb0cbdc 这一段的完整 dword 列表。
T4 判据落地：0xb0cb78 是"下标->槽"表（条目全是 <0x19 的小整数）还是"消息 id 表"（条目是 0x1xxx 的 id）？
   给出该段每个 dword 的十六进制值作为判据。
   另报：全 .text 中绝对 disp32 等于 0xb0cb78 的字节出现位置（原始字节扫描，不依赖反汇编）。
T5 结论：写出分发器的形状（if-else 链 / 跳表 / 二分），并给出"消息 id 到处理分支"的对应表，
   对无法静态确定的项明确写 NOT_DETERMINED，禁止猜测。

## 硬性纪律
- 禁止对整段 .text 开 detail=True 一次性 disasm；全段线性扫描只许用 disasm_lite 或 64KB 分块并 skipdata=True，
  仅对命中地址单独开 detail。后台命令带 timeout。
- 每条 Bash 一次输出全部相关证据，禁止逐条单点命令试探。
- 所有数字必须实测。脚本落 _r286/cardA.py，证据落 _r286/cardA.txt。
- 交付 cardA.txt（结论+证据）与 cardA.py（可复算，运行后逐项打 PASS/FAIL）。
- 正控：必须复现 cmp eax,[0xb0cb3c] 在 0x6d073a 与 cmp eax,[0xb0cc1c] 在 0x6d0782 两站点；
  反控：用全局地址 0xb0cb7c 代替 0xb0cb78 扫描，命中数必须与 0xb0cb78 不同或为 0。
