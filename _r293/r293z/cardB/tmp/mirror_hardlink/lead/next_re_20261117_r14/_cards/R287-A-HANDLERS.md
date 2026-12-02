# R287-A-HANDLERS · TabClass 命令分发器 6 个直连处理函数 + PlanningMode 二选一的函数体定界与槽字段读写集合

工作库：/home/t628/projects/ra2-campaign-forge
二进制：ra2bench/gamemd.exe（32 位 PE，.text VA 0x401000，虚拟大小 0x3e0000）
输出目录：/home/t628/projects/ra2-campaign-forge/_r287/

## 开工问题
分发器 0x6d0680 对 11 个命令分支各调用一个处理函数。这些处理函数把命令槽对象
（ecx = 0xb0c1c0 + 槽号*0x60）的哪些字段读、哪些字段写？不同命令是否写不同字段，
还是共用同一批字段（若共用，则说明槽字段是通用状态位而非每命令私有）。

判别观察：若 6 个直连处理函数的写集合互不相交，则字段是每命令私有；若写集合高度重叠
（例如都只写 +0x2d 或 +0x1c 或 +0x08），则槽对象是统一的通用命令状态结构。

## 已知事实（主会话已实测，作为输入，不要重复测）
- 分发器 0x6d0680..0x6d09b3（229 指令，ret 8）。ecx 在入口 = 命令槽对象基址。
- 分支与调用目标（全部实测）：
  0x6d0730 call 0x731af0（TypeSelect 前的默认首分支，对应 [0xb0cd24] AttackMove 全局）
  0x6d0742 call 0x731a30（[0xb0cb3c] Beacon）
  0x6d0754 call 0x730f30（[0xb0c1b8] Cheer）
  0x6d0766 call 0x730af0（[0xb0cb20] Deploy）
  0x6d0778 call 0x730d60（[0xb0cb68] Guard）
  0x6d07b4 call 0x731a50 / 0x6d07be call 0x731a70（PlanningMode 按 [槽+0x2d] 二选一）
  0x6d07d0 call 0x730ea0（[0xb0cb6c] Stop）
  0x6d0833 call 0x732950（[0xb0cb38] TypeSelect）
- 进入/退出包装器：0x723ea0 = mov eax,[ecx]; mov byte [ecx+0x2d],1; jmp [eax+0x48];
  0x723eb0 = mov eax,[ecx]; mov byte [ecx+0x2d],0; jmp [eax+0x48]。主会话本轮已定出
  0x7e8088 槽 0x48（槽号 18）= 0x4e1960 = mov byte [ecx+0x1c],1; ret。
- 槽数组 0xb0c1c0..0xb0cb20，元素跨度 0x60，元素构造器 0x69dcf0 装虚表 0x7e8088。

## 任务（每条一次取证，一条命令输出全部证据）
T1 对 0x731af0 / 0x731a30 / 0x730f30 / 0x730af0 / 0x730d60 / 0x730ea0 / 0x731a50 / 0x731a70
   八个函数，各自从入口线性反汇编到首个终结指令（c3 / c2 / 无条件 jmp 到函数外 / 落在函数外的
   jcc），给出：入口 VA、末指令 VA、总指令数、终结形态（ret / ret N / jmp 目标）。
T2 对上述每个函数，列出函数体内所有形如 [ecx + K] 或 [reg + K] 且 reg 可追溯到 ecx 的内存操作数：
   指令地址、指令原文、K 值、读还是写（mov 目标是内存 = 写；否则读）。K 只统计 0 <= K < 0x60。
T3 汇总：0..0x60 每个偏移 K 上出现过的函数集合。给出写集合与读集合两张表。
T4 判据落地：写集合是否重叠？若多个函数写同一个 K，列出该 K 与写它的全部函数，并给出
   该 K 在构造器 0x69dcf0 里是否有初值（0x69dcf0 体内 [esi+K] 写）。
T5 结论：写出各命令与槽字段的对应关系；对无法静态确定的项明确写 NOT_DETERMINED，禁止猜测。

## 硬性纪律
- 禁止对整段 .text 开 detail=True 一次性 disasm；本卡只需对上述 8 个函数做局部反汇编（每个 < 0x400 字节），
  可以开 detail=True，但只许对函数局部缓冲区。后台命令带 timeout。
- 一条 Bash 一次输出全部证据，禁止逐条单点命令试探。上限 80 轮。
- 所有数字必须实测。脚本落 _r287/cardA.py，证据落 _r287/cardA.txt。
- 交付 cardA.txt（结论+证据表）与 cardA.py（可复算，运行后逐项打 PASS/FAIL）。
- 正控：必须复现 0x731af0 入口前 3 条指令字节与 0x6d0730 处 call 目标是 0x731af0。
- 反控：用 K 上限 0x60 与 0x600 两个口径各统计一次，0x600 口径必须给出额外的高位移命中数
  （用于确认 0x60 上限没有掩盖对象边界外的写入）。
