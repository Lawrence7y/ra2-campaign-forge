# R291O 静态本体证据：MultiplayerGameMode 共享析构尾的字段归属与三条安装路径

## A 问题与判据
问题一：0x5d5d20 在重装 0x7eed60 后遍历调用虚析构的对象集合是什么。判据是 +0xc 指针数组与 +0x18 计数的循环字节、+8 子对象槽 3 调用与 0x7eee54 重装、+0x38 对象的虚析构与构造安装。
问题二：三处 0x7eed60 安装是否同一构造链。判据是函数边界、函数入口交叉引用和安装后指令签名。

## B 核心实测
EXE SHA256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，insn.tsv=1392706 行升序，PE 五段。0x7eed60 精确对应 MultiplayerGameMode，vfunc_count=52，slot0=0x5d7f20，slot3=0x5c0e50，vftable[-1]=0x806f88。0x7eee54 精确对应 ?$VectorClass@PAVMultiplayerTeam@@，vfunc_count=7，vftable[-1]=0x807020。严格 install 计数：0x7eed60=3（0x5d5be1、0x5d5d29、0x5d7f26），0x7eee54=4，错址 0x7eed61/0x7eee55/0x7edf60 全 0。

0x5d5d20 共享尾：0x5d5d29 c70660ed7e00 重装 MultiplayerGameMode 虚表；0x5d5d2f 8b4618 取 +0x18 计数；0x5d5d36 8b460c 取 +0xc 数组；0x5d5d39 8b0cb8 以 dword [array+edi*4] 取元素；非空则 0x5d5d40 8b11 与 0x5d5d44 ff12 调元素 slot0；0x5d5d4e 8b4608 取 +8，0x5d5d51 8d7e08 取地址，0x5d5d56 ff500c 调该子对象 slot3；0x5d5d59 8b4e38 取 +0x38，0x5d5d60/0x5d5d64 调其 slot0；0x5d5d89 c70754ee7e00 把 +8 子对象重装为 0x7eee54。结论：+0xc/+0x18 是 vector-like 指针数组与计数，+8 是独立 VectorClass<MultiplayerTeam *> 子对象，+0x38 是 CCINIClass 指针。元素 C++ 类型、运行期实例与分配方式静态未定。

审计订正：0x7e1af4 精确对应 CCINIClass，vfunc_count=1，slot0=0x0040e4a0，bases=CCINIClass/INIClass；PE dword 与 RTTI 锚点吻合；0x5d5c23 c707f41a7e00 与 0x5d6826 c706f41a7e00 是 +0x38 对象的两处静态构造安装。cardA C5 原文称其未在 symbols.json 命名，已备份并追加订正。TSV 小位移用十进制，+ 8] 出现 21416 次、+ 0x8] 为 0；cardA step2B 的 +8 使用计数 0 已订正为三函数 2/3/3。

cardB 负控订正：其 negative_install_count_7edf60=3 来自三条 fld qword ptr [0x7edf60]（0x5b4830/0x5b4850/0x5b4870），严格 vtable store 精确计数为 0；结论不依赖该负控。cardB SC19 恒真自检仅影响其自检质量。

## C 三处安装与正控
0x5d5d20 恰 13 个直接 call/jmp，7 call/6 jmp，与 R291L/R291N 一致。三处 0x7eed60 安装字节均 c70660ed7e00；函数边界 0x5d5b5b..0x5d5d1d、0x5d5d20..0x5d5dad、0x5d7f1f..0x5d7fc7，三条安装后归一化签名两两不同。入口引用按 cardB 口径为 0x5d5b60 TSV/raw rel32 各 7，0x5d5d20 各 13，0x5d7f20 为 0；是否共享上游调用链静态不可判定，不升格为运行期事实。

## D 子代理与复算
卡 task 1165 hy4flash-free/exec 申请 80 实跑 14 轮 num_turns 14，交付 cardA.py/cardA.txt 自测 24/24；task 1166 hy4flash-free/exec 申请 80 实跑 25 轮 num_turns 25，交付 cardB.py/cardB.txt 自测 25/25，标记 OVERTIME 11.65 分对预算 8 分；task 1167 deepseek/audit 申请 50 实跑 28 轮 num_turns 28，交付 audit.txt 18142 字节 150 行，标记 OVERTIME 10.07 分对预算 8 分。审计 D1 经主会话独立复算成立并订正；cardA.py 一处字面反引号已备份替换为 chr(96) 并 py_compile 通过。主会话 lead_recalc.py 42/42 PASS，产物全 0 CR/0 反引号，无孤儿进程。

## E 未取得
+0xc/+0x18 元素精确 C++ 类型、运行期实例与容器来源、三处安装对象的运行期分配点与 new size、共享上游调用链的动态落点须 win-main；t628 静态轮不自行做动态取证。次优先业务未取得仍为门禁 C11 十二永不 FAIL id 现态复测、C7 三死分支自然真实行、台账 F24/F29 正文精度跨家族审计、F23/F35 禁止预估回填。
