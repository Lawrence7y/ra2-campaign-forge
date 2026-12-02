# R284-C-AUDIT · 只读复核 gamemd.exe 命令注册表 12 条判据

## 角色与边界
只读复核。禁止修改任何文件，只允许读 ra2bench/gamemd.exe 与写你自己的 _r284r/ 下脚本与 txt。禁止使用任何 re-tool / dispatch 命令。禁止追查 harness、server.py、re_guardian、re-tool 源码或历史轮次取消原因。

## 目标
对下列 12 条由主会话与执行卡得出的判据逐条给出 CONFIRMED / REFUTED / PARTIAL，并给出你自己的实测数字。镜像固定为 /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe（ImageBase 0x400000，sha256 前16位 73201cc021497c95，size 4825360）。

判据清单：
P1 函数 0x532150 体内（[0x532150,0x533d1e)）共 2208 条指令，唯一尾 ret 在 0x533d1d。
P2 体内 call 0x7c8e17（分配器）站点恰 89 个，且其前面最近的 push 立即数只取 4 与 8 两种值（4 出现 41 次、8 出现 48 次）。
P3 这 89 个分配中，恰有 42 个在分配后 6 条指令内出现 mov dword ptr [eax], <rdata 立即数>，即对象 vtable 由内联写入；另 47 个改为 push 小立即数 + mov ecx,eax + call <某个 .text 构造函数>。
P4 这 42 个内联写入的 vtable 去重后是 38 个不同地址，其中 0x7eb84c 出现 5 次。
P5 0x7eb84c 对应 RTTI 名 .?AVCreateTeamCommandClass@@，其 vtable 共 9 槽：0x535cd0 / 0x535c20 / 0x535c40 / 0x535c70 / 0x535c90 / 0x535bd0 / 0x535be0 / 0x535bf0 / 0x535cc0。
P6 这 5 次注册的对象在写入 vtable 前分别写 dword ptr [eax+4] = 1 / 2 / 3 / 4 / 5（站点 0x533140 / 0x5331b4 / 0x533228 / 0x53329c / 0x533310）。
P7 47 个 ctor 形态的注册涉及 9 个不同构造函数：0x535c00 / 0x535fc0 / 0x5360b0 / 0x5361a0 / 0x536290 / 0x537b40 / 0x537dd0 / 0x537e70 / 0x537f10，且传入的 id 立即数分别为 [6,7,8,9,10] / [1..10] / [1..10] / [1..10] / [1..8] / 无 / 无 / 无 / 无。
P8 上述 9 个 ctor 写出的 vtable 分别是 0x7eb84c / 0x7ebe64 / 0x7ebe8c / 0x7ebeb4 / 0x7ebedc / 0x7ebf04 / 0x7ebf2c / 0x7ebf54 / 0x7ebf7c，RTTI 名依次为 CreateTeam / SelectTeam / AddTeam / CenterTeam / Taunt / ScreenCapture / PageUser / CursorPosition / Delete + CommandClass 后缀。
P9 0x538780 的完整函数体是 [0x538780,0x5387ce)，共 34 条指令，含两个 ret 4（0x5387b2 与 0x5387cd），而非单 ret 的 25 条函数；其快路径把 4 字节元素写到 [base + count*4]，其中 base=[esi+4]、count=[esi+0x10]。
P10 0x5387d0 是 8 字节元素的追加函数：元素步长 8（lea edx,[ebp*8] 与 [eax+edi+4] 可证），基址 [esi]、计数 [esi+4]、容量 [esi+8]、排序标志字节 [esi+0xc]、扩容下限 0xa；扩容用 0x7c8e17 分配并以 0x7c8b3d 释放旧数组。
P11 0x5388a0 在首次调用时用 call 0x7c8b48（参数 base,8,count,比较器 0x48bc20）对 8 字节数组排序，并置 [esi+0x10]=0、byte [esi+0xc]=1，随后做二分查找。
P12 0x87f658 与 0x87f680 两个单例都在 BSS（文件后备止于 0x87e000，二者无文件字节）；0x87f680 的初始化函数入口是 0x40bd70（0x40bd68..0x40bd6f 为 8 个 0x90），atexit 注册体在 0x40bda0（push 0x40bda0 出现在 0x40bd72）；0x87f658 的 ctor 入口是 0x40bdd0（0x40bdca..0x40bdcf 为 6 个 0x90），dtor 0x40be10。

## 方法要求
- 一条命令一次跑完，输出到 _r284r/audit.py 与 _r284r/audit.txt。
- 禁止对整段 .text 开 detail=True 一次性 disasm；只对所涉函数窗口开 detail=True，全镜像扫描用 disasm_lite 或纯字节匹配 E8 相对位移后手工换算。
- 每条判据给出你自己的实测数字，与上面写的数字不一致就判 REFUTED 或 PARTIAL 并写清差异。
- 特别注意 P9：主会话认为 0x538780 在 0x5387b2 的 ret 4 之后还有一段 0x5387b5..0x5387cd 的代码属于同一函数（因为 0x53878b 的 jl 目标正是 0x5387b5）。请独立判断这是同一函数的第二出口还是另一个函数。

## 交付格式
逐条 12 行表格：判据号 / 你的判定 / 你的实测数字 / 与卡面差异。最后给一段你发现但卡面没写的字节事实（最多 4 条）。不要粘贴大段反汇编。
