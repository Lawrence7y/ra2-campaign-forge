# R286-B-LIFECYCLE · TabClass 0x5544/0x5545 生命周期与 0xac4cf4 通知标志的启用链

工作库：/home/t628/projects/ra2-campaign-forge
二进制：ra2bench/gamemd.exe（32 位 PE，.text VA 0x401000 大小 0x3df38d）
输出目录：/home/t628/projects/ra2-campaign-forge/_r286/

## 开工问题
全局标志 0xac4cf4（byte）只有 3 类访问：置 1（0x6379ce）、清 0（0x637a64）、读取（0x6379c1 自检、
0x637a11 自检、0x637a9b 的 getter mov al,[0xac4cf4]; ret）。那么谁在什么条件下调用置 1 与清 0？
本轮要回答：启用/停用这一对通知的静态调用契约是什么，TabClass 字段 0x5544/0x5545 在其中扮演什么角色。

判别观察：若清 0 之前一定先检查某个"已启用"标志，而置 1 之前一定先检查其否定，则二者是幂等门（token），
否则是纯命令式写入。

## 已知事实（主会话已实测，作为你的输入，不要重复测）
- 0x6379c0 头部：mov al,[0xac4cf4]; test al,al; jne 0x637a01（已启用则直接返回）；
  否则 mov eax,[0x8871e0]; mov byte [0xac4cf4],1; push 0; mov edx,0x2000;
  mov ecx,[eax+0x1d4]; push 0x3f800000; call 0x750920；然后 mov ecx,[0xac4b80]; test ecx,ecx; je 0x637a01;
  mov edx,[ecx]; push 0; push 0x11c7; call [edx]。
- 0x637a10 头部：mov al,[0xac4cf4]; ...; cmp al,bl(bl=0); je 0x637a94（未启用则跳过整个退出流程）；
  否则 push 0x2b / push [0xa83d4c]+0x30 / lea ecx,[esp+0x14] / call 0x4c66c0；rep movsd 0x1b dwords+word+byte 拷贝；
  call 0x6521c0；然后清 0xac4ccc、0xac4c38、0xac4bf0、置 [0xac4cf4]=0；调 0x750920(ecx=[0x8871e0]+0x1e0,...)；
  再 push 0/push 0x11c8/call [[0xac4b80]]。
- 0x750920 头部：push ecx; mov al,[0x8464ac]; test al,al; jne 0x750934; 若为 0 则 xor eax,eax; ret 8。
- 0x6d1660（TabClass 成员，入口 ecx=this）：mov al,[edi+0x5544]; test al,al; je 0x6d1769（为 0 什么都不做）；
  为 1 时：对 esi=0xb0c1c0 起每 0x60 步进直到 0xb0cb20，call [eax+0x34]（this vtbl 槽 0x34，参数 esi）；
  再 call [edx+0x34] 传 0xb0ccb0；然后遍历 0xb0cb78..0xb0cbdc 每 4 字节取 dword 当索引槽，调 0x724730；
  再 push 0xf0 调 0x724730；置 [edi+0x5544]=0；call [edx+0x30] 传 0xb0cc40；一系列 0xb0cc4X 读与 0x724730/0x724580；
  最后置 [edi+0x5545]=1，push 0，call [edx+0x38]。
- 0x4fc1ee 调 0x637a10；0x4fc1e7 处按 [0x884d2c] 置 [0x824410]=0 或调 0x6d1660 后置 1。
- 0x731a50（n=2 调用者 0x536765、0x6d07b4）：call 0x6379c0 后 mov dl,1; call 0x63a120。
- 0x731a70（n=2 调用者 0x53675b、0x6d07be）：call 0x637a10 后 xor dl,dl; call 0x63a120。
- 0x731a90 = jmp 0x637aa0（getter）。

## 任务（每条一次取证，一条命令出全部证据）
T1 全 .text 原始字节扫描 dword 0xac4cf4 的全部出现位置（16 处已知：0x637075/0x6370c9/0x63784a/0x6379c1/
   0x6379d0/0x637a11/0x637a66/0x637aa1/0x637db1/0x639042/0x639132/0x63a5a1/0x63a8e1/0x63aacc/0x63ab01/0x63ab61），
   对每一处用指令边界锚定解码出真实指令，分类为 READ / WRITE1 / WRITE0 / 其他，并给出真实站点数
   （主会话粗测 16 处里有若干是立即数字节造成的假命中，需要你给出真值）。
T2 对每个真 WRITE1 / WRITE0 站点，给出其所在函数的入口 VA（按 ret 边界与序言回溯）与前 0x30 字节。
T3 判定 0x6379c0 与 0x637a10 是否互为幂等门：给出两者对 0xac4cf4 的读-判-写三条指令的字节序列，
   并回答"重复调用第二次是否产生任何副作用"。
T4 找出 [reg+0x5544]、[reg+0x5545]、[reg+0x5546]、[reg+0x5547]、[reg+0x5548]、[reg+0x5549] 在全 .text 的
   所有操作数出现（用 detail 解码 + 操作数字符串匹配，64KB 分块），逐条给出地址/助记符/是否写。
T5 结论：给出"谁启用、谁停用、条件是什么"的静态调用契约；对 0x5544 与 0x5545 分别给出一句话语义，
   并以字节证据支撑。不能确定写 NOT_DETERMINED。

## 硬性纪律
- 禁止整段 .text 开 detail=True 一次性 disasm；必须 64KB 分块 + skipdata=True，仅命中地址单独 detail。
  后台命令带 timeout，收口确认无孤儿进程。
- 每条 Bash 一次输出全部证据。
- 所有数字实测。脚本落 _r286/cardB.py，证据落 _r286/cardB.txt。
- 交付 cardB.txt 与 cardB.py（可复算，逐项 PASS/FAIL）。
- 正控：必须复现 0x6379ce 的 c6 05 f4 4c ac 00 01 与 0x637a64 的 88 1d f4 4c ac 00；
  反控：用 0xac4cf5 代替 0xac4cf4 扫描，真站点数必须为 0 或全部是假命中。
