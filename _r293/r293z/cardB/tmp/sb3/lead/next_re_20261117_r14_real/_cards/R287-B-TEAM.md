# R287-B-TEAM · Team 区间 5 条子分支 + 0x7310d0 公共尾 + 0x732950 的入参来源与四个全局关系

工作库：/home/t628/projects/ra2-campaign-forge
二进制：ra2bench/gamemd.exe（32 位 PE，.text VA 0x401000，虚拟大小 0x3e0000）
输出目录：/home/t628/projects/ra2-campaign-forge/_r287/

## 开工问题
分发器 0x6d0680 的 Team 区间分支 0x6d07da..0x6d0822 先做
cmp eax,[0xb0cc20]; jl; cmp eax,[0xb0cd28]; jg; sub eax,ecx; inc eax; mov edi,eax; mov ecx,edi;
然后链式调用 0x730a10 / 0x731060 / 0x730990 / 0x7313a0 / 0x7311c0。
这个 edi/ecx 到底是什么（Team 编号？槽号？下标？），四条子分支各自在哪一步决定调用，
以及公共尾 0x6d0990 的 call 0x7310d0 是第 6 条路径还是另一类命令？

判别观察：若 0x730a10 的返回值被 test eax,eax 用作选择器（0x6d07f8），且 0x730990 的返回值
被 test al,al 用作选择器（0x6d080d），则这些函数是判定谓词而非动作函数；若它们体内写 [ecx+K]，
则是动作函数。返回值语义由终结指令前的 mov eax / mov al 定。

## 已知事实（主会话已实测，作为输入，不要重复测）
- 分发器分支区原始指令（每条均实测）：
  0x6d07da mov ecx,[0xb0cc20] / 0x6d07e0 cmp eax,ecx / 0x6d07e2 jl 0x6d0827
  0x6d07e4 cmp eax,[0xb0cd28] / 0x6d07ea jg 0x6d0827
  0x6d07ec sub eax,ecx / 0x6d07ee inc eax / 0x6d07ef mov edi,eax / 0x6d07f1 mov ecx,edi
  0x6d07f3 call 0x730a10 / 0x6d07f8 test eax,eax / 0x6d07fa mov ecx,edi / 0x6d07fc jne 0x6d0808
  0x6d07fe call 0x731060 / 0x6d0803 jmp 0x6d0995
  0x6d0808 call 0x730990 / 0x6d080d test al,al / 0x6d080f mov ecx,edi / 0x6d0811 je 0x6d081d
  0x6d0813 call 0x7313a0 / 0x6d0818 jmp 0x6d0995
  0x6d081d call 0x7311c0 / 0x6d0822 jmp 0x6d0995
  公共尾 0x6d0995: push 0 / lea ecx,[esi+0x551c] / call 0x4a2600 / mov ecx,[esp+0x14] / push ebp / push ecx /
  mov ecx,esi / call 0x6a7780 / pop edi/esi/ebp/ebx / ret 8
- 另有第二段同形区间 0x6d0950..0x6d0990（cmp eax,[0xb0cd28]; jg; mov ecx,eax; sub ecx,edx; inc ecx;
  call 0x7310d0），位于 id 0x80f1 分支内。
- 11 个命令名全局（构造期绑定，实测）：Team01 0xb0cc20、Team02 0xb0cc28、Team03 0xb0cd28、
  TypeSelect 0xb0cb38、Deploy 0xb0cb20、AttackMove 0xb0cd24、Guard 0xb0cb68、Beacon 0xb0cb3c、
  Stop 0xb0cb6c、PlanningMode 0xb0cc1c、Cheer 0xb0c1b8。
- 命令名字表 0x8427d0 共 11 项，顺序：Team01/Team02/Team03/TypeSelect/Deploy/AttackMove/Guard/
  Beacon/Stop/PlanningMode/Cheer。

## 任务（每条一次取证，一条命令输出全部证据）
T1 六个函数 0x730a10 / 0x731060 / 0x730990 / 0x7313a0 / 0x7311c0 / 0x7310d0 各自：
   入口 VA、末指令 VA、总指令数、终结形态、全部 ret 前的返回寄存器装载指令（mov eax,imm /
   xor eax,eax / mov al,imm / setcc al 等）。
T2 六个函数体内全部 call 目标（含间接），以及全部 [reg+K] 内存操作（给出 K 与读/写）。
T3 六个函数体内全部立即数比较（cmp / test 的 imm 操作数）与它们比较的对象，用于判断
   它们比的是槽号、Team 编号还是别的。
T4 判据落地：0x730a10 / 0x730990 是否为纯谓词（体内 0 处内存写）；若是，返回值的两种取值各是什么
   （给出具体指令与寄存器值）。若不是，列出全部写站点。
T5 结论：Team 区间 5 条子分支各自的决定条件与 edi 的语义；0x7310d0 属第 6 条 Team 路径还是另一类；
   对无法静态确定的项明确写 NOT_DETERMINED，禁止猜测。

## 硬性纪律
- 禁止对整段 .text 开 detail=True 一次性 disasm；只对上述 6 个函数局部缓冲区开 detail=True。
  后台命令带 timeout。
- 一条 Bash 一次输出全部证据，禁止逐条单点命令试探。上限 80 轮。
- 所有数字必须实测。脚本落 _r287/cardB.py，证据落 _r287/cardB.txt。
- 交付 cardB.txt（结论+证据表）与 cardB.py（可复算，运行后逐项打 PASS/FAIL）。
- 正控：必须复现 0x6d07ef 处 mov edi,eax 与 0x6d07f3 处 call 0x730a10。
- 反控：把 0x730a10 的入口上移 1 字节（0x730a11）再反汇编，指令流必须与 0x730a10 起不同，
  以此证明入口地址是真实函数边界。
