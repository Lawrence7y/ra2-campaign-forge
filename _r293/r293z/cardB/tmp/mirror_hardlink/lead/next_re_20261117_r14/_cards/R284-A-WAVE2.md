# R284-A-WAVE2 · gamemd.exe 0x533360..0x533c60 第二波命令注册单元

## 目标（单一可验收事实集）
对 /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe（ImageBase 0x400000，sha256 前16位 73201cc021497c95）中 VA 区间 0x533360..0x533c60 做完整反汇编并切分出全部注册单元。本区间属于 Init Commands 0x532150 的函数体内部。

回答的问题：该区间里一共出现多少个形态为 "push 8 / call 0x7c8e17 / cmp eax,ebx / je / push <imm> / mov ecx,eax / call <ctor> / mov [esp+0x14],eax / lea reg,[esp+0x14] / mov ecx,0x87f658 / push reg / call 0x538780" 的注册单元？每个单元传入的 imm 值是多少、调用的 ctor 地址是多少、ctor 写进对象的 vtable 是多少、该 vtable 的 RTTI 名字是什么？

## 必须产出的证据（全部用一条 python 脚本一次跑完，输出到 txt）
1. 区间 0x533360..0x533c60 的全部指令条数。
2. 全部 call 0x7c8e17 站点地址，以及每条前面最近的 push imm32（即分配字节数）。
3. 全部 call 0x538780 站点地址，以及每条前面最近被 push 的寄存器。
4. 全部 "push imm32 且紧跟 mov ecx,eax 再 call rel32" 的单元：给出单元起始地址、push imm 值、ctor 目标地址。
5. 对第 4 步出现的每个 ctor 目标（去重），反汇编其前 8 条指令，并给出 ctor 内写入的 vtable 地址；再由 vtable 前一个 dword（COL）取 RTTI 名字（TypeDescriptor 名在 COL+12 指向的对象名字段，用 0x7c8e17 之外的方式自行定位：COL 是 vtable 地址减 4 处的 dword，指向 .rdata；该 COL 的 +12 dword 是 TypeDescriptor 指针，其 +8 是 C++ 名字串）。
6. 上述区间内出现的全部绝对内存操作数（形如 0x87f6xx / 0x87f6xx 附近的全局、以及 .rdata 地址），按地址去重列出，并给出每处出现的指令地址。若某操作数是 .rdata 且指向可打印 ASCII，直接给出该字符串。
7. 区间内全部条件跳转目标落在区间外的记录（进入/离开边界的证据）。

## 正反控（必须写在脚本里并打印 PASS/FAIL）
- 正控 P1：区间内 call 0x7c8e17 站点数必须能被 2 整除（每个单元一次分配；若不能整除必须打印 FAIL 而不是静默通过）。
- 正控 P2：call 0x538780 的站点数与 call 0x7c8e17 的站点数必须相等。
- 正控 P3：区间内必须命中至少 20 个注册单元；少于 20 打印 FAIL。
- 正控 P4：每个 ctor 目标必须落在 .text 段内。
- 反控 N1：不得把 0x533360 之前或 0x533c60 之后的字节计入统计（打印实际扫描的 [起,止) 与字节数）。
- 反控 N2：若脚本对任一 ctor 取不到 RTTI 名字，必须单独列出该 ctor 并标 UNKNOWN，不得用猜测名字填充。

## 硬约束（违反即视为交付失败）
- 严禁对整段 .text 开 detail=True 一次性 disasm。只对本区间（约 2304 字节）开 detail=True。
- 所有后台命令必须带 timeout。
- 脚本必须可重复运行，禁止依赖上一轮产物。
- 输出目录 /home/t628/projects/ra2-campaign-forge/_r284/，文件名 A_wave2.py 与 A_wave2.txt。
- 禁止在交付文本中使用反引号。
- 一次跑完：所有证据在一次 python3 执行内输出完毕，不要拆成多次单点命令。

## 交付格式
最终回复给出：指令条数、call 0x7c8e17 站点数、call 0x538780 站点数、注册单元数、每单元三列（起始地址 / push imm / ctor 地址）与去重后的 ctor→RTTI 名字对照表、8 条正反控 PASS/FAIL 汇总、脚本与 txt 的绝对路径。不要粘贴大段反汇编。
