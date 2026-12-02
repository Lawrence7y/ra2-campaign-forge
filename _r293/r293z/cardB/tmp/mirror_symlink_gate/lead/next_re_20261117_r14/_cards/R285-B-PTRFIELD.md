# R285-B-PTRFIELD · 0xa8ed84 全局与 +0x552c/+0x5538 的独立证据检验

工作库：/home/t628/projects/ra2-campaign-forge
二进制：ra2bench/gamemd.exe（32 位 PE，.text VA 0x401000 大小 0x3df38d）

## 开工问题
两个候选解释需要独立证据来区分：
H1 = 0xa8ed84 是一个"帧计时/时间戳"类全局，被大量对象构造器在初始化时快照进自身字段；
H2 = 0xa8ed84 是一个"当前活动对象/单例指针"类全局，构造器保存它是为了反向引用。
判别观察：若它在构造器里总是被 load 后立即存入新对象字段，且从不被作为对象指针解引用（无 [eax+disp] 跟随），
则 H1 成立；若存在 mov reg,[0xa8ed84] 后紧跟 mov reg2,[reg+disp] 的解引用链，则 H2 成立。

## 已知事实（主会话已实测，作为输入，不要重复测）
- 0xa8ed84 在 .text 中的立即数引用只有 1 处：0x41441d（其余大量引用是 rel32 相对寻址，需你自己枚举）
- TabClass 构造器 0x6cfe20 里：0x6cfe47 mov eax,[0xa8ed84] 然后 0x6cfe4e mov [esi+0x552c],eax；
  0x6cfe5a mov ecx,[0xa8ed84] 然后 0x6cfe66 mov [esi+0x5538],ecx
- 基类构造器 0x6a4e60 里：0x6a4e7e mov eax,[0xa8ed84] 然后 0x6a4e8f mov [esi+8],eax

## 任务（一次取证纪律）
T1 用 capstone detail 解码全 .text（必须 skipdata=True 分块或 disasm_lite 预筛后再 detail 单地址，
   禁止整段 detail=True 一次 disasm），枚举所有"操作数是 mem 且 disp==0xa8ed84 且 base==0"的指令，
   输出总数，并按 mnemonic 分类计数（mov 读 / mov 写 / cmp / push / 其他）。
T2 统计：所有读 0xa8ed84 的指令中，读取后 3 条指令内是否出现对同一目标寄存器的 [reg+disp] 解引用
   （形如 mov r2,[r1+disp]）。给出命中清单与命中率。这直接区分 H1/H2。
T3 枚举 .text 内所有 mov dword[reg+0x552c], <reg> 与 mov dword[reg+0x5538], <reg> 及其函数归属
   （函数入口用 ret 边界回溯：向前找最近 c3/c2/cc）。列出每个函数入口 VA。
T4 校验 R284 的结论：0x41b430 出现在 0x7e22b8 = 虚表 0x7e22a4 的第 5 槽。
   请自行复算 0x7e22a4 起 16 个 dword 并确认第 5 槽（0-based）是否为 0x41b430，给出正控（第 4 槽值）与反控（0x7e22a8 起的槽位）。
T5 结论：对 H1/H2 给出裁定，并说明 +0x552c 与 +0x5538 是否存同一个全局的两份拷贝。

## 硬性纪律
- 禁止整段 .text detail=True 一次性 disasm（会 OOM）；用 disasm_lite(skipdata=True) 预筛，仅命中地址开 detail。
- 每条 Bash 一次输出全部证据，禁止逐条试探。后台命令带 timeout。
- 脚本落在 /home/t628/projects/ra2-campaign-forge/_r285/ 前缀 cardB_。
- 交付 cardB.txt + cardB.py（带正控反控，逐项 PASS/FAIL）。
- 正控：必须复现 0x6cfe47/0x6cfe5a/0x6a4e7e 三处 load；反控：disp 0x5f5f5f 必须得 0。
