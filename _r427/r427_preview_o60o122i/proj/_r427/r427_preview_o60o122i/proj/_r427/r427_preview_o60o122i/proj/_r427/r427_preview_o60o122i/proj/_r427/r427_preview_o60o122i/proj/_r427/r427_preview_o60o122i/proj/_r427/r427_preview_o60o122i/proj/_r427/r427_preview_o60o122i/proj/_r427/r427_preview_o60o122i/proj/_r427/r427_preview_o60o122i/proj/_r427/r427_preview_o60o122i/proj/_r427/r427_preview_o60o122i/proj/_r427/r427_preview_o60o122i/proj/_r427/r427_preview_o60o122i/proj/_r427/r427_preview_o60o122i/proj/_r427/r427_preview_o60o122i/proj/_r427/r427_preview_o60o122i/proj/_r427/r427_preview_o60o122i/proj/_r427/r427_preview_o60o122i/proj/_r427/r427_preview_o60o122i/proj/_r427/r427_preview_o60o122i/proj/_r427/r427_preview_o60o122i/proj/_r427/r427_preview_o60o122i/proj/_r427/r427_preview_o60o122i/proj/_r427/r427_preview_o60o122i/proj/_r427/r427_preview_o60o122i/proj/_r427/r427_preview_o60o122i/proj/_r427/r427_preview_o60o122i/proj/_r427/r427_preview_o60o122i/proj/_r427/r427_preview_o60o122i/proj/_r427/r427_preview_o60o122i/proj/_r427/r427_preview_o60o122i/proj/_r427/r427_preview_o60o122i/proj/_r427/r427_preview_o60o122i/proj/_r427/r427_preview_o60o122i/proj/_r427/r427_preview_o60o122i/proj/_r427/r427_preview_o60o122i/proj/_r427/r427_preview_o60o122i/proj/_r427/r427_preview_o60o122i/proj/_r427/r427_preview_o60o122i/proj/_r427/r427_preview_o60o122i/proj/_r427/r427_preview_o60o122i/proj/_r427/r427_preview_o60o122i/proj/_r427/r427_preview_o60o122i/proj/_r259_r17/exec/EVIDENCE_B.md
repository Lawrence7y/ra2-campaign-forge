# EVIDENCE B (R259) — RTTI 基类链独立证 + 构造函数字节取证
目标: ra2bench/gamemd.exe, sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
产物: cardB_rtti.json (Q1 全量 1214 行).
## 布局说明
本镜像 MSVC 4.x RTTI 布局（先用 P1/P2 正控验证后再全量跑）：
- vtable 起点 V 的前 4 字节 V-4 是 COL 自指针；COL 的 5 个字段从 V-4 起为 [sig(恒0), offset, cdOffset(恒0), pTD, pCHD]。卡片所述 “vtable[-4] 就是 COL 指针本身” 与之一致。
- TD 在 .data: +8 处 C 串为装饰类名 .?A...@@。
- CHD 在 .rdata: [signature(0), attributes, numBaseClasses, pBaseClassArray]。
- BCD 定长 24 字节: [pTD, numContainedBases, mdisp, pdisp, vdisp, attributes]。
- 注：本仓历史脚本 (_r204/_r213) 把 COL 记为 20 字节 [sig,offset,cd,pTD,pCHD] 并把自指针视为前驱 dword；两者是同一结构前后平移 4 字节，P1/P2 在两种口径下给出相同 BCD 链。
## Q1 全量解析
表数 = 1214，解析成功 = 1214，失败 = 0，失败原因 = {}。
全量 1214 行（每张表的类名、numBaseClasses、每个 BCD 的类名/mdisp/attributes）见 cardB_rtti.json 的 Q1.rows。
## Q2/Q3 8 对明细
| 宿主 H | 成员 V | disp | H 类名 | V 类名 | V在H链 | H在V链 | attrs_H(bit0) | attrs_V(bit0) |
|---|---|---:|---|---|:---:|:---:|:---:|:---:|
| 0x7f0508 | 0x7e180c | 224 | .?AVRadioClass@@ | .?AV?$VectorClass@PAVTechnoClass@@@@ | False | False | 1(1) | 0(0) |
| 0x7ea5f4 | 0x7e1b04 | 12 | .?AVINIClass@@ | .?AVGenericList@@ | False | False | 0(0) | 0(0) |
| 0x7ea6ac | 0x7e37ec | 16 | .?AVGraphicMenuShortcutItem@@ | .?AV?$VectorClass@I@@ | False | False | 0(0) | 0(0) |
| 0x7eea94 | 0x7eea54 | 68 | .?AV?$DynamicVectorClass@PAVMapStage@@@@ | .?AV?$DynamicVectorClass@PAVMSSfxEntry@@@@ | False | False | 0(0) | 0(0) |
| 0x7efee4 | 0x7efec4 | 32 | .?AV?$DynamicVectorClass@PAVPlanningMemberClass@@@@ | .?AV?$DynamicVectorClass@PAVPlanningBranchClass@@@@ | False | False | 0(0) | 0(0) |
| 0x7f4108 | 0x7f4154 | 28 | .?AVSwizzleManagerClass@@ | .?AV?$VectorClass@VSwizzlePointerClass@@@@ | False | False | 0(0) | 0(0) |
| 0x7f6f3c | 0x7f6f7c | 24 | .?AVCampaign@WorldDominationTour@@ | .?AV?$VectorClass@V?$rc_ptr@VConflict@WorldDominationTour@@@@@@ | False | False | 0(0) | 0(0) |
| 0x7f0954 | 0x7f7144 | 188 | .?AVReferenceCounted@@ | .?AV?$DynamicVectorClass@PAUAnimationPalette@Map@WorldDominationTour@@@@ | False | False | 0(0) | 0(0) |

命中数（精确名与去装饰家族名两种口径）: H 在 V 链 = 0，V 在 H 链 = 0（8/8 对均不命中）。
结论：这 8 张成员表的静态类型都不是宿主类的基类，也不是宿主的派生类；RTTI 三表这条独立证据线不支持“成员表是宿主基类子对象”的解释，身份只能由 R258 的代码侧判据（构造器内同寄存器 + 顺序 + 窗口）确定。这是一条明确的负结果。
attrs 分布: attrs_H = [1, 0, 0, 0, 0, 0, 0, 0]（仅第 1 对 0x7f0508 bit0=1）；attrs_V = [0, 0, 0, 0, 0, 0, 0, 0]（全 bit0=0）。
Q3 一致性检查：8 对中只有 RadioClass 宿主 bit0=1（它的 RTTI 链含非零 mdisp 的 INoticeSink=21784），其余宿主 bit0=0，因此“宿主有非零基类位移”不是这 8 对成员的普遍性质；该 bit0 判据与代码侧成员子对象身份无直接等价关系，仅为一致性旁证。
## Q4 正控与反控
- P1: V=0x7e195c MouseClass 解析成功，BCD 链含 .?AVINoticeSink@@ mdisp=21784 (BCD=0x7fa9d0)，PASS。
- P2: V=0x7e1f24 解析得 mdisp 集合 [0, 0, 0, 0, 4, 4, 8, 12]，与期望 [0,0,0,0,4,4,8,12] 完全一致，PASS。
- P3: 随机取 20 张 m7 真表，pBCA 全部落 .rdata 且 numBaseClasses 全部 <= 200，PASS。
- N1: V-4 的 COL 指针手工置 0，解析返回 no_COL，未崩溃，PASS。
- N2: pCHD 覆盖为 COL 地址，pBCA 读出自指针 0x7fa9b8 不落 .rdata，返回 bad_pBCA_section 而非无限循环，PASS。
- N3: 100 个随机 .rdata 地址当伪 vtable，命中合法 RTTI 3 个，命中率 3.00%，说明“解析成功”有鉴别力。
## Q5 三对字节取证
存点扫描口径：capstone 3.0 x86 32 位，整段 .text 分块 16KB 流式扫描 mov dword ptr [reg+disp], imm，只保留 imm 属于目标表的记录（不驻留全量指令对象）。窗口为每个中心存点前后各 8 条指令（capstone lite，单次最多 17 条）。

### H=0x7f0954 / V=0x7f7144 / disp=188
宿主存点数=15，成员存点数=1，同寄存器+disp 匹配的候选链=1。

链: H@0x768021 mov dword ptr [esi], 0x7f0954 (bytes c7 06 54 09 7f 00) → V@0x76808f mov dword ptr [esi + 0xbc], 0x7f7144 (bytes c7 86 bc 00 00 00 44 71 7f 00)，delta=110 字节，中间无其他表存点（窗口内见下）。

完整反汇编窗口（前后各 8 条，中心为 V 存点）:

| 地址 | 字节 | 指令 |
|---|---|---|
| 0x0076806a | 89 5e 6c | mov dword ptr [esi + 0x6c], ebx |
| 0x0076806d | 89 5e 70 | mov dword ptr [esi + 0x70], ebx |
| 0x00768070 | 88 5e 74 | mov byte ptr [esi + 0x74], bl |
| 0x00768073 | 89 5e 78 | mov dword ptr [esi + 0x78], ebx |
| 0x00768076 | 89 9e c0 00 00 00 | mov dword ptr [esi + 0xc0], ebx |
| 0x0076807c | 89 9e c4 00 00 00 | mov dword ptr [esi + 0xc4], ebx |
| 0x00768082 | c6 86 c8 00 00 00 01 | mov byte ptr [esi + 0xc8], 1 |
| 0x00768089 | 88 9e c9 00 00 00 | mov byte ptr [esi + 0xc9], bl |
| 0x0076808f | c7 86 bc 00 00 00 44 71 7f 00 | mov dword ptr [esi + 0xbc], 0x7f7144 |
| 0x00768099 | 89 86 d0 00 00 00 | mov dword ptr [esi + 0xd0], eax |
| 0x0076809f | 89 9e cc 00 00 00 | mov dword ptr [esi + 0xcc], ebx |
| 0x007680a5 | c7 06 34 71 7f 00 | mov dword ptr [esi], 0x7f7134 |
| 0x007680ab | 8b c6 | mov eax, esi |
| 0x007680ad | 5f | pop edi |
| 0x007680ae | 5e | pop esi |
| 0x007680af | 5b | pop ebx |
| 0x007680b0 | c2 0c 00 | ret 0xc |

关于成员 disp 是否等于成员对象真实布局位置：从本二进制的 RTTI 静态数据本身无从判断对象内字段布局（RTTI 只描述基类子对象，不描述成员）。代码侧窗口显示 disp 与调度卡给出的位移一致（0xbc/0xe0/0x18），但“该位移等于 this 下成员真实布局位置”只能由构造器语义推断，静态字节证据本身不构成独立证明，故回答：无从判断。

### H=0x7f0508 / V=0x7e180c / disp=224
宿主存点数=4，成员存点数=26，同寄存器+disp 匹配的候选链=3。

链: H@0x65a798 mov dword ptr [esi], 0x7f0508 (bytes c7 06 08 05 7f 00) → V@0x65a7ed mov dword ptr [esi + 0xe0], 0x7e180c (bytes c7 86 e0 00 00 00 0c 18 7e 00)，delta=85 字节，中间无其他表存点（窗口内见下）。

完整反汇编窗口（前后各 8 条，中心为 V 存点）:

| 地址 | 字节 | 指令 |
|---|---|---|
| 0x0065a7dd | 90 | nop  |
| 0x0065a7de | 90 | nop  |
| 0x0065a7df | 90 | nop  |
| 0x0065a7e0 | 8b 44 24 04 | mov eax, dword ptr [esp + 4] |
| 0x0065a7e4 | 56 | push esi |
| 0x0065a7e5 | 8b f1 | mov esi, ecx |
| 0x0065a7e7 | 50 | push eax |
| 0x0065a7e8 | e8 63 93 f9 ff | call 0x5f3b50 |
| 0x0065a7ed | c7 86 e0 00 00 00 0c 18 7e 00 | mov dword ptr [esi + 0xe0], 0x7e180c |
| 0x0065a7f7 | c7 06 08 05 7f 00 | mov dword ptr [esi], 0x7f0508 |
| 0x0065a7fd | c7 46 04 ec 04 7f 00 | mov dword ptr [esi + 4], 0x7f04ec |
| 0x0065a804 | c7 46 08 e4 04 7f 00 | mov dword ptr [esi + 8], 0x7f04e4 |
| 0x0065a80b | c7 46 0c dc 04 7f 00 | mov dword ptr [esi + 0xc], 0x7f04dc |
| 0x0065a812 | 8b c6 | mov eax, esi |
| 0x0065a814 | 5e | pop esi |
| 0x0065a815 | c2 04 00 | ret 4 |
| 0x0065a818 | 90 | nop  |


链: H@0x65aeb3 mov dword ptr [esi], 0x7f0508 (bytes c7 06 08 05 7f 00) → V@0x65aed4 mov dword ptr [esi + 0xe0], 0x7e180c (bytes c7 86 e0 00 00 00 0c 18 7e 00)，delta=33 字节，中间无其他表存点（窗口内见下）。

完整反汇编窗口（前后各 8 条，中心为 V 存点）:

| 地址 | 字节 | 指令 |
|---|---|---|
| 0x0065aeaf | 90 | nop  |
| 0x0065aeb0 | 56 | push esi |
| 0x0065aeb1 | 8b f1 | mov esi, ecx |
| 0x0065aeb3 | c7 06 08 05 7f 00 | mov dword ptr [esi], 0x7f0508 |
| 0x0065aeb9 | c7 46 04 ec 04 7f 00 | mov dword ptr [esi + 4], 0x7f04ec |
| 0x0065aec0 | c7 46 08 e4 04 7f 00 | mov dword ptr [esi + 8], 0x7f04e4 |
| 0x0065aec7 | c7 46 0c dc 04 7f 00 | mov dword ptr [esi + 0xc], 0x7f04dc |
| 0x0065aece | 8b 86 e4 00 00 00 | mov eax, dword ptr [esi + 0xe4] |
| 0x0065aed4 | c7 86 e0 00 00 00 0c 18 7e 00 | mov dword ptr [esi + 0xe0], 0x7e180c |
| 0x0065aede | 85 c0 | test eax, eax |
| 0x0065aee0 | 74 1d | je 0x65aeff |
| 0x0065aee2 | 8a 8e ed 00 00 00 | mov cl, byte ptr [esi + 0xed] |
| 0x0065aee8 | 84 c9 | test cl, cl |
| 0x0065aeea | 74 13 | je 0x65aeff |
| 0x0065aeec | 50 | push eax |
| 0x0065aeed | e8 4b dc 16 00 | call 0x7c8b3d |
| 0x0065aef2 | 83 c4 04 | add esp, 4 |

关于成员 disp 是否等于成员对象真实布局位置：从本二进制的 RTTI 静态数据本身无从判断对象内字段布局（RTTI 只描述基类子对象，不描述成员）。代码侧窗口显示 disp 与调度卡给出的位移一致（0xbc/0xe0/0x18），但“该位移等于 this 下成员真实布局位置”只能由构造器语义推断，静态字节证据本身不构成独立证明，故回答：无从判断。

### H=0x7f6f3c / V=0x7f6f7c / disp=24
宿主存点数=3，成员存点数=5，同寄存器+disp 匹配的候选链=2。

链: H@0x764f36 mov dword ptr [esi], 0x7f6f3c (bytes c7 06 3c 6f 7f 00) → V@0x764f44 mov dword ptr [esi + 0x18], 0x7f6f7c (bytes c7 46 18 7c 6f 7f 00)，delta=14 字节，中间无其他表存点（窗口内见下）。

完整反汇编窗口（前后各 8 条，中心为 V 存点）:

| 地址 | 字节 | 指令 |
|---|---|---|
| 0x00764f2e | 90 | nop  |
| 0x00764f2f | 90 | nop  |
| 0x00764f30 | 56 | push esi |
| 0x00764f31 | 8b f1 | mov esi, ecx |
| 0x00764f33 | 8d 4e 48 | lea ecx, [esi + 0x48] |
| 0x00764f36 | c7 06 3c 6f 7f 00 | mov dword ptr [esi], 0x7f6f3c |
| 0x00764f3c | e8 af f7 04 00 | call 0x7b46f0 |
| 0x00764f41 | 8b 4e 1c | mov ecx, dword ptr [esi + 0x1c] |
| 0x00764f44 | c7 46 18 7c 6f 7f 00 | mov dword ptr [esi + 0x18], 0x7f6f7c |
| 0x00764f4b | 85 c9 | test ecx, ecx |
| 0x00764f4d | 74 18 | je 0x764f67 |
| 0x00764f4f | 8a 46 25 | mov al, byte ptr [esi + 0x25] |
| 0x00764f52 | 84 c0 | test al, al |
| 0x00764f54 | 74 11 | je 0x764f67 |
| 0x00764f56 | 85 c9 | test ecx, ecx |
| 0x00764f58 | 74 06 | je 0x764f60 |
| 0x00764f5a | 8b 01 | mov eax, dword ptr [ecx] |


链: H@0x765606 mov dword ptr [esi], 0x7f6f3c (bytes c7 06 3c 6f 7f 00) → V@0x765614 mov dword ptr [esi + 0x18], 0x7f6f7c (bytes c7 46 18 7c 6f 7f 00)，delta=14 字节，中间无其他表存点（窗口内见下）。

完整反汇编窗口（前后各 8 条，中心为 V 存点）:

| 地址 | 字节 | 指令 |
|---|---|---|
| 0x007655fe | 90 | nop  |
| 0x007655ff | 90 | nop  |
| 0x00765600 | 56 | push esi |
| 0x00765601 | 8b f1 | mov esi, ecx |
| 0x00765603 | 8d 4e 48 | lea ecx, [esi + 0x48] |
| 0x00765606 | c7 06 3c 6f 7f 00 | mov dword ptr [esi], 0x7f6f3c |
| 0x0076560c | e8 df f0 04 00 | call 0x7b46f0 |
| 0x00765611 | 8b 4e 1c | mov ecx, dword ptr [esi + 0x1c] |
| 0x00765614 | c7 46 18 7c 6f 7f 00 | mov dword ptr [esi + 0x18], 0x7f6f7c |
| 0x0076561b | 85 c9 | test ecx, ecx |
| 0x0076561d | 74 18 | je 0x765637 |
| 0x0076561f | 8a 46 25 | mov al, byte ptr [esi + 0x25] |
| 0x00765622 | 84 c0 | test al, al |
| 0x00765624 | 74 11 | je 0x765637 |
| 0x00765626 | 85 c9 | test ecx, ecx |
| 0x00765628 | 74 06 | je 0x765630 |
| 0x0076562a | 8b 01 | mov eax, dword ptr [ecx] |

关于成员 disp 是否等于成员对象真实布局位置：从本二进制的 RTTI 静态数据本身无从判断对象内字段布局（RTTI 只描述基类子对象，不描述成员）。代码侧窗口显示 disp 与调度卡给出的位移一致（0xbc/0xe0/0x18），但“该位移等于 this 下成员真实布局位置”只能由构造器语义推断，静态字节证据本身不构成独立证明，故回答：无从判断。
## 命令行
bash
python3 _r259_r17/exec/cardB_main.py

