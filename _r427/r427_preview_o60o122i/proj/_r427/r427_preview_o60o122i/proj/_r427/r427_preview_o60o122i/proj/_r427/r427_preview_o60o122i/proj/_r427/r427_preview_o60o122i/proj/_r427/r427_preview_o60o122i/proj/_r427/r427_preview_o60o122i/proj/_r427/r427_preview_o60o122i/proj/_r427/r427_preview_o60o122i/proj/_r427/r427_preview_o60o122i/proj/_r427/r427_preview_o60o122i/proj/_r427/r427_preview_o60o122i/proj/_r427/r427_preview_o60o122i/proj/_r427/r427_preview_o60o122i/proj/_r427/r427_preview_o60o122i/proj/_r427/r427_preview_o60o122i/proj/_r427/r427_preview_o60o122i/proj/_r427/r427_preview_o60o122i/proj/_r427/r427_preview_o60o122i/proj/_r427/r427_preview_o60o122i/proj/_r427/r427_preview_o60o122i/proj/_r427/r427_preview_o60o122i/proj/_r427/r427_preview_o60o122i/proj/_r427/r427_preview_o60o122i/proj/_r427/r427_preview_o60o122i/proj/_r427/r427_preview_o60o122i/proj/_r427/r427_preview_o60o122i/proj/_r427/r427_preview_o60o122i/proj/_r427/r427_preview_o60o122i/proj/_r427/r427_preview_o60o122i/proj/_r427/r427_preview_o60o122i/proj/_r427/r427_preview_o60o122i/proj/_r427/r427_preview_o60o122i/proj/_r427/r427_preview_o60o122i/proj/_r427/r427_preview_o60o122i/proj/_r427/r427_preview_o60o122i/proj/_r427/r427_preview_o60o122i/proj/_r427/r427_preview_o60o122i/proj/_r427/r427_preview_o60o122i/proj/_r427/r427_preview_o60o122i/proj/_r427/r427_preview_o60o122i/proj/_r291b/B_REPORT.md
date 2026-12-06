# R291 卡 B 报告：0x687f10 建屋双循环与 HouseClass +0x1EC 置位清零归属

执行角色：R291 子代理 exec，家族 hy4，模型 work/cn:hy4flash-free。
只读输入：ra2bench/gamemd.exe、_r281_lead/insn.tsv（1392706 行）、_r287b/lib.py。
产物：本报告、b_probe.py、b_probe.txt、b_probe2.py、b_probe2.txt、b_probe3.txt。
口径：VA = 0x400000 + RVA，段按 RVA 归类。指令事实以 insn.tsv 为准，字节以 lib.rd 从 PE 映像读取。b_probe.py 输出即一阶段全证据，b_probe2.py 为全局写站点精确分类，b_probe3.txt 为门控与构造调用补充反汇编。所有写站点统计只统计 TSV 中出现的静态指令，不含运行时自修改或间接写入。

---

## P1：0x687f10 是建屋主体、内含两个循环

命题：第一循环数组 0xa8da78、计数 0xa8da84；第二循环数组 0xa8b29c、计数 0xa8b274，且上界常量 0xa8b2bc 对应 8 个槽位。

实测值（来自 b_probe.txt 的 FUNCTION 0x687f10 BODY）：

第一循环（前置筛选循环）：
- 头地址 0x687f25，回边 0x687f3d jl 0x687f25。
- 计数全局 0xa8da84：0x687f15 mov edi, [0xa8da84]；上界比较 0x687f3b cmp esi, edi，字节 3bf7。
- 元素数组 0xa8da78：0x687f25 mov eax, [0xa8da78]；0x687f2a mov ecx, [eax+esi*4]，步长 4（inc esi，索引 *4）。
- 上界是运行时计数 edi（不是固定常量）。
- 循环体：0x687f25 至 0x687f3a；取元素指针后 0x687f2d cmp [ecx+0x4b], -3（字节 83794bfd），若为 -3 则 0x687f33 push 0、0x687f35 call 0x696f90；否则直接 inc esi。属于筛选/清理性质，不在此循环构造 HouseClass。

主构造循环（第一个建屋循环，实际建 HouseClass）：
- 头地址 0x687f5d，回边 0x688146 jne 0x687f5d。
- 计数全局 0xa8da84 的快照在 0x687f59 mov [esp+0x20], edi 和 0x687f15 的 edi；递减在 0x68813d mov eax,[esp+0x20] / 0x688141 dec eax / 0x688142 mov [esp+0x20],eax；上界比较 0x688146 jne（由 dec 的 ZF 决定是否为零）。
- 元素数组 0xa8da78：0x687f5d mov esi, [0xa8da78]；0x687f70 mov ecx, esi 后 0x687f90 add ecx, 4 逐指针推进；0x687fa0 mov ebx, [esi+eax*4] 取当前元素指针，步长 4。
- 筛选：0x687f66 mov [esp+0x10], 0xffffffff；0x687f72 至 0x687f8f 扫描 [esp+0x24] 标志数组，取 [ecx+0x53] 最小者的索引写入 [esp+0x10]（0x687f88 mov [esp+0x10], eax）。0x687f97 取回该索引，0x687fa3 在 [esp+eax+0x28] 写 1。
- 构造：0x687fa8 call 0x7c8e17 分配 0x160b8（push 0x160b8），0x687fc3 call 0x4f54a0 构造。
- 该循环主体范围 0x687f5d 至 0x688146。

第二循环：
- 头地址 0x68815d，回边 0x6882cb jl 0x68815d。
- 计数全局 0xa8b274：0x68814c mov ecx, [0xa8b274]；0x688154 mov [esp+0x20], ecx；上界比较 0x68815d cmp eax, [esp+0x20]，字节 3b442420；0x68817e inc eax，0x688184 mov [esp+0x20], eax。
- 元素数组 0xa8b29c：0x688158 mov ebx, 0xa8b29c；0x688167 mov edi, [ebx]；0x68817b mov esi, [ebx+0x20]；步长 4（0x6882c2 add ebx, 4）。
- 上界常量 0xa8b2bc：0x6882c5 cmp ebx, 0xa8b2bc，字节 81fbbcb2a800。0xa8b2bc - 0xa8b29c = 0x20 = 32 字节 = 8 个 4 字节槽位，成立。
- 元素过滤：0x688169 cmp edi, -1 / 0x688172 cmp edi, -3，任一成立则 0x6882c2 直接进入下一轮。
- 循环体范围 0x68815d 至 0x6882cb。

判据：TSV 中地址、字节、助记符、操作数四列一致；回边目标与头地址严格对应；步长由 add ecx,4 / add ebx,4 与索引乘 4 确定；槽位数由常量差值除以 4 得到。
结论：CONFIRMED。
口径风险：0x68814c 之后 eax 从 0 起、每次 inc，而 [esp+0x20] 初值是 [0xa8b274] 的快照；字段 [ebx] 存的是 HouseType 索引整数（-1/-3 为哨兵），不是元素指针本身。0xa8b274 的取值决定循环次数，但上界常量 0xa8b2bc 固定为 8 槽，两者必须满足 0xa8b274 不超过 8 才安全，静态无法证明运行时一致。

---

## P2：两处 +0x1EC 写入归属

命题：0x6880ad 写 1、0x6881b1 写 0，分别属于两循环；场景房置 1、槽位房清 0。

实测值：
- 0x6880ad 字节 c685ec01000001，mov byte ptr [ebp+0x1ec], 1。位于第一构造循环 0x687f5d 至 0x688146 内，紧跟 0x687fc3 call 0x4f54a0 构造的 ebp 对象之后（0x6880a4 先写 [ebp+0x16052] 为 0）。
- 0x6881b1 字节 c685ec01000000，mov byte ptr [ebp+0x1ec], 0。位于第二循环 0x68815d 至 0x6882cb 内，紧跟 0x6881a0 call 0x4f54a0 构造的 ebp 对象之后。
- 其余 +0x1EC 写站点（TSV 全量）：0x004f56e5（ctor 初始化 bl）、0x0050a5f4（清零）、0x0064c9f4（清零）、0x0068ad0c（置 1）、0x004f856b 等为读；0x0068ad18 是 +0x1ED 置 1。本函数内仅此两处写 +0x1EC。
- 语义旁证：多处以 +0x1EC 和 +0x1ED 成对测试，例如 0x4fc423 cmp [eax+0x1ec],0、0x4fc42c cmp [eax+0x1ed],0，两者均为 0 时返回 0；0x4f19a6 cmp [eax+0x1ec],0 用于计数场景房；0x6a55bf cmp [eax+0x1ec],0 用于排除某类对象。说明 +0x1EC 是布尔语义标记。

判据：地址落在各循环体区间内；写入目标 ebp 是同轮 0x4f54a0 构造返回值；字节末位 imm8 分别为 01/00。
结论：CONFIRMED。
口径风险：场景房与槽位房的命名来自调度卡对输入数组的约定，本报告只验证写入发生在对应循环、且目标为当轮新建 HouseClass；数组语义到游戏概念层的映射未在二进制内自证。ctor 在 0x4f56e5 也写 +0x1EC（初始 bl），本函数覆写属于业务逻辑而非 ctor 默认。

---

## P3：[esp+0x10] 初值、写入与 0x6880f8 至 0x68810f 门控

命题：说明局部槽初值、写入者、门控含义，以及与 0xa83d4c、+0x1ED=1 的关系。

实测值：
- 初值：0x687f66 mov dword ptr [esp+0x10], 0xffffffff（字节 c7442410ffffffff）。表示未选中，哨兵 -1。
- 写入者：在 0x687f72 至 0x687f8f 筛选循环内，0x687f88 mov [esp+0x10], eax（字节 89442410），仅当 0x687f7a cmp edx,-1 成立（首个有效项）或 0x687f81 cmp [ebx+0x53], edx / 0x687f84 jge 不成立（找到更小者）时写入。0x687f97 mov eax,[esp+0x10] 取出，0x687fa0 mov ebx,[esi+eax*4] 作为本轮构造的场景房元素。
- 门控 0x6880f8 至 0x68810f：
  0x6880f8 mov eax, [esp+0x10]
  0x6880fc mov ecx, [ebx+0x63]
  0x6880ff test eax, eax
  0x688101 mov [ebp+0x1605c], ecx
  0x688107 jne 0x688116
  0x688109 mov [0xa83d4c], ebp
  0x68810f mov byte ptr [ebp+0x1ed], 1
  字节：8b442410 / 8b4b63 / 85c0 / 898d5c600100 / 750d / 892d4c3da800 / c685ed01000001。
- 含义（用自己的话）：0x6880ff 测的是该局部槽的符号与零性。前面筛选把它设为 -1 或某个非负索引。若为 -1（test 后 ZF=0，jne 跳转），说明本轮没有挑出有效的场景房索引，跳过玩家本位登记。若恰为 0（ZF=1 且 jne 不跳），把刚构造的 HouseClass 指针 ebp 写入全局 0xa83d4c，并给该对象打上 +0x1ED=1。也就是说门控条件是索引等于 0，而非索引不等于 -1；只有被选中的场景房是数组首项时，才将其认定为玩家本位。
- 与 +0x1ED 的关系：+0x1ED 在该路径上与 0xa83d4c 同步设置；b_probe.txt 的 +0x1EC/+0x1ED 引用表显示 0x6a55bf 等处用 +0x1EC 筛选，0x4fc423/0x4fc42c 成对判断两标志，0x6880ad 与 0x68810f 分属不同标志位。调度卡给出的 +0x1ED=1 与本门控严格对应。
- 第二循环不再读 [esp+0x10]，其元素来源是 [ebx] 中的索引，经 0x68819a mov ecx,[edx+edi*4] 取 HouseType* 构造。

判据：门控前一条 test  eax,eax 决定 jne；0xffffffff 的符号位使 -1 落入跳转分支；写入全局与写 +0x1ED 位于 jne 未执行的顺序路径上。
结论：CONFIRMED（门控等价于选中索引为 0，而非笼统的选中有效项）。
口径风险：0x6880f8 的 eax 也可能来自 0x687f97 的取回值经后续 push/pop 保持，此处按 TSV 顺序直接读 [esp+0x10]，栈偏移在 0x687f9b 的 push 0x160b8 与 0x687fad 的 add esp,4 后恢复，偏移一致。若存在未追踪的栈重排，索引 0 的判定需要动态复核。

---

## P4：七个全局的初值、写站点与元素类型

初值（来自 b_probe.txt 的 FILE IMAGE INITIAL VALUES）：七个全局全部落在 .data 段（VA 0x812000 起），但该段 SizeOfRawData=0x6c000，小于 VirtualSize 覆盖到的这些地址，属于未初始化数据区（BSS 语义），PE 文件映像无对应字节，lib.rd 返回空串。按 PE 加载规则，运行时初值为 0（含指针为 NULL、计数为 0、元素数组全 0）。

写站点统计（b_probe2.txt，严格按操作数中出现全局十六进制 token 分类；W 表示目的操作数为该全局内存；R 表示读取；A 表示 LEA 取地址）：

- 0xa8da78：总引用 362，W=0，R=362。无直接写全局指针的指令；写元素走 mov [ecx + eax*4], esi（如 0x5b714c）。元素类型为 HouseClass*（在 0x687f2a 解引用后取 [ecx+0x4b]、[ecx+0x53]，这些是 HouseClass 风格字段）。
- 0xa8da84：总引用 356，W=23，R=333。典型写 0x4704f3 mov [0xa8da84], ecx；0x5b7137 起读 ecx、inc ecx、0x5b7140 写回、0x5b714c 同步写 [0xa8da78+eax*4]，证明这是与元素数组配套的元素个数（索引整数）。
- 0xa8b274：总引用 36，W=18，R=18。写站点含 0x5b8360 mov [0xa8b274], 0、0x78f785 等多处清零、0x685bd6 mov [0xa8b274], ebp。作为第二循环计数整数。
- 0xa8b29c：总引用 20，W=10，R=10。无直接 mov [0xa8b29c], reg 形式的写。所有写都是带下标：mov [eax*4 + 0xa8b29c], edi（0x5e9bc5）、mov [eax*4 + 0xa8b29c], 0xffffffff（0x5e9bcf）、mov [edi*4 + 0xa8b29c], eax（0x5eb781）等，以及 mov [eax + 0xa8b29c], edx（0x685bf0、0x686254），说明是数组基址而非单值。主会话测得 0 处直接 mov 写，成立。元素内容为索引整数：0x688167 mov edi,[ebx] 后 0x688169 cmp edi,-1、0x688172 cmp edi,-3 用哨兵判断，随后 0x68819a mov ecx,[edx+edi*4] 把该整数当 HouseType 表下标。
- 0xa8b25c：总引用 38，W=16，R=22。写站点如 0x52d159 mov [0xa8b25c], edx、0x797288 mov [0xa8b25c], 0x2710。作为标量参数，被 0x6880b4 mov eax,[0xa8b25c] 与 0x6881be mov eax,[0xa8b25c] push 给 0x4fce00，类型无法仅由静态确定，记为整数标量。
- 0xa8b27c：总引用 13，W=9，R=3，A=1（0x5c3188 lea esi,[edi*4+0xa8b27c]）。写全为索引式，如 0x5e9bda mov [eax*4+0xa8b27c], 0xffffffff、0x85be6 mov [eax+0xa8b27c], ecx。与 0xa8b29c 相距 0x20（8 槽），元素为整数。
- 0xa8b2bc：总引用 30，W=11，R=19。写全为索引式，如 0x5e9be5 mov [eax*4+0xa8b2bc], 0xffffffff、0x85bfa mov [eax+0xa8b2bc], ecx。0xa8b2bc 在 0x687f10 中只作上界常量比较（0x6882c5），对应 8 槽结尾。

元素类型判据汇总：0xa8da78 元素被解引用并读 +0x4b/+0x53 对象字段，判为 HouseClass*；0xa8b29c/0xa8b27c/0xa8b2bc 元素被当 -1/-3 哨兵比较并用于 [0xa83c9c + idx*4] 表查找，判为 HouseType 索引整数；0xa8da84/0xa8b274 是计数整数；0xa8b25c 是标量整数；0xa8b2bc 同时是数组尾常量。
结论：PARTIAL。七个全局的初值与写站点计数已实测确认，0xa8b29c 无直接 mov 写确认；元素类型对 0xa8da78 与 0xa8b29c 有强证据，对 0xa8b25c 只能确定为整数标量，无法静态断言其业务含义。
口径风险：写站点计数依赖 insn.tsv 的助记符文本，lea 单独归 A 类；通过寄存器间接写（例如 mov [esi], edx 且 esi 曾 lea 到数组）不会计入对应全局，实际写站点可能更多。BSS 初值为 0 是 PE 加载规则推断，不是文件字节实测。

---

## P5：0x4f54a0 第 2 参数是否为 HouseType*，及其栈帧读取位置

命题：0x687fa8 call 0x7c8e17 分配 0x160b8，0x687fc3 call 0x4f54a0；此前 0x687fb4 读 [ebx+0x4b]、0x687fbd 取 [0xa83c9c + idx*4] 并 push。判定第 2 参数是 HouseType*，并给出栈帧读取位置。

实测值：
- 调用序列（b_probe.txt）：0x687f9b push 0x160b8 → 0x687fa8 call 0x7c8e17（分配）→ 0x687fad add esp,4 → 0x687fb0 test eax,eax → 0x687fb4 mov ecx,[ebx+0x4b]（取索引）→ 0x687fb7 mov edx,[0xa83c9c]（HouseType 表基）→ 0x687fbd mov ecx,[edx+ecx*4]（查表得 HouseType*）→ 0x687fc0 push ecx → 0x687fc1 mov ecx,eax（this 指针）→ 0x687fc3 call 0x4f54a0。
- 0x4f54a0 栈帧：0x4f54a0 sub esp,0x34；0x4f54a3 push ebx；0x4f54a4 push ebp；0x4f54a5 push esi；0x4f54a6 push edi；0x4f54a7 mov ebp,ecx（保存 this）；0x4f54a9 call 0x410170；0x4f54ae mov eax, dword ptr [esp+0x48]（字节 8b442448），即读取第 2 个栈参数；0x4f54c2 mov [ebp+0x34], eax 保存为对象字段。
- 偏移核算：入口 esp 指向返回地址；push 4 个寄存器（16 字节）加 sub 0x34（52 字节），当前 esp = 入口 esp - 0x44。[esp+0x48] = 入口 esp + 4，正是第 1 个栈参数（紧邻返回地址之后），即 cdecl/thiscall 语义下的第 2 个函数实参（this 不计入栈参数序号）。
- 第二循环的同类调用：0x68819a mov ecx,[edx+edi*4]、0x68819d push ecx、0x6881a0 call 0x4f54a0，同样把 [0xa83c9c + 索引*4] 的查表结果作为第 2 参数。
- 全 TSV 中 call 0x4f54a0 共 8 处（b_probe.txt 命令统计），0x687fc3 与 0x6881a0 两处均按此约定传参。

判据：实参源是 HouseType 指针表 0xa83c9c 的表项；ctor 在 0x4f54ae 以 [esp+0x48] 读取并保存到 this+0x34，位置与 thiscall 栈布局一致。
结论：CONFIRMED。
口径风险：0x4f54a0 被识别为 HouseClass 构造函数来自调用模式（new 0x160b8 后立即调用、ecx 传新对象、参数来自 HouseType 表），函数名与类型名未在二进制中自证。若该表实际存储其他对象指针，则类型判定需降级为“指针表项”，但结合 0x687f2d 的 [ecx+0x4b] 索引与 +0x53 字段使用，HouseType* 口径与既有 R17 台账一致。

---

## 总体判定

- P1 CONFIRMED
- P2 CONFIRMED
- P3 CONFIRMED（门控恰为选中索引等于 0）
- P4 PARTIAL（初值与写站点确认，0xa8b25c 元素类型语义未定）
- P5 CONFIRMED

产物文件清单与 sha256 见 b_probe 运行摘要：b_probe.py 3eada18eadb3e3a78506e3d85eaefc498e80f98c0b6c66eac593c6c54dc21221，b_probe.txt 8d84ed0ae65b5c76a15bdf919215922e94b76f8cd45a29a5fc973b2ed57a7838，b_probe2.py 7eca2a9f4dab8eb3e1b301e20420623012fe21a43bb8d7508ab4fb6c30fc92b8，b_probe2.txt e7185326a5e117c2fa3fbf7f1602d1057c2e0f7da509f9245f5ad4dbe5da77e0，b_probe3.txt 15f105b8bc21a27ea6d232f352f5eae7ec31dbd208bc0b57dca85c5548cb2de5。

卡面与产物均不含反引号字符。未修改 R14_COMMON、LEAD_LOCK、LEDGER、STATUS_BOARD、BOARD_ARCHIVE 或仓库其它文件。
