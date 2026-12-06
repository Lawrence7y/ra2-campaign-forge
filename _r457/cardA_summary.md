# S457-R457-A 静态执行摘要

轮次: 25 次工具调用（含取证主命令、失败修正、分段读取、xref 补采、产物写入与核验）。OVERTIME: 否（未超 80 轮预算）。

产物:
- cardA_evidence.txt：完整取证输出，470 行，SHA-256 458a747018e637e1e9b6d9b4bd41e9465a755d95a0cbb7d2a9d0b5a7a63fa709

本次仅做静态反汇编/字节统计，未启动 gamemd.exe，未做 Win32/DirectDraw 注入采样，未把运行时身份/函数指针语义升格。

## 1 镜像与段表

EXE: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
EXE_SIZE: 4825360
EXE_SHA-256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
ImageBase: 0x400000

段表（VA, VirtualSize, RawOffset, RawSize, Characteristics）:
- .text VA 0x401000 VSIZE 0x3df38d RAW 0x1000 RAWSIZE 0x3e0000 CH 0x60000020
- .rdata VA 0x7e1000 VSIZE 0x30074 RAW 0x3e1000 RAWSIZE 0x31000 CH 0x40000040
- .data VA 0x812000 VSIZE 0x367be4 RAW 0x412000 RAWSIZE 0x6c000 CH 0xc0000040
- .rsrc VA 0xb7a000 VSIZE 0x18128 RAW 0x47e000 RAWSIZE 0x19000 CH 0x40000040
- .detour VA 0xb93000 VSIZE 0x2718 RAW 0x497000 RAWSIZE 0x3000 CH 0xc0000040

.text SHA-256: c0368a179f6e1a0f85bf94ebeb3a3e62efc8b1a2000abe164e5e1c61714eb738
.text VA 0x401000 raw 0x1000 size 0x3e0000
VA 到 raw 映射：raw = VA - 0x400000（.text 段内），本地 evidence 的 va2off 按段表计算。

调度卡 SHA-256: 46fcca219b589293c287a2989af017dea14b33005d5d459cb67e1c740ac439e7

## 2 局部反汇编 0x7CF980..0x7CFA10

48 条指令，全部逐条含地址、字节 hex、助记符、操作数，见 cardA_evidence.txt 的 2b 段。detail 只在 0x7CF7C0..0x7CFA10 局部窗口开启；未做全段 detail。关键序列：

- 0x7CF980 8b4904 mov ecx,[ecx+4]
- 0x7CF983 894a04 mov [edx+4],ecx
- 0x7CF986 8b4df0 mov ecx,[ebp-0x10]
- 0x7CF989 8d0cf9 lea ecx,[ecx+edi*8]
- 0x7CF98c 894a08 mov [edx+8],ecx
- 0x7CF98f 895104 mov [ecx+4],edx
- 0x7CF992 8b4a04 mov ecx,[edx+4]
- 0x7CF995 895108 mov [ecx+8],edx
- 0x7CF998 8b4a04 mov ecx,[edx+4]
- 0x7CF99b 3b4a08 cmp ecx,[edx+8]
- 0x7CF99e 7563 jne 0x7CFA03
- 0x7CF9A0 8a4c0704 mov cl,[edi+eax+4]
- 0x7CF9A4 cmp edi,0x20 / 0x7CF9A7 mov [ebp+0xf],cl / 0x7CF9AA inc cl
- 0x7CF9AC 884c0704 mov [edi+eax+4],cl
- 低位组（edi小于0x20）：0x7CF9C4 or [ecx],ebx；0x7CF9D3 or [eax],ebx
- 高位组（edi不小于0x20）：0x7CF9EA or [ecx+4],ebx；0x7CF9FE or [eax],edi
- 0x7CFA00 mov ebx,[ebp-0xc]
- 0x7CFA03 mov eax,[ebp-0x10]；0x7CFA06 mov [edx],ebx；0x7CFA08 mov [ebx+edx-4],ebx；0x7CFA0C dec [eax]

四个 OR 写入在 jne 0x7CFA03 之后、汇合点 0x7CFA00 之前，不等分支直接越过全部四个 OR；这证明它们受相等分支门控。0x7CFA06/0x7CFA08 在汇合后执行，不受该相等检查门控。

## 3 锚点与计数

格式：字节 label：.text命中数 / 全镜像命中数；目标地址探针 True/False，加一错锚探针 False。

- 8b4904: 575/575；0x7CF980 True
- 894a04: 196/196；0x7CF983 True
- 8b4df0: 31/31；0x7CF986 True，0x7CF97A True
- 8d0cf9: 4/4；0x7CF989 True，0x7CF97D True
- 895104: 269/269；0x7CF98F True
- 895108: 247/247；0x7CF995 True
- 8b4a04: 348/348；0x7CF998 True
- 3b4a08: 3/3；0x7CF99B True；另两处 0x7CFCC0、0x7CFD5E
- 8a4c0704: 2/2；0x7CF9A0 True；另处 0x7D00EF
- 884c0704: 2/2；0x7CF9AC True；另处 0x7D00FB
- 0919: .text 6/全镜像 8；0x7CF9C4 True；另 .text 0x536327、0x623F49、0x63848A、0x6E3D26、0x7D0113
- 0918: 2/2；0x7CF9D3 True；另处 0x68760A
- 095904: 2/2；0x7CF9EA True；另处 0x7D0135
- 0938: 9/9；0x7CF9FE True；另 .text 0x4502C7、0x559CEF、0x5C64B6、0x5F7B95、0x6DD71E、0x6DF973、0x6EA447、0x725330
- 891a: .text 35/全镜像 37；0x7CFA06 True；另两处全镜像 0x82E848、0x868B51
- ff08: .text 151/全镜像 173；0x7CFA0C True

反控：deadbeef .text 0/全镜像 0；894f05 .text 0/全镜像 0。

## 4 控制流表（0x7CF998..0x7CFB20）

| 源 | 字节 | 助记符 | 目标 | 条件 | 经过 OR 写入 |
|---|---|---|---|---|---|
| 0x7CF99E | 7563 | jne | 0x7CFA03 | ecx != [edx+8]（即 [edx+4] != [edx+8]） | 不等路径直接跳到汇合，跳过四个 OR |
| 0x7CF9B0 | 7325 | jae | 0x7CF9D7 | edi >= 0x20 | 高半字路径：先判旧计数，再 0x7CF9EA 与 0x7CF9FE |
| 0x7CF9B6 | 750e | jne | 0x7CF9C6 | 保存的旧计数非零 | 跳过 0x7CF9C4，仍执行 0x7CF9D3 |
| 0x7CF9D5 | eb29 | jmp | 0x7CFA00 | 无条件 | 低半字路径完成两个 OR 后汇合 |
| 0x7CF9DB | 7510 | jne | 0x7CF9ED | 保存的旧计数非零 | 跳过 0x7CF9EA，仍执行 0x7CF9FE |
| 0x7CFA0E | 0f85fa000000 | jne | 0x7CFB0E | 后续检查 | 不在相等门控窗口 |
| 0x7CFA1B | 0f84df000000 | je | 0x7CFB00 | 后续检查 | 不在相等门控窗口 |
| 0x7CFA3F | ffd7 | call edi | 间接 | 无 | 不在相等门控窗口 |
| 0x7CFA83 | 7509 | jne | 0x7CFA8E | 后续检查 | 不在相等门控窗口 |
| 0x7CFA92 | 756c | jne | 0x7CFB00 | 后续检查 | 不在相等门控窗口 |
| 0x7CFA9A | ffd7 | call edi | 间接 | 无 | 不在相等门控窗口 |
| 0x7CFAAC | ff157c127e00 | call [0x7E127C] | 间接 | 无 | 不在相等门控窗口 |
| 0x7CFAD6 | e8b5a5ffff | call | 0x7CA090 | 直接 | 不在相等门控窗口 |
| 0x7CFAED | 7603 | jbe | 0x7CFAF2 | 后续检查 | 不在相等门控窗口 |
| 0x7CFAFE | eb03 | jmp | 0x7CFB03 | 无条件 | 不在相等门控窗口 |
| 0x7CFB12 | c3 | ret | 无 | 返回 | 不在相等门控窗口 |

相等路径：0x7CF998 -> 0x7CF99B 相等 -> 不跳 -> 0x7CF9A0/0x7CF9AC 字节计数递增 -> 按 edi 与 0x20 的关系进入低/高两组，四个 OR 中按旧计数是否为零再细分为两个被跳过的 OR，但至少有一个 OR（0x7CF9D3 或 0x7CF9FE）一定执行；0x7CFA00 汇合。
不等路径：0x7CF99E 直接跳 0x7CFA03，四个 OR 全部跳过，随后 0x7CFA06/0x7CFA08/0x7CFA0C 执行。

因此相等检查门控的是计数递增与四个位图 OR 写入；不等时跳过位图提交。但因为相等检查之前已经连续执行互写对齐，静态上不能把该相等升格为运行时双向链自洽，详见结论。

## 5 数据流表

| 变量/位置 | 来源与最后写入 | 作用 |
|---|---|---|
| eax | 0x7CF7F6 mov eax,[ecx+0x10]，来自函数入参 [ebp+8] 指向对象偏移 0x10；局部窗口内直到 0x7CF9CF/0x7CF9F7 前未被重载；0x7CF9CF 与 0x7CF9F7 都是 lea eax,[eax+esi*4+0x44/0xc4] 的原地派生 | [edi+eax+4] 中的 eax 是 0x7CF7F6 对象字段；位图 OR 的 eax 也同源，只是叠加 esi*4 和常量 |
| esi | 0x7CF7F9 mov esi,edx，0x7CF7FB sub esi,[ecx+0xc]，0x7CF805 shr esi,0xf；edx 来自 [ebp+0xc]，ecx 来自 [ebp+8] | 0x7CF9CF/0x7CF9F7 的 esi*4 是页/块索引，来源为参数差值右移 |
| edi | 0x7CF80A mov edi,[edx-4]（后经 0x7CF835 pop edi 恢复）；0x7CF8AE mov edi,ebx；0x7CF8EA mov edi,ebx；0x7CF8EF..0x7CF8F7 sar/dec/cap；0x7CF9F0 mov edi,0x80000000 后 shr 用作掩码，但仅在 0x7CF9FE 之前作为值使用 | 计数索引/位掩码。0x7CFA06 处的 edi 未被 0x7CF9F0 修改时仍为索引；高位路径在 0x7CF9F0 改 edi 为掩码，0x7CF9FE 使用后 0x7CFA00 汇合 |
| [ebp+8] | 函数入参 arg1，0x7CF7F1 mov ecx,[ebp+8]，对象指针；多处 mov ecx,[ebp+8] 后写 [ecx] 或 [ecx+4] | 是对象指针，不是两个位图字；对象内含位图字指针 |
| [ebp+0xc] | 函数入参 arg2，0x7CF7EE mov edx,[ebp+0xc]，位置/地址参数；0x7CF836/0x7CF83D/0x7CF8DD/0x7CF8E2/0x7CF8EC 等被复用为局部索引 | 不是两个位图字本身；但 0x7CF9C1/0x7CF9E7 用 [ebp+8] 作为另一个位图基，0x7CF9D3/0x7CF9FE 用对象派生 eax 作为另一个位图基 |
| [ebp-0x10] | 0x7CF821 mov [ebp-0x10],ecx，ecx = esi*0x204 + eax + 0x144 | 0x7CF97A/0x7CF986 用于构造 edx+4/+8 值；0x7CFA03 重载 eax 后 dec [eax] |
| [ebp-0xc] | 0x7CF81E mov [ebp-0xc],ebx；0x7CF8AB/0x7CF8EC 更新 ebx；0x7CFA00 mov ebx,[ebp-0xc] | 0x7CFA06/0x7CFA08 写入 [edx] 和 [ebx+edx-4]，不受相等门控 |

关于 [edi+eax+4]：从 0x7CF7F6 到 0x7CF9A0/0x7CF9AC，eax 没有在中间被重载，0x7CF9CF/0x7CF9F7 位于这两次字节访问之后，所以基址是 0x7CF7F6 的对象字段值，不是别处重载。该字节是递增计数，先读旧值、加一、写回，并根据旧值是否为零决定是否清/置对应位图位。

关于 0x7CF89A/0x7CF8A8 与 0x7CF959/0x7CF965 两组互写对 [edx+4]/[edx+8] 的影响：两组均发生在相等检查之前。第一组把节点指针结构体自身的 +4 与 +8 字段互相回写；第二组把 [ebp-8] 指向结构的 +8/+4 与 +4/+8 互写。但 0x7CF980 起又重新把 [ecx+4] 写入 [edx+4]，把 [ebp-0x10]+edi*8 写入 [edx+8]，再做双向回写，随后 0x7CF998 比较的正是这些刚写入的值。静态上这些值是刚构造的字段值，不能证明比较时仍是原始前后指针、也不能证明双向链自洽。

## 6 调用点 0x7D101C

0x7D1000..0x7D1030 反汇编见 evidence 第 6 节。关键：

- 0x7D1010 push eax
- 0x7D1011 push ebx
- 0x7D1012 push edi
- 0x7D1013 call 0x7D0A20（rel32 0xfffffa08，已复算）
- 0x7D1018 push ebx
- 0x7D1019 push dword ptr [ebp+0xc]
- 0x7D101C call 0x7CF7E8（rel32 0xffffe7c7，已复算，目标即本函数入口）
- 0x7D1021 add esp,0x14（5 个 dword 出栈：edi、ebx、[ebp+0xc]、0x7D1010 的 eax、0x7D1011 的 ebx？按静压栈计数为 5 个，含义需结合 0x7D1000 前文确认；0x7D1024 起 push 9）
- 0x7D1024 起未见对 0x7CF7E8 返回 eax 的测试或使用；0x7D1024 push 9 后调用 0x7CDA56

补充：.text 中直接 E8 指向 0x7CF7E8 的调用点共 3 处：0x7C9406、0x7D0FD8、0x7D101C。调度卡称 0x7D101C 为唯一直接调用点与此不符；仅静态登记，不推断哪个是唯一逻辑入口。

调用前 eax 在 0x7D1006..0x7D100E 被用作 0x7D0A20 的长度参数计算，call 0x7CF7E8 前最后两个栈参数是 push ebx 与 push [ebp+0xc]，对应本函数 [ebp+8] 与 [ebp+0xc]，与上面数据流一致。调用后仅 add esp,0x14，未见使用返回值。

## 7 结论

结论：H3（静态不足），并确认 H1 中“相等分支门控位图提交”的控制流事实成立，但拒绝把相等解释为链指针自洽、拒绝把 [edi+eax+4] 升格为函数指针或运行期身份。

已证实：
- 0x7CF99B 的相等检查确实门控 0x7CF9A0/0x7CF9AC 字节计数递增与 0x7CF9C4/0x7CF9D3/0x7CF9EA/0x7CF9FE 四个位图 OR；不等分支 0x7CF99E 直接跳 0x7CFA03，跳过全部四个 OR。
- 四个 OR 按 edi 与 0x20 的阈值分成低 32 位字组和高 32 位字组；每个 32 位组内又按“旧计数字节是否为 0”决定是否执行该组的位图 OR；这是按引用计数从 0 变 1 时的置位逻辑。
- [edi+eax+4] 中 eax 来源于 0x7CF7F6，是对象字段值；0x7CF9CF/0x7CF9F7 在字节访问之后才派生 eax，不构成重载。
- [ebp+8] 是对象指针；[ebp+0xc] 是位置参数；二者不是直接的“两个位图字”。位图字来自 [ebp+8] 派生指针与 eax+esi*4 派生地址。
- 0x7D101C 是到 0x7CF7E8 的直接 call，rel32 复算正确；调用后未见使用 eax，仅 add esp,0x14 清栈。

仍未证实/缺证据：
- 不能静态证明 0x7CF998 比较的 [edx+4]/[edx+8] 就是原始双向链的前后指针且比较时未被前面互写改变语义；因此“只在双向链自洽时才提交位图”只能作为结构对称性假设，不能升格。
- 不能静态证明 [edi+eax+4] 字节数组的运行时身份；已知它是计数数组，但不确认具体对象类型名称。
- 不能静态确认三个直接调用点中哪个是唯一逻辑入口；0x7D101C 仅为补充证据。
- 不能确认参数个数是否确为两个；0x7D1021 add esp,0x14 显示调用点清 5 个 dword，与反汇编局部的 2 个入参不完全一致，需结合 0x7D1000 前文或调用约定再证。

轮末：实际轮次已记录；OVERTIME 否。
