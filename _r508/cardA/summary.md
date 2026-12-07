# S508-R508-A summary

## 输入与约束

- 目标文件: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
- sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- size: 4825360
- ImageBase: 0x400000
- 全程静态取证，未启动 gamemd.exe，未注入，未修改 EXE / FACT_INDEX / check_disc.py / 判据。
- 脚本 forensic.py 一次性生成 evidence.json 与 raw_results.json，只运行一次得到最终统计。

## 节表

| name | VirtualAddress | VirtualSize | SizeOfRawData | PointerToRawData |
|---|---:|---:|---:|---:|
| .text | 0x1000 | 0x3df38d | 0x3e0000 | 0x1000 |
| .rdata | 0x3e1000 | 0x30074 | 0x31000 | 0x3e1000 |
| .data | 0x412000 | 0x367be4 | 0x6c000 | 0x412000 |
| .rsrc | 0x77a000 | 0x18128 | 0x19000 | 0x47e000 |
| .detour | 0x793000 | 0x2718 | 0x3000 | 0x497000 |

三个关键 VA 的锚点：

- 0x7c8e17 bytes16 = 6a01ff742408e8200600005959c3558b
- 0x7c9430 bytes16 = ff35c482b700ff742408e80300000059
- 0x7cd9f5 bytes16 = 558bec8b450856833c85a8c28700008d
- 0x7cfb13 bytes16 = 558bec83ec14a1948bb7008b15988bb7
- 0x7cda56 bytes16 = 558bec8b4508ff3485a8c28700ff15ec
- 0x7e11ec bytes16 = c0f84000b8f840009cf840008cf84000，节归属 .rdata
- 0x7c8e17 14 字节 = 6a01ff742408e8200600005959c3

错锚 +1 / +2 与 deadbeef 字面命中全部为 0，详见 evidence.json negative_controls。

## 关键函数与调度链

### 0x7c8e17 的 14 字节

1. 0x7c8e17 push 1
2. 0x7c8e19 push dword ptr [esp + 8]
3. 0x7c8e1d call 0x7c9442
4. 0x7c8e22 pop ecx
5. 0x7c8e23 pop ecx
6. 0x7c8e24 ret

0x7c8e17 的 eax 在 14 字节内没有被显式 mov 重定义；按 cdecl 规则，返回 eax 来自唯一直接调用 0x7c9442。没有直接调用 0x7cd9f5 / 0x7cfb13 / 0x7cda56，也没有从固定全局地址直接 mov eax。

### 0x7c9430 入口 thunk

- push dword ptr [0xb782c4]
- push dword ptr [esp + 8]
- call 0x7c9442
- pop ecx / pop ecx / ret @ 0x7c9441

0x7c9430 不是 operator new 同级：入口 push 的第一个参数来自全局槽 0xb782c4，第二个参数来自栈上参数；函数体没有 new / malloc / HeapAlloc 类 E8，只是把原参数与全局值转发给 0x7c9442。0x7c9430 包含 15 个 E8 站点，但其中没有分配类调用；这些 E8 是连续线性扫描覆盖的相邻例程集合（真实入口 thunk 为 0x7c9430 至 0x7c9441），不能把相邻例程的 E8 归到 thunk 本身。

### 0x7c9442 调度核心

- cmp dword ptr [esp + 4], -0x20
- ja 0x7c946b
- call 0x7c946e
- test eax, eax / pop ecx / jne 0x7c946d
- call 0x7d06e8
- test eax, eax / pop ecx / jne 0x7c9449
- 0x7c946b 起：cmp esi, [0x87c584] 后，push 9 调 0x7cd9f5，push esi 调 0x7cfb13 并 mov edi, eax，push 9 调 0x7cda56，add esp, 0xc
- test edi, edi / je 0x7c949d / mov eax, edi / jmp 0x7c94b9
- 0x7c9442 在 edi 为 0 或 esi 越界的失败路径经 IAT 调用 KERNEL32!HeapAlloc（槽 0x7e1278），分配参数来自 esi（入参或 1 向上对齐 16）。因此 0x7c9430 / 0x7c9442 组合在缓存缺失或越界时确实会分配，但 0x7c9430 thunk 本身不含分配 E8，分配发生在调度核心 0x7c9442 的 HeapAlloc 间接调用。
- pop edi / pop esi / ret @ 0x7c94bb

这里 eax 的成功路径定义为 0x7cfb13 返回的 edi；若 edi 为 0，则走 0x7e1278 间接调用后由 eax 自然带回。0x7cd9f5 与 0x7cda56 的返回值在该路径未被取为最终 eax。

### 0x7cd9f5 的全局缓存表写

关键片段：

- 0x7cda0e push 0x18
- 0x7cda10 call 0x7c9430
- 0x7cda15 mov edi, eax
- 0x7cda18 test edi, edi
- 0x7cda1a jne 0x7cda24
- 0x7cda2b cmp dword ptr [esi], 0
- 0x7cda2f push edi
- 0x7cda30 jne 0x7cda3c
- 0x7cda32 call dword ptr [0x7e11f4]
- 0x7cda38 mov dword ptr [esi], edi
- 0x7cda3a jmp 0x7cda42

全局缓存表写站点表：

| 站点 | 指令 | 表项地址常量 | 写入值源 | 写入时机 |
|---|---|---|---|---|
| 0x7cda38 | mov dword ptr [esi], edi | esi = eax*4 + 0x87c2a8，索引来自入参 | edi = 0x7c9430 返回 eax | 仅当表项原值为 0 且 edi 非 0 |

因此写的是返回值（对象指针候选），不是固定常量；表项地址是 0x87c2a8 + index*4，0x7c8e17 侧的 eax 在该分支中并不直接来自该表项。0x7cd9f5 全部 E8 调用目标：0x7c9430、0x7cd917、0x7cd9f5（递归同函数）、0x7c93e8、0x7cda56。

正负控：R507 卡称 0x7cd9f5 中 0x18 字节 push 后写全局表项，实测确认该写存在；但写源是 0x7c9430 返回值经 edi 中转，不是常量。

### 0x7cfb13 的全局指针路径与辅助调用路径

全局读取：

| 站点 | 指令 | 全局常量 |
|---|---|---|
| 0x7cfb19 | mov eax, dword ptr [0xb78b94] | 0xb78b94 |
| 0x7cfb63 | mov eax, dword ptr [0xb78b8c] | 0xb78b8c |

辅助 E8 调用：

| 站点 | 目标 | eax 后续定义 |
|---|---|---|
| 0x7cfbdf | 0x7cfe1c | mov ebx, eax; test ebx, ebx; mov [ebp+8], ebx |
| 0x7cfbee | 0x7cfecd | mov ecx, [ebx+4]; and; mov [ecx], eax; mov eax, [ebx+0x10] |

汇合方式：0x7cfb19 与 0x7cfb63 用全局量计算遍历边界 edi（[0xb78b94] 乘 5 加 [0xb78b98] 得上限），0xb78b8c 给链表头；0x7cfbdf 调用返回对象指针候选并保存到 ebx；0x7cfbee 对 ebx 做辅助处理；eax 的最后定义来自 0x7cfb13 内部栈帧 [ebp-4] / [ebp+8] 与全局链表遍历结果，最终在 0x7c9442 中被保存到 edi 成为成功路径返回值。

### 0x7cda56 与 IAT 判定

0x7cda56 函数体：

- push ebp / mov ebp, esp
- mov eax, dword ptr [ebp + 8]
- push dword ptr [eax*4 + 0x87c2a8]
- call dword ptr [0x7e11ec]，字节 ff15ec117e00，ModRM = 0x15
- pop ebp / ret @ 0x7cda6a

IAT 判定表：

| 槽 | 站点 | ModRM | 节 | 是否 IAT | 静态符号 |
|---|---|---|---|---|---|
| 0x7e11ec | 0x7cda63 | 0x15 | .rdata | 是 | KERNEL32.dll!LeaveCriticalSection |
| 0x7e134c | 0x7cda71 | 0x15 | .rdata | 是 | KERNEL32.dll!FatalAppExitA |
| 0x7e1214 | 0x7cda7c | 0x15 | .rdata | 是 | KERNEL32.dll!ExitProcess |

| 0x7e1278 | 0x7c94b3 | 0x15 | .rdata | 是 | KERNEL32.dll!HeapAlloc |
| 0x7e11f4 | 0x7cda32 | 0x15 | .rdata | 是 | KERNEL32.dll!InitializeCriticalSection |
| 0x7e11e8 | 0x7cda4d | 0x15 | .rdata | 是 | KERNEL32.dll!EnterCriticalSection |

pefile 导入表共 372 个 IAT 槽，KERNEL32.dll 的 IAT 范围 0x7e10d0..0x7e1354；0x7e11ec 落在其中，静态符号为 LeaveCriticalSection。该 ff15 可收敛为临界区离开调用，属于间接 IAT 透传，不是普通全局函数指针。0x7cda56 末尾的 0x7cda71/0x7cda7c 属相邻错误路径例程，不计入 0x7cda56 正文。

与本卡分配判定直接相关：0x7c9442 在 edi 为 0 或 esi 越界的失败路径调用 dword ptr [0x7e1278]，静态符号为 KERNEL32!HeapAlloc，分配参数来自 esi（入参或 1 向上对齐 16）。因此 0x7c9430 / 0x7c9442 组合在缓存缺失或越界时确实会分配，但 0x7c9430 thunk 本身不含分配 E8，分配发生在调度核心 0x7c9442 的 HeapAlloc 间接调用。

## E8 入站统计（全 .text，64KB 分块）

| 目标 | disasm_lite 口径 | 原始字节 rel32 口径 | disasm-only | raw-only |
|---|---:|---:|---:|---:|
| 0x7c9430 | 36 | 54 | 0 | 18 |
| 0x7cd9f5 | 21 | 55 | 0 | 34 |

两口径差异原因：disasm_lite 按 64KB 分块线性解码，块内指令边界漂移导致跨块与数据字节被误解码；原始字节扫描以 E8 后 rel32 是否解析到目标为准，是更宽的锚点集合。两口径都没有 lite-only 假阳性；站点列表见 evidence.json 的 e8_inbound。

## 判定

| 路径 | 分类 | 依据 |
|---|---|---|
| 0x7c9430 本身 | 非 operator new 同级 | 入口 thunk 只转发 全局 0xb782c4 + 入参；分配类 E8 = 0 |
| 0x7cd9f5 表项写 | 带分配的缓存写回 | 0x7c9430 返回 eax 保存到 edi，表项 0x87c2a8 + index*4 仅在原值为 0 时写回 edi；0x7c9430 不含分配 E8，所以不能证明是新建对象，但返回值是写回源 |
| 0x7cfb13 | 全局指针 + 辅助调用 | 全局 0xb78b94 / 0xb78b8c 定界和链表头，辅助 E8 到 0x7cfe1c / 0x7cfecd；eax 最终由遍历结果与 [ebp+8] / [ebp-4] 决定 |
| 0x7cda56 | IAT 间接透传 | ff15 [0x7e11ec] = KERNEL32!LeaveCriticalSection，静态可收敛；返回 eax 是间接调用结果，但 0x7c9442 成功路径未取用 |
| 0x7c8e17 返回 | 来自 0x7c9442；成功路径 eax 来自 0x7cfb13 链 | 14 字节内唯一 E8 是 0x7c9442；0x7c9442 中 mov eax, edi，edi 来自 0x7cfb13；条件不成立时走 0x7e1278 间接路径 |

H1 新建对象：证据部分成立但不完全符合原卡描述。0x7cd9f5 中 push 0x18 后调用 0x7c9430 并把返回 eax 写入全局表项，但 0x7c9430 thunk 本身无分配类 E8；分配位于调度核心 0x7c9442 失败路径的 HeapAlloc 间接调用。

H2 查表单例：部分成立证据。0x7cfb13 从固定全局读取遍历边界与链表头，0x7cd9f5 表项非空时跳过分配直接走缓存表路径；但 0x7cd9f5 表项为空时确实调用 0x7c9430 并写回，不是纯查表。

H3 间接不可收敛：不成立。0x7cda56 的 ff15 [0x7e11ec] 落在 IAT，静态收敛为 KERNEL32!LeaveCriticalSection。

H4 混合：成立。0x7c8e17 到 0x7c9442 成功路径的返回 eax 来自 0x7cfb13 全局链表路径；0x7cd9f5 表项在首次为空时经 0x7c9430 / 0x7c9442 产生返回值并写回表项，失败路径则经 HeapAlloc 分配；0x7cda56 是独立的 IAT 间接路径，其返回值未成为 0x7c9442 成功路径 eax。不同入参下，0x7c8e17 不是单一新建对象或单一查表，而是缓存优先、缺失时构造并写回、再由全局链表路径选返回对象。

## 仍缺证据（需 win-main 动态落点）

- 运行期单例身份：0x87c2a8 表项与 0xb78b8c/0xb78b94 链表实际指向的对象是否同一实例，静态不能证明。
- 0x7c9430 的真实分配落点：已在 0x7c9442 失败路径静态确认 KERNEL32!HeapAlloc（槽 0x7e1278）；仍需 win-main 确认 0x7d06e8 的语义以及 0x7cd9f5 表项为空时具体走哪条分配路径。
- 0x7cd9f5 中 push 0x18 的 0x18 字节语义：静态只确认参数值，不能确认它是对象大小还是类别编号。
