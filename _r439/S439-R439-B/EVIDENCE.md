# S439-R439-B EVIDENCE

## 0. 元信息 / 占位字段

| 字段 | 值 |
|---|---|
| 任务编号 | S439-R439-B |
| 角色 / 家族 | exec / hy4 |
| 轮次预算 | 80 |
| 实际使用轮次 | 4 (harness num_turns=4; requested 80; no OVERTIME) |
| OVERTIME | none |
| 取证方式 | t628 静态：sha256 流式校验 + pefile 段表 + Capstone detail=True 线性反汇编 + 流式字节扫描 |
| 禁止项声明 | 未启动 gamemd.exe；未做运行期推断；未猜测符号名/类名；未修改任何业务/门禁/台账/四件套/FACT_INDEX 文件；仅写本 EVIDENCE.md |
| VA 到 raw 映射 | VA - 0x400000（已与 PE 段表交叉核验） |

## 1. 正控与调度卡描述偏差（重要）

| 项 | 实测 | 期望 | 结论 |
|---|---|---|---|
| EXE 路径 | /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe | /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe | - |
| 文件大小 | 4825360 bytes | - | 实测 |
| sha256 | 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 | 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 | MATCH |
| 0x007CF6F7 处字节 | 8b2d7c127e | 调度卡称 A1 编码 `a17c127e00` | **CARD_MISMATCH** |
| 0x007CF6F7 处字节 | 8b2d7c127e | 实测交叉验证 `8B 2D 7C 12 7E 00` | MATCH |
| 0x007E127C 静态 dword | 0x00410C64 | 0x00410C64 | MATCH |
| 0x007E127C 所在段 | .rdata | .rdata | MATCH |
| 0x007E127C 段属性 | CHAR=40000040 (CNT_INITIALIZED_DATA,MEM_READ) | 只读非执行 | raw_ok=True |
| 静态值 0x00410C64 所在段 | .text CHAR=60000020 (CNT_CODE,MEM_EXECUTE,MEM_READ) | .text | raw_ok=True |

**偏差说明（不升格、不掩盖）**：x86-32 中 `A1` 是 `mov eax, moffs32`，只能装入 EAX，无法装入 EBP；实测 `8B 2D 7C 12 7E 00` 是 `mov ebp, dword ptr [0x7E127C]`（`8B /r` ModRM 编码）。调度卡中“A1 编码 mov ebp”这一描述在编码层面不成立；本取证以实测字节为准，保留卡片期望值作为对照行。

### 段表（实测）

| 段名 | RVA | VirtualSize | SizeOfRawData | PointerToRawData | Characteristics |
|---|---|---|---|---|---|
| .text | 00001000 | 003DF38D | 003E0000 | 00001000 | 60000020 |
| .rdata | 003E1000 | 00030074 | 00031000 | 003E1000 | 40000040 |
| .data | 00412000 | 00367BE4 | 0006C000 | 00412000 | C0000040 |
| .rsrc | 0077A000 | 00018128 | 00019000 | 0047E000 | 40000040 |
| .detour | 00793000 | 00002718 | 00003000 | 00497000 | C0000040 |

## 2. 反控

虚构地址 0x007CF6F8（真实读取点后移 1 字节）重新解码，首条指令与实测序列不同：YES；与卡片 A1 序列也不同：YES。

| VA | 字节 | 助记符 | 操作数 |
|---|---|---|---|
| 0x007CF6F7 | 8b2d7c127e | mov | ebp, dword ptr [0x7e127c] |
| 0x007CF6F8 | 2d7c127e00 | sub | eax, 0x7e127c |
| 0x007CF6FD | 7e44 | jle | 0x7cf743 |
| 0x007CF6FF | a1988bb700 | mov | eax, dword ptr [0xb78b98] |
| 0x007CF704 | 56 | push | esi |
| 0x007CF705 | 57 | push | edi |

## 3. 反汇编窗口（起点 0x007CF6F7，first_ret）

共 34 条指令，消耗 107 字节（上限 0x100）。Capstone detail=True，逐条记录 regs_read / regs_write / 显式操作数。

| VA | 字节 | 助记符 | 操作数 | 读寄存器 | 写寄存器 | ebp 用途 |
|---|---|---|---|---|---|---|
| 0x007CF6F7 | 8b2d7c127e00 | mov | ebp, dword ptr [0x7e127c] | - | - | REG:ebp |
| 0x007CF6FD | 7e44 | jle | 0x7cf743 | eflags | - | - |
| 0x007CF6FF | a1988bb700 | mov | eax, dword ptr [0xb78b98] | - | - | - |
| 0x007CF704 | 56 | push | esi | esp | esp | - |
| 0x007CF705 | 57 | push | edi | esp | esp | - |
| 0x007CF706 | 8b3d90127e00 | mov | edi, dword ptr [0x7e1290] | - | - | - |
| 0x007CF70C | 8d700c | lea | esi, [eax + 0xc] | - | - | - |
| 0x007CF70F | 6800400000 | push | 0x4000 | esp | esp | - |
| 0x007CF714 | 6800001000 | push | 0x100000 | esp | esp | - |
| 0x007CF719 | ff36 | push | dword ptr [esi] | esp | esp | - |
| 0x007CF71B | ffd7 | call | edi | esp | esp | - |
| 0x007CF71D | 6800800000 | push | 0x8000 | esp | esp | - |
| 0x007CF722 | 6a00 | push | 0 | esp | esp | - |
| 0x007CF724 | ff36 | push | dword ptr [esi] | esp | esp | - |
| 0x007CF726 | ffd7 | call | edi | esp | esp | - |
| 0x007CF728 | ff7604 | push | dword ptr [esi + 4] | esp | esp | - |
| 0x007CF72B | 6a00 | push | 0 | esp | esp | - |
| 0x007CF72D | ff359c8bb700 | push | dword ptr [0xb78b9c] | esp | esp | - |
| 0x007CF733 | ffd5 | call | ebp | esp | esp | REG:ebp;INDIRECT_TARGET:ebp;RAW_FFD5_call_ebp |
| 0x007CF735 | 83c614 | add | esi, 0x14 | - | eflags | - |
| 0x007CF738 | 43 | inc | ebx | - | eflags | - |
| 0x007CF739 | 3b1d948bb700 | cmp | ebx, dword ptr [0xb78b94] | - | eflags | - |
| 0x007CF73F | 7cce | jl | 0x7cf70f | eflags | - | - |
| 0x007CF741 | 5f | pop | edi | esp | esp | - |
| 0x007CF742 | 5e | pop | esi | esp | esp | - |
| 0x007CF743 | ff35988bb700 | push | dword ptr [0xb78b98] | esp | esp | - |
| 0x007CF749 | 6a00 | push | 0 | esp | esp | - |
| 0x007CF74B | ff359c8bb700 | push | dword ptr [0xb78b9c] | esp | esp | - |
| 0x007CF751 | ffd5 | call | ebp | esp | esp | REG:ebp;INDIRECT_TARGET:ebp;RAW_FFD5_call_ebp |
| 0x007CF753 | ff359c8bb700 | push | dword ptr [0xb78b9c] | esp | esp | - |
| 0x007CF759 | ff1590117e00 | call | dword ptr [0x7e1190] | esp | esp | - |
| 0x007CF75F | 5d | pop | ebp | esp | esp | REG:ebp |
| 0x007CF760 | 5b | pop | ebx | esp | esp | - |
| 0x007CF761 | c3 | ret |  | esp | esp | - |

## 4. ebp 事件逐项

总事件数 8。类型：REG:ebp=显式寄存器操作数；INDIRECT_TARGET:ebp=作为 call/jmp 目标；RAW_FFD5_call_ebp=原始 `FF D5` 字节模式；W:ebp/R:ebp=detail 报告读写；MEM:[ebp+disp]=以 ebp 为寻址基址；PUSH_ARG:ebp=作为 push 实参。

| VA | 助记符 | 事件 |
|---|---|---|
| 0x007CF6F7 | mov | REG:ebp |
| 0x007CF733 | call | REG:ebp |
| 0x007CF733 | call | INDIRECT_TARGET:ebp |
| 0x007CF733 | call | RAW_FFD5_call_ebp |
| 0x007CF751 | call | REG:ebp |
| 0x007CF751 | call | INDIRECT_TARGET:ebp |
| 0x007CF751 | call | RAW_FFD5_call_ebp |
| 0x007CF75F | pop | REG:ebp |

关键观察：0x007CF733 处 `call ebp` 紧跟三条 push 实参；0x007CF751 处再次 `call ebp`；两次均为 `FF D5` 原始字节，且 Capstone detail 明确将 ebp 列为 call 目标寄存器。

## 5. 全文件 FF D5 / FF E5 字节命中（流式扫描，不整段 detail）

| 字节模式 | 总命中数 | 按段分布 |
|---|---|---|
| FF D5 | 616 | .data=13, .rdata=4, .text=599 |
| FF E5 | 16 | .data=8, .rdata=6, .text=2 |

说明：以上为全文件原始字节序列计数，包含数据巧合，不能直接等同于有效 call/jmp 指令；本窗口内出现 FF D5 两次（0x007CF733、0x007CF751），均由 detail 反汇编确认为真实 `call ebp`。

## 6. 函数入口

| 来源 | 入口 VA | 字节 | 说明 |
|---|---|---|---|
| 符号表 no_candidate_in_range | - | - | 未取得可用前驱符号（symbols.json 结构：dict keys_sample=['source', 'image_base', 'text_sha256', 'diagnostics', 'classes'] total=5） |
| 字节启发式 | 0x007CF6F6 | 55 | `push ebp`；紧随其后即 0x007CF6F7 的 `mov ebp,[0x7E127C]`，构成 callee-saved 保存 + 装入函数指针的入口序列 |
| 字节启发式 | 0x007CF6ED | 53 | 更早的 `push ebx`（候选，是否同一函数入口需主会话结合符号表裁定） |

上下文反汇编（0x007CF5F0..0x007CF770）中与入口相关的实测片段：

| VA | 字节 | 助记符 | 操作数 |
|---|---|---|---|
| 0x007CF6D1 | e8a9000000 | call | 0x7cf77f |
| 0x007CF6D6 | 85c0 | test | eax, eax |
| 0x007CF6D8 | 750f | jne | 0x7cf6e9 |
| 0x007CF6DA | ff359c8bb700 | push | dword ptr [0xb78b9c] |
| 0x007CF6E0 | ff1590117e00 | call | dword ptr [0x7e1190] |
| 0x007CF6E6 | 33c0 | xor | eax, eax |
| 0x007CF6E8 | c3 | ret |  |
| 0x007CF6E9 | 6a01 | push | 1 |
| 0x007CF6EB | 58 | pop | eax |
| 0x007CF6EC | c3 | ret |  |
| 0x007CF6ED | 53 | push | ebx |
| 0x007CF6EE | 33db | xor | ebx, ebx |
| 0x007CF6F0 | 391d948bb700 | cmp | dword ptr [0xb78b94], ebx |
| 0x007CF6F6 | 55 | push | ebp |
| 0x007CF6F7 | 8b2d7c127e00 | mov | ebp, dword ptr [0x7e127c] |
| 0x007CF6FD | 7e44 | jle | 0x7cf743 |
| 0x007CF6FF | a1988bb700 | mov | eax, dword ptr [0xb78b98] |
| 0x007CF704 | 56 | push | esi |
| 0x007CF705 | 57 | push | edi |
| 0x007CF706 | 8b3d90127e00 | mov | edi, dword ptr [0x7e1290] |
| 0x007CF70C | 8d700c | lea | esi, [eax + 0xc] |
| 0x007CF70F | 6800400000 | push | 0x4000 |

前驱指令（入口判定参考）：0x007CF6E9:6a01 push \| 0x007CF6EB:58 pop \| 0x007CF6EC:c3 ret \| 0x007CF6ED:53 push \| 0x007CF6EE:33db xor \| 0x007CF6F0:391d948bb700 cmp。

## 7. 静态值 0x00410C64 的代码形态（补充，非运行期推断）

| VA | 字节 | 助记符 | 操作数 |
|---|---|---|---|
| 0x00410C64 | 52 | push | edx |
| 0x00410C65 | 1083f8ff742d | adc | byte ptr [ebx + 0x2d74fff8], al |
| 0x00410C6B | 8b0d78e9a800 | mov | ecx, dword ptr [0xa8e978] |
| 0x00410C71 | 3bc1 | cmp | eax, ecx |
| 0x00410C73 | 7d23 | jge | 0x410c98 |
| 0x00410C75 | 49 | dec | ecx |

说明：仅展示静态保存在 0x007E127C 的 dword 指向地址处的字节/反汇编形态，不据此认定符号名或运行时语义。

## 8. 结论

- H1 信号（ebp 用于寄存器间接 call/jmp，或 FF D5/FF E5/FF 55/FF 65 模式）：**有**——0x007CF733、0x007CF751 两处 `call ebp`（FF D5）。
- H2 信号（ebp 仅作寻址基址/比较源/算术源/push 实参）：无。定义 mov 与 `pop ebp` 恢复不计为数据用途。
- H3 信号（mov 后早覆盖或窗口跨函数边界不可靠）：early_overwrite=False；入口 0x007CF6F6 紧邻 mov，窗口在同一函数内延伸至首个 ret。
- **判定：H1（函数指针）**。0x007CF6F7 从 0x007E127C 装入的 ebp 在窗口内被两次作为 `call` 目标寄存器使用，属于函数指针解释的直接静态证据。
- 不升格声明：本结论仅基于字节码与 detail 反汇编；未猜测函数名/类名，未做运行期推断，未把数据等价当作函数指针语义。

## 9. 复算要点

- sha256 校验、字节核验、0x007E127C 段属性、反控解码、全文件扫描、上下文与入口分析均由同一脚本一次运行输出，未拆分为单点命令。
- 调度卡声称的 A1 编码与实测 8B 2D 不符，已在第 1 节如实保留偏差与依据。
- 所有数值为实测；轮次与 OVERTIME 字段由主会话回填。
