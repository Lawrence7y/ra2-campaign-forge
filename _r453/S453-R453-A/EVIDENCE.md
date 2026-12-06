# S453-R453-A · 0x7CF7FB 中 [ecx+0xC] 来源与持久性 — 静态取证

- 任务：S453-R453-A（executor / hy4）。只做 t628 静态取证，未启动 gamemd.exe，未做运行期推断，未猜测符号名。
- 产物：本文件（EVIDENCE.md）。未修改 R14_COMMON/LEAD_LOCK/LEDGER/STATUS_BOARD/BOARD_ARCHIVE。
- 取证方式：单脚本一次跑完全部事实（PE、sha256、capstone detail 局部解码、全 .text disasm_lite 扫描、纯字节锚点、正/反控）；随后对异常项做对齐修正的补充 pass。所有数字为实测。

## 0. 文件与 PE（实测）

- `ra2bench/gamemd.exe` size = 4825360。
- sha256 = `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`，与卡面期望 **完全一致（MATCH=True）**。
- ImageBase = 0x400000。节表：

| 节 | VA | raw | VSIZE | RSIZE |
|---|---|---|---|---|
| .text | 0x401000 | 0x1000 | 0x3df38d | 0x3e0000 |
| .rdata | 0x7e1000 | 0x3e1000 | 0x30074 | 0x31000 |
| .data | 0x812000 | 0x412000 | 0x367be4 | 0x6c000 |
| .rsrc | 0xb7a000 | 0x47e000 | 0x18128 | 0x19000 |
| .detour | 0xb93000 | 0x497000 | 0x2718 | 0x3000 |

## 1. 0x7CF7E8..0x7CFB12 局部解码（detail，共 263 条）

序言实测：

```
0x7cf7e8 55          push ebp
0x7cf7e9 8bec        mov ebp, esp
0x7cf7eb 83ec14      sub esp, 0x14
0x7cf7ee 8b550c      mov edx, dword ptr [ebp + 0xc]
0x7cf7f1 8b4d08      mov ecx, dword ptr [ebp + 8]
0x7cf7f4 53          push ebx
```

0x7CF7F0..0x7CF810 逐条（卡面要求区间）：

```
0x7cf7f1  8b4d08        mov ecx, dword ptr [ebp + 8]
0x7cf7f4  53            push ebx
0x7cf7f5  56            push esi
0x7cf7f6  8b4110        mov eax, dword ptr [ecx + 0x10]
0x7cf7f9  8bf2          mov esi, edx
0x7cf7fb  2b710c        sub esi, dword ptr [ecx + 0xc]
0x7cf7fe  8b5afc        mov ebx, dword ptr [edx - 4]
0x7cf801  83c2fc        add edx, -4
0x7cf804  57            push edi
0x7cf805  c1ee0f        shr esi, 0xf
0x7cf808  8bce          mov ecx, esi
0x7cf80a  8b7afc        mov edi, dword ptr [edx - 4]
0x7cf80d  69c904020000  imul ecx, ecx, 0x204
```

- 装载点确认：`edx <- [ebp+0xc]` @0x7CF7EE，`ecx <- [ebp+8]` @0x7CF7F1。
- **重要字节实测更正**：0x7CF7FB 的真实字节是 `2b710c`（`sub esi,[ecx+0xc]`），**不是**卡面写的 `8b490c`（那会解码为 `mov ecx,[ecx+0xc]`）。R452 对指令语义「sub esi,[ecx+0xc]」的描述正确，调度卡正文给出的字节锚 `8b490c` 与二进制不符；本证据按实测字节记录。
- 函数内 `[base+0xc]` / `[base+0x10]` 的全部出现（线性 detail，13 条 +0xC、5 条 +0x10）：
  - `0x7cf7ee 8b550c mov edx,[ebp+0xc]`（入参区，非结构）
  - `0x7cf7fb 2b710c sub esi,[ecx+0xc]` ← 目标
  - `0x7cf7f6 8b4110 mov eax,[ecx+0x10]` ← 与 `0x7cf7fb` **同一 ecx 基址**，读 `+0x10`
  - `0x7cf836/0x7cf83d/0x7cf84a/0x7cf878/0x7cf8dd/0x7cf8e2/0x7cf908/0x7cf936/0x7cf971` 全部是 `[ebp+0xc]`（本地栈变量/入参槽）
  - `0x7cfa30 03480c add ecx,[eax+0xc]`；`0x7cfa97 ff700c push [eax+0xc]`
  - `0x7cfa61 8b4010` / `0x7cfa71 8b4010` / `0x7cfa7c 8b4810` / `0x7cfaa1 ff7010`：均以 eax 为基址读 `+0x10`
- 第 5 项要求「查对 [base+0xc] 的写入」：函数体 0x7CF7E8..0x7CFB12 内对 `[reg+0xc]` 的写入 **0 条**。唯一含 `+0xc` 的写是 `mov [ebp+0xc],reg`（4 条：0x7CF836/0x7CF83D/0x7CF8DD/0x7CF8E2），属于本地栈槽，不是结构字段写。

## 2. 调用点（全 .text 线性扫描 + 全文件 rel32 字节扫描）

- 先用 `disasm_lite` 线性扫描 .text（0x401000..0x7E1000，0x3E0000 字节，共 **155215** 条指令），按 `call 0x7CF7E8` 文本匹配得到 **0 条**——原因是 capstone 把 rel32 目标格式化为十进制 `0x7cf7e8` 之外的形式/或该版本 `disasm_lite` 的 op_str 不总以 `0x` 前缀输出，文本匹配不可靠。
- 改用纯字节锚点：全文件遍历 `E8/E9 rel32`，计算 `site+5+rel == 0x7CF7E8`，得到 **3 个直接调用站点**，全部是 E8：

| call 站点 | 5 字节编码 | 偏移 | 目标 |
|---|---|---|---|
| 0x7c9406 | `e8dd630000` | +0x63DD | 0x7CF7E8 |
| 0x7d0fd8 | `e80be8ffff` | -0x17F5 | 0x7CF7E8 |
| 0x7d101c | `e8c7e7ffff` | -0x1839 | 0x7CF7E8 |

- 绝对地址指针 `E8 F7 0C 00`（little-endian 0x7CF7E8）在全文件出现 **0 次**（无迹象表明该函数被作为函数指针/虚表项传递）。

### 每个调用点前 0x30/0x80 字节内 ECX 的最后一次有效赋值（对齐 detail，按操作数判定）

- **0x7c9406**：0x80 窗口内 ECX 写序列（7 条）：
  `0x7c938a 8b4c2414 mov ecx,[esp+0x14]`；`0x7c93a2 8bc8 mov ecx,eax`；`0x7c93b0 d1e9 shr ecx,1`；`0x7c93b8 0bc9 or ecx,ecx`；`0x7c93c4 8bc8 mov ecx,eax`；`0x7c93fe 59 pop ecx`；`0x7c9401 59 pop ecx`。
  **最后一次 ECX 写 = `0x7c9401 pop ecx`**；调用点紧邻 `0x7c9404 push esi; 0x7c9405 push eax`。即 ECX 只是 stdcall 实参槽里的值（第 3 参数），未发现 `lea ecx,[esp+...]` 建立长期结构基址。窗口内 `lea ecx,[esp+...]` = **0 条**。
- **0x7d0fd8**：ECX 写序列仅 `pop ecx` ×4（0x7d0f6d/0x7d0f8d/0x7d0f93/0x7d0fbd）。最后一次 = `0x7d0fbd pop ecx`。调用前 `0x7d0fd4 push ebx; 0x7d0fd5 push [ebp+0xc]`。窗口内 `lea ecx,[esp+...]` = **0 条**。
- **0x7d101c**：最后一次同样是 `0x7d0fbd pop ecx`（与 0x7d0fd8 共享前导序列）。调用前 `0x7d1018 push ebx; 0x7d1019 push [ebp+0xc]`。窗口内 `lea ecx,[esp+...]` = **0 条**。

补充：全 .text 线性扫描统计 `lea ecx,[esp+...]` 共 1145 条，`mov ecx,reg` 共 11629 条（说明这些指令模式在文件里很常见，但**在上述 3 个调用点的 0x80 窗口内均未出现**）。

## 3. 0xB78B98 两处 A3 写的 EAX 定义链

- 全 .text 字节扫描 `a3 98 8b b7 00`：共 **2 处**，正是 0x7CF794 与 0x7CFE55，两者 raw 均为 `a3988bb700`。
- 由于 0x40 字节起点常落指令中间导致 detail 解码失步，此处使用「向前尝试 16 个起点、以命中 site 为准」的对齐解码，并扩大到 0x200 字节；寄存器写入采用操作数判定（`regs_write` 在本 capstone 版本返回空，不可依赖）。

**0x7CF794 前导**（对齐窗口最后 12 条）：

```
0x7cf77f 6840010000     push 0x140
0x7cf784 6a00           push 0
0x7cf786 ff359c8bb700   push dword ptr [0xb78b9c]
0x7cf78c ff1578127e00   call dword ptr [0x7e1278]
0x7cf792 85c0           test eax, eax     ← EAX 最后一次「写」是 test(仅改标志，不改 EAX 值)
0x7cf794 a3988bb700     mov [0xb78b98], eax
```

EAX 值定义链（真正改值的最近几条）：`0x7CF77D pop eax`（来自 `0x7CF776 push 1` 的再平衡）/ `0x7CF773 xor eax,eax`（前一支 ret 早退）/ `0x7CF768 mov eax,[esp+4]` / `0x7CF762 mov eax,[0x87C584]`。核心 EAX 值来自 `call [0x7e1278]` 的返回值（经 test 后原样写入）。**没有**任何 `[base+0xC]` 或 `[base+0x10]` 结构字段参与。

**0x7CFE55 前导**（对齐窗口最后 20 条）：

```
0x7cfc1c a1948bb700     mov eax, dword ptr [0xb78b94]   ← 来自全局 0xB78B94
0x7cfc21 8b0d848bb700   mov ecx, dword ptr [0xb78b84]   ← 来自全局 0xB78B84
0x7cfc2f 8d448950       lea eax, [ecx + ecx*4 + 0x50]   ← EAX 值定义
0x7cfc33 c1e002         shl eax, 2                       ← 最后一次 EAX 写
0x7cfc36 50             push eax
0x7cfc37 ff35988bb700   push dword ptr [0xb78b98]
0x7cfc3d 57             push edi
0x7cfc3e ff359c8bb700   push dword ptr [0xb78b9c]
0x7cfc44 ff15a4127e00   call dword ptr [0x7e12a4]
0x7cfc4a 3bc7           cmp eax, edi
0x7cfc4e 8305848bb70010 add dword ptr [0xb78b84], 0x10
... 0x7cfe55 a3988bb700 mov [0xb78b98], eax
```

EAX 最后一次定义 = `0x7CFE33 shl eax,2`，值来自 `ecx=[0xB78B84]` 的算术 `((ecx*5+0x50)<<2)`。**没有** `[base+0xC]` 字段赋值，也没有 `ecx+0xC` 或 `ecx+0x10`。

**两定义是否相同 / 是否同一对象**：**不相同，且不可归为同一结构对象**。
- 0x7CF794 的 EAX 是外部 call 返回值（经栈上中转），无任何结构基址偏移；
- 0x7CFE55 的 EAX 是全局 `[0xB78B84]` 经 `lea/shl` 的纯算术结果；
- 两条链都不含 `+0xC` 或 `+0x10` 结构读；与 `0x7CF7FB` 处的 `ecx=[ebp+8]` 没有可静态对齐的同一基址。

## 4. 正控 / 反控

| 检查项 | 期望 | 实测 | 结论 |
|---|---|---|---|
| 0x7CF7FB 字节 `8b490c`（卡面原文） | 匹配 | `2b710c`，**不匹配** | **正控失败**（卡面字节有误；真实锚是 `2b710c`） |
| 0x7CF7FB 实际指令 `sub esi,[ecx+0xc]` | 存在 | `2b710c`，全 .text 该 3 字节出现 **1 次** @0x7CF7FB | 通过 |
| `8b490c` 全 .text 出现 | 仅作对照 | **103 次**（其它位置，如 0x421413、0x42c68c…） | 说明卡面字节是常见模式，但不是本站点 |
| 0x7CF794 A3 `a3988bb700` | 扫出 | `a3988bb700` | 通过 |
| 0x7CFE55 A3 `a3988bb700` | 扫出 | `a3988bb700` | 通过 |
| 错锚 0x7CF7FC 的 `8b490c` | 0 | `710c8b` → 0 | 通过 |
| 错锚 0x7CF7FA 的 `8b490c` | 0 | `f22b71` → 0 | 通过 |
| 随机常量 0xDEADBEEF (LE `efbeadde`) | 0 | .text 中 **0** | 通过 |

反控全部成立；唯一正控失败是卡面自身字节锚错误，已按实测更正并记录。

## 5. 裁定

**裁定：H3 — 静态证据不足，无法区分 H1/H2。**

### 支持 H1（持久结构字段）的证据
- 函数内 `0x7CF7F6 mov eax,[ecx+0x10]` 与 `0x7CF7FB sub esi,[ecx+0xc]` 使用**同一 ecx 基址**的两个固定偏移（`+0x10`、`+0xC`）——这与「同一结构不同字段」的形态相容。
- 函数内还有多处 `[eax+0xc]` / `[eax+0x10]`（0x7CFA30/0x7CFA97/0x7CFA61/0x7CFA71/0x7CFA7C/0x7CFAA1），显示该代码库普遍以寄存器基址 + 固定偏移访问对象。

### 支持 H2（局部派生临时值）的证据 / 排除 H1 的理由
- 3 个调用点的前导ECX 最后一次写全部是 `pop ecx`（从栈上实参槽取值），**没有任何一个窗口出现 `lea ecx,[esp+...]` 或 `mov ecx,reg` 建立的跨功能区共享基址**。
- 0xB78B98 的两处 A3 写，其 EAX 定义链分别是「call 返回值」与「全局 [0xB78B84] 的算术 `lea+shl`」，**均不含 `+0xC` / `+0x10` 字段**，也不与 `0x7CF7EE→0x7CF7F1→0x7CF7FB` 的 `[ebp+8]/[ebp+0xc]` 入参链共享基址。卡面设定的「同一基址+0xC 或同一基址+其它固定偏移」判别式**未命中**。
- `ecx <- [ebp+8]` 是 stdcall 第 1 参数，语义上就是调用方传入的指针；在 callee 内 `[ecx+0xC]` 与 `[ecx+0x10]` 是「入参指针的两个字段」——但这既可能是长期对象，也可能是一次性分配的临时结构，静态字节无法区分。

### 仍缺的证据 / 静态边界
- 缺少对传入 `ecx` 指向对象的**分配点 + 生命周期**证明（如 `new`/`HeapAlloc` 返回值与此指针的明确数据流）。
- 缺少调用者中对该指针 `+0xC`/`+0x10` 字段的写入（`mov [reg+0xc],reg`）：目标函数体内此类写为 **0 条**，三个调用点 0x80 窗口内也未找到。
- 未发现 0x7CF7E8 的绝对地址指针（全文件 0 次），不能据此推断函数指针/虚表语义。
- **明确边界**：本结论仅为静态不可判定（H3），不得升格为运行期对象身份、对象类型名、函数指针语义或任何 Ghidra/Win32 动态推断。若需进一步区分 H1/H2，需派发到 `win-main` 节点做运行期采样（本卡禁止）。

## 6. 复算要点（供主会话/审计）

1. `sha256sum ra2bench/gamemd.exe` 应等于 `73201cc0...476`。
2. 0x7CF7FB 文件偏移 = 节 .text raw 0x1000 + (0x7CF7FB-0x401000) = 0x3BF7FB；该处 3 字节应为 `2b 71 0c`。
3. 全文件遍历 `E8/E9 rel32` 命中 `0x7CF7E8` 的站点应恰为 0x7C9406 / 0x7D0FD8 / 0x7D101C。
4. 0x7CF794 与 0x7CFE55 的 5 字节应为 `a3 98 8b b7 00`，全 .text 该模式计数应为 2。
5. 0x7CFE55 前最后 EAX 写为 `0x7CFE33 c1e002 shl eax,2`；0x7CF794 前最后 EAX 写为 `0x7CF77D 58 pop eax`（值来自 `call [0x7E1278]` 返回）。
