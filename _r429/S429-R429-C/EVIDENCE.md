# S429-R429-C EVIDENCE — R428 三 eax 汇合点后 0x200 字节的间接调用追踪

- Task: S429-R429-C (hy4 executor, t628 static-only)
- EXE: `ra2bench/gamemd.exe`
- sha256 expected: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- sha256 actual:   `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- sha256 check: **PASS**
- EXE size: 4825360 bytes
- pefile / capstone / Python: 2024.8.26 / 5.0.7 / 3.13.5
- ImageBase: 0x400000
- Method: single Python pass; capstone detail=True only on <=0x200-byte windows at the three hit addresses and on <=0x100-byte backtrace windows; no full-section detail disasm.
- Actual rounds: __TO_BE_FILLED_BY_LEAD__
- Elapsed time: __TO_BE_FILLED_BY_LEAD__
- OVERTIME: __TO_BE_FILLED_BY_LEAD__
- Discipline: static-only; no gamemd.exe launch; no runtime inference; no symbol/class guessing; data equivalence NOT promoted to function-pointer semantics.

## 0. PE 段表

| # | Name | VA | RVA | VSize | RawSize | RawPtr | Characteristics |
|---:|---|---:|---:|---:|---:|---:|---:|
| 0 | .text | 0x00401000 | 0x001000 | 0x3df38d | 0x3e0000 | 0x1000 | 0x60000020 |
| 1 | .rdata | 0x007e1000 | 0x3e1000 | 0x30074 | 0x31000 | 0x3e1000 | 0x40000040 |
| 2 | .data | 0x00812000 | 0x412000 | 0x367be4 | 0x6c000 | 0x412000 | 0xc0000040 |
| 3 | .rsrc | 0x00b7a000 | 0x77a000 | 0x18128 | 0x19000 | 0x47e000 | 0x40000040 |
| 4 | .detour | 0x00b93000 | 0x793000 | 0x2718 | 0x3000 | 0x497000 | 0xc0000040 |

表范围口径声明: [0x7e1668..0x7e16b4] literal:0x7e1668; [0x7e3a2c..0x7e3a4c] literal:0x7e3a2c; [0xbe1668..0xbe16b4] RVA+IB:0xbe1668; [0xbe3a2c..0xbe3a4c] RVA+IB:0xbe3a2c
- literal 口径: 0x7e1668 / 0x7e3a2c 作为 VA 直接比较（二者均落在 .rdata）。
- RVA+IB 口径: 按 R428-A 的双口径要求同时比较 0xbe1668 / 0xbe3a2c（本机段表无 raw mapping，仅作保守比较）。

## 1. 三个汇合点单指令复核与 eax 末写

| merge VA | origin | bytes | single-insn disasm | R428 eax 末写（与 R428-B 一致） | 向前 0x100 回溯首次命中（可能非 eax 写） | 窗口内显式 eax 写 | window start |
|---:|---|---|---|---|---|---|---:|
| 0x778abb | H3-2 / call 0x778a3d | 8d4c2440 | lea ecx, [esp + 0x40] | 0x778aaf: mov eax, esi | 0x778a07: lea ecx, [esp + 0x18] [STACK] | 0x778b93: mov eax, esi | 0x778abb |
| 0x779daa | H3-4 / call 0x779b63 | 8d4c2410 | lea ecx, [esp + 0x10] | 0x779d7a: lea eax, [esp + 0xc] | 0x779da5: call 0x526420 (implicit eax=return value) [UNDECIDABLE] | NONE (无显式写 eax 指令；窗口直接继承汇合点前 eax 值) | 0x779daa |
| 0x77a02a | H3-6 / call 0x779f23 | 8d4c2410 | lea ecx, [esp + 0x10] | 0x779ffa: lea eax, [esp + 0xc] | 0x77a025: call 0x526420 (implicit eax=return value) [UNDECIDABLE] | NONE (无显式写 eax 指令；窗口直接继承汇合点前 eax 值) | 0x77a02a |

- 说明: 三个汇合点自身的指令均不是 eax 写；R428 定义的 eax 末写位于汇合点之前。
- "向前 0x100 回溯首次命中" 列用于展示首条 eax 定义/隐式定义；R428 指定的末次显式 eax 写见 R428 eax 末写列；"窗口内显式 eax 写" 列只统计汇合点开始的窗口，用于避免把汇合点之前的写误算作窗口内写。

## 2.1 汇合点 0x778abb 后 0x200 字节线性展开

- 窗口: [0x778abb, 0x778cbb)
- 停止原因: early_ret@0x778b9e; 首个 ret: 0x778b9e: ret | c3
- 实际展开字节数: **228** (0xe4); 展开指令数: 54
- 反汇编器终止原因（未截 ret 时）: disasm_end

| VA | bytes | mnemonic | operands | flags |
|---:|---|---|---|---|
| 0x778abb | 8d4c2440 | lea | ecx, [esp + 0x40] |  |
| 0x778abf | 897c2428 | mov | dword ptr [esp + 0x28], edi |  |
| 0x778ac3 | 897c242c | mov | dword ptr [esp + 0x2c], edi |  |
| 0x778ac7 | 897c2438 | mov | dword ptr [esp + 0x38], edi |  |
| 0x778acb | 897c243c | mov | dword ptr [esp + 0x3c], edi |  |
| 0x778acf | c74424340c1b7e00 | mov | dword ptr [esp + 0x34], 0x7e1b0c |  |
| 0x778ad7 | e84458c9ff | call | 0x40e320 | CALL_DIRECT |
| 0x778adc | 8d442440 | lea | eax, [esp + 0x40] | W:EAX |
| 0x778ae0 | 8d4c2434 | lea | ecx, [esp + 0x34] |  |
| 0x778ae4 | 50 | push | eax | R:EAX |
| 0x778ae5 | c7442434041b7e00 | mov | dword ptr [esp + 0x34], 0x7e1b04 |  |
| 0x778aed | e84e58c9ff | call | 0x40e340 | CALL_DIRECT |
| 0x778af2 | 8d8c2484000000 | lea | ecx, [esp + 0x84] |  |
| 0x778af9 | c7442430fc1a7e00 | mov | dword ptr [esp + 0x30], 0x7e1afc |  |
| 0x778b01 | 57 | push | edi |  |
| 0x778b02 | 51 | push | ecx |  |
| 0x778b03 | 8d4c242c | lea | ecx, [esp + 0x2c] |  |
| 0x778b07 | 897c2454 | mov | dword ptr [esp + 0x54], edi |  |
| 0x778b0b | 897c2458 | mov | dword ptr [esp + 0x58], edi |  |
| 0x778b0f | 897c245c | mov | dword ptr [esp + 0x5c], edi |  |
| 0x778b13 | c644246000 | mov | byte ptr [esp + 0x60], 0 |  |
| 0x778b18 | 897c2464 | mov | dword ptr [esp + 0x64], edi |  |
| 0x778b1c | 897c2468 | mov | dword ptr [esp + 0x68], edi |  |
| 0x778b20 | c744242cf4a57e00 | mov | dword ptr [esp + 0x2c], 0x7ea5f4 |  |
| 0x778b28 | e8e3cedaff | call | 0x525a10 | CALL_DIRECT |
| 0x778b2d | 8d8c2484000000 | lea | ecx, [esp + 0x84] |  |
| 0x778b34 | e8879acbff | call | 0x4325c0 | CALL_DIRECT |
| 0x778b39 | 8d4c2410 | lea | ecx, [esp + 0x10] |  |
| 0x778b3d | 53 | push | ebx |  |
| 0x778b3e | e84dbb0300 | call | 0x7b4690 | CALL_DIRECT |
| 0x778b43 | 8d4c2410 | lea | ecx, [esp + 0x10] |  |
| 0x778b47 | e8e4cf0300 | call | 0x7b5b30 | CALL_DIRECT |
| 0x778b4c | 8d4c2410 | lea | ecx, [esp + 0x10] |  |
| 0x778b50 | e8ebc80300 | call | 0x7b5440 | CALL_DIRECT |
| 0x778b55 | 8d4c2424 | lea | ecx, [esp + 0x24] |  |
| 0x778b59 | 50 | push | eax | R:EAX |
| 0x778b5a | e8b1dcdaff | call | 0x526810 | CALL_DIRECT |
| 0x778b5f | 85c0 | test | eax, eax | R:EAX |
| 0x778b61 | 753c | jne | 0x778b9f | JCC_DIRECT |
| 0x778b63 | 8bce | mov | ecx, esi |  |
| 0x778b65 | e8a6fbffff | call | 0x778710 | CALL_DIRECT |
| 0x778b6a | 8d4c2410 | lea | ecx, [esp + 0x10] |  |
| 0x778b6e | e87dbb0300 | call | 0x7b46f0 | CALL_DIRECT |
| 0x778b73 | 8d4c2424 | lea | ecx, [esp + 0x24] |  |
| 0x778b77 | e874cbdaff | call | 0x5256f0 | CALL_DIRECT |
| 0x778b7c | 8d8c2484000000 | lea | ecx, [esp + 0x84] |  |
| 0x778b83 | c784248400000068167e00 | mov | dword ptr [esp + 0x84], 0x7e1668 | TABLE_IMM |
| 0x778b8e | e8ed8fcbff | call | 0x431b80 | CALL_DIRECT |
| 0x778b93 | 8bc6 | mov | eax, esi | W:EAX |
| 0x778b95 | 5f | pop | edi |  |
| 0x778b96 | 5e | pop | esi |  |
| 0x778b97 | 5b | pop | ebx |  |
| 0x778b98 | 81c4d0000000 | add | esp, 0xd0 |  |
| 0x778b9e | c3 | ret |  | RET |

### 控制流标记（全部）

- 0x778ad7: e84458c9ff | call 0x40e320 | CALL_DIRECT
- 0x778aed: e84e58c9ff | call 0x40e340 | CALL_DIRECT
- 0x778b28: e8e3cedaff | call 0x525a10 | CALL_DIRECT
- 0x778b34: e8879acbff | call 0x4325c0 | CALL_DIRECT
- 0x778b3e: e84dbb0300 | call 0x7b4690 | CALL_DIRECT
- 0x778b47: e8e4cf0300 | call 0x7b5b30 | CALL_DIRECT
- 0x778b50: e8ebc80300 | call 0x7b5440 | CALL_DIRECT
- 0x778b5a: e8b1dcdaff | call 0x526810 | CALL_DIRECT
- 0x778b61: 753c | jne 0x778b9f | JCC_DIRECT
- 0x778b65: e8a6fbffff | call 0x778710 | CALL_DIRECT
- 0x778b6e: e87dbb0300 | call 0x7b46f0 | CALL_DIRECT
- 0x778b77: e874cbdaff | call 0x5256f0 | CALL_DIRECT
- 0x778b8e: e8ed8fcbff | call 0x431b80 | CALL_DIRECT
- 0x778b9e: c3 | ret | RET

### 写 eax / 读 eax（全部）

- 写 eax: 0x778adc lea eax, [esp + 0x40]; 0x778b93 mov eax, esi
- 读 eax: 0x778ae4 push eax; 0x778b59 push eax; 0x778b5f test eax, eax
- 窗口内 eax 末次写: 0x778b93 mov eax, esi

### 形如 call [reg+disp] / call reg / mov reg,[eax+disp] / 间接 jmp（全部）

- NONE

### eax 间接调用候选与 0x100 回溯

- eax 间接调用候选: **0** (NOT_FOUND; 无候选可回溯)

### 汇合点 eax 来源 0x100 回溯

- 回溯链首条（0x100 窗口内回溯首次命中）: 0x778aaf: mov eax, esi | 8bc6
- 来源回溯结论: **STACK**
- chain: 0x778aaf: mov eax, esi | 8bc6 <- 0x778a28: mov esi, ecx | 8bf1 <- 0x778a07: lea ecx, [esp + 0x18] | 8d4c2418
- 可判/不可判新分界: 0x778b9e (RET, 7834526)

## 2.2 汇合点 0x779daa 后 0x200 字节线性展开

- 窗口: [0x779daa, 0x779faa)
- 停止原因: early_ret@0x779dcc; 首个 ret: 0x779dcc: ret | c3
- 实际展开字节数: **35** (0x23); 展开指令数: 9
- 反汇编器终止原因（未截 ret 时）: disasm_end

| VA | bytes | mnemonic | operands | flags |
|---:|---|---|---|---|
| 0x779daa | 8d4c2410 | lea | ecx, [esp + 0x10] |  |
| 0x779dae | e83db9daff | call | 0x5256f0 | CALL_DIRECT |
| 0x779db3 | 8d4c2450 | lea | ecx, [esp + 0x50] |  |
| 0x779db7 | c744245068167e00 | mov | dword ptr [esp + 0x50], 0x7e1668 | TABLE_IMM |
| 0x779dbf | e8bc7dcbff | call | 0x431b80 | CALL_DIRECT |
| 0x779dc4 | 5e | pop | esi |  |
| 0x779dc5 | 5b | pop | ebx |  |
| 0x779dc6 | 81c4a0000000 | add | esp, 0xa0 |  |
| 0x779dcc | c3 | ret |  | RET |

### 控制流标记（全部）

- 0x779dae: e83db9daff | call 0x5256f0 | CALL_DIRECT
- 0x779dbf: e8bc7dcbff | call 0x431b80 | CALL_DIRECT
- 0x779dcc: c3 | ret | RET

### 写 eax / 读 eax（全部）

- 写 eax: NONE
- 读 eax: NONE
- 窗口内 eax 末次写: NONE (继承汇合点前末写)

### 形如 call [reg+disp] / call reg / mov reg,[eax+disp] / 间接 jmp（全部）

- NONE

### eax 间接调用候选与 0x100 回溯

- eax 间接调用候选: **0** (NOT_FOUND; 无候选可回溯)

### 汇合点 eax 来源 0x100 回溯

- 回溯链首条（0x100 窗口内回溯首次命中）: 0x779da5: call 0x526420 | e876c6daff
- 来源回溯结论: **UNDECIDABLE**
- chain: 0x779da5: call 0x526420 | e876c6daff
- 可判/不可判新分界: 0x779dcc (RET, 7839180)

## 2.3 汇合点 0x77a02a 后 0x200 字节线性展开

- 窗口: [0x77a02a, 0x77a22a)
- 停止原因: early_ret@0x77a04c; 首个 ret: 0x77a04c: ret | c3
- 实际展开字节数: **35** (0x23); 展开指令数: 9
- 反汇编器终止原因（未截 ret 时）: disasm_end

| VA | bytes | mnemonic | operands | flags |
|---:|---|---|---|---|
| 0x77a02a | 8d4c2410 | lea | ecx, [esp + 0x10] |  |
| 0x77a02e | e8bdb6daff | call | 0x5256f0 | CALL_DIRECT |
| 0x77a033 | 8d4c2450 | lea | ecx, [esp + 0x50] |  |
| 0x77a037 | c744245068167e00 | mov | dword ptr [esp + 0x50], 0x7e1668 | TABLE_IMM |
| 0x77a03f | e83c7bcbff | call | 0x431b80 | CALL_DIRECT |
| 0x77a044 | 5e | pop | esi |  |
| 0x77a045 | 5b | pop | ebx |  |
| 0x77a046 | 81c4a0000000 | add | esp, 0xa0 |  |
| 0x77a04c | c3 | ret |  | RET |

### 控制流标记（全部）

- 0x77a02e: e8bdb6daff | call 0x5256f0 | CALL_DIRECT
- 0x77a03f: e83c7bcbff | call 0x431b80 | CALL_DIRECT
- 0x77a04c: c3 | ret | RET

### 写 eax / 读 eax（全部）

- 写 eax: NONE
- 读 eax: NONE
- 窗口内 eax 末次写: NONE (继承汇合点前末写)

### 形如 call [reg+disp] / call reg / mov reg,[eax+disp] / 间接 jmp（全部）

- NONE

### eax 间接调用候选与 0x100 回溯

- eax 间接调用候选: **0** (NOT_FOUND; 无候选可回溯)

### 汇合点 eax 来源 0x100 回溯

- 回溯链首条（0x100 窗口内回溯首次命中）: 0x77a025: call 0x526420 | e8f6c3daff
- 来源回溯结论: **UNDECIDABLE**
- chain: 0x77a025: call 0x526420 | e8f6c3daff
- 可判/不可判新分界: 0x77a04c (RET, 7839820)

## 3. 结论表

| merge VA | 窗口内 eax 间接调用候选 | 候选回溯落表 | 汇合 eax 来源回溯 | 提前 ret | 判据 | 新分界 |
|---:|---:|---|---|---|---|---|
| 0x778abb | 0 | N/A | STACK | 0x778b9e | **H3** | 0x778b9e RET |
| 0x779daa | 0 | N/A | UNDECIDABLE | 0x779dcc | **H3** | 0x779dcc RET |
| 0x77a02a | 0 | N/A | UNDECIDABLE | 0x77a04c | **H3** | 0x77a04c RET |

- 聚合计数: H1=0 / H2=0 / H3=3 (总计 3)
- 判据使用说明: 提前 ret 视为跨函数边界，按卡片 H3 优先；即便提前 ret 之前的短窗内无 eax 间接调用，也不把"未观察到"升格为"不存在于其他路径"。
- 仍缺证据: 运行期 eax 实际值、[esi]/[esp+0xc] 指向的对象内容、0x7e1668/0x7e3a2c 表项是否作为虚表被使用，均需 win-main 动态取证；本轮不推断。
- 语义边界: 数据地址等价不构成函数指针语义；本轮未作任何符号名/类名猜测。

## 4. 正反控（同命令输出，仅作控制不采信）

| 控制 | VA | bytes | 解码 | 期望 | 结果 |
|---|---|---|---|---|---|
| 正控: 汇合点单指令 | 0x778abb | 8d4c2440 | lea ecx, [esp + 0x40] | lea ecx, [esp + 0x40] | PASS |
| 正控补充: 向前回溯链首条 eax 写 | 0x778aaf | 8bc6 | mov eax, esi | mov eax, esi (R428) | PASS |
| 反控: 错锚 1 字节 | 0x778abc | 4c | dec esp | 不得等于 lea ecx, [esp + 0x40] | PASS |

- 反控 nop 区: .text 最长连续 0x90 串起点 VA=0x5601e5 (file off=0x15f1e5, section=.text, 长度=23 字节); 上游 S429-R429-B 口径锚点=0x5601e5 长度=0x17
- nop 区 0x200 窗口 eax 间接调用候选计数: 0 (期望 0, PASS)
- nop 区 0x200 窗口写 eax 指令数: 6
- 控制说明: 正/反控仅验证锚点与解码口径，不参与 H1/H2/H3 判定。

## 5. 轮次回填占位

| 字段 | 值 |
|---|---|
| actual_rounds | __TO_BE_FILLED_BY_LEAD__ |
| elapsed | __TO_BE_FILLED_BY_LEAD__ |
| OVERTIME | __TO_BE_FILLED_BY_LEAD__ |

