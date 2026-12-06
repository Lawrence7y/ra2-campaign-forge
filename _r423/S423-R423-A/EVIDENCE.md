# S423-R423-A 静态实证证据

- 任务：0x431b20 函数体与 0x47aa30 写后生命周期静态实证
- 采集时间（UTC）：2026-12-06T07:38:13+00:00
- 实际轮次：PLACEHOLDER（主会话回填）
- 耗时：PLACEHOLDER（主会话回填）
- OVERTIME：PLACEHOLDER（主会话回填）
- 目标文件：`/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe`
- SHA256：`73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`；校验结果：MATCH；文件大小：4825360 字节
- 工具：python3 + pefile + capstone(detail=False)；未启动 gamemd.exe，未做运行期推断

## 0. PE 段表（pefile 实测）

ImageBase = 0x400000

| 段名 | VirtualAddress | VirtualSize | PointerToRawData | SizeOfRawData |
|---|---:|---:|---:|---:|
| .text | 0x1000 | 0x3df38d | 0x1000 | 0x3e0000 |
| .rdata | 0x3e1000 | 0x30074 | 0x3e1000 | 0x31000 |
| .data | 0x412000 | 0x367be4 | 0x412000 | 0x6c000 |
| .rsrc | 0x77a000 | 0x18128 | 0x47e000 | 0x19000 |
| .detour | 0x793000 | 0x2718 | 0x497000 | 0x3000 |

## 1. 0x431b20 从入口逐指令反汇编（至首条 ret 或 0x300 字节取短者）

函数边界标注：本次为 **入口线性反汇编至首条 ret**。首条 ret 在 `0x431b7e`，共 30 条指令、0x5f 字节。该序列为无分支直线块，作为函数体边界置信度高；但未做 CFG/符号边界确认，不宣称符号级精确边界。

| 地址 | 字节 | 助记符 | 操作数 |
|---|---|---|---|
| 00431b20 | 8bc1 | mov | eax, ecx |
| 00431b22 | 83caff | or | edx, 0xffffffff |
| 00431b25 | 33c9 | xor | ecx, ecx |
| 00431b27 | 884804 | mov | byte ptr [eax + 4], cl |
| 00431b2a | c7400801000000 | mov | dword ptr [eax + 8], 1 |
| 00431b31 | 89480c | mov | dword ptr [eax + 0xc], ecx |
| 00431b34 | 895010 | mov | dword ptr [eax + 0x10], edx |
| 00431b37 | 895014 | mov | dword ptr [eax + 0x14], edx |
| 00431b3a | 894818 | mov | dword ptr [eax + 0x18], ecx |
| 00431b3d | 6689481c | mov | word ptr [eax + 0x1c], cx |
| 00431b41 | 6689481e | mov | word ptr [eax + 0x1e], cx |
| 00431b45 | 884820 | mov | byte ptr [eax + 0x20], cl |
| 00431b48 | 884824 | mov | byte ptr [eax + 0x24], cl |
| 00431b4b | 884825 | mov | byte ptr [eax + 0x25], cl |
| 00431b4e | 884826 | mov | byte ptr [eax + 0x26], cl |
| 00431b51 | 884827 | mov | byte ptr [eax + 0x27], cl |
| 00431b54 | 884828 | mov | byte ptr [eax + 0x28], cl |
| 00431b57 | 884829 | mov | byte ptr [eax + 0x29], cl |
| 00431b5a | 89482c | mov | dword ptr [eax + 0x2c], ecx |
| 00431b5d | 894830 | mov | dword ptr [eax + 0x30], ecx |
| 00431b60 | 894834 | mov | dword ptr [eax + 0x34], ecx |
| 00431b63 | 894838 | mov | dword ptr [eax + 0x38], ecx |
| 00431b66 | 89483c | mov | dword ptr [eax + 0x3c], ecx |
| 00431b69 | 895040 | mov | dword ptr [eax + 0x40], edx |
| 00431b6c | 895044 | mov | dword ptr [eax + 0x44], edx |
| 00431b6f | 894848 | mov | dword ptr [eax + 0x48], ecx |
| 00431b72 | 89484c | mov | dword ptr [eax + 0x4c], ecx |
| 00431b75 | 894850 | mov | dword ptr [eax + 0x50], ecx |
| 00431b78 | c7002c3a7e00 | mov | dword ptr [eax], 0x7e3a2c |
| 00431b7e | c3 | ret |  |

### 1.1 对 [ecx]/[esi]/[eax]/[edx] 的读写与全部 call

| 类别 | 实测结果 |
|---|---|
| `[ecx]`/`[ecx+disp]` 读 | 0 |
| `[ecx]`/`[ecx+disp]` 写 | 0 |
| `[esi]`/`[esi+disp]` 读 | 0 |
| `[esi]`/`[esi+disp]` 写 | 0 |
| `[eax]`/`[eax+disp]` 读 | 0 |
| `[eax]`/`[eax+disp]` 写 | 24 |
| `[edx]`/`[edx+disp]` 读 | 0 |
| `[edx]`/`[edx+disp]` 写 | 0 |
| call 总数 | 0；E8 直接 = 0；FF 间接 = 0 |

- WRITE `00431b31` `89480c` `mov dword ptr [eax + 0xc], ecx`
- WRITE `00431b34` `895010` `mov dword ptr [eax + 0x10], edx`
- WRITE `00431b37` `895014` `mov dword ptr [eax + 0x14], edx`
- WRITE `00431b3a` `894818` `mov dword ptr [eax + 0x18], ecx`
- WRITE `00431b3d` `6689481c` `mov word ptr [eax + 0x1c], cx`
- WRITE `00431b41` `6689481e` `mov word ptr [eax + 0x1e], cx`
- WRITE `00431b45` `884820` `mov byte ptr [eax + 0x20], cl`
- WRITE `00431b48` `884824` `mov byte ptr [eax + 0x24], cl`
- WRITE `00431b4b` `884825` `mov byte ptr [eax + 0x25], cl`
- WRITE `00431b4e` `884826` `mov byte ptr [eax + 0x26], cl`
- WRITE `00431b51` `884827` `mov byte ptr [eax + 0x27], cl`
- WRITE `00431b54` `884828` `mov byte ptr [eax + 0x28], cl`
- WRITE `00431b57` `884829` `mov byte ptr [eax + 0x29], cl`
- WRITE `00431b5a` `89482c` `mov dword ptr [eax + 0x2c], ecx`
- WRITE `00431b5d` `894830` `mov dword ptr [eax + 0x30], ecx`
- WRITE `00431b60` `894834` `mov dword ptr [eax + 0x34], ecx`
- WRITE `00431b63` `894838` `mov dword ptr [eax + 0x38], ecx`
- WRITE `00431b66` `89483c` `mov dword ptr [eax + 0x3c], ecx`
- WRITE `00431b69` `895040` `mov dword ptr [eax + 0x40], edx`
- WRITE `00431b6c` `895044` `mov dword ptr [eax + 0x44], edx`
- WRITE `00431b6f` `894848` `mov dword ptr [eax + 0x48], ecx`
- WRITE `00431b72` `89484c` `mov dword ptr [eax + 0x4c], ecx`
- WRITE `00431b75` `894850` `mov dword ptr [eax + 0x50], ecx`
- WRITE `00431b78` `c7002c3a7e00` `mov dword ptr [eax], 0x7e3a2c`

说明：`0x431b20` 入口 `mov eax,ecx`（0x431b20）后，全部 24 条内存访问均为经 `[eax]` 或 `[eax+disp]` 的写入；末条 `0x431b78 c7002c3a7e00 mov dword ptr [eax],0x7e3a2c` 把首字段写成 `0x7e3a2c`。全函数无 `mov reg,[ecx]`/`mov reg,[esi]` 读取，无 vptr 间接调用，无 call 指令，也未把对象指针传出（无 push 参数、无 store 到外部）。

## 2. 0x431b20 窗口字节扫描（窗口 0x431b20..0x431f20，长度 0x300）

| 模式 | 含义 | 命中数 | 命中地址 |
|---|---|---:|---|
| c706b0167e00 | c706 写 0x7e16b0 | 0 | [] |
| c70668167e00 | c706 写 0x7e1668 | 0 | [] |
| c706b1167e00 | 错锚 c706 写 0x7e16b1 | 0 | [] |
| c70669167e00 | 错锚 c706 写 0x7e1669 | 0 | [] |
| c70600107e00 | 错锚 c706 写 0x7e1000 | 0 | [] |
| FF /r (call/jmp 间接候选) | 0xFF /2 或 /3 候选字节 | 0 | [] |

结论：窗口内 `c706` 写 `0x7e16b0`/`0x7e1668` 命中均为 0；错锚三个地址命中均为 0；FF 间接调用候选为 0。唯一首字段写入是 `c7002c3a7e00`（`mov [eax],0x7e3a2c`），操作数前缀为 `c700` 而非 `c706`。

## 3. 全 .text 中到 0x431b20 的直接 E8 调用点

- 总数：**3**
- 地址列表（最多 40）：0x47a9d3 0x47aa03 0x47aa33
- `0x47aa33` 是否命中：是
- 是否唯一：`0x47aa33` 是 `0x47aa30` **函数体内唯一** call；但全 .text 共有 3 个直接 E8 调用点（另两个为 0x47a9d3, 0x47aa03），因此不是全程序唯一调用点。

## 4. 0x47aa30 全指令与 ecx/esi/eax 传播表

函数边界标注：入口线性反汇编至首条 ret `0x47aa45`，共 8 条指令、0x16 字节。

| 地址 | 字节 | 助记符 | 操作数 | ecx | esi | eax |
|---|---|---|---|---|---|---|
| 0047aa30 | 56 | push | esi | - | - | - |
| 0047aa31 | 8bf1 | mov | esi, ecx | USE: 作为入口this源 | DEF: esi=ecx(入口this) | - |
| 0047aa33 | e8e870fbff | call | 0x431b20 | 未修改；仍为入口this | - | CALL返回eax（callee 内 eax=this） |
| 0047aa38 | c6465400 | mov | byte ptr [esi + 0x54], 0 | - | USE: 写 [esi+0x54] | - |
| 0047aa3c | c70668167e00 | mov | dword ptr [esi], 0x7e1668 | - | USE: 写 [esi]=0x7e1668 | - |
| 0047aa42 | 8bc6 | mov | eax, esi | - | USE: eax=esi | DEF: eax=esi(覆盖返回值) |
| 0047aa44 | 5e | pop | esi | - | USE: pop esi | - |
| 0047aa45 | c3 | ret |  | - | - | - |

- call 时 `ecx` 状态：**仍为入口 this**。`0x47aa30` 在 call 前只有 `push esi`、`mov esi,ecx`，没有任何指令改写 ecx。
- call 返回后 `eax` 是否在写 `[esi]` 前被使用：**否**。`0x47aa38` 与 `0x47aa3c` 均不引用 eax；eax 到 `0x47aa42` 才被 `mov eax,esi` 覆盖。
- 写后是否有 `[esi]` 读取：**无**。写 `[esi]` 之后只有 `mov eax,esi`（取对象指针本身）、`pop esi`、`ret`。
- `0x47aa38 mov byte [esi+0x54],0` 发生在 `0x47aa3c` 写 `[esi]` **之前**，不是写后使用。

## 5. 结论表（H1/H2/H3，不强行闭合）

| 假设 | 支持证据 | 仍缺证据 / 判定 |
|---|---|---|
| H1 同一函数内写后使用 | 无。`0x47aa30` 写 `[esi]=0x7e1668` 后未再读 `[esi]`；`eax=esi` 返回的是对象指针，不是表内容读取。 | **本轮不支持**；除非把“返回 this”算作对象使用，但那不构成读新表。 |
| H2 同一对象旧表→新表覆盖后由下游使用 | 新证据：`0x431b20` 被调用时 ecx=入口this，且 `0x431b78` 先把同一对象首字段写成 `0x7e3a2c`，随后 `0x47aa3c` 才覆盖为 `0x7e1668`。构成“同对象首字段旧值→新值”的字节级写入序列。 | 但 `0x431b20` 内**无** `[ecx]/[esi]` 读取、无 vptr 间接调用、无 `c706` 写 `0x7e1668/0x7e16b0`、无对象传出。因此“由 0x431b20 内部使用新表”这条 H2 路径被排除；仅有覆盖序列，不足以证明下游使用。 |
| H3 静态证据不足、写后首次使用在别处 | `0x47aa30` 内写后无读取；全 .text 到 `0x431b20` 仅 3 个 E8 调用点且都不读取该新表；`0x431b20` 窗口无 FF 间接调用。 | **保留**。缺证据缩小为：新表 `0x7e1668` 写后首次被他人读取/间接调用的静态定位（需扫对 `[obj]` 的读取及以该值为目标的 FF 间接调用）。 |

## 6. 正反控（同命令输出）

| 控制 | 地址 | 实测字节/结果 | 判定 |
|---|---|---|---|
| 正控 call | 0x47aa33 | e8e870fbff → E8 目标 0x431b20 | PASS |
| 正控写表 | 0x47aa3c | c70668167e00 | PASS |
| 正控 ret | 0x47aa45 | c3 | PASS |
| 反控错锚写 | 0x7e16b1 | c706 写命中 0 | PASS(0) |
| 反控错锚写 | 0x7e1669 | c706 写命中 0 | PASS(0) |
| 反控错锚写 | 0x7e1000 | c706 写命中 0 | PASS(0) |
| 反控错指令起点 | 0x431b21 | 解码为 00431b21 c183caff33c988 rol dword ptr [ebx - 0x36cc0036], 0x88；作为0x431b20入口起始指令的断言为假 | PASS(仅控制，不采信) |

## 7. 本轮相对 R422 新增的独立证据

1. `0x431b20` 全函数体实测：30 条指令 / 0x5f 字节，至 `0x431b7e ret`；全部 24 条内存访问均为 `[eax]`/`[eax+disp]` 写入，0 条内存读取，0 条 call。
2. `0x431b20` 首字段写入字节为 `c7002c3a7e00` → `mov [eax],0x7e3a2c`；这证明入口 `this` 对象在 `0x47aa30` 覆盖前已有旧首字段值，但不是 `0x7e1668`。
3. 全 .text 直接 E8 调用点枚举：总数 3，`0x47a9d3`/`0x47aa03`/`0x47aa33`；纠正“唯一调用”表述为“0x47aa30 函数体内唯一”。
4. `0x431b20` 窗口内 `c706` 写 `0x7e16b0/0x7e1668` = 0、FF 间接调用候选 = 0、三个错锚写命中 = 0。
5. `0x47aa30` 传播表确认 call 时 ecx 仍为入口 this，返回后 eax 在写 `[esi]` 前未被使用，写后也无 `[esi]` 读取。

注：以上均为静态字节/线性反汇编证据；未对 `0x7e1668`、`0x7e3a2c` 是否确为 C++ vtable 作符号或运行期推断，仅按首字段指针写入字节描述。
