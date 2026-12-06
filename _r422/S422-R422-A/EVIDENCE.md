# S422-R422-A　0x47aa30 内紧随两处调用的对象与 vptr 生命周期静态取证

## 0. 元信息（占位字段供主会话回填）

| 字段 | 值 |
|---|---|
| 任务编号 | S422-R422-A |
| 角色 / 家族 / provider / model | worker / hy4 / magpie-anthropic / work/cn:hy4flash-free |
| 申请轮次 | 80 |
| 实际轮次 | 4 |
| 实际耗时 | 2.13min |
| 是否 OVERTIME | 无 OVERTIME |
| 取证方式 | t628 静态取证，单条 python3 命令完成全部数字输出；未启动 gamemd.exe，未做运行期传播推断 |
| 证据文件 | `/home/t628/projects/ra2-campaign-forge/_r422/S422-R422-A/EVIDENCE.md` |

---

## 1. 取证纪律执行情况

- **一条命令完成全部取证**：sha256 校验、pefile 段表、0x47aa30 全函数反汇编、两个入口窗口逐指令解码、c706/ff 扫描、全 .text E8 调用点收集、正反控、H 定义检索，全部在同一次 `python3 - <<'PYEOF'` 调用中一次性输出。
- **sha256 校验通过**：实测 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`，与卡要求一致，FILESIZE = 4825360 字节。
- **ImageBase** = 0x400000，**EP** = 0x7cd80f。
- **detail=True 使用范围**：仅 0x47aa30 的 0x200 字节窗口与两个入口各 0xC0 字节窗口，均远小于 64KB；未对整段 .text 开 detail。E8 调用点用 `bytes` 线性扫描（struct.unpack_from），未常驻全量反汇编对象。
- **未派发子代理**，未触碰 `R14_COMMON` / `LEAD_LOCK` / `LEDGER` / `STATUS_BOARD` / `BOARD_ARCHIVE` / `_cards/`。

### 段表（pefile 实测）

| 段名 | RVA | VirtualSize | RawPtr | RawSize | VA |
|---|---|---|---|---|---|
| .text | 0x1000 | 0x3df38d | 0x1000 | 0x3e0000 | 0x401000 |
| .rdata | 0x3e1000 | 0x30074 | 0x3e1000 | 0x31000 | 0x7e1000 |
| .data | 0x412000 | 0x367be4 | 0x412000 | 0x6c000 | 0x812000 |
| .rsrc | 0x77a000 | 0x18128 | 0x47e000 | 0x19000 | 0xb7a000 |
| .detour | 0x793000 | 0x2718 | 0x497000 | 0x3000 | 0xb93000 |

注：锚点 0x7e1668 / 0x7e16b0 落在 .rdata（VA 0x7e1000 + 0x668 / 0x6b0），错锚 0x7e1000 恰为 .rdata 段基址。

---

## 2. 【关键前提否证】0x47aa30 内不存在对 0x43ad00 / 0x47af10 的调用

调度卡开局问题与区分观察假定 "0x47aa30 内部紧随 call 0x43ad00/0x47af10"。实测字节**不支持该前提**：

- `[2] SUMMARY calls` 实测：0x47aa30 函数体内**只有 1 处 call**，位于 0x47aa33，目标 **0x431b20**。
- `[4] E8 ... from_47aa30_window` 实测：全 .text 中 0x43ad00 的 85 个 E8 调用点、0x47af10 的 21 个 E8 调用点，**没有一个**落在 0x47aa30..0x47aa60 窗口内（均为 `[]`）。

因此本轮无法按卡面字面检验"紧随两处调用是否再次读写 [esi]"——该内部路径在静态字节层不存在。卡面点名的两个入口本轮仍按其要求做了完整入口窗口取证（第 4、5 节），但结论不能套回"0x47aa30 内部闭合"这一命题。需主会话核对 R420/R421 的调用点归属是否把 0x431b20 误记为 0x43ad00/0x47af10；**本证据不猜测符号名、不改写卡面**。

另需注意：0x47aa31 `mov esi,ecx` 之后 ecx 未被覆盖，0x47aa33 `call 0x431b20` 时 ecx 仍是入口 this。0x431b20 是否读取/改写该对象的 [esi] 属于深度 2，本卡未展开，列入缺证据清单（第 8 节）。

---

## 3. 0x47aa30 全函数逐指令反汇编（实测）

函数边界启发式：从 0x47aa30 线性解码至首条 ret 之后 4 字节；`first_ret` = 0x47aa45，`window_end` = 0x47aa4a，指令数 = 12。边界置信度 **medium**（线性扫描首 ret，非 prologue 推导；卡明确禁止把 prologue 近邻当精确边界，故仅标注启发式）。

| 地址 | 字节 | 助记符 | 操作数 | 标注 |
|---|---|---|---|---|
| 0x47aa30 | 56 | push | esi | — |
| 0x47aa31 | 8bf1 | mov | esi, ecx | ECX→ESI（this 入口来源） |
| 0x47aa33 | e8e870fbff | call | 0x431b20 | 唯一直接被调用者（非卡面点名的两个地址） |
| 0x47aa38 | c6465400 | mov | byte ptr [esi + 0x54], 0 | **W[esi]**（+0x54 字节清零；在写新表之前） |
| 0x47aa3c | c70668167e00 | mov | dword ptr [esi], 0x7e1668 | **W[esi]**（写新表锚点） |
| 0x47aa42 | 8bc6 | mov | eax, esi | EAX←ESI（返回同一对象） |
| 0x47aa44 | 5e | pop | esi | — |
| 0x47aa45 | c3 | ret | — | 首 ret |
| 0x47aa46 | 90 | nop | — | ret 后第 1 字节 |
| 0x47aa47 | 90 | nop | — | ret 后第 2 字节 |
| 0x47aa48 | 90 | nop | — | ret 后第 3 字节 |
| 0x47aa49 | 90 | nop | — | ret 后第 4 字节 |

实测汇总：
- `ecx_reload_from_esi` = **[]**（没有从 esi 回填 ecx）。
- `calls` = `[('0x47aa33', '0x431b20')]`（仅 1 处）。
- `esi_mem_access` = `[('0x47aa38','mov','byte ptr [esi + 0x54], 0'), ('0x47aa3c','mov','dword ptr [esi], 0x7e1668')]`：**两条都是写，没有任何 [esi] 读**。
- 写新表 0x47aa3c 之后到 ret 之间仅有 `mov eax,esi` / `pop esi` / `ret`，**写后首次使用不在本函数内**。

---

## 4. 0x43ad00 入口窗口逐指令取证（实测）

窗口 0xC0 字节，解码 19 条，首 ret = 0x43ad2e（`ret 8`），窗口字节数 192。函数边界置信度 **medium**（入口起线性解码至首 ret，非 prologue 精确边界）。

| 地址 | 字节 | 助记符 | 操作数 | 标注 |
|---|---|---|---|---|
| 0x43ad00 | 8b442404 | mov | eax, dword ptr [esp + 4] | 栈参数→eax |
| 0x43ad04 | 56 | push | esi | — |
| 0x43ad05 | 8bf1 | mov | esi, ecx | ECX→ESI（this 入 esi） |
| 0x43ad07 | 8b4c240c | mov | ecx, dword ptr [esp + 0xc] | 栈参数→ecx（非 this） |
| 0x43ad0b | 85c0 | test | eax, eax | — |
| 0x43ad0d | 8906 | mov | dword ptr [esi], eax | vptr 候选窗口内；**写** [esi]（参数为源） |
| 0x43ad0f | 894e04 | mov | dword ptr [esi + 4], ecx | REG(ECX/ESI)→MEM（ecx 来自 [esp+0xc] 参数） |
| 0x43ad12 | c6460800 | mov | byte ptr [esi + 8], 0 | 写对象字段 |
| 0x43ad16 | 7513 | jne | 0x43ad2b | — |
| 0x43ad18 | 85c9 | test | ecx, ecx | — |
| 0x43ad1a | 7e0f | jle | 0x43ad2b | — |
| 0x43ad1c | 51 | push | ecx | — |
| 0x43ad1d | e8f5e03800 | call | 0x7c8e17 | 直接调用（非间接） |
| 0x43ad22 | 83c404 | add | esp, 4 | — |
| 0x43ad25 | 8906 | mov | dword ptr [esi], eax | **写** [esi]（call 返回值为源） |
| 0x43ad27 | c6460801 | mov | byte ptr [esi + 8], 1 | 写对象字段 |
| 0x43ad2b | 8bc6 | mov | eax, esi | eax←esi |
| 0x43ad2d | 5e | pop | esi | — |
| 0x43ad2e | c20800 | ret | 8 | 首 ret |

判定（逐项）：
- **入口 ecx/esi 是否写入内存**：`ecx_esi_to_mem` = `['0x43ad0f']`，即仅 0x43ad0f 一处把寄存器值写入 [esi+4]，且源 ecx 来自 0x43ad07 的栈参数 [esp+0xc]，不是入口 this 本身。0x43ad0d / 0x43ad25 写 [esi]，源分别是栈参数 eax 与 call 返回值 eax。
- **是否作为 call [reg+off] 的 this**：`FFCALL` = `[]`，窗口内**没有** ff 间接调用；0x43ad1d 是直接 call 0x7c8e17。
- **入口 0x40 字节内是否出现 cmp [reg] / mov reg,[reg] 读 vptr**：`vptr_read_cand_0x40` = `['0x43ad0d','0x43ad0f','0x43ad12','0x43ad25','0x43ad27']`，但这些指令全部是**写内存**（mov [esi...], reg/imm），没有一条 `mov reg,[esi]` 或 `cmp [esi]`。故真实读 vptr = **0 处**。标注为候选仅因操作数含 [esi]，已逐条人工排除。
- **是否涉及 0x7e16b0 / 0x7e1668**：`direct_anchor_operand` = `[]`（立即数操作数与 mem.disp 均无锚点）；`C706 ANCHOR` = `[]`，`WRONG` = `[]`。结论：**不涉及**两个锚点的直接或寄存器传入访问（本窗口内）。

---

## 5. 0x47af10 入口窗口逐指令取证（实测）

窗口 0xC0 字节，解码 31 条（含首 ret 之后的窗口指令，下表列至首 ret 0x47af50），首 ret = 0x47af50（`ret 8`），窗口字节数 192。函数边界置信度 **medium**。

| 地址 | 字节 | 助记符 | 操作数 | 标注 |
|---|---|---|---|---|
| 0x47af10 | 53 | push | ebx | — |
| 0x47af11 | 56 | push | esi | — |
| 0x47af12 | 57 | push | edi | — |
| 0x47af13 | 8bf1 | mov | esi, ecx | ECX→ESI（this 入 esi） |
| 0x47af15 | e8a676fbff | call | 0x4325c0 | 直接调用 |
| 0x47af1a | 8b5c2410 | mov | ebx, dword ptr [esp + 0x10] | 栈参数 |
| 0x47af1e | 85db | test | ebx, ebx | — |
| 0x47af20 | 750b | jne | 0x47af2d | — |
| 0x47af22 | 8b06 | mov | eax, dword ptr [esi] | **读 vptr**（mov reg,[esi]） |
| 0x47af24 | 53 | push | ebx | — |
| 0x47af25 | 53 | push | ebx | — |
| 0x47af26 | 6a02 | push | 2 | — |
| 0x47af28 | 8bce | mov | ecx, esi | **ecx=esi 作 this** |
| 0x47af2a | ff5040 | call | dword ptr [eax + 0x40] | **间接虚调用**（vptr+0x40） |
| 0x47af2d | 8a4654 | mov | al, byte ptr [esi + 0x54] | 读对象 +0x54 字节 |
| 0x47af30 | 8b7c2414 | mov | edi, dword ptr [esp + 0x14] | 栈参数 |
| 0x47af34 | 84c0 | test | al, al | — |
| 0x47af36 | 751b | jne | 0x47af53 | — |
| 0x47af38 | 83ff02 | cmp | edi, 2 | — |
| 0x47af3b | 7416 | je | 0x47af53 | — |
| 0x47af3d | 8b16 | mov | edx, dword ptr [esi] | **读 vptr**（mov reg,[esi]） |
| 0x47af3f | 53 | push | ebx | — |
| 0x47af40 | 8bce | mov | ecx, esi | **ecx=esi 作 this** |
| 0x47af42 | ff5208 | call | dword ptr [edx + 8] | **间接虚调用**（vptr+8） |
| 0x47af45 | 57 | push | edi | — |
| 0x47af46 | 8bce | mov | ecx, esi | **ecx=esi 作 this** |
| 0x47af48 | e82370fbff | call | 0x431f70 | 直接调用 |
| 0x47af4d | 5f | pop | edi | — |
| 0x47af4e | 5e | pop | esi | — |
| 0x47af4f | 5b | pop | ebx | — |
| 0x47af50 | c20800 | ret | 8 | 首 ret |

判定（逐项）：
- **入口 ecx/esi 是否写入内存**：`ecx_esi_to_mem` = `[]`，窗口内**没有**把 ecx/esi 寄存器值写入内存（0x47af48 的 `mov ecx,esi` 是寄存器→寄存器，非写内存）。
- **是否作为 call [reg+off] 的 this**：**是**。0x47af28 `mov ecx,esi` → 0x47af2a `call [eax+0x40]`；0x47af40 `mov ecx,esi` → 0x47af42 `call [edx+8]`；0x47af46 `mov ecx,esi` → 0x47af48 直接 call 0x431f70。三处均以 esi（入口 ecx）为 this。
- **入口 0x40 字节内是否出现 cmp [reg] / mov reg,[reg] 读 vptr**：`vptr_read_cand_0x40` = `['0x47af22','0x47af2d','0x47af3d']`，逐条核实：0x47af22 与 0x47af3d 是真实 `mov reg,[esi]` 读 vptr（各 1 处）；0x47af2d 是读对象字节 [esi+0x54]，非 vptr。故 **vptr 读 = 2 处**。
- **是否涉及 0x7e16b0 / 0x7e1668**：`direct_anchor_operand` = `[]`，`C706 ANCHOR` = `[]`，`WRONG` = `[]`。该入口**读到的 [esi] 值在静态层未绑定任何锚点常数**；若 esi 指向的对象此前被写 0x7e1668，则读值为新表——此属运行期传播推断，卡禁止，本证据**不做该推断**。静态可确认的只有"读 [esi] + call [vptr+off]"这一形态存在。

---

## 6. c706 写锚点与 ff 间接 call 模式扫描（实测）

| 入口 | C706 全部 | 命中 0x7e16b0/0x7e1668 | 错锚 0x7e16b1/0x7e1669/0x7e1000 | FF 间接 call |
|---|---|---|---|---|
| 0x43ad00 | `[]` | `[]` | `[]` | `[]` |
| 0x47af10 | `[]` | `[]` | `[]` | `0x47af2a (modrm 0x50)`, `0x47af42 (0x52)`, `0x47af5a (0x57)`, `0x47af8f (0x15)` |

说明：
- FF 扫描覆盖整个 0xC0 窗口（非仅首 ret 之前），故 0x47af5a / 0x47af8f 是首 ret 之后的窗口内字节，标注时已区分；首 ret 之前的真实间接调用只有 0x47af2a 与 0x47af42。
- `modrm 0x57` 对应 `call edi`（ff d7 类寄存器间接），`0x15` 对应 `call [disp32]`（ff 15 类绝对间接），均在首 ret 之后，不属本卡入口路径。
- 两个入口窗口内 `c706 <imm32>` 形态写锚点命中 **0**，错锚命中 **0**。

---

## 7. 全 .text 直接 E8 调用点收集（实测）

| 目标 | 调用点总数 | 前 40 个地址 | 来自 0x47aa30 窗口 |
|---|---|---|---|
| 0x43ad00 | **85** | 0x410d48, 0x426949, 0x43722d, 0x4372ed, 0x45eb95, 0x4654c6, 0x4739ff, 0x473a3f, 0x473a8f, 0x473cee, 0x473e0e, 0x473e9e, 0x473f54, 0x4a69cc, 0x4ad374, 0x4ad407, 0x4ad4ba, 0x4ad56d, 0x4ad620, 0x4ad6cb, 0x4ad966, 0x4aeef6, 0x4aefb1, 0x4b6ddd, 0x4b7a16, 0x4b8138, 0x4b81b7, 0x4b8326, 0x526ede, 0x52701b, 0x52ff3b, 0x53d3c0, 0x552dc8, 0x55cdbe, 0x5b74de, 0x5bb454, 0x5e7ad9, 0x5e839b, 0x5fd323, 0x5fd3c5 | `[]` |
| 0x47af10 | **21** | 0x765098, 0x7650c8, 0x76517e, 0x765249, 0x765279, 0x765339, 0x765498, 0x7654c8, 0x76553e, 0x765597, 0x7655c8, 0x76957a, 0x769b3b, 0x769b5f, 0x778786, 0x778a7b, 0x779875, 0x779a85, 0x779cd5, 0x779f55, 0x77a127（全部 21 个已列） | `[]` |

说明（不做运行期传播推断）：
- 0x43ad00 的 85 个调用点分布广泛（0x410d48..0x5fd3c5+），0x47af10 的 21 个调用点集中在 0x765098..0x77a127 区间。
- **两处调用既不在 0x47aa30 内，也不是"来自该对象的唯一路径"**——它们是全局分布的多入口函数；本轮只证明不存在来自 0x47aa30 的直接 E8 路径，不证明该对象是否经其他函数间接流入（那需要运行期传播或深度 2 静态链，超出本卡）。
- 0x47aa30 内唯一的直接调用 0x431b20 未在本卡展开（见第 8 节缺证据清单）。

---

## 8. 正反控（同命令实测）

**正控（全部命中）**：
- `0x47aa3c` → `c70668167e00 | mov dword ptr [esi], 0x7e1668` ✔（写新表锚点）
- `0x47aa42` → `8bc6 | mov eax, esi` ✔（返回同一对象）
- `0x47aa45` → `c3 | ret` ✔（首 ret）

**反控（错锚命中 0）**：
- 0x7e16b1：`c706` 写命中 **0**
- 0x7e1669：`c706` 写命中 **0**
- 0x7e1000：`c706` 写命中 **0**
（两个入口窗口的 `WRONG` 列表均为 `[]`；错锚 0x7e1000 为 .rdata 段基址，见第 1 节段表。）

---

## 9. 结论表（H1/H2/H3 按本卡正文语境）

| 假设 | 本轮是否支持 | 依据 | 强制边界 |
|---|---|---|---|
| **H1**（入口 esi 来自 ecx；写新表；返回同一对象；写后即在同函数内使用） | **部分支持 / 部分否证** | 正控 0x47aa3c/0x47aa42/0x47aa45 全部命中，esi←ecx（0x47aa31）、eax←esi（0x47aa42）成立；但 0x47aa3c 之后到 ret **无任何 [esi] 读**，"同函数内写后使用"被否证 | 不把部分支持写成整体成立 |
| **H2**（同一对象先写旧表再写新表，且写后首次使用在 0x47aa30 内部闭合） | **本轮不支持内部闭合** | 0x47aa30 内**没有**对 0x43ad00/0x47af10 的调用（唯一 call 是 0x431b20），两个目标的 85+21 个 E8 调用点均不在该窗口；0x47aa30 写新表后无任何 [esi] 读或二次写；0x43ad00 虽写 [esi] 但源是参数/返回值且无锚点、无 ff 间接 call；0x47af10 虽有 vptr 读+间接 call，但不在该对象的调用链上（静态无 E8 证据） | **不强行裁定**；只排除"卡面所述内部两调用闭合路径"，不等于排除一切 H2 形态 |
| **H3**（新表 0x7e1668 的写后首次使用在调用者之外） | **保留** | 0x47aa3c 写新表后本函数内不再读 [esi]；R420/R421 给出的 13 个直接调用者在 call 后首次后续 call 前未使用 eax（本轮未重算该 13 项，引用前轮结论）；首次使用必须到调用者之外寻找 | **H3 边界继续保留**，本轮未追踪调用者之外的传播，不得写成"H3 成立" |

**关键警示**：卡面开局前提（0x47aa30 内紧随 call 0x43ad00/0x47af10）被实测否证。基于该前提的"若两处调用只处理局部状态则推到调用者之外"这一分叉**在本轮无法按字面执行**；实际事实是 0x47aa30 内唯一调用为 0x431b20。建议主会话优先核对 R420/R421 的调用点归属。

---

## 10. 仍缺证据清单

1. **0x431b20 函数体**（0x47aa30 内唯一直接被调用者）：是否读取 [esi] / 写回 [esi] / 调用 0x43ad00 或 0x47af10（深度 2）。本卡未展开，是闭合 H2 的最直接下一步。注意 0x47aa33 调用时 ecx 仍为入口 this（0x47aa31 后未被覆盖）。
2. **0x7e1668 表在全 .text 的读取站点**：本卡只扫了两个入口窗口的 c706 写与锚点操作数，未做全 .text 对该锚点的 mov reg,[mem] / cmp [mem] 读取普查。
3. **13 个直接调用者的调用后传播**：R420/R421 的前轮结论本轮未复算；若需闭合 H3，须对这 13 个站点逐个追踪 eax 的后续使用与对象传递。
4. **0x47af10 的 21 个 E8 调用点的 this 来源**：集中在 0x765xxx..0x77axxx，其 ecx 是否源于 0x47aa30 返回的对象，本卡未追踪（禁止运行期推断）。
5. **函数边界精确性**：0x47aa30 的 21 字节首 ret 边界为线性解码启发式（confidence=medium），两个入口窗口同为 medium；若存在更早的 ret 或异常分支边界，需以符号表/prologue 交叉验证。本证据未猜测任何符号名或类名。

---

## 11. 证据完整性自检

- 全部数字来自**一条** python3 命令的一次输出（`[0]`..`[6]` 标签齐全）。
- 未启动 gamemd.exe，未做 Win32/DirectDraw 注入，未运行期推断。
- 未修改任何业务/门禁/台账/四件套文件；仅写本证据文件。
- 所有锚点命中/错锚均实测为 0 或非 0，无预估数字。
- 保留 H3 边界，未强行裁定 H2。
