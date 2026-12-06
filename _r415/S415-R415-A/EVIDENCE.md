# R415 Card A · 兄弟虚表 0x7ea5c4 结构与 0xa83d10 对象布局静态取证（EVIDENCE）

- 任务编号：R415-CARD-A；角色=executor，家族=hy4，provider=magpie-anthropic，model=work/cn:hy4flash-free
- 取证性质：t628 纯静态取证。未启动 gamemd.exe，未做运行期推断，未猜测任何符号名或类名。
- 唯一产物：本文件。未修改 R14_COMMON / LEAD_LOCK / LEDGER / STATUS_BOARD / BOARD_ARCHIVE。
- 取证方式：一条 python3 脚本一次完成全部 8 项（检索/统计/sha256/正反控），未逐条单点命令；全节扫描只用纯字节查找，仅命中地址开 capstone detail=True，无整段 .text detail 解码。

---

## 0. 结论（先给裁定，数字均为实测）

**裁定：否定 H1（独立虚表 / 多继承子对象）与 H3（证据不足），支持 H2 的事实内核并修正其措辞。**

`0x7ea5c4` **不是独立虚表**：它精确等于 `0x7ea584 + 0x40`，是 `0x7ea584` 同一张连续函数指针数组**从第 16 槽起的尾部子数组**；两表共享同一终止点 `0x7ea5e0`（尾部 7 个函数槽物理重叠），`.data/.rdata` 中两地址均无 4 字节对齐引用。它也不是"数据漂浮"：从 `0x7ea5c4` 起的 7 个槽是真实 `.text` 函数指针且 `0x7ea5c4` 作为**虚表写回立即数**在 `.text` 中出现 7 处（含 `c705`/`c706` 两种写 vptr 模式），即运行期确实存在"把 vptr 设成 0x7ea5c4（表尾入口）"的代码路径。

**关于第二个 vptr 写点：在 0x4e7e50–0x4e7e90 构造函数窗口内只有一个 vptr 写点 `0x4e7e58`（写 0x7ea584 → [0xa83d24]），不存在写 0x7ea5c4 的第二写点**；但全 `.text` 另有 6 处写 0x7ea5c4 的指令（其中 2 处 `c706` 为自写 vptr 模式），首槽函数 `0x4ef4e0` 与 `0x4ef940` 完全同形（均 `mov [esi], <self>`）。因此 `0x7ea5c4` 更适合定性为**同一对象/同类对象的同一单虚表被以不同入口地址写回**（表尾自写 vptr / 虚表入口漂移），而非多继承第二 vptr。

**正控 POS3（0x7ea5c4 连续函数槽 ≥ 8）实测不成立：仅 7 槽。** 按卡要求如实记录并换用等强度判据（见 §7）：错锚反控为 0 槽、物理重叠 7 槽、`.text` 7 处立即数写回、首槽函数同形且自写 vptr，证据强度不依赖该未达标阈值。

---

## 1. 文件与 PE 节表校验

| 项 | 实测值 | 判定 |
| --- | --- | --- |
| 文件 | `/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe` | — |
| file_size | `0x49a110` | — |
| file_sha256 | `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` | **MATCH** |
| ImageBase | `0x400000` | 符合预期 |
| .text VA / raw_off / raw_size / virtual_size | `0x401000` / `0x1000` / `0x3e0000` / `0x3df38d` | — |
| .text sha256（raw_size `0x3e0000` 全量） | `c0368a179f6e1a0f85bf94ebeb3a3e62efc8b1a2000abe164e5e1c61714eb738` | **MATCH** |
| .text sha256（virtual_size `0x3df38d`） | `bf9d56aea20a9e52432bbc152e8ff08d334712955e2689455770b8333779908e` | MISMATCH（口径差异，raw 口径符合预期） |

其它节（供 VA→file offset 换算）：`.rdata` VA `0x7e1000` raw `0x3e1000` size `0x31000`；`.data` VA `0x812000` raw `0x412000` size `0x6c000`；`.rsrc` VA `0xb7a000` raw `0x47e000`；`.detour` VA `0xb93000` raw `0x497000`。

---

## 2. 构造函数窗口 0x4e7e50–0x4e7e90（capstone detail=True，逐条）

```
0x4e7e50 a1283da800        mov eax, dword ptr [0xa83d28]
0x4e7e55 53                push ebx
0x4e7e56 33db              xor ebx, ebx
0x4e7e58 c705243da80084a57e00  mov dword ptr [0xa83d24], 0x7ea584
0x4e7e62 3bc3              cmp eax, ebx
0x4e7e64 7417              je 0x4e7e7d
0x4e7e66 381d313da800      cmp byte ptr [0xa83d31], bl
0x4e7e6c 740f              je 0x4e7e7d
0x4e7e6e 50                push eax
0x4e7e6f e8c90c2e00        call 0x7c8b3d
0x4e7e74 83c404            add esp, 4
0x4e7e77 891d283da800      mov dword ptr [0xa83d28], ebx
0x4e7e7d 881d313da800      mov byte ptr [0xa83d31], bl
0x4e7e83 891d2c3da800      mov dword ptr [0xa83d2c], ebx
0x4e7e89 5b                pop ebx
0x4e7e8a c3                ret
0x4e7e8b..0x4e7e8f         90 ×5 (nop 填充)
```

**窗口内 vptr 写点清单（仅 1 处）：**

| 地址 | 字节 | 目的操作数 | 写入立即数 | 说明 |
| --- | --- | --- | --- | --- |
| `0x4e7e58` | `c705243da80084a57e00` | `[0xa83d24]`（mem, base=0, index=0, scale=1, disp32=`0xa83d24`） | `0x7ea584` | `mov dword ptr [0xa83d24], 0x7ea584`；无 rel32（直接 disp32 寻址，非 EIP 相对）；与 R414 一致 |

**窗口内未发现写 `0x7ea5c4` 的指令。** 正控 POS1：`bytes@0x4e7e58[0:10] == c705243da80084a57e00` → MATCH。

窗口内对象布局线索（不猜测符号/类名，仅列地址）：`0xa83d24` 写 vptr；`0xa83d28` 先读入 eax 后在分支里清零；`0xa83d2c` 清零；`0xa83d31`（byte）清零；`0x7c8b3d` 为窗口内唯一 call 目标。

---

## 3. 函数槽扫描（每 4 字节小端；函数判据 `.text` [0x401000, 0x7df38d) 或 `0x802xxx` thunk）

### 3.1 目标 0x7ea5c4（读 0x100 字节，64 words）

- **连续有效函数槽 = 7**（`0x7ea5c4`–`0x7ea5dc`）
- 终止后第一个非函数槽 dword：`0x00000000` @ `0x7ea5e0`
- 前 32 槽实测：

```
[ 0] 0x7ea5c4 0x4ef4e0 .text      [ 1] 0x7ea5c8 0x4e9200 .text
[ 2] 0x7ea5cc 0x4e9240 .text      [ 3] 0x7ea5d0 0x4e92f0 .text
[ 4] 0x7ea5d4 0x4e9320 .text      [ 5] 0x7ea5d8 0x4e9360 .text
[ 6] 0x7ea5dc 0x4e82e0 .text      [ 7] 0x7ea5e0 0x0 NONFUNC  ← 终止
[ 8] 0x7ea5e4 0x404e0000 NONFUNC  [ 9] 0x7ea5e8 0xa2529d39 NONFUNC
[10] 0x7ea5ec 0x3f91df46 NONFUNC  [11] 0x7ea5f0 0x802510 thunk802
[12] 0x7ea5f4 0x4f2810 .text      [13] 0x7ea5f8 0x8025c0 thunk802
[14] 0x7ea5fc 0x4f2830 .text      [15] 0x7ea600 0x802578 thunk802
[16] 0x7ea604 0x4f2bb0 .text      [17] 0x7ea608 0x4f28e0 .text
[18] 0x7ea60c 0x4f2a60 .text      [19] 0x7ea610 0x4f2850 .text
[20] 0x7ea614 0x4f2b10 .text      [21] 0x7ea618 0x4f2880 .text
[22] 0x7ea61c 0x4f28a0 .text      [23] 0x7ea620 0x802638 thunk802
[24] 0x7ea624 0x4f2b60 .text      [25] 0x7ea628 0x4f28e0 .text
[26] 0x7ea62c 0x4f2920 .text      [27] 0x7ea630 0x4f29d0 .text
[28] 0x7ea634 0x4f2a00 .text      [29] 0x7ea638 0x4f2a40 .text
[30] 0x7ea63c 0x4f28a0 .text      [31] 0x7ea640 0x802608 thunk802
```

### 3.2 对照 0x7ea584（R414 表，同口径）

- **连续有效函数槽 = 23**（`0x7ea584`–`0x7ea5dc`）
- 终止后第一个非函数槽 dword：`0x00000000` @ `0x7ea5e0`
- 前 32 槽实测：

```
[ 0] 0x7ea584 0x4ef940 .text      [ 1] 0x7ea588 0x4ea2a0 .text
[ 2] 0x7ea58c 0x4ea2e0 .text      [ 3] 0x7ea590 0x4ea390 .text
[ 4] 0x7ea594 0x4ea3c0 .text      [ 5] 0x7ea598 0x4ea400 .text
[ 6] 0x7ea59c 0x4e8530 .text      [ 7] 0x7ea5a0 0x8024b0 thunk802
[ 8] 0x7ea5a4 0x4ef530 .text      [ 9] 0x7ea5a8 0x4e9200 .text
[10] 0x7ea5ac 0x4e9380 .text      [11] 0x7ea5b0 0x4e8290 .text
[12] 0x7ea5b4 0x4e9430 .text      [13] 0x7ea5b8 0x4e82c0 .text
[14] 0x7ea5bc 0x4e82e0 .text      [15] 0x7ea5c0 0x8024e0 thunk802
[16] 0x7ea5c4 0x4ef4e0 .text      [17] 0x7ea5c8 0x4e9200 .text
[18] 0x7ea5cc 0x4e9240 .text      [19] 0x7ea5d0 0x4e92f0 .text
[20] 0x7ea5d4 0x4e9320 .text      [21] 0x7ea5d8 0x4e9360 .text
[22] 0x7ea5dc 0x4e82e0 .text      [23] 0x7ea5e0 0x0 NONFUNC  ← 终止
[24] 0x7ea5e4 0x404e0000 NONFUNC  [25] 0x7ea5e8 0xa2529d39 NONFUNC
[26] 0x7ea5ec 0x3f91df46 NONFUNC  [27] 0x7ea5f0 0x802510 thunk802
[28] 0x7ea5f4 0x4f2810 .text      [29] 0x7ea5f8 0x8025c0 thunk802
[30] 0x7ea600 0x802578 thunk802   [31] 0x7ea604 0x4f2bb0 .text
```

### 3.3 关键集合关系（实测推导，非预估）

- `0x7ea5c4 - 0x7ea584 = 0x40 = 16 * 4`，即目标地址精确落在对照表第 16 槽。
- `0x7ea584` 的第 16–22 槽 = `0x7ea5c4` 的第 0–6 槽（7 个槽逐一相同：0x4ef4e0 / 0x4e9200 / 0x4e9240 / 0x4e92f0 / 0x4e9320 / 0x4e9360 / 0x4e82e0）。
- 两表终止于**同一地址** `0x7ea5e0`（同一 dword `0x0`）。
- 因此 `0x7ea5c4` 起 7 槽是 `0x7ea584` 23 槽数组的真后缀，`0x7ea5c4` 之后第 8 槽已越出数组终止点——这解释了 POS3=7 < 8 的结构性原因，不是采样不足。

---

## 4. 首槽及前 4 槽函数入口反汇编（仅命中地址，detail=True，每处 4 条）

### 0x7ea584 表

```
-- [0] 0x7ea584 -> 0x4ef940 (.text)
      0x4ef940 56              push esi
      0x4ef941 8bf1            mov esi, ecx
      0x4ef943 8b4604          mov eax, dword ptr [esi + 4]
      0x4ef946 c70684a57e00    mov dword ptr [esi], 0x7ea584   ← 自写 vptr，同源回写
-- [1] 0x7ea584 -> 0x4ea2a0 (.text)
      0x4ea2a0 53              push ebx
      0x4ea2a1 56              push esi
      0x4ea2a2 8b7108          mov esi, dword ptr [ecx + 8]
      0x4ea2a5 57              push edi
-- [2] 0x7ea584 -> 0x4ea2e0 (.text)
      0x4ea2e0 53              push ebx
      0x4ea2e1 55              push ebp
      0x4ea2e2 8b6c240c        mov ebp, dword ptr [esp + 0xc]
      0x4ea2e6 56              push esi
-- [3] 0x7ea584 -> 0x4ea390 (.text)
      0x4ea390 53              push ebx
      0x4ea391 56              push esi
      0x4ea392 8bf1            mov esi, ecx
      0x4ea394 33db            xor ebx, ebx
```

### 0x7ea5c4 表

```
-- [0] 0x7ea5c4 -> 0x4ef4e0 (.text)
      0x4ef4e0 56              push esi
      0x4ef4e1 8bf1            mov esi, ecx
      0x4ef4e3 8b4604          mov eax, dword ptr [esi + 4]
      0x4ef4e6 c706c4a57e00    mov dword ptr [esi], 0x7ea5c4   ← 自写 vptr，回写表尾入口
-- [1] 0x7ea5c4 -> 0x4e9200 (.text)
      0x4e9200 53              push ebx
      0x4e9201 56              push esi
      0x4e9202 8b7108          mov esi, dword ptr [ecx + 8]
      0x4e9205 57              push edi
-- [2] 0x7ea5c4 -> 0x4e9240 (.text)
      0x4e9240 53              push ebx
      0x4e9241 55              push ebp
      0x4e9242 8b6c240c        mov ebp, dword ptr [esp + 0xc]
      0x4e9246 56              push esi
-- [3] 0x7ea5c4 -> 0x4e92f0 (.text)
      0x4e92f0 53              push ebx
      0x4e92f1 56              push esi
      0x4e92f2 8bf1            mov esi, ecx
      0x4e92f4 33db            xor ebx, ebx
```

**判读：** 两表首槽函数逐指令同形（仅立即数不同：`0x7ea584` vs `0x7ea5c4`），都是"读 [esi+4] → 回写 [esi] = 自身 vt 值"的 vptr 自写模式；第 1–3 槽也逐条同形（push ebx / push esi / mov esi,[ecx+8] …）。这不是两个不同接口/多继承子对象的虚表形态，而是**同一族虚表实现的入口地址漂移**（函数体复制，仅回写常量不同）。未猜测函数/类符号名。

---

## 5. RTTI / ??_7 特征检索（各取前后 0x20 字节上下文）

### 0x7ea5c4 上下文（0x7ea5a4–0x7ea5e4）

```
bytes: 30f54e0000924e0080934e0090824e0030944e00c0824e00e0824e00e0248000e0f44e0000924e0040924e00f0924e0020934e0060934e00e0824e0000000000
ascii: 0.N...N...N...N.0.N...N...N..$....N...N.@.N...N. .N.`.N...N.....
```

- `??_7`：**未命中**；`type_info`：**未命中**；`??_C`：**未命中**；`.?AV`：**未命中**。

### 0x7ea584 上下文（0x7ea564–0x7ea5a4）

```
bytes: 1092420040824e0050824e007092420060824e000024800070824e004824800040f94e00a0a24e00e0a24e0090a34e00c0a34e0000a44e0030854e00b0248000
ascii: ..B.@.N.P.N.p.B.`.N..$..p.N.H$..@.N...N...N...N...N...N.0.N..$..
```

- `??_7`：**未命中**；`type_info`：**未命中**；`??_C`：**未命中**；`.?AV`：**未命中**。

**判读：** 两处均无 RTTI/??_7/vftable 构造符特征，符合 R414 对 `0x7ea584` 的"纯虚表"定性；`0x7ea5c4` 亦无类型信息槽（无 `type_info*` 紧邻槽），不构成带 RTTI 的独立类虚表证据。

---

## 6. 交叉引用穷举

### 6.1 `.data` / `.rdata` 中 4 字节小端对齐引用

| 目标 | 数量 | 前 20 个地址 |
| --- | --- | --- |
| `0x7ea5c4` | **0** | （空） |
| `0x7ea584` | **0** | （空） |
| `0x7ea5c5`（错锚反控） | **0** | （空） |
| `0x7ea585`（错锚反控） | **0** | （空） |

说明：两地址都不是静态数据指针（既不在 `.data/.rdata` 作为 dword 出现），而是纯代码立即数写回常量；错锚 `0x7ea5c5` 引用数为 0，满足反控 NEG3。

### 6.2 `.text` 中 imm32 字节序列出现（全量 raw 扫描，列前 20 个；这里是全部）

**`0x7ea5c4`（c4 a5 7e 00）共 7 处：**

| 出现位置 | 前后 8 字节窗口 | 形态判读 |
| --- | --- | --- |
| `0x4e7f7e` | `33dbc705a8418b00c4a57e003bc37417` | `c705 imm32 disp32`：写 `[0x8b41a8]` = `0x7ea5c4` |
| `0x4e7ffe` | `33dbc705c8408b00c4a57e003bc37417` | `c705 imm32 disp32`：写 `[0x8b40c8]` = `0x7ea5c4` |
| `0x4ef4e8` | `568bf18b4604c706c4a57e0085c07417` | `c706 [esi]` 自写 vptr（首槽函数体中） |
| `0x4ef538` | `568bf18b4604c706c4a57e0085c07417` | `c706 [esi]` 自写 vptr（同形函数） |
| `0x4f781b` | `5e588b463cc74638c4a57e003bc37411` | `cmp eax, 0x7ea5c4`（`3bc3` 前导，比较/分派） |
| `0x51065a` | `460c0188560dc706c4a57e0074248b4c` | `c706 [esi]` 自写 vptr |
| `0x6e4dae` | `33dbc70520e7b000c4a57e003bc37417` | `c705 imm32 disp32`：写 `[0xb0e720]` = `0x7ea5c4` |

**`0x7ea584`（84 a5 7e 00）共 3 处：**

| 出现位置 | 前后 8 字节窗口 | 形态判读 |
| --- | --- | --- |
| `0x4e7e5e` | `33dbc705243da80084a57e003bc37417` | 即 `0x4e7e58` 指令的 imm32 部分，写 `[0xa83d24]` |
| `0x4ef948` | `568bf18b4604c70684a57e0085c07417` | `c706 [esi]` 自写 vptr |
| `0x7213e8` | `568bf18b4604c70684a57e0085c07417` | `c706 [esi]` 自写 vptr |

**判读：** `0x7ea5c4` 不是漂浮数据——它被 7 处代码用作 vptr 写/比较常量，其中 `0x4e7f7e`、`0x4e7ffe`、`0x6e4dae` 是向全局对象槽（`0x8b41a8` / `0x8b40c8` / `0xb0e720`）写 `0x7ea5c4` 的第二类 vptr 写点（**不在 0x4e7e50–0x4e7e90 窗口内**）；`c706` 三处是自写 vptr 模式；`0x4f781b` 是比较分派。注意：这些是 imm32 字节出现点，除 `0x4ef4e6`/`0x4ef946` 已在 §4 用 detail 逐条确认外，其余仅按字节窗口模式判读（未逐条 detail 解码），不把"窗口形态判读"冒充为完整指令解码。

---

## 7. 正控 / 反控与等强度替代判据

| 编号 | 判据 | 实测 | 结论 |
| --- | --- | --- | --- |
| POS1 | `0x4e7e58` 字节 = `c705243da80084a57e00` | MATCH | 通过 |
| POS2 | `0x7ea584` 连续函数槽 ≥ 23 | 23 | 通过 |
| POS3 | `0x7ea5c4` 连续函数槽 ≥ 8 | **7** | **未达标（如实记录）** |
| NEG1 | 错锚 `0x7ea5c5` 连续槽 ≤ 2 | 0（首 dword `0x4ef4` NONFUNC） | 通过 |
| NEG2 | 错锚 `0x7ea585` 连续槽 ≤ 2 | 0（首 dword `0xa0004ef9` NONFUNC） | 通过 |
| NEG3 | `.data/.rdata` 对 `0x7ea5c5` 的 4 字节引用 = 0 | 0 | 通过 |

**POS3 未达标的等强度替代判据（均为实测）：**

1. `0x7ea5c4 = 0x7ea584 + 0x40`，其 7 个槽与 `0x7ea584` 的第 16–22 槽**逐值相同**，且两表终止于同一 `0x7ea5e0`——这是"后缀子数组"的结构性证据，POS3 要求的第 8 槽物理上已越过终止点，故阈值 8 不适用于本结构。
2. 错锚 `+1`（`0x7ea5c5`、`0x7ea585`）连续槽均为 **0**，排除"任意对齐都可凑出函数数组"的偶然性。
3. `.text` 中 `0x7ea5c4` imm32 出现 **7 处**（含 3 处 `c705` 写全局、3 处 `c706` 自写 vptr、1 处比较），证明该入口地址是活跃代码常量而非漂浮。
4. 首槽函数 `0x4ef4e0` 与 `0x4ef940` 逐指令同形，均自写 vptr，说明是同一实现的入口漂移而非不同接口虚表。

---

## 8. 假设裁定与排除理由

### H1（`0x7ea5c4` 是独立纯虚表，与 `0x7ea584` 分别写入同一对象不同 vptr 槽 / 多继承子对象）——**排除**

- 两表不是独立数组：`0x7ea5c4 = 0x7ea584 + 16*4`，7 个槽物理重叠且共享终止 `0x7ea5e0`；H1 要求"各有连续函数槽"的独立表，实测是同一数组的后缀。
- 目标槽数 7 < H1 正控阈值 8，且第 8 槽已是数组外 `0x0`。
- 构造函数窗口 `0x4e7e50–0x4e7e90` 内**只有一个** vptr 写点（写 `0x7ea584`），不存在"同一构造函数写两个 vptr"的多继承证据。写 `0x7ea5c4` 的指令在别的函数（`0x4e7f7e` 等），且写入目标是 `0x8b41a8`/`0x8b40c8`/`0xb0e720` 等其它全局槽，不是 `0xa83d24+4`。
- 两表首槽函数逐指令同形（仅回写常量不同），不是多继承两个不同接口的虚表形态。
- 两表上下文均无 `??_7` / `type_info` / `.?AV` 特征，无 RTTI 支撑独立类。

### H2（`0x7ea5c4` 不是有效虚表，而是 `0x7ea584` 数组延伸 / 数据漂浮）——**主体成立，措辞修正**

- 成立部分：实测确认它是 `0x7ea584` 数组的第 16 槽起后缀（非独立表）；此点 H2 正确。
- 需修正："数据漂浮"不成立——`.text` 有 7 处 imm32 引用、`c705` 写全局对象槽与 `c706` 自写 vptr 均说明它是被代码主动使用的活跃 vptr 入口；两表首槽函数本身就把自己所属入口常量写回 `[esi]`，即 `0x7ea5c4` 与 `0x7ea584` 可互相替代作为同一 vptr 的写入值。
- 准确表述：**同一张 23 槽纯虚表，存在两个被代码实际使用的写回入口（`0x7ea584` 表头、`0x7ea5c4` 第 16 槽入口）；后者是前缀裁剪的表尾视图，不是第二张虚表。**

### H3（静态证据不足）——**排除**

- 8 项取证全部拿到实测数字：文件/节 sha256 校验通过、构造函数逐指令、两表 64 words 全列、首 4 槽逐指令反汇编、RTTI 特征检索、`.data/.rdata` 与 `.text` 交叉引用穷举、正反控 7 项。足以区分 H1/H2；唯一未达标项 POS3 已由 §7 等强度判据覆盖并解释其结构性原因。

### 仍缺证据（超出纯静态边界，不臆测）

1. `0x8b41a8` / `0x8b40c8` / `0xb0e720` 三个全局槽与 `0xa83d24` 是否属于**同一对象实例**的不同字段，静态仅有写入地址，无法证明对象同一性——需运行期对象布局采样（win-main 动态任务，本卡禁止）。
2. 写 `0x7ea5c4` 的 `c705` 三处所在函数的调用上下文（何种状态切换导致 vptr 指向表尾入口）：本次仅按字节窗口判读形态，未逐条 detail 解码其所在函数。
3. `0x7ea5c4` 第 11/13/15/23/31 槽指向 `0x802xxx` thunk 的具体转发目标：本次只做分类，未展开 thunk 链。
4. 首个非函数槽之后的 `0x404e0000` / `0xa2529d39` / `0x3f91df46` 属于何数据（疑似浮点/常量），未进一步定性。

---

## 9. 可复算性与防 OOM 声明

- 全部数字来自一条内联 python3 脚本（pefile + capstone），一次运行输出全部证据；未把取证拆成多次单点命令。
- 全 `.text` 扫描只用 `bytes.find` 纯字节匹配（imm32 模式），`capstone detail=True` 仅用于 `0x4e7e50–0x4e7e90` 的 0x40 字节窗口和两表各 4 个函数入口 ×4 条指令；无整段 detail 反汇编，无大对象常驻内存。
- 取证结束确认无本次遗留后台进程（`pgrep -af 'python3 -|capstone|gamemd|objdump'` 中仅见已退出的取证 shell 及 harness/主会话/nas-hub 常驻服务）。
- 未使用 `kill $(pgrep -f ...)` 或 `pkill -f`；未启动 gamemd.exe；未修改本文件以外任何文件。
