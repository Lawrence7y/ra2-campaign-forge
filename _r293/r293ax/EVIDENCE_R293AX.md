# EVIDENCE_R293AX — 0x5be0ad 所在函数槽读取链静态核验

## 1. 问题与方法

**问题**：`0x5be0ad` 的 `mov dword ptr [ebp], 0x7e1964` 所在函数边界是什么？从写点向下到函数返回，是否存在「从刚写入的对象字段重新加载指针 → `call [reg+disp]`」的槽读取链（重点 `mov edx,[ebp]` → `call [edx+0x60]`）？写点属于对象字段还是全局 `0x87f7e8`？

**方法**（单脚本一次取证，`_r293/r293ax/forensic.py`）：
- `capstone 5.0.7` + `pefile`：`disasm_lite`（`detail=False`）流式扫描全部 `.text`（1,392,592 条）收集 ret/int3 边界与 `0x7e1964` imm32 写点；`detail=True` 仅用于局部 ≤0x400 B 分块（按反汇编边界对齐），符合防 OOM 红线。
- 写点前后 ±0x200 B 完整指令流出；写点后至函数 ret 的 `mov reg,[mem]` 与 `call [reg+disp]` 全量提取；复用同一检测器跑四个写点 +0x40 B 对照 + 合成正/反例 + disp 变异控制。
- 硬超时 600 s（`signal.alarm` + `timeout 600`），退出码 0，实测 13.531 s，无孤儿残留（进程检查见 §8）。
- 未运行 `gamemd.exe`，无动态注入；纯 t628 本机静态取证。

## 2. 输入与可复算性

| 项目 | 值 |
|---|---|
| 二进制 | `ra2bench/gamemd.exe` |
| exe sha256 | `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` |
| ImageBase | `0x400000` |
| `.text` | VA `0x401000`，size `0x3df38d`，raw `0x1000` |
| 脚本 | `_r293/r293ax/forensic.py`（sha256 `5ba26b224ab062dffe95c25bdec47b3b55114a6b65393d03ed266c2019740671`，297 行） |
| 原始输出 | `_r293/r293ax/evidence_raw.txt`（sha256 `31adde3317c7ff6cb9e5600ac3561c79205bcf8446fe365622aeffbdb0b9bfcb`，631 行） |
| 结构化数据 | `_r293/r293ax/evidence.json`（sha256 `643dd74375131206fd6da3d76571ba24e46a16959602b8173a59d6a24cd56914`） |
| 运行日志 | `_r293/r293ax/run.log`（sha256 `a5e8059c1461ea1fdaae316a40dc8f5e9b40d967bab3593ed27b0d14d779e1c2`，633 行） |
| 复算命令 | `timeout 600 python3 -u _r293/r293ax/forensic.py > _r293/r293ax/run.log 2>&1` |

`PASS1`：全段指令 1,392,592，`ret+retf` 31,082（主会话复算：ret 31057 + retf 25），`int3` 883，`0x7e1964` imm32 写 4 条，恰为 `0x40d1b2 / 0x40d295 / 0x5bda4a / 0x5be0ad`（`PASS1 focus_match=PASS`），与 R293AT/AU 一致。

## 3. 函数边界判定

| 项 | 实测 |
|---|---|
| 写点 | `0x5be0ad` |
| 前驱边界 | `0x5bdf67 ret`（前 8 字节 `0x5bdf60..0x5bdf67` 为函数尾部 `mov [esi+0x5564],eax; pop esi; ret`） |
| 入口候选 | `0x5bdf70`（`0x5bdf68..0x5bdf6f` 为 8 个 `nop` 填充；入口首指令 `sub esp,0x30`） |
| 函数尾 | `0x5be6b8..0x5be6bf` 为 `pop edi; pop esi; pop ebp; pop ebx; add esp,0x30; ret 4`；其后 `0x5be6c2+` 为 `nop` 填充 |
| 区间长度 | `0x5be6bf - 0x5bdf70 = 0x74f` 字节 |
| 区间内 ret/int3 | 在 `0x5bdf70..0x5be700` 线性反汇编中 `ret` 仅 `0x5be6bf` 一条，`int3` 0 条（写点→函数尾无中途返回） |

入口处 prologue 实测（`evidence_raw.txt` 行 95-100）：

```text
0x5bdf70  83ec30          sub   esp, 0x30
0x5bdf73  53              push  ebx
0x5bdf74  55              push  ebp
0x5bdf75  8be9            mov   ebp, ecx        ; this 取自 ecx
0x5bdf77  56              push  esi
0x5bdf78  57              push  edi
```

**结论**：`0x5be0ad` 属于函数 `0x5bdf70..0x5be6bf`（`ret 4`），入口经 ret+nop 对齐确定，`ebp = ecx` 即 `this`。

## 4. 写点语境判定

写点及紧随第二 vptr 写（`evidence_raw.txt` `0x5be0a0..0x5be160` 完整流）：

```text
0x5be0a5  8bcd              mov     ecx, ebp
0x5be0a7  52                push    edx
0x5be0a8  e803090000        call    0x5be9b0
0x5be0ad  c7450064197e00    mov     dword ptr [ebp], 0x7e1964            <<< WRITE
0x5be0b4  c785185500005c197e00  mov dword ptr [ebp + 0x5518], 0x7e195c   ; 第二 vptr
```

- 目标为 **`[ebp]`（this+0）对象字段**，不是全局 `0x87f7e8`（全局写仅 `0x40d1b2`，字节 `c705e8f7870064197e00`）。
- 与 `0x40d295`（`[ebx]`，ebx=ecx）、`0x5bda4a`（`[esi]`，esi=ecx）同属「this+0 双 vptr 初始化」类；`0x5be0ad` 的 `this` 来源为 `ecx→ebp`。
- 写后至 `0x5be12d`（首个重装载点）之间，**`mov ..., [ebp]` 精确写 `ebp+0` 的指令数为 0**（`evidence.json` 的 `focus_overwrite_count` 实测为 0），即该字段在写后未被覆盖。

## 5. 写后槽读取链明细（核心判据命中）

`WRITE->END` 扫描范围 `0x5be0ad..0x5be6bf`，508 条指令，3 个 detail 分块（每块 ≤0x400 B），`write_base=ebp, write_disp=0`，`ebp` 写后覆盖次数 0。全量 `mov reg,[mem]` 97 条、`call [reg+disp]` 18 条（完整列表见 `evidence_raw.txt` 行 369-465、行 467-484，结构化见 `evidence.json`）。其中 **重新装载 `[ebp]`（同一内存）后以 `call [reg+disp]` 间接调用** 的候选 3 条，`disp ∈ {0x58,0x60,0x70}`；与卡面重点 `mov edx,[ebp] → call [edx+0x60]` 完全对应的序列如下：

| 序号 | load 地址 | load 字节 | load 指令 | 中间 | call 地址 | call 字节 | call 指令 | reg | disp | disp 类 | exact_reload |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | `0x5be128` | `8b4500` | `mov eax, [ebp]` | `mov ecx,ebp` | `0x5be12d` | `ff5058` | `call [eax+0x58]` | eax | `0x58` | other | true |
| **2** | **`0x5be130`** | **`8b5500`** | **`mov edx, [ebp]`** | **`mov ecx,ebp`** | **`0x5be135`** | **`ff5260`** | **`call [edx+0x60]`** | **edx** | **`0x60`** | **special** | **true** |
| 3 | `0x5be138` | `8b4500` | `mov eax, [ebp]` | `xor edi,edi; push edi×2; lea ecx,[ebp+0xec]; push 1; push ecx; mov ecx,ebp; mov [ebp+0x70],edi; mov [ebp+0x68],edi` | `0x5be150` | `ff5070` | `call [eax+0x70]` | eax | `0x70` | other | true |

重点序列原始机器码（逐字节实测）：

```text
0x5be128  8b 45 00        mov eax, dword ptr [ebp]
0x5be12b  8b cd           mov ecx, ebp
0x5be12d  ff 50 58        call dword ptr [eax + 0x58]

0x5be130  8b 55 00        mov edx, dword ptr [ebp]
0x5be133  8b cd           mov ecx, ebp
0x5be135  ff 52 60        call dword ptr [edx + 0x60]     ; 卡面指定槽 0x60 命中

0x5be138  8b 45 00        mov eax, dword ptr [ebp]
...
0x5be150  ff 50 70        call dword ptr [eax + 0x70]
```

**寄存器传播路径（重点链）**：写点 `0x5be0ad` 将 imm32 `0x7e1964` 存入 `ss:[ebp+0]` → `0x5be130` 从同一 `ss:[ebp+0]` 重新装载到 `edx`（`8b5500`）→ `0x5be133 mov ecx,ebp` 设置 `this` → `0x5be135 ff5260` 以 `[edx+0x60]` 作间接调用。该路径满足卡面区分判据的「写对象字段 + 写后同函数内 mov reg2,[同一内存] / call [reg2+disp]」正向条件。

**边界声明**：静态只能证明「取该字段值作 vptr、调用其 +0x60 槽」的结构成立；**不能证明运行期 `edx` 此刻仍等于 `0x7e1964`**（写后期间存在 `call 0x6cf240×N`、`call [eax+0x58]` 等可能改写字段的直接/间接调用，静态未追踪别名；`call 0x5be9b0` 位于写点之前）。槽 0x60 对应 `0x7e1964` 起第 24 个 dword（该处实测为 55 项连续 .text 指针表，slot +0x48=0x5bda80、slot +0x60=0x565bc0），与 0x7e19ac 语义关系按 R293AT 口径另议。是否坐实需规则 D 主会话复算 / win-main 动态。

## 6. 四写点 +0x40 B 紧凑对照

| 写点 | 入口 | 写字节 | 指令 | 目标 | +0x40 B 内同函数写后链观察 |
|---|---|---|---|---|---|
| `0x40d1b2` | `0x40d1b0` | `c705e8f7870064197e00` | `mov [0x87f7e8],0x7e1964` | ABS 全局 | 写 `[0x884d00],0x7e195c`；仅直接 `call 0x40afd0/0x40d300`，无 `mov reg,[0x87f7e8]`→`call [reg+disp]` |
| `0x40d295` | `0x40d290` | `c70364197e00` | `mov [ebx],0x7e1964` | ebx+0 (this) | 写 `[ebx+0x5518],0x7e195c`；+0x40 内仅直接调用，无间接槽读 |
| `0x5bda4a` | `0x5bda40` | `c70664197e00` | `mov [esi],0x7e1964` | esi+0 (this) | 写 `[esi+0x5518],0x7e195c`；`0x5bda75 ret`，无 `call [reg+disp]` |
| **`0x5be0ad`** | **`0x5bdf70`** | **`c7450064197e00`** | **`mov [ebp],0x7e1964`** | **ebp+0 (this)** | 写 `[ebp+0x5518],0x7e195c`；**写后 0x83 B 处 `0x5be130` 重装载 `[ebp]` → `0x5be135 call [edx+0x60]`（命中）** |

四写点 full ±8 B/+0x40 B 指令流逐条见 `evidence_raw.txt` 行 530-621；四写点字节与 R293AT/AU 完全一致。

## 7. 正反控（同一 `analyze()` 检测器）

| 控制 | 字节 | 期望 | 实测 | 结果 |
|---|---|---|---|---|
| 正例（构造 `mov eax,[ebp-4]; call [eax+0x60]`） | `8b45fcff5060c3` | 检出 1 条候选，disp 0x60 | `mov_mem=1 call_mem=1 candidates=1`，`mov eax, [ebp-4] → call [eax+0x60] disp=0x60 class=special exact=True` | PASS |
| 反例（`mov eax,[ebp-4]; call eax` 直接调用） | `8b45fcffd0c3` | 0 候选 | `mov_mem=1 call_mem=0 candidates=0` | PASS |
| 反例 2（无内存重装载，`mov eax,ebx; call [eax+0x60]`） | `8bc3ff5060c3` | 0 候选 | `mov_mem=0 call_mem=1 candidates=0` | PASS |
| 变异（`call [eax+0x60]`→`call [eax+0x999]`） | `8b45fcff9099090000c3` | 仍检出，disp 类 other | `candidates=1`，`call [eax+0x999] disp=0x999 class=other exact=True` | PASS |

`CONTROL_RESULT pos=PASS neg=PASS neg2=PASS mutation_disp_independent=PASS`。证明检测器既能检出卡面正例、对无栈读取/仅直接调用不误报，且不依赖特定 `disp=0x60`；故对真实函数返回的三条 `[ebp]` 重装载候选不是硬编码结果。

## 8. 原始输出摘要与进程卫生

- 一次取证脚本退出码 `0`，`ELAPSED_SEC=13.531`，输出 631 行原始 + 633 行日志。
- 关键原始节：`PASS1`、`=== FOCUS 0x5be0ad BOUNDARY ===`、`WINDOW_DUMP`（344 条，`0x5bdead..0x5be2ad`，2 个 detail 分块）、`=== FOCUS 0x5be0ad WRITE->END SCAN ===`（508 条，3 分块）、`=== FOUR-WRITE COMPACT ===`、`=== CONTROLS ===`、`SUMMARY_JSON=`（末行）。
- 进程检查：运行结束后针对本脚本（`python3 -u _r293/r293ax/forensic.py`）无孤儿进程；日志中出现的其它 `timeout 600 python3` 进程属 `r293aw` 会话，非本卡产物，未触碰。

## 9. 结论（待主会话规则 D 复算）

1. **函数边界**：`0x5be0ad` 位于 `0x5bdf70..0x5be6bf`（`sub esp,0x30` prologue → `ret 4`），长度 `0x74f`，区间无中途 ret/int3；入口 `ebp=ecx`。
2. **写点语境**：写 `[ebp]`（this+0）对象字段，伴随 `[ebp+0x5518]=0x7e195c` 第二 vptr；属对象双 vptr 初始化类，**非**全局 `0x87f7e8` 写（全局写为 `0x40d1b2`）。
3. **槽读取链**：**存在**正向静态链。写后未覆盖 `[ebp]`，同函数内 `0x5be128/eax`、`0x5be130/edx`、`0x5be138/eax` 三次从 `[ebp]` 重装载并分别 `call [eax+0x58]`（`0x5be12d`）、**`call [edx+0x60]`（`0x5be135`，卡面重点命中）**、`call [eax+0x70]`（`0x5be150`）；机器码与寄存器路径如上。
4. **判据归类**：按卡面区分判据第一条，此为「**槽读取候选**」（disp 0x60 属 {0x00,0x48,0x60} 重点集）；但因中间存在直接调用可能改写 vptr，静态不能证明运行期指向 `0x7e1964`，**不据此单独推翻既有 UNDETERMINED 结论，等待主会话规则 D 复算**。
5. 四写点中仅 `0x5be0ad` 的 +0x40 B 内出现间接槽读调用；其余三条在紧邻窗口内为双 vptr 初始化 + 直接调用，无同类链。

## 10. 变更范围声明

本子代理仅写入 `_r293/r293ax/`：`forensic.py`、`evidence_raw.txt`、`evidence.json`、`run.log`、本 `EVIDENCE_R293AX.md`；未修改 `R14_COMMON/LEAD_LOCK/LEDGER/STATUS_BOARD/BOARD_ARCHIVE`。

DONE

## 11. 跨家族审计 R293AY 订正记录（主会话规则 D 已复算）
- deepseek 审计卡 1319（_r293/r293av2/AUDIT_R293AY.md）指出 10 项缺陷；主会话独立复算采信 D1（mov 97 非 76）、D2（0x7e1964 起连续 55 项 .text 指针，非 16 项；slot 0x48=0x5bda80、0x60=0x565bc0）、D3/D4 行号、D5（VirtualSize 0x3df38d / SizeOfRawData 0x3e0000 尾部全零，ret 4 需 3 字节解码）、D6（检测器跨 call 陈旧装载假阳性，但重点链 0x5be133 仅 mov ecx,ebp 不受影响）、D7/D8/D9 措辞与依据。
- D10 审计给出的 ret+retf 31084 与主会话复算 31082（ret 31057 + retf 25）微差，以主会话实测为准；标签订正方向采信。
- 未被动摇的结论：12 条 E8 call、0/12 宿主引用、正控 11/负控 4、写点四字节、函数边界 0x5bdf70..0x5be6bf、重点链 8b55008bcdff5260、写后 [ebp+0] 零覆盖。审计 wait 于 660s 超时（exit 143），产物已落盘，无结构化轮次回收。
