# R236/e1 判定报告：两个坏槽 0x4d82b0 / 0x4155f0

- 复现：`python3 _r236_r17/e1/run.py`（单命令输出全部证据，约 340 行；已实测 exit=0）。
- 环境：capstone 5.0.7 / pefile 2024.8.26；`.text = [0x00401000, 0x007e1000)`；权威指令起点表 `EM_STARTS` 1394161 项（`_r228_r17/endmap.pkl`）。
- **术语**：“权威起点”= endmap 中被认可为真实指令起始的地址。`auth=False` 表示该地址处于上一条指令内部或属于数据，**不表示机器码本身不可解码**（x86 可从任意偏移解码出巧合序列）。

## Q1 0x4d8244 dword 表（0x100 字节）

原始 hex 见 run.py 输出行 4–19。表头 11 项：

```text
004d8244  b5 7e 4d 00   004d7eb5
004d8248  65 80 4d 00   004d8065
004d824c  49 81 4d 00   004d8149
004d8250  b1 80 4d 00   004d80b1
004d8254  8e 7e 4d 00   004d7e8e
004d8258  10 81 4d 00   004d8110
004d825c  82 81 4d 00   004d8182
004d8260  35 7e 4d 00   004d7e35
004d8264  a9 81 4d 00   004d81a9
004d8268  e7 7d 4d 00   004d7de7
004d826c  37 82 4d 00   004d8237
004d8270  00 01 02 0a   ← 表到此结束；后面是 byte 子表
```

表格事实：**有效表长 = 11 项**（0x4d8244–0x4d826c），全部指向 `.text`，且全部为权威函数入口；第 12 项（0x4d8270）起已进入 byte 子表，被误读成 dword 时落在段外。64 项中只有 12 项 `sec_of() == '.text'`（第 12 项是偶然的 `0x006a168b`，见 run 行 63，为指令中间字节巧合），**表中没有任何一项指向 0x4d82b0**。0x4d82b0 位于表起点之后 0x6c（idx=27），已越过表尾：它是函数代码，不是表项。

前置 byte 子表在 0x4d8270：`00 03 90 83 ec 18 53 56 8b f1 57 8a 86 ... 00 03 90`（run 行 88–91 + Q3 hex）。其中 `0x00 0x03 0x90` 索引把 jmp 导向 0x4d82b0 附近，但那不是 dword 表内容。

## Q2 引用 dword 表的 jmp 与所在函数

```text
004d7de0  ff 24 8d 44 82 4d 00   jmp dword ptr [ecx*4 + 0x4d8244]
```

全 `.text` 中 disp32=`4d8244` 仅出现 1 次（0x4d7de3 为 disp 字段），该指令为权威起点（idx=305928）。索引来自：

```text
004d7dcc  8d 45 ff            lea eax, [ebp - 1]
004d7dcf  83 f8 3e            cmp eax, 0x3e
004d7dd2  0f 87 5f 04 00 00   ja 0x4d8237
004d7dd8  33 c9               xor ecx, ecx
004d7dda  8a 88 70 82 4d 00   mov cl, byte ptr [eax + 0x4d8270]
004d7de0  ff 24 8d 44 82 4d 00 jmp dword ptr [ecx*4 + 0x4d8244]
```

所在函数：入口 **0x004d7d50**（`83 ec 18 55 56 8b f1 57` = sub esp,0x18 / push ebp / push esi / mov esi,ecx / push edi），jmp 之后的第一个权威起点是 0x004d7de7，随后是标准退出块 `5f 5e 32 c0 5d 83 c4 18 c2 10 00`（ret 0x10）。jmp 所在跳转块范围 **[0x004d7dcc, 0x004d7de7)**，共 `cmp/lea/mov/...` 块内 6 条指令（入口到退出约 0x40 字节区间）。

注意：`lib.extent(0x4d7d50)` 会被分支内的 ret（0x4d7ccc 等）干扰；这里采用**权威起点线性回溯 + 退出块定位**而非朴素 CFG（详见 run.py Q2 修订说明）。函数边界以 `0x4d7d50` 的序言和 `0x4d7de7` 之后的 ret 块为准。

## Q3 槽 A = 0x004d82b0

前 16 / 后 16 字节：

```text
004d82a0  0a 0a 09 0a 0a 0a 0a 0a 0a 0a 0a 0a 0a 00 03 90
004d82b0  83 ec 18 53 56 8b f1 57 8a 86 b3 06 00 00 84 c0
```

从 0x4d82b0 正向解码 12 条：

```text
004d82b0  83ec18           sub esp, 0x18        auth=False
004d82b3  53               push ebx             auth=False
004d82b4  56               push esi             auth=True
004d82b5  8bf1             mov esi, ecx         auth=True
004d82b7  57               push edi             auth=True
004d82b8  8a86b3060000     mov al, [esi+0x6b3]  auth=True
004d82be  84c0             test al, al          auth=True
004d82c0  0f8586020000     jne 0x4d854c         auth=True
004d82c6  8b44242c         mov eax, [esp+0x2c]  auth=True
004d82ca  8b4c2428         mov ecx, [esp+0x28]  auth=True
004d82ce  50               push eax             auth=True
004d82cf  51               push ecx             auth=True
```

**序言解释**：从 0x4d82b4 起是完整的 `push esi / mov esi,ecx / push edi / ...` 序言；0x4d82b0 处 `83 ec 18 / 53` 是同一序言的前两条，但权威流把 0x4d82b0 和 0x4d82b3 判为非起点。**直接 call 证据**：`.text` 中存在 3 处 `E8 rel32` 指向 0x4d82b0（0x00417782、0x0051cbb1、0x00738983）。CFG 自 0x4d82b0 起可达 229 条指令、终点 0x004d8557，构成完整函数体。若把它当入口，与“从上一个权威指令 0x4d82ae（起于 0x4d82ae，长 6，到 0x4d82b4）连续解码”在 0x4d82b0–0x4d82b3 处重叠——这是 byte 子表尾巴 `00 03 90` 被权威流解码成 `or`/`add` 所致，属于边界对齐分歧，不是函数主体错误。

## Q4 槽 B = 0x004155f0

前 32 / 后 32 字节：

```text
004155d0  00 00 5b 83 c4 20 c3 90 fb 51 41 00 2a 54 41 00
004155e0  80 54 41 00 bb 54 41 00 c0 55 41 00 90 90 90 90
004155f0  83 ec 14 53 56 8b f1 57 8b 86 b4 02 00 00 50 e8
00415600  3c 0e 1e 00 8b d8 8b 86 b4 02 00 00 85 c0 75 20
```

`004155ec..004155ef = 90 90 90 90`，**确有 4 个 nop**。前一行 `004155d8..004155e8` 是 5 个 `.text` 指针（`0x004151fb / 0x0041542a / 0x00415480 / 0x004154bb / 0x004155c0`）——0x4155f0 位于一张指针表的尾部 nop 填充之后。正向 12 条解码：

```text
004155f0  83ec14           sub esp, 0x14        auth=False
004155f3  53               push ebx             auth=False
004155f4  56               push esi             auth=True
004155f5  8bf1             mov esi, ecx         auth=True
004155f7  57               push edi             auth=True
004155f8  8b86b4020000     mov eax, [esi+0x2b4] auth=True
004155fe  50               push eax             auth=True
004155ff  e83c0e1e00       call 0x5f6440        auth=True
00415604  8bd8             mov ebx, eax         auth=True
00415606  8b86b4020000     mov eax, [esi+0x2b4] auth=True
0041560c  85c0             test eax, eax        auth=True
0041560e  7520             jne 0x415630         auth=True
```

0x4155f0 之后第一条真实函数序言即 **0x4155f0 自身**的 `sub esp,0x14 / push ebx / push esi / mov esi,ecx / push edi`（与槽 A 同样的“前两条非权威、后续权威”模式）。CFG 自 0x4155f0 起可达 144 条指令、终点 0x004157bd。**直接 call 证据：0 处**；`dword 0x004155f0` 全镜像仅 1 次出现（就是槽位自身）。权威起点 0x4155eb 起的一条超长 `add byte ptr [eax-0x7c6f6f70], dl` 跨过 0x4155f0（它把 4 个 90 连同后续字节吃进指令），这是权威流与“从 0x4155f0 解码”的对齐分歧。

## Q5 4×90 反控

`.text` 全镜像扫描：连续 4 个 90 的**原始出现次数 = 102129**（含长 run 内滑动窗口），极大 run 数 = 14925，恰好长度 4 的 run = 873；其中紧随 ret/jmp 之后的 run = 14709（98.55%）。另有 108 个 90-run 紧邻 `.text` 指针表尾部（如 0x4155ec），说明**“4 个 nop”本身不足以判定填充**：它既可能是真函数间填充（占绝大多数），也可能只是数据表尾。必须结合前序指针表、权威起点和 call xref。

## Q6 结论

| 槽 | 判定 | 依据 |
|---|---|---|
| **0x004d82b0 (A)** | **(a) 真函数入口**（高置信；权威起点在前 2 字节有分歧） | 3 个直接 E8 call；完整序言 + 229 条指令 CFG；dword 表在 0x4d826c 已结束（11 项 .text 指针），0x4d82b0 是代码不是表项 |
| **0x004155f0 (B)** | **(c) UNKNOWN，偏 (a) 真函数入口** | 可解码出完整序言 + 144 条指令 CFG；但 0 个直接 call、0 个 dword xref（全镜像 disp32=0x004155f0 出现 0 次），前面 4 个 90 + 5 个 .text 指针强烈提示数据边界；权威起点 0x4155eb 起的一条指令跨过 0x4155f0。缺：间接调用/虚表外引用证据 |

**判据与数字汇总**：权威起点检查 A/B 均 False（前缀 2 字节重叠）；直接 E8 call A=3 / B=0；dword 值 xref 均 0；dword 表有效项 A=11 全 `.text`、指向 A=0；byte 表唯一引用 0x4d7dda；4×90 基线 102129 次、14709 run 紧跟 ret/jmp、108 run 邻接指针表。

## PASS/FAIL 断言清单（9 条，含正/反控）

| # | 断言 | 期望 | 实测 | 结果 |
|---|---|---|---|---|
| 1 | dword 表 0x4d8244 有效项全为 `.text` 且全为权威入口 | True | True（11/11） | PASS |
| 2 | 表中存在指向 0x4d82b0 的项 | False | False | PASS（反控） |
| 3 | 引用 dword 表的 jmp 唯一且为权威起点 | True | `0x4d7de0`, 1 次, auth=True | PASS |
| 4 | jmp 块位于函数 0x4d7d50 内，后继退出块含 ret | True | 序言 `83 ec18 55 56...`; 尾 `c21000` | PASS |
| 5 | 0x4d82b0 有直接 E8 call（>0） | >0 | 3 | PASS（正控） |
| 6 | 0x4d82b0 从自身解码出完整序言且 CFG ≥100 指令 | True | 229 条，终点 0x4d8557 | PASS |
| 7 | 0x4155f0 处确有 4 个 90（0x4155ec–0x4155ef） | True | `90 90 90 90` | PASS |
| 8 | 0x4155f0 有直接 E8 call | =0 | 0 | PASS（反控） |
| 9 | 4×90 中紧随 ret/jmp 的比例 >95% | >95% | 98.55%（14709/14925） | PASS |
| 10 | 0x4d82b0 / 0x4155f0 均为权威入口 | False | 两者 False，且前序指令重叠 | PASS（反控：不能单凭权威表否定） |

**结论**：A 判真入口；B 保守 UNKNOWN（偏真入口），因为缺少间接引用证据，且 nop 邻接指针表使“槽”本身可能是数据边界；建议主会话用动态/跨模块 xref 复核 B。
