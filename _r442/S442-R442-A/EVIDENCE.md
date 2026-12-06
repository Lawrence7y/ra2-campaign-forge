# S442-R442-A EVIDENCE — 0xB78B90 / 0xB78B88 读取侧配对静态取证

- 实际轮次: `__ROUND__`（主会话回填）  OVERTIME: `__OVERTIME__`（主会话回填）
- 取证方式: t628 静态，单一脚本一次运行；未启动 gamemd.exe，未做运行期推断。
- EXE: `/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe`
- SHA256 实测: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`；期望 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`；一致: **True**
- 文件大小: 4825360 字节；VA→raw = VA-0x400000；Capstone detail=True 仅用于 ≤0x100 字节有界窗口。

## 正控 / 反控

| 项 | 实测字节 | 期望 | 结果 |
|---|---|---|---|
| 正控 0x7CFB03 | `a3 90 8b b7 00` | `a3 90 8b b7 00` | True |
| 正控 0x7CFB08 | `89 35 88 8b b7 00` | `89 35 88 8b b7 00` | True |
| 反控 0xB78B8C 全文件字面命中 | 4 | 0 | False（前提有误，见下） |

**反控失败说明（重要，主会话复核）**：调度卡把 `0xB78B8C` 当作"虚构地址"，但实测它是与本两槽相邻的**真实第三全局槽**，全文件 4 处 4 字节字面，逐处线性反汇编确认均为合法指令：

| 命中 VA | 指令字节 | 反汇编 | 说明 |
|---|---|---|---|
| `0x7CF7AC` | `a3 8c 8b b7 00` | `mov dword ptr [0xB78B8C], eax` | 写（与 R441 的 `0x7CF7E8` 尾部写回同函数区，紧邻其后 `0x7CF7B1` 写 `[0xB78B84],0x10`） |
| `0x7CFAFA` | `89 0d 8c 8b b7 00` | `mov dword ptr [0xB78B8C], ecx` | 写（线性自 `0x7CFA00` 对齐反汇编确认） |
| `0x7CFB63` | `a1 8c 8b b7 00` | `mov eax, dword ptr [0xB78B8C]` | 读 |
| `0x7CFC08` | `89 1d 8c 8b b7 00` | `mov dword ptr [0xB78B8C], ebx` | 写 |

因此反控按字面判据不成立；这不影响 S90/S88 的读写统计与配对结论，但主会话应据实修正"虚构地址"前提，**不得**把 `0xB78B8C` 当作不存在的槽。另：逐字面表中的"Capstone 对应指令"列对 L-4 起的错位起点可能产生非对齐解码，权威判据是前缀字节判读与各簇的有界线性反汇编表。

## 逐字面判读（前 6 字节；L-4 起 12 字节窗口）

| 字面 VA | slot | L-4..L+7 字节 | 前缀判读 | 桶 | Capstone 对应指令（VA / 字节 / 访问） |
|---|---|---|---|---|---|
| 0x7cf79e | 0xb78b90 | `01 c3 83 25 90 8b b7 00 00 83 25 94` | cmp dword [imm32],imm8 | READ90 | 0x7cf79c `83 25 90 8b b7 00 00` and dword ptr [0xb78b90], 0 [S90:RW] |
| 0x7cfa15 | 0xb78b90 | `00 00 00 a1 90 8b b7 00 85 c0 0f 84` | mov eax,[imm32] | READ90 | 0x7cfa14 `a1 90 8b b7 00` mov eax, dword ptr [0xb78b90] [S90:R]<br>0x7cfa13 `00 a1 90 8b b7 00` add byte ptr [ecx + 0xb78b90], ah [S90:RW] |
| 0x7cfa48 | 0xb78b90 | `8b b7 00 a1 90 8b b7 00 ba 00 00 00` | mov eax,[imm32] | READ90 | 0x7cfa47 `a1 90 8b b7 00` mov eax, dword ptr [0xb78b90] [S90:R]<br>0x7cfa46 `00 a1 90 8b b7 00` add byte ptr [ecx + 0xb78b90], ah [S90:RW] |
| 0x7cfa57 | 0xb78b90 | `09 50 08 a1 90 8b b7 00 8b 0d 88 8b` | mov eax,[imm32] | READ90 | 0x7cfa56 `a1 90 8b b7 00` mov eax, dword ptr [0xb78b90] [S90:R]<br>0x7cfa55 `08 a1 90 8b b7 00` or byte ptr [ecx + 0xb78b90], ah [S90:RW] |
| 0x7cfa6d | 0xb78b90 | `00 00 00 a1 90 8b b7 00 8b 40 10 fe` | mov eax,[imm32] | READ90 | 0x7cfa6c `a1 90 8b b7 00` mov eax, dword ptr [0xb78b90] [S90:R]<br>0x7cfa6b `00 a1 90 8b b7 00` add byte ptr [ecx + 0xb78b90], ah [S90:RW] |
| 0x7cfa78 | 0xb78b90 | `fe 48 43 a1 90 8b b7 00 8b 48 10 80` | mov eax,[imm32] | READ90 | 0x7cfa77 `a1 90 8b b7 00` mov eax, dword ptr [0xb78b90] [S90:R]<br>0x7cfa77 `a1 90 8b b7 00` mov eax, dword ptr [0xb78b90] [S90:R] |
| 0x7cfa8a | 0xb78b90 | `60 04 fe a1 90 8b b7 00 83 78 08 ff` | mov eax,[imm32] | READ90 | 0x7cfa89 `a1 90 8b b7 00` mov eax, dword ptr [0xb78b90] [S90:R] |
| 0x7cfa9d | 0xb78b90 | `0c ff d7 a1 90 8b b7 00 ff 70 10 6a` | mov eax,[imm32] | READ90 | 0x7cfa9c `a1 90 8b b7 00` mov eax, dword ptr [0xb78b90] [S90:R]<br>0x7cfa9c `a1 90 8b b7 00` mov eax, dword ptr [0xb78b90] [S90:R] |
| 0x7cfac6 | 0xb78b90 | `02 8b c8 a1 90 8b b7 00 2b c8 8d 4c` | mov eax,[imm32] | READ90 | 0x7cfac5 `a1 90 8b b7 00` mov eax, dword ptr [0xb78b90] [S90:R] |
| 0x7cfae9 | 0xb78b90 | `b7 00 3b 05 90 8b b7 00 76 03 83 e8` | cmp eax,[imm32] | READ90 | 0x7cfae7 `3b 05 90 8b b7 00` cmp eax, dword ptr [0xb78b90] [S90:R] |
| 0x7cfb04 | 0xb78b90 | `8b 45 08 a3 90 8b b7 00 89 35 88 8b` | mov [imm32],eax | WRITE90 | 0x7cfb03 `a3 90 8b b7 00` mov dword ptr [0xb78b90], eax [S90:W]<br>0x7cfb02 `08 a3 90 8b b7 00` or byte ptr [ebx + 0xb78b90], ah [S90:RW] |
| 0x7cfdf7 | 0xb78b90 | `75 1a 3b 1d 90 8b b7 00 75 12 8b 4d` | cmp ebx,[imm32] | READ90 | 0x7cfdf5 `3b 1d 90 8b b7 00` cmp ebx, dword ptr [0xb78b90] [S90:R] |
| 0x7cfe0a | 0xb78b90 | `75 07 83 25 90 8b b7 00 00 8b 4d fc` | cmp dword [imm32],imm8 | READ90 | 0x7cfe08 `83 25 90 8b b7 00 00` and dword ptr [0xb78b90], 0 [S90:RW] |
| 0x7d02bf | 0xb78b90 | `5b c9 c3 a1 90 8b b7 00 85 c0 0f 84` | mov eax,[imm32] | READ90 | 0x7d02be `a1 90 8b b7 00` mov eax, dword ptr [0xb78b90] [S90:R]<br>0x7d02be `a1 90 8b b7 00` mov eax, dword ptr [0xb78b90] [S90:R] |
| 0x7d02ef | 0xb78b90 | `8b b7 00 a1 90 8b b7 00 ba 00 00 00` | mov eax,[imm32] | READ90 | 0x7d02ee `a1 90 8b b7 00` mov eax, dword ptr [0xb78b90] [S90:R]<br>0x7d02ed `00 a1 90 8b b7 00` add byte ptr [ecx + 0xb78b90], ah [S90:RW] |
| 0x7d02fe | 0xb78b90 | `09 50 08 a1 90 8b b7 00 8b 0d 88 8b` | mov eax,[imm32] | READ90 | 0x7d02fd `a1 90 8b b7 00` mov eax, dword ptr [0xb78b90] [S90:R]<br>0x7d02fc `08 a1 90 8b b7 00` or byte ptr [ecx + 0xb78b90], ah [S90:RW] |
| 0x7d0314 | 0xb78b90 | `00 00 00 a1 90 8b b7 00 8b 40 10 fe` | mov eax,[imm32] | READ90 | 0x7d0313 `a1 90 8b b7 00` mov eax, dword ptr [0xb78b90] [S90:R]<br>0x7d0312 `00 a1 90 8b b7 00` add byte ptr [ecx + 0xb78b90], ah [S90:RW] |
| 0x7d031f | 0xb78b90 | `fe 48 43 a1 90 8b b7 00 8b 48 10 80` | mov eax,[imm32] | READ90 | 0x7d031e `a1 90 8b b7 00` mov eax, dword ptr [0xb78b90] [S90:R]<br>0x7d031e `a1 90 8b b7 00` mov eax, dword ptr [0xb78b90] [S90:R] |
| 0x7d0331 | 0xb78b90 | `60 04 fe a1 90 8b b7 00 83 78 08 ff` | mov eax,[imm32] | READ90 | 0x7d0330 `a1 90 8b b7 00` mov eax, dword ptr [0xb78b90] [S90:R] |
| 0x7d0369 | 0xb78b90 | `02 8b c8 a1 90 8b b7 00 2b c8 8d 4c` | mov eax,[imm32] | READ90 | 0x7d0368 `a1 90 8b b7 00` mov eax, dword ptr [0xb78b90] [S90:R] |
| 0x7d0389 | 0xb78b90 | `b7 00 83 25 90 8b b7 00 00 c3 55 8b` | cmp dword [imm32],imm8 | READ90 | 0x7d0387 `83 25 90 8b b7 00 00` and dword ptr [0xb78b90], 0 [S90:RW] |
| 0x7cfa23 | 0xb78b88 | `00 00 8b 0d 88 8b b7 00 8b 3d 90 12` | mov ecx,[imm32] | READ88 | 0x7cfa21 `8b 0d 88 8b b7 00` mov ecx, dword ptr [0xb78b88] [S88:R] |
| 0x7cfa43 | 0xb78b88 | `ff d7 8b 0d 88 8b b7 00 a1 90 8b b7` | mov ecx,[imm32] | READ88 | 0x7cfa41 `8b 0d 88 8b b7 00` mov ecx, dword ptr [0xb78b88] [S88:R] |
| 0x7cfa5d | 0xb78b88 | `b7 00 8b 0d 88 8b b7 00 8b 40 10 83` | mov ecx,[imm32] | READ88 | 0x7cfa5b `8b 0d 88 8b b7 00` mov ecx, dword ptr [0xb78b88] [S88:R] |
| 0x7cfb0a | 0xb78b88 | `b7 00 89 35 88 8b b7 00 5f 5e 5b c9` | mov [imm32],esi | WRITE88 | 0x7cfb08 `89 35 88 8b b7 00` mov dword ptr [0xb78b88], esi [S88:W] |
| 0x7cfe02 | 0xb78b88 | `4d fc 3b 0d 88 8b b7 00 75 07 83 25` | unclassified | OTHER | 0x7cfe00 `3b 0d 88 8b b7 00` cmp ecx, dword ptr [0xb78b88] [S88:R] |
| 0x7d02cd | 0xb78b88 | `00 00 8b 0d 88 8b b7 00 68 00 40 00` | mov ecx,[imm32] | READ88 | 0x7d02cb `8b 0d 88 8b b7 00` mov ecx, dword ptr [0xb78b88] [S88:R] |
| 0x7d02ea | 0xb78b88 | `7e 00 8b 0d 88 8b b7 00 a1 90 8b b7` | mov ecx,[imm32] | READ88 | 0x7d02e8 `8b 0d 88 8b b7 00` mov ecx, dword ptr [0xb78b88] [S88:R] |
| 0x7d0304 | 0xb78b88 | `b7 00 8b 0d 88 8b b7 00 8b 40 10 83` | mov ecx,[imm32] | READ88 | 0x7d0302 `8b 0d 88 8b b7 00` mov ecx, dword ptr [0xb78b88] [S88:R] |

| 桶 | 计数 |
|---|---|
| READ90 | 20 |
| WRITE90 | 1 |
| READ88 | 6 |
| WRITE88 | 1 |
| OTHER | 1 |

## 密集簇 A：`0x7cfa00`..`0x7cfaf0`（向后 ≤0x40 字节仅字节模式扫 prologue）

- 反汇编起点: `0x7cfa00`（prologue 扫描起点 `0x7cfa00`）

### 函数 `0x7cfa00`..`0x7cfb00` — 边界=window_truncated，指令=69
- 读取槽: ['S88', 'S90']；写入槽: 无

| 指令 VA | 字节 | 指令 | 槽 | 访问 |
|---|---|---|---|---|
| 0x7cfa14 | `a1 90 8b b7 00` | `mov eax, dword ptr [0xb78b90]` | S90 | R |
| 0x7cfa21 | `8b 0d 88 8b b7 00` | `mov ecx, dword ptr [0xb78b88]` | S88 | R |
| 0x7cfa41 | `8b 0d 88 8b b7 00` | `mov ecx, dword ptr [0xb78b88]` | S88 | R |
| 0x7cfa47 | `a1 90 8b b7 00` | `mov eax, dword ptr [0xb78b90]` | S90 | R |
| 0x7cfa56 | `a1 90 8b b7 00` | `mov eax, dword ptr [0xb78b90]` | S90 | R |
| 0x7cfa5b | `8b 0d 88 8b b7 00` | `mov ecx, dword ptr [0xb78b88]` | S88 | R |
| 0x7cfa6c | `a1 90 8b b7 00` | `mov eax, dword ptr [0xb78b90]` | S90 | R |
| 0x7cfa77 | `a1 90 8b b7 00` | `mov eax, dword ptr [0xb78b90]` | S90 | R |
| 0x7cfa89 | `a1 90 8b b7 00` | `mov eax, dword ptr [0xb78b90]` | S90 | R |
| 0x7cfa9c | `a1 90 8b b7 00` | `mov eax, dword ptr [0xb78b90]` | S90 | R |
| 0x7cfac5 | `a1 90 8b b7 00` | `mov eax, dword ptr [0xb78b90]` | S90 | R |
| 0x7cfae7 | `3b 05 90 8b b7 00` | `cmp eax, dword ptr [0xb78b90]` | S90 | R |

**同一算术/比较链命中（两槽数据流汇合）：**

- 0x7cfa30 `03 48 0c` `add ecx, dword ptr [eax + 0xc]` 携带 S88,S90
- 0x7cfa53 `09 50 08` `or dword ptr [eax + 8], edx` 携带 S88,S90
- 0x7cfa64 `83 a4 88 c4 00 00 00 00` `and dword ptr [eax + ecx*4 + 0xc4], 0` 携带 S88,S90


### 函数 `0x7cfb00`..`0x7cfb13` — 边界=ret_then_push_ebp，指令=8
- 读取槽: 无；写入槽: ['S88', 'S90']

| 指令 VA | 字节 | 指令 | 槽 | 访问 |
|---|---|---|---|---|
| 0x7cfb03 | `a3 90 8b b7 00` | `mov dword ptr [0xb78b90], eax` | S90 | W |
| 0x7cfb08 | `89 35 88 8b b7 00` | `mov dword ptr [0xb78b88], esi` | S88 | W |

同一算术/比较链命中：无。


## 密集簇 B：`0x7d02b0`..`0x7d03a0`（向后 ≤0x40 字节仅字节模式扫 prologue）

- 反汇编起点: `0x7d02b0`（prologue 扫描起点 `0x7d02b0`）

### 函数 `0x7d02b0`..`0x7d038f` — 边界=ret_then_push_ebp，指令=62
- 读取槽: ['S88', 'S90']；写入槽: ['S90']

| 指令 VA | 字节 | 指令 | 槽 | 访问 |
|---|---|---|---|---|
| 0x7d02be | `a1 90 8b b7 00` | `mov eax, dword ptr [0xb78b90]` | S90 | R |
| 0x7d02cb | `8b 0d 88 8b b7 00` | `mov ecx, dword ptr [0xb78b88]` | S88 | R |
| 0x7d02e8 | `8b 0d 88 8b b7 00` | `mov ecx, dword ptr [0xb78b88]` | S88 | R |
| 0x7d02ee | `a1 90 8b b7 00` | `mov eax, dword ptr [0xb78b90]` | S90 | R |
| 0x7d02fd | `a1 90 8b b7 00` | `mov eax, dword ptr [0xb78b90]` | S90 | R |
| 0x7d0302 | `8b 0d 88 8b b7 00` | `mov ecx, dword ptr [0xb78b88]` | S88 | R |
| 0x7d0313 | `a1 90 8b b7 00` | `mov eax, dword ptr [0xb78b90]` | S90 | R |
| 0x7d031e | `a1 90 8b b7 00` | `mov eax, dword ptr [0xb78b90]` | S90 | R |
| 0x7d0330 | `a1 90 8b b7 00` | `mov eax, dword ptr [0xb78b90]` | S90 | R |
| 0x7d0368 | `a1 90 8b b7 00` | `mov eax, dword ptr [0xb78b90]` | S90 | R |
| 0x7d0387 | `83 25 90 8b b7 00 00` | `and dword ptr [0xb78b90], 0` | S90 | RW |

**同一算术/比较链命中（两槽数据流汇合）：**

- 0x7d02d9 `03 48 0c` `add ecx, dword ptr [eax + 0xc]` 携带 S88,S90
- 0x7d02fa `09 50 08` `or dword ptr [eax + 8], edx` 携带 S88,S90
- 0x7d030b `83 a4 88 c4 00 00 00 00` `and dword ptr [eax + ecx*4 + 0xc4], 0` 携带 S88,S90


### 函数 `0x7d038f`..`0x7d048b` — 边界=window_truncated，指令=72
- 读取槽: 无；写入槽: 无

| 指令 VA | 字节 | 指令 | 槽 | 访问 |
|---|---|---|---|---|

同一算术/比较链命中：无。


## 判定（机械规则）

- 同一可界定函数内同时 READ90+READ88 且出现共同算术/比较链命中 → H1。
- 两槽读取函数集不相交/仅一槽被读且函数边界均可界定 → H2。
- 读取点无法归入可界定函数体或编码歧义 → H3。
- 簇内函数均成功界定: False；簇内 READ90=True, READ88=True；同函数共用链=True
- **实测结论: H1**
- 边界限定：H1 的**强证据**来自簇 B 的 `0x7D02B0..0x7D038F`，边界为 `ret_then_push_ebp` 完整界定：该函数内 `0x7D02BE`(`a1 90 8b b7 00`, R90) 与 `0x7D02CB`(`8b 0d 88 8b b7 00`, R88) 同时读取，且 `0x7D02D9` `03 48 0c` (`add ecx,[eax+0xc]`) 使两槽数据流汇合；另有 `0x7D02FA` `09 50 08`、`0x7D030B` `83 a4 88 c4 00 00 00 00` 两处汇合。簇 A 的 `0x7CFA00..0x7CFB00` 呈现同构模式（`0x7CFA14` R90 + `0x7CFA21` R88 → `0x7CFA30` `03 48 0c` 汇合），但 0x100 窗口内未见 ret 边界，标记 `window_truncated`，只能作为弱支持；簇 A 的 `0x7CFB00..0x7CFB13` 是完整界定的写回函数（正控两指令）。
- 数据等价不等于函数指针语义或运行期对象身份；本证据只陈述静态槽访问与数据流汇合。

轮次占位: 实际轮次=`__ROUND__`，OVERTIME=`__OVERTIME__`（主会话回填）。