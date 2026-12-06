# R223-EXEC-A 执行报告

- 目标：`ra2bench/gamemd.exe`
- sha256 实测：`73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`（自校验 PASS）
- 脚本：`_r223_exec/r223_task1.py`、`_r223_exec/r223_task23.py`、`_r223_exec/r223_task3.py`
- 原始输出：`_r223_exec/task1.out.txt`、`_r223_exec/task23.out.txt`、`_r223_exec/task3.out.txt`

## 一、[ebx+0x7d0, ebx+0x800) 状态块布局

### 1.1 直接访存扫描

扫描方法：以 `.text` 原始字节扫 `mod=10` 的 `[ebx+disp32]`/`[eax+disp32]` 编码（覆盖全部 8 个 reg-field MODRM 变体 `0x83/8b/93/9b/a3/ab/b3/bb` 与 `0x80/88/90/98/a0/a8/b0/b8`），命中后局部反汇编确认，避免整段 detail 反汇编。全 `.text` 一遍带过；同时单独统计卡片指定的 `[0x7c6000,0x7c8000)` 范围及扩展的音频簇 `[0x7c2000,0x7c8000)`。

| 范围 | ebx 命中 | eax 命中（反控） |
|---|---:|---:|
| 卡指定 `[0x7c6000,0x7c8000)` | 0 | 0 |
| 音频簇 `[0x7c2000,0x7c8000)` | 3 | 0 |
| 全 `.text` | 5 | 0 |

卡指定范围内 0 命中：该范围对应 `0x7c7371` 函数体内部，此处 `ebx` 已被重载为结构体基址 `&[obj+0x7d0]`，故窗口偏移表现为 `[ebx+0]`、`[ebx+4]` 等小 disp；而携带 `+0x7d0` 字面 disp 的 `lea` 实际位于 `0x7c2490`、`0x7c2545`、`0x7c2a6d`，均在 `0x7c6000` 以下。为满足正控，扫描扩展到完整音频簇 `[0x7c2000,0x7c8000)`。

直接 `[ebx+disp]` 命中明细：

| offset | width | R/W | site | 指令 | 原始字节 |
|---|---|---|---|---|---|
| 0x7d0 | dword | RMW（lea 取址，非读写内存） | 0x7c2490 | `lea edx,[ebx+0x7d0]` | `8d93d0070000` |
| 0x7d0 | dword | RMW（lea 取址） | 0x7c2545 | `lea eax,[ebx+0x7d0]` | `8d83d0070000` |
| 0x7d0 | dword | RMW（lea 取址） | 0x7c2a6d | `lea edx,[ebx+0x7d0]` | `8d93d0070000` |
| 0x7fc | dword | R | 0x73c51c | `mov ecx,dword ptr [ebx+0x7fc]` | `8b8bfc070000` |
| 0x7fc | dword | R | 0x73c5b2 | `mov edx,dword ptr [ebx+0x7fc]` | `8b93fc070000` |

### 1.2 按偏移排序的布局表（直接 + 派生，合并）

`0x7c7371` 入口 `0x7c7379 mov ebx,[ebp+0x1c]` 把调用者传入的 `&[obj+0x7d0]` 装入局部 `ebx`；因此函数内部 `[ebx+k]` 对应对象偏移 `0x7d0+k`。派生表：

| offset | width | R/W | sites |
|---|---|---|---|
| 0x7d0 | dword | R | 0x7c73c7, 0x778c（`mov eax,[ebx]`） |
| 0x7d0 | dword | W | 0x7c798b（`mov [ebx],eax`） |
| 0x7d0 | dword | RMW（lea 取址） | 0x7c2490, 0x7c2545, 0x7c2a6d |
| 0x7d4 | word | R | 0x7c73c9, 0x778e（`mov dx,[ebx+4]`） |
| 0x7d4 | word | W | 0x7c798d（`mov [ebx+4],dx`） |
| 0x7d6 | dword | R | 0x7c7b61（`mov eax,[ebx+6]`） |
| 0x7d6 | dword | W | 0x7c7d5b（`mov [ebx+6],eax`） |
| 0x7da | word | R | 0x7c7b64（`mov dx,[ebx+0xa]`） |
| 0x7da | word | W | 0x7c7d5e（`mov [ebx+0xa],dx`） |
| 0x7fc | dword | R | 0x73c51c, 0x73c5b2 |

`0x7c7350` 是该结构体的清零初始化函数，写 `[base+0]`/`[base+4]`/`[base+6]`/`[base+0xa]`，与派生偏移 0x7d0/0x7d4/0x7d6/0x7da 一致。

### 1.3 汇总

- 直接扫描窗口内出现的偏移个数：**2**（0x7d0, 0x7fc）
- 最大偏移：**0x7fc**
- 直接扫描空洞：0x7d1–0x7fb、0x7fd–0x7ff，共 **46** 个
- 计入派生（结构体内部）后使用的偏移：**5** 个（0x7d0, 0x7d4, 0x7d6, 0x7da, 0x7fc）
- 正控：0x7d0 被访问 ≥1 次 — PASS
- 反控：eax 基址扫描全 `.text` 命中 0，ebx 命中 5 — PASS（数量明显不同）
- 音频簇 eaX=0 / ebx=3 — PASS

## 二、0x7c6620 独立复核（T1–T8）

本节结论均来自本次对 `0x7c6620` 起始 0x200 字节的独立反汇编及全 `.text` 扫描。

| 项 | 结论 | 字节依据 |
|---|---|---|
| T1 函数体 `[0x7c6620,0x7c672a)`，0x10a 字节，0x7c672a 起 int3 | **PASS** | `55 8bec 83c4f4 ...` 起于 0x7c6620；`c3` 在 0x7c6729；`cc cc cc` 自 0x7c672a 开始 |
| T2 `rec = dword[0xb0b6ec] + (arg1+arg2*dword[0x8759a4])*8`，步长来自全局 | **PASS** | `0x7c662d 8b35ecb6b000 mov esi,[0xb0b6ec]`；`0x7c6633 0faf05a4598700 imul eax,[0x8759a4]`；`0x7c663a 034508 add eax,[ebp+8]`；`0x7c663d 8d34c6 lea esi,[esi+eax*8]` |
| T3 两字段 `[rec+0]` 值、`[rec+4]` 标志，bit0/bit1 单独操作 | **PASS** | `0x7c6640 8b06 mov eax,[esi]`；`0x7c667d f7460401000000 test dword ptr [esi+4],1`；`0x7c66c7/0x7c66dc 834e0402 or dword ptr [esi+4],2` |
| T4 `edi=ecx=0xffffffff` 双循环，`cmp reg,2/jl`，(0,0) 提前退出 | **PASS** | `0x7c6645 bf ffffffff`；`0x7c664a b9 ffffffff`；`0x7c6651 0bc1 or eax,ecx`；`0x7c6653 85c0 test eax,eax`；`0x7c670c/0x7c6716 cmp ...,2` + `0x7c670f/0x7c6719 jl` |
| T5 唯一递归调用 `0x7c66ee`，4 实参，stdcall 清栈 16 字节 | **PASS** | `0x7c66ee e82dffffff call 0x7c6620`；`0x7c66f3 8d642410 lea esp,[esp+0x10]`；4 个显式压参 `0x7c66e2/e5/e8/eb` |
| T6 两处 `cmp eax,0xc`，比较 `abs(邻居值-本记录值)` | **PASS** | `0x7c6696 83f80c` 与 `0x7c66ad 83f80c`；两处前均有 `99 cdq / 33c2 xor eax,edx / 2bc2 sub eax,edx` 绝对值序列 |
| T7 仅 3 个 ret，返回值只有 0/1 | **PASS** | `c3` 位于 0x7c66a2/0x7c670a/0x7c6729；`31c0 xor eax,eax` 两处、`b801000000 mov eax,1` 一处 |
| T8 无外部调用者 | **PASS** | 全 `.text` 扫 e8/e9 rel32 仅 `0x7c66ee` 自递归；全文件搜字节 `20 66 7c 00`（0x7c6620 dword 字面量）0 次；`68 20 66 7c 00`（push imm32）0 次 |

## 三、0x8759a4 写入者定位

### 3.1 全文件出现位置与读写判定

全文件搜 dword 字节 `a4 59 87 00`，共 **18** 处（VA）：

| VA | 读写 | 指令 |
|---|---|---|
| 0x6b24ce | R | `imul esi,[0x8759a4]` |
| 0x6b27ed | **W** | `mov [0x8759a4],eax`（指令起点 0x6b27ec） |
| 0x6b2a3d | R | `mov eax,[0x8759a4]` |
| 0x6b2b3c | **W** | `mov [0x8759a4],eax`（指令起点 0x6b2b3b） |
| 0x6b2ef7 | R | `mov eax,[0x8759a4]` |
| 0x6b30b0 | R | `mov edx,[0x8759a4]` |
| 0x6b3896 | R | `mov edi,[0x8759a4]` |
| 0x6b3a84 | R | `mov eax,[0x8759a4]` |
| 0x6b3ac7 | R | `mov eax,[0x8759a4]` |
| 0x6b3ae1 | R | `mov eax,[0x8759a4]` |
| 0x6b3d81 | R | `mov edx,[0x8759a4]` |
| 0x6b3f1b | R | `mov eax,[0x8759a4]` |
| 0x6b4064 | R | `imul edi,[0x8759a4]` |
| 0x6b40a6 | R | `imul edi,[0x8759a4]` |
| 0x6b410e | R | `mov ebx,[0x8759a4]` |
| 0x6b424a | R | `mov ebp,[0x8759a4]` |
| 0x7c6636 | R | `imul eax,[0x8759a4]`（0x7c6620 内） |
| 0x7c666e | R | `imul ebx,[0x8759a4]`（0x7c6620 内） |

读 **16** 处，写 **2** 处，无误判（严谨脚本 `_r223_exec/r223_task3.py` 18/18 全部归类，5/5 断言 PASS）。

### 3.2 写点上下文与写入值来源

**写点 A：`0x6b27ec mov [0x8759a4],eax`**，所在函数入口 `0x6b2700`（`sub esp,0x2c`，前邻 nop 填充）。

关键路径：
```
0x6b2700  sub esp,0x2c
0x6b272a  mov ecx,[0x87f914]
0x6b2730  inc ecx
0x6b277e  mov ecx,[0x87f914]      ; 重新装载
0x6b27e4  lea eax,[ecx+1]          ; eax = [0x87f914] + 1
0x6b27ec  a3 a4 59 87 00           mov [0x8759a4],eax
```

**写点 B：`0x6b2b3b mov [0x8759a4],eax`**，所在函数入口 `0x6b2a70`（`mov eax,[0xb0b6ec] / sub esp,0x4c`，前邻 nop 填充）。

关键路径：
```
0x6b2a70  mov eax,[0xb0b6ec]
0x6b2a75  sub esp,0x4c
0x6b2a94  mov ecx,[0x87f914]
0x6b2ae3  mov eax,[0x87f914]
0x6b2b23  inc eax                  ; eax = [0x87f914] + 1
0x6b2b3b  a3 a4 59 87 00           mov [0x8759a4],eax
```

**结论**：两个写点都把 `[0x8759a4]` 设为 `[0x87f914] + 1`，即步长全局确由 `[0x87f914]+1` 初始化/刷新；初始化函数是 `0x6b2700` 与 `0x6b2a70`（均为 `sub esp,imm` 栈帧函数，入口前为 nop 填充边界）。

## 四、断言总数

| 脚本 | 断言总数 | PASS | FAIL |
|---|---:|---:|---:|
| `_r223_exec/r223_task1.py`（任务一） | 13 | 13 | 0 |
| `_r223_exec/r223_task23.py` T1–T8 | 8 | 8 | 0 |
| `_r223_exec/r223_task23.py` 任务三类目（粗略版，已被严谨版取代） | 2 | 1 | 1 |
| `_r223_exec/r223_task3.py`（任务三严谨版） | 5 | 5 | 0 |
| **有效合计** | **26** | **26** | **0** |

说明：`r223_task23.py` 中粗粒度分类脚本把 2 条 `mov eax,[0x8759a4]` 误判为未知（`0x6b3ae1`/`0x6b3f1b` 的 disp32 出现在未对齐反汇编起点），该两条已由 `r223_task3.py` 严谨归类为 R；因此有效断言 26/26 PASS，无遗留 FAIL。

## 附：与调度卡给定的已知事实差异

- 卡片称调用点 `0x7c24a2`/`0x7c2557` 的 lea 位于同址；实测 lea 分别在 `0x7c2490` 与 `0x7c2545`，call 确实在 `0x7c24a2`/`0x7c2557`。第三处 lea 在 `0x7c2a6d`，调用 `0x7c7350`（结构体清零初始化器，非 `0x7c7371`）。
- 卡片称 `0x7c7371` 开头 `mov ebx,[ebp+0x1c]` — 实测一致（0x7c7379）。
