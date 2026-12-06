# R401 Card B · 0x12 数量纲独立审计 · facts.md

## 裁决：H1 = 字节数证据充分

在 HeapAlloc/HeapReAlloc 的静态调用边界上，`0x12` 以**字节数**进入 `dwBytes`，不是元素数/计数。静态证据充分排除「0x12 作为元素个数再乘元素大小」的假设。

## 目标二进制

- `ra2bench/gamemd.exe`
- SHA256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- 文件长度 `4825360` 字节，ImageBase `0x400000`，Machine `0x14c`
- `.text` VA `0x401000`、VirtualSize `4060045`、RawOff `0x1000`、RawSize `4063232`
- `.rdata` VA `0x7e1000`、RawOff `0x3e1000`

## IAT 解析（段映射校验通过）

| IAT VA | 文件偏移 | 名称 | 原始字节 | thunk | 段 |
|---|---|---|---|---|---|
| `0x7e1278` | `0x3e1278` | HeapAlloc | `700c4100640c4100` | `0x410c70` | `.rdata` |
| `0x7e12a4` | `0x3e12a4` | HeapReAlloc | `0e0d4100480d4100` | `0x410d0e` | `.rdata` |

注意：pefile 的 `im.address` 在此二进制上已是 VA（非 RVA）；加上 ImageBase 得到 `0xbe1278` 是错误的（不可映射）。卡片给出的 `0x7e1278`/`0x7e12a4` 正确。

## FF15 调用点

- HeapAlloc (`FF15 78 12 7E 00`) 共 **5** 处：`0x7c94b3`、`0x7cf78c`、`0x7cfe78`、`0x7d0ffa`、`0x7d33c9`
- HeapReAlloc (`FF15 A4 12 7E 00`) 共 **2** 处：`0x7cfe44`、`0x7d104d`

## 最关键的 3-5 条地址+字节证据

### 1. 0x12 直接作为 dwBytes（决定性）

调用链 `0x4086cd → 0x7c9430 → 0x7c9442 → 0x7c946e → HeapAlloc`：

```
0x4086cd  6a12            push 0x12          ; 0x12 入栈
0x4086cf  e85c0d3c00      call 0x7c9430      ; 调用分配包装函数
0x7c9430  ff35c482b700    push [0xb782c4]
0x7c9436  ff742408        push [esp+8]       ; 原样转发 0x12
0x7c943a  e803000000      call 0x7c9442
0x7c9442  837c2404e0      cmp dword [esp+4], -0x20
0x7c9449  ff742404        push [esp+4]       ; 原样转发 0x12，无 imul/shl
0x7c944d  e81c000000      call 0x7c946e
0x7c946e  56              push esi
0x7c946f  8b742408        mov esi, [esp+8]   ; esi = 0x12
0x7c94a4  83c60f          add esi, 0xf
0x7c94a7  83e6f0          and esi, 0xfffffff0; 0x12 -> 0x10（16 字节对齐）
0x7c94aa  56              push esi           ; dwBytes = 0x10
0x7c94ab  6a00            push 0             ; dwFlags = 0
0x7c94ad  ff359c8bb700    push [0xb78b9c]    ; hHeap
0x7c94b3  ff1578127e00    call [0x7e1278]    ; HeapAlloc
```

`0x12` 未经任何乘法/移位/lea 缩放，直接被当作字节数做 16 对齐后送入 `dwBytes`。

### 2. 反证查验：0x7c94f5 的 imul 与 0x12 路径无关

```
0x7c94eb  55              push ebp           ; 独立函数入口
0x7c94ec  8bec            mov ebp, esp
0x7c94f5  0faf7d10        imul edi, [ebp+0x10]
```

`0x7c94eb` 是另一个 stdcall 帧，`0x7c9430` 不调用它（调用的是 `0x7c9442 → 0x7c946e`）。因此这条 imul 不能作为「0x12 乘元素大小」的证据。

### 3. 0x7d337b imul 链：count × element_size 产生字节数

```
0x7d3374  53              push ebx
0x7d3375  56              push esi
0x7d3376  8b74240c        mov esi, [esp+0xc]       ; arg1 = count
0x7d337a  57              push edi
0x7d337b  0faf742414      imul esi, [esp+0x14]     ; count × element_size
0x7d338e  83c60f          add esi, 0xf
0x7d3391  83e6f0          and esi, 0xfffffff0      ; 字节数 16 对齐
...
0x7d33c0  56              push esi                 ; dwBytes = 对齐后字节数
0x7d33c1  6a08            push 8                   ; dwFlags = HEAP_ZERO_MEMORY
0x7d33c3  ff359c8bb700    push [0xb78b9c]          ; hHeap
0x7d33c9  ff1578127e00    call [0x7e1278]          ; HeapAlloc
```

该函数的 6 个调用者传入的 element_size（首个 push，因 stdcall 右→左压栈故为 arg2）分别为 `4`（0x7cb35f）、`4`（0x7cb378）、`0x74`（0x7d13a0）、`0x74`（0x7d142b）、`0xac`（0x7d60c6）、`0x30`（0x7d683e）；对应的 count 为 `eax`、`esi`、`1`、`1`、`1`、`1`。所有 element_size 均非 `0x12`；`imul` 的结果（字节数）才进入 `dwBytes`。

### 4. 0x12 作为 imul 立即数的扫描：全 .text 零命中

- 流式扫描 `.text` 共 `4063232` 字节，含 `0x12` 立即数的指令 `1709` 条。
- 其中 `imul` 指令命中：**0**。
- 原始字节扫描 `6B ?? 12`（imul reg,rm,imm8）与 `69 ?? ?? ?? ?? 12`（imm32 末字节 0x12）：
  - `0x867978 6bf612 imul esi,esi,0x12` 位于 `.data` 段（`0xc0000040`），不在可执行 `.text`，是数据字节假阳性。
  - 其余 7 处均为 imm32 含 `0x12` 字节（如 `0x867835` 的 imm32=`0x126ace00`），并非乘数 18，且同样在 `.data` 或不可执行区。
- 结论：不存在 `18*N` 的反向 scale factor。

### 5. 其余 HeapAlloc/HeapReAlloc 调用点的 dwBytes 来源

| 调用点 | 函数 | dwBytes 来源 | 是否缩放 |
|---|---|---|---|
| `0x7c94b3` | HeapAlloc | `esi`（经 `add 0xf/and ~0xf` 对齐；由 `0x12` 等字节数传入） | 无元素乘数 |
| `0x7cf78c` | HeapAlloc | 立即数 `0x140` | 否（常量字节数） |
| `0x7cfe78` | HeapAlloc | 立即数 `0x41c4` | 否（常量字节数） |
| `0x7d0ffa` | HeapAlloc | `esi`（`add 0xf/and ~0xf` 对齐） | 无元素乘数 |
| `0x7d33c9` | HeapAlloc | `esi`（`imul count*size` 后对齐） | 是，但规模因子非 0x12 |
| `0x7cfe44` | HeapReAlloc | `eax`（`lea [ecx+ecx*4+0x50]; shl eax,2` = 4×(5×count+0x50) 字节） | scale=4，非 0x12 |
| `0x7d104d` | HeapReAlloc | `esi`（`add 0xf/and ~0xf` 对齐） | 无元素乘数 |

## 正反控

- **正控**：E8 rel32 解码验证：`0x4086cf e85c0d3c00 → 0x7c9430`；rel+1 时目标变为 `0x7c9431`（可区分）。`0x7c943a e803000000 → 0x7c9442`，`0x7c944d e81c000000 → 0x7c946e`。
- **反控 1**：IAT 槽 `0x7e1278` 与 `0x7e12a4` 字节不同（`700c4100…` vs `0e0d4100…`），FF15 操作数分别为 `78127e00` / `a4127e00`，可区分。
- **反控 2**：`imul ..., 0x12` 假阳性 `0x867978` 位于 `.data`（chars `0xc0000040`），非 executable `.text`，排除。
- **反控 3**：独立的非 heap FF15 调用（如 `call [0x7e11e4]` at `0x7d3343`）操作数与目标 IAT 不同，扫描可区分。

## 缺失证据 / 限制

- 无动态运行证据；全部为静态字节/反汇编推断（按任务边界要求）。
- `0x7c9430` 的 `0x12` 来源 `0x4086cd` 的上层语义（R400 Card A 的类型/索引/长度判断）不在本卡范围；本卡仅裁决其进入 `dwBytes` 的**单位**。

## 产物

- `evidence.json`：完整结构化证据（IAT、7 个调用点数据流、`0x12` 全扫描、trace、controls）
- `commands.log`：单次取证脚本的完整输出（1698 行）
- `r401_cardB_forensics.py`：只读取证脚本（可复算）
