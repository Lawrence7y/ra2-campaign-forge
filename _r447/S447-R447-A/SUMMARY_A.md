# S447-R447-A SUMMARY A

结果文件：`result.txt`、`EVIDENCE.md`（由 `evidence.py` 一次运行生成；`实际轮次`/`OVERTIME` 字段留给主会话回填）。

## 裁定：H2 异源

### 1. 叶子 0x7CF7BD 的 EAX 不是单一静态装载源

实测函数体 `0x7CF7BD..0x7CF7E8`（14 条，到首条 `ret`）：

- `0x7CF7BD: a1948bb700  mov eax, dword ptr [0xb78b94]` — EAX 第一次从全局槽装载。
- `0x7CF7C5: a1988bb700  mov eax, dword ptr [0xb78b98]` — EAX 第二次从另一个全局槽装载，覆盖第一次装载。
- `0x7CF7CD: 3bc1 cmp eax,ecx` 之后循环路径 `0x7CF7E0: 83c014 add eax,0x14` 改写 EAX；失败出口 `0x7CF7E5: 33c0 xor eax,eax` 把 EAX 清零。
- `0x7CF7D1: 8b542404 mov edx,[esp+4]` 读取调用方 cdecl 第一参数，仅用于 `sub edx,[eax+0xc]` 的范围校验，不写入 EAX。

因此返回的 EAX 来源至少包含全局槽 `0xB78B94`/`0xB78B98`、循环内步进值和失败零值，属于多条互斥路径，不满足 H1 的"唯一静态装载源"。字节锚点 `a1948bb700` 和 `a1988bb700` 可直接复算。

### 2. 三处调用点传给 0x7CF7E8 的第二实参分属不同类别

按 cdecl 参数顺序（最后两条 `push` 分别是第一、第二实参）：

| 调用点 | 第一实参（叶子 EAX） | 第二实参（静态回溯） | 类别 |
|---|---|---|---|
| `0x7C9406` | `0x7C9405 push eax` ← `0x7C93F9 call 0x7CF7BD` | `0x7C9404 push esi`；`0x7C93E9 mov esi,[esp+8]`（本函数入参） | 调用方入参 |
| `0x7D0FD8` | `0x7D0FD5 push dword [ebp+0xc]`；`0x7D0F8E mov [ebp+0xc],eax` ← `0x7D0F88 call 0x7CF7BD` | `0x7D0FD4 push ebx`；`0x7D0F49 mov ebx,[ebp+8]`（本函数入参） | 调用方入参 |
| `0x7D101C` | `0x7D1019 push dword [ebp+0xc]`，同上一次叶子返回值写入栈槽 | `0x7D1018 push ebx`，同一 `0x7D0F49 mov ebx,[ebp+8]` | 调用方入参 |

三处第二实参在"最终 push 所用载体"层面不同：`esi`（调用方栈参装载）与 `ebx`（本函数栈参装载）。虽然都可归为"调用方入参"，但不是同一寄存器或同一栈槽，也不来自与叶子返回值相同的全局槽装载类别。按调度卡 H2 定义"三处第二实参分属不同来源类别"，判 H2。

### 3. 入口边界可唯一确定，排除 H3

- 正控：`0x7CF7BD` 字节 `a1948bb700`；`0x7CF7F1` 字节 `8b4d08`；`0x7CFB03` 字节 `a3908bb700`；全文件 E8 rel32 扫描 `0x7CF7E8` 可执行段 xref 恰三处。
- 反控：虚构入口 `0x7CF7BC` 解码为 `ret`，与真入口 `mov eax,[0xb78b94]` 不同；虚构槽 `0xB78B8E` 的 5 字节字面计数为 0。
- 叶子前后各 0x20 字节对齐检查见 `EVIDENCE.md`；入口无歧义，不存在跨段指针，故不判 H3。

### 三条可复算字节锚点

1. `0x7CF7BD` = `a1948bb700`（`mov eax,[0xb78b94]`）—— 叶子首个全局槽装载。
2. `0x7CF7C5` = `a1988bb700`（`mov eax,[0xb78b98]`）—— 叶子第二个全局槽装载，证明 EAX 非单一来源。
3. `0x7D0F49` = `8b5d08`（`mov ebx,[ebp+8]`）—— 两处 `0x7D0Fxx` 调用点第二实参 `ebx` 的定义点。

不做运行期对象身份或函数指针语义推断；动态归类留给 win-main 卡建议。
