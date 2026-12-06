# S439-R439-A 0x7CD9F5 高频释放子函数体与调用约定静态取证 EVIDENCE

> 单次取证脚本生成；仅 t628 静态分析，未启动 gamemd.exe，未做运行期推断，未猜测符号名/类名。

## 0. 正控：文件身份与 SHA256

- EXE: `/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe`
- Size: 4825360 bytes
- SHA256 实测: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- SHA256 期望: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- **SHA256 匹配: YES**
- Capstone: 5.0.7
- VA→raw 映射（任务指定）: `raw = VA - 0x400000`

## 1. PE 段表交叉参考（pefile 辅助核对，不作结论依据）

| Section | VA(RVA) | VSize | RawPtr | RawSize |
|---|---|---|---|---|
| .text | 0x1000 | 0x3DF38D | 0x1000 | 0x3E0000 |
| .rdata | 0x3E1000 | 0x30074 | 0x3E1000 | 0x31000 |
| .data | 0x412000 | 0x367BE4 | 0x412000 | 0x6C000 |
| .rsrc | 0x77A000 | 0x18128 | 0x47E000 | 0x19000 |
| .detour | 0x793000 | 0x2718 | 0x497000 | 0x3000 |

- ImageBase: 0x400000
- FUNC_VA 0x7CD9F5 落在 `.text`；pefile raw=0x3CD9F5；任务映射 raw=0x3CD9F5；**两者一致**

## 2. 入口字节（任务映射 raw=0x3CD9F5）

- 入口 16 字节: `55 8b ec 8b 45 08 56 83 3c 85 a8 c2 87 00 00 8d`
- 首字节: 0x55
- 区间字节数: 192 (0xC0)

## 3. 0x7CD9F5 起始线性反汇编全表（Capstone detail=True，0xC0 字节）

> 注意：本 0xC0 线性区间**跨入多个相邻函数**；函数边界由第 4 节首 ret 截断确定。
> 下表含边界后指令，仅作原始记录；判定只用第 5 节边界内统计。

| VA | Bytes | Mnem | Operands | [esp+X]/[ebp+X] | 写入目标 | 调用/间接跳转 |
|---|---|---|---|---|---|---|
| 0x7CD9F5 | `55` | push | `ebp` | - | - | - |
| 0x7CD9F6 | `8b ec` | mov | `ebp, esp` | ESP(reg,A=1) | reg:ebp | - |
| 0x7CD9F8 | `8b 45 08` | mov | `eax, dword ptr [ebp + 8]` | [ebp+8](R) | reg:eax | - |
| 0x7CD9FB | `56` | push | `esi` | - | - | - |
| 0x7CD9FC | `83 3c 85 a8 c2 87 00 00` | cmp | `dword ptr [eax*4 + 0x87c2a8], 0` | - | - | - |
| 0x7CDA04 | `8d 34 85 a8 c2 87 00` | lea | `esi, [eax*4 + 0x87c2a8]` | - | reg:esi | - |
| 0x7CDA0B | `75 3e` | jne | `0x7cda4b` | - | - | - |
| 0x7CDA0D | `57` | push | `edi` | - | - | - |
| 0x7CDA0E | `6a 18` | push | `0x18` | - | - | - |
| 0x7CDA10 | `e8 1b ba ff ff` | call | `0x7c9430` | - | - | E8 -> 0x7C9430 |
| 0x7CDA15 | `8b f8` | mov | `edi, eax` | - | reg:edi | - |
| 0x7CDA17 | `59` | pop | `ecx` | - | reg:ecx | - |
| 0x7CDA18 | `85 ff` | test | `edi, edi` | - | - | - |
| 0x7CDA1A | `75 08` | jne | `0x7cda24` | - | - | - |
| 0x7CDA1C | `6a 11` | push | `0x11` | - | - | - |
| 0x7CDA1E | `e8 f4 fe ff ff` | call | `0x7cd917` | - | - | E8 -> 0x7CD917 |
| 0x7CDA23 | `59` | pop | `ecx` | - | reg:ecx | - |
| 0x7CDA24 | `6a 11` | push | `0x11` | - | - | - |
| 0x7CDA26 | `e8 ca ff ff ff` | call | `0x7cd9f5` | - | - | E8 -> 0x7CD9F5 |
| 0x7CDA2B | `83 3e 00` | cmp | `dword ptr [esi], 0` | - | - | - |
| 0x7CDA2E | `59` | pop | `ecx` | - | reg:ecx | - |
| 0x7CDA2F | `57` | push | `edi` | - | - | - |
| 0x7CDA30 | `75 0a` | jne | `0x7cda3c` | - | - | - |
| 0x7CDA32 | `ff 15 f4 11 7e 00` | call | `dword ptr [0x7e11f4]` | - | - | FF15 -> [0x7E11F4] |
| 0x7CDA38 | `89 3e` | mov | `dword ptr [esi], edi` | - | mem[base=esi,idx=-,disp=0] | - |
| 0x7CDA3A | `eb 06` | jmp | `0x7cda42` | - | - | - |
| 0x7CDA3C | `e8 a7 b9 ff ff` | call | `0x7c93e8` | - | - | E8 -> 0x7C93E8 |
| 0x7CDA41 | `59` | pop | `ecx` | - | reg:ecx | - |
| 0x7CDA42 | `6a 11` | push | `0x11` | - | - | - |
| 0x7CDA44 | `e8 0d 00 00 00` | call | `0x7cda56` | - | - | E8 -> 0x7CDA56 |
| 0x7CDA49 | `59` | pop | `ecx` | - | reg:ecx | - |
| 0x7CDA4A | `5f` | pop | `edi` | - | reg:edi | - |
| 0x7CDA4B | `ff 36` | push | `dword ptr [esi]` | - | - | - |
| 0x7CDA4D | `ff 15 e8 11 7e 00` | call | `dword ptr [0x7e11e8]` | - | - | FF15 -> [0x7E11E8] |
| 0x7CDA53 | `5e` | pop | `esi` | - | reg:esi | - |
| 0x7CDA54 | `5d` | pop | `ebp` | - | reg:ebp | - |
| 0x7CDA55 | `c3` | ret | `` | - | - | - |
| 0x7CDA56 | `55` | push | `ebp` | - | - | - |
| 0x7CDA57 | `8b ec` | mov | `ebp, esp` | ESP(reg,A=1) | reg:ebp | - |
| 0x7CDA59 | `8b 45 08` | mov | `eax, dword ptr [ebp + 8]` | [ebp+8](R) | reg:eax | - |
| 0x7CDA5C | `ff 34 85 a8 c2 87 00` | push | `dword ptr [eax*4 + 0x87c2a8]` | - | - | - |
| 0x7CDA63 | `ff 15 ec 11 7e 00` | call | `dword ptr [0x7e11ec]` | - | - | FF15 -> [0x7E11EC] |
| 0x7CDA69 | `5d` | pop | `ebp` | - | reg:ebp | - |
| 0x7CDA6A | `c3` | ret | `` | - | - | - |
| 0x7CDA6B | `ff 74 24 04` | push | `dword ptr [esp + 4]` | [esp+4](R) | - | - |
| 0x7CDA6F | `6a 00` | push | `0` | - | - | - |
| 0x7CDA71 | `ff 15 4c 13 7e 00` | call | `dword ptr [0x7e134c]` | - | - | FF15 -> [0x7E134C] |
| 0x7CDA77 | `68 ff 00 00 00` | push | `0xff` | - | - | - |
| 0x7CDA7C | `ff 15 14 12 7e 00` | call | `dword ptr [0x7e1214]` | - | - | FF15 -> [0x7E1214] |
| 0x7CDA82 | `c3` | ret | `` | - | - | - |
| 0x7CDA83 | `cc` | int3 | `` | - | - | - |
| 0x7CDA84 | `cc` | int3 | `` | - | - | - |
| 0x7CDA85 | `cc` | int3 | `` | - | - | - |
| 0x7CDA86 | `cc` | int3 | `` | - | - | - |
| 0x7CDA87 | `cc` | int3 | `` | - | - | - |
| 0x7CDA88 | `cc` | int3 | `` | - | - | - |
| 0x7CDA89 | `cc` | int3 | `` | - | - | - |
| 0x7CDA8A | `cc` | int3 | `` | - | - | - |
| 0x7CDA8B | `cc` | int3 | `` | - | - | - |
| 0x7CDA8C | `cc` | int3 | `` | - | - | - |
| 0x7CDA8D | `cc` | int3 | `` | - | - | - |
| 0x7CDA8E | `cc` | int3 | `` | - | - | - |
| 0x7CDA8F | `cc` | int3 | `` | - | - | - |
| 0x7CDA90 | `8b 54 24 04` | mov | `edx, dword ptr [esp + 4]` | [esp+4](R) | reg:edx | - |
| 0x7CDA94 | `8b 4c 24 08` | mov | `ecx, dword ptr [esp + 8]` | [esp+8](R) | reg:ecx | - |
| 0x7CDA98 | `f7 c2 03 00 00 00` | test | `edx, 3` | - | - | - |
| 0x7CDA9E | `75 3c` | jne | `0x7cdadc` | - | - | - |
| 0x7CDAA0 | `8b 02` | mov | `eax, dword ptr [edx]` | - | reg:eax | - |
| 0x7CDAA2 | `3a 01` | cmp | `al, byte ptr [ecx]` | - | - | - |
| 0x7CDAA4 | `75 2e` | jne | `0x7cdad4` | - | - | - |
| 0x7CDAA6 | `0a c0` | or | `al, al` | - | reg:al | - |
| 0x7CDAA8 | `74 26` | je | `0x7cdad0` | - | - | - |
| 0x7CDAAA | `3a 61 01` | cmp | `ah, byte ptr [ecx + 1]` | - | - | - |
| 0x7CDAAD | `75 25` | jne | `0x7cdad4` | - | - | - |
| 0x7CDAAF | `0a e4` | or | `ah, ah` | - | reg:ah | - |
| 0x7CDAB1 | `74 1d` | je | `0x7cdad0` | - | - | - |

- 解码指令数: 76
- 解码覆盖: 0x7CD9F5 .. 0x7CDAB3

## 4. 首条 ret 与函数边界（关键修正）

- 首条 ret VA: **0x7CDA55**
- 字节: `c3`；助记符/操作数: `ret `
- **ret imm（C2/带立即数清栈）: NO（C3 无 imm）**
- 目标函数体推定范围: `0x7CD9F5 .. 0x7CDA56`（含 ret，共 97 字节）
- 首 ret 下一条: 0x7CDA56 `55` push ebp → **相邻函数序言，边界清晰**
- 0xC0 线性区间跨函数事实: 边界后可见 0x7CDA56/0x7CDA6B/0x7CDA90 等新函数序言与 int3 填充，
  故**判定统计严格截断到 0x7CDA56**，不把相邻函数指令误算入目标函数。

## 5. 边界内统计（0x7CD9F5 .. 0x7CDA55）

- 边界内指令数: 37
- `[esp+X]` 读: **无**
- `[esp+X]` 写（调用者栈槽回写）: **无**
- `[ebp+X]` 读: +8
  - `[ebp+8]` = 帧指针序言 `push ebp; mov ebp,esp` 后的**第一参数**，等价于入口处 `[esp+4]`。
- `[ebp+X]` 写: 无
- 寄存器写入: eax, ebp, ecx, edi, esi
- 全局/对象内存写入: 0x7CDA38:mem[base=esi,idx=-,disp=0]
- 内部调用/间接跳转（共 7 处）:
  - 0x7CDA10 `e8 1b ba ff ff` → E8 -> 0x7C9430
  - 0x7CDA1E `e8 f4 fe ff ff` → E8 -> 0x7CD917
  - 0x7CDA26 `e8 ca ff ff ff` → E8 -> 0x7CD9F5
  - 0x7CDA32 `ff 15 f4 11 7e 00` → FF15 -> [0x7E11F4]
  - 0x7CDA3C `e8 a7 b9 ff ff` → E8 -> 0x7C93E8
  - 0x7CDA44 `e8 0d 00 00 00` → E8 -> 0x7CDA56
  - 0x7CDA4D `ff 15 e8 11 7e 00` → FF15 -> [0x7E11E8]
- 入口是否 fastcall（ecx 取 this）: **NO**
- 入口序列: push ebp / mov ebp, esp / mov eax, dword ptr [ebp + 8] / push esi
- 首 ret 前 push/pop 配对情况: 函数体 `push ebp, push esi, (push edi)` 与边界内 `pop esi/pop ebp` 对应；
  出参清栈由调用者负责（C3 无 imm），未见 ret imm。

## 6. 反控：虚构地址 0x7CD9F6（不得解码为同一入口序列）

- 虚构入口 raw=0x3CD9F6；字节: `8b ec 8b 45 08 56 83 3c 85 a8 c2 87 00 00 8d 34`
- 真实首条: 0x7CD9F5 `55` push ebp
- 虚构首条: 0x7CD9F6 `8b ec` mov ebp, esp
- **同一入口序列: NO**（要求 NO）

## 7. 开局上下文 0x7C93E8：push 9 + call 0x7CD9F5 直接取证

- 0x7C93E8 raw=0x3C93E8；字节: `56 8b 74 24 08 85 f6 74 3d 6a 09 e8 fd 45 00 00 56 e8 bf 63 00 00 59 85`
  - 0x7C93E8: `56` push esi
  - 0x7C93E9: `8b 74 24 08` mov esi, dword ptr [esp + 8]
  - 0x7C93ED: `85 f6` test esi, esi
  - 0x7C93EF: `74 3d` je 0x7c942e
  - 0x7C93F1: `6a 09` push 9
  - 0x7C93F3: `e8 fd 45 00 00` call 0x7cd9f5
  - 0x7C93F8: `56` push esi
  - 0x7C93F9: `e8 bf 63 00 00` call 0x7cf7bd
  - 0x7C93FE: `59` pop ecx
  - 0x7C93FF: `85 c0` test eax, eax
  - 0x7C9401: `59` pop ecx
  - 0x7C9402: `74 13` je 0x7c9417
  - 0x7C9404: `56` push esi
  - 0x7C9405: `50` push eax
- 区间内 `push 0x9`(6a 09): 有
- 区间内 E8 调用目标: 0x7C93F3→0x7CD9F5, 0x7C93F9→0x7CF7BD
- 该上下文与全文件 E8 扫描命中 0x7C93F3 的关系由第 8 节给出。

## 8. 全文件 E8 字节扫描 → rel32 指向 0x7CD9F5 的调用点

> 字节级扫描（每处 0xE8 取后 4 字节 rel32，call_va+5+rel32==目标）；
> 属静态字节观察，偶发命中可能落在数据/操作数中，不升格为函数指针语义。
- 指向 0x7CD9F5 的 E8 调用点总数: **55**
- 前 20 个调用点 VA: 0x7C8A99, 0x7C8D90, 0x7C93F3, 0x7C947E, 0x7C9812, 0x7CB033, 0x7CB267, 0x7CB416, 0x7CB435, 0x7CBB90, 0x7CBC14, 0x7CBEC3, 0x7CC2D3, 0x7CC46E, 0x7CCA63, 0x7CD465, 0x7CD4E4, 0x7CD710, 0x7CDA26, 0x7CDB37
- 0x7C93E8 ±0x20 内命中: 0x7C93F3

## 9. 假设判定（分调用约定 / 函数语义两层）

### 9.1 调用约定层
- 首 ret `c3` 无 imm: YES
- ret imm 清栈: NO
- 入口 ecx 取 this (fastcall): NO
- 调用者栈槽 [esp+X] 回写: NO
- 第一参数读取（[ebp+8] 或 [esp+4]）: YES
- **调用约定判定: 单参数 cdecl（H1 的约定部分成立）**

### 9.2 函数语义层
- 边界内内部调用 7 处；其中 0x7CDA10 为 `push 0x18` 后 `call 0x7C9430`（形态上为申请 0x18 字节），
  另有 0x7CDA26 `call 0x7CD9F5`（对自身入口的调用形态）、0x7CDA3C `call 0x7C93E8` 等。
- 0x7CDA38 `mov [esi], edi` 写入 esi 指向的全局数组槽 `0x87C2A8`，非调用者栈槽。
- **语义判定: 不满足 H1 完整描述中的“内部不再调用更高层分配器/纯释放辅助”**；
  本卡仅陈述字节/反汇编事实，不推定 0x7C9430 的符号名或类名。

### 9.3 综合
- H2 明确判据（ret imm / fastcall ecx / 调用者栈槽回写）: **三条均未出现 → H2 排除**。
- H3（首 ret 无法确定 / 边界误判）: 首 ret 0x7CDA55 `c3` 明确，下一条即新函数序言，
  已按首 ret 截断；**H3 不适用**（但须注明 0xC0 线性区间确实跨入相邻函数）。
- **最终结论: 开局问题“是否单参数 cdecl 释放辅助”——调用约定层面 YES（单参 cdecl、C3、调用者清栈）；
  语义层面 NO（函数体内有 0x7C9430 等调用与自调用形态，非纯释放辅助）。
  按卡的候选解释，归为 H1(约定)-但语义超出 H1 完整描述；H2/H3 均排除。**

## 10. 元信息（主会话回填）

- ROUNDS_USED: 12 (harness num_turns=12; requested 80; no OVERTIME)
- OVERTIME: none
- AGENT: role=exec / family=hy4 / provider=magpie-anthropic / model=work/cn:hy4flash-free
- 写权限声明: 仅写 `/home/t628/projects/ra2-campaign-forge/_r439/S439-R439-A/EVIDENCE.md`；未改 R14_COMMON/LEAD_LOCK/LEDGER/STATUS_BOARD/BOARD_ARCHIVE/FACT_INDEX。
