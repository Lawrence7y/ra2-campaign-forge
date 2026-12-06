# S428-R428-B EVIDENCE — 8 个 H3 站点首次不可判 jcc 双目标基本块展开

> 单脚本 `collect.py` 一次性运行生成；所有数字均为本机实测。
> 只做 t628 静态取证，未启动 gamemd.exe，未做运行期推断。

## 0. 元数据和完整性

| 项 | 值 |
|---|---|
| sha256 实测 | `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` |
| sha256 期望 | `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` |
| 校验 | PASS |
| 文件大小 | 4825360 字节 |
| pefile / capstone | 2024.8.26 / 5.0.7 |

ImageBase = 0x400000

### 段表 (pefile)

| # | Name | VA | VSize | RawSize | RawPtr | Characteristics |
|---:|---|---:|---:|---:|---:|---|
| 0 | .text | 0x00401000 | 0x3df38d | 0x3e0000 | 0x1000 | 0x60000020 |
| 1 | .rdata | 0x007e1000 | 0x30074 | 0x31000 | 0x3e1000 | 0x40000040 |
| 2 | .data | 0x00812000 | 0x367be4 | 0x6c000 | 0x412000 | 0xc0000040 |
| 3 | .rsrc | 0x00b7a000 | 0x18128 | 0x19000 | 0x47e000 | 0x40000040 |
| 4 | .detour | 0x00b93000 | 0x2718 | 0x3000 | 0x497000 | 0xc0000040 |

含 TARGET 的段: .text VA=[0x00401000,0x007e1000) rawSize=0x3e0000

## 1. 指向 0x47a9d0 的直接 E8 调用点

- 字节级 E8 候选: 13; 经单指令复核: 13; 期望 13 -> MATCH

| idx | VA | file off | call bytes |
|---:|---:|---:|---|
| 0 | 0x00764a33 | 0x364a33 | e8985fd1ff |
| 1 | 0x00764daa | 0x364daa | e8215cd1ff |
| 2 | 0x00778756 | 0x378756 | e87522d0ff |
| 3 | 0x00778a3d | 0x378a3d | e88e1fd0ff |
| 4 | 0x00779740 | 0x379740 | e88b12d0ff |
| 5 | 0x00779843 | 0x379843 | e88811d0ff |
| 6 | 0x00779950 | 0x379950 | e87b10d0ff |
| 7 | 0x00779a53 | 0x379a53 | e8780fd0ff |
| 8 | 0x00779b63 | 0x379b63 | e8680ed0ff |
| 9 | 0x00779ca3 | 0x379ca3 | e8280dd0ff |
| 10 | 0x00779de3 | 0x379de3 | e8e80bd0ff |
| 11 | 0x00779f23 | 0x379f23 | e8a80ad0ff |
| 12 | 0x0077a0f7 | 0x37a0f7 | e8d408d0ff |

## 2. R427 口径复算 (0x180 / 0x300 两种口径)

| 口径 | H1 | H2 | H3 | 期望(R426/R427) | 判定 |
|---:|---:|---:|---:|---|---|
| 0x180 | 0 | 5 | 8 | 0/5/8 | MATCH |
| 0x300 | 0 | 5 | 8 | 0/5/8 | MATCH |

> 主分析采用 0x300 口径（与 R427 一致）。分判逻辑与 R426-A/R427-B 完全一致。

- 0x300 口径 H3 站点编号: [1, 2, 3, 8, 9, 10, 11, 12]
- R427 给出的 8 个 H3 站点编号: [1, 2, 3, 8, 9, 10, 11, 12] -> MATCH

## 3. 8 个 H3 站点首次不可判 jcc 双目标基本块展开

每臂从目标地址线性反汇编 0x100 字节（遇 ret/int3 停止），记录全部写 eax 指令、ret/int3/间接跳转、直接 jcc/jmp；
共同汇合点判定：两臂直接跳转目标集合交集、且汇合地址 ≤ jcc+0x200、且汇合地址 > jcc 地址。

### H3-0 站点 1: call 0x00764daa

- 首次不可判 jcc: 0x764dbd: 0f8447010000 je 0x764f0a
  - VA=0x764dbd; 字节=`0f8447010000`; 助记符=`je`; 操作数=`0x764f0a`
  - taken 目标=0x764f0a; fallthrough=0x764dc3
  - 跨过的写指令: 0x764dc3: 8d4c2440 lea ecx, [esp + 0x40]

#### 臂 fallthrough @ 0x764dc3
- 线性窗口 0x764dc3..0x764e0d; 指令 74 条; 停止: slice_end(0x100)
- 写 eax 指令（全部）:
  - 0x764dd4: 8d442474 lea eax, [esp + 0x74] | 源文本=`lea eax, [esp + 0x74]`
  - 0x764e29: 8d4648 lea eax, [esi + 0x48] | 源文本=`lea eax, [esi + 0x48]`
  - 0x764e6b: 8d442414 lea eax, [esp + 0x14] | 源文本=`lea eax, [esp + 0x14]`
  - 0x764e94: 8d4648 lea eax, [esi + 0x48] | 源文本=`lea eax, [esi + 0x48]`
- 末次 eax 写: 0x764e94: 8d4648 lea eax, [esi + 0x48] | 源文本=`lea eax, [esi + 0x48]`
- ret/int3/间接跳转:
  - 无
- 直接 jcc/jmp:
  - 0x764e5a: 0f8593000000 jne 0x764ef3
  - 0x764ebf: 7ca2 jl 0x764e63
- 直接目标集合: 0x764e63, 0x764ef3

<details><summary>臂 fallthrough 完整线性反汇编 (addr | bytes | mnemonic | operands | W eax)</summary>

| addr | bytes | mnemonic | operands | W eax |
|---:|---|---|---|---|
| 0x764dc3 | 8d4c2440 | lea | ecx, [esp + 0x40] |  |
| 0x764dc7 | 897c2438 | mov | dword ptr [esp + 0x38], edi |  |
| 0x764dcb | 897c243c | mov | dword ptr [esp + 0x3c], edi |  |
| 0x764dcf | e80c5fdcff | call | 0x52ace0 |  |
| 0x764dd4 | 8d442474 | lea | eax, [esp + 0x74] | Y |
| 0x764dd8 | 57 | push | edi |  |
| 0x764dd9 | 50 | push | eax |  |
| 0x764dda | 8d4c243c | lea | ecx, [esp + 0x3c] |  |
| 0x764dde | c7442448fc1a7e00 | mov | dword ptr [esp + 0x48], 0x7e1afc |  |
| 0x764de6 | 897c2464 | mov | dword ptr [esp + 0x64], edi |  |
| 0x764dea | 897c2468 | mov | dword ptr [esp + 0x68], edi |  |
| 0x764dee | 897c246c | mov | dword ptr [esp + 0x6c], edi |  |
| 0x764df2 | c644247000 | mov | byte ptr [esp + 0x70], 0 |  |
| 0x764df7 | 897c2474 | mov | dword ptr [esp + 0x74], edi |  |
| 0x764dfb | 897c2478 | mov | dword ptr [esp + 0x78], edi |  |
| 0x764dff | c744243cf4a57e00 | mov | dword ptr [esp + 0x3c], 0x7ea5f4 |  |
| 0x764e07 | e8040cdcff | call | 0x525a10 |  |
| 0x764e0c | 8d4c2474 | lea | ecx, [esp + 0x74] |  |
| 0x764e10 | e8abd7ccff | call | 0x4325c0 |  |
| 0x764e15 | 68d07f8400 | push | 0x847fd0 |  |
| 0x764e1a | 8d4c2414 | lea | ecx, [esp + 0x14] |  |
| 0x764e1e | e80df80400 | call | 0x7b4630 |  |
| 0x764e23 | 8d4c2410 | lea | ecx, [esp + 0x10] |  |
| 0x764e27 | 6aff | push | -1 |  |
| 0x764e29 | 8d4648 | lea | eax, [esi + 0x48] | Y |
| 0x764e2c | 51 | push | ecx |  |
| 0x764e2d | 50 | push | eax |  |
| 0x764e2e | 8d4c2440 | lea | ecx, [esp + 0x40] |  |
| 0x764e32 | e8b92adcff | call | 0x5278f0 |  |
| 0x764e37 | 8d4c2410 | lea | ecx, [esp + 0x10] |  |
| 0x764e3b | 8be8 | mov | ebp, eax |  |
| 0x764e3d | e8aef80400 | call | 0x7b46f0 |  |
| 0x764e42 | 33d2 | xor | edx, edx |  |
| 0x764e44 | 3bef | cmp | ebp, edi |  |
| 0x764e46 | 0f9cc2 | setl | dl |  |
| 0x764e49 | 4a | dec | edx |  |
| 0x764e4a | 23d5 | and | edx, ebp |  |
| 0x764e4c | 895630 | mov | dword ptr [esi + 0x30], edx |  |
| 0x764e4f | 8b4b04 | mov | ecx, dword ptr [ebx + 4] |  |
| 0x764e52 | e849710000 | call | 0x76bfa0 |  |
| 0x764e57 | 394630 | cmp | dword ptr [esi + 0x30], eax |  |
| 0x764e5a | 0f8593000000 | jne | 0x764ef3 |  |
| 0x764e60 | 8d6e34 | lea | ebp, [esi + 0x34] |  |
| 0x764e63 | 8bcf | mov | ecx, edi |  |
| 0x764e65 | e866a50400 | call | 0x7af3d0 |  |
| 0x764e6a | 50 | push | eax |  |
| 0x764e6b | 8d442414 | lea | eax, [esp + 0x14] | Y |
| 0x764e6f | 50 | push | eax |  |
| 0x764e70 | 68ac818400 | push | 0x8481ac |  |
| 0x764e75 | 8d4c2420 | lea | ecx, [esp + 0x20] |  |
| 0x764e79 | e8b2f70400 | call | 0x7b4630 |  |
| 0x764e7e | 8bc8 | mov | ecx, eax |  |
| 0x764e80 | e84b000500 | call | 0x7b4ed0 |  |
| 0x764e85 | 8d4c2414 | lea | ecx, [esp + 0x14] |  |
| 0x764e89 | e862f80400 | call | 0x7b46f0 |  |
| 0x764e8e | 8d4c2410 | lea | ecx, [esp + 0x10] |  |
| 0x764e92 | 6a00 | push | 0 |  |
| 0x764e94 | 8d4648 | lea | eax, [esi + 0x48] | Y |
| 0x764e97 | 51 | push | ecx |  |
| 0x764e98 | 50 | push | eax |  |
| 0x764e99 | 8d4c2440 | lea | ecx, [esp + 0x40] |  |
| 0x764e9d | e84e2adcff | call | 0x5278f0 |  |
| 0x764ea2 | 33d2 | xor | edx, edx |  |
| 0x764ea4 | 8d4c2410 | lea | ecx, [esp + 0x10] |  |
| 0x764ea8 | 85c0 | test | eax, eax |  |
| 0x764eaa | 0f9cc2 | setl | dl |  |
| 0x764ead | 4a | dec | edx |  |
| 0x764eae | 23d0 | and | edx, eax |  |
| 0x764eb0 | 895500 | mov | dword ptr [ebp], edx |  |
| 0x764eb3 | e838f80400 | call | 0x7b46f0 |  |
| 0x764eb8 | 47 | inc | edi |  |
| 0x764eb9 | 83c504 | add | ebp, 4 |  |
| 0x764ebc | 83ff04 | cmp | edi, 4 |  |
| 0x764ebf | 7ca2 | jl | 0x764e63 |  |

</details>

#### 臂 taken @ 0x764f0a
- 线性窗口 0x764f0a..0x764f14; 指令 10 条; 停止: early_stop:ret@0x764f27
- 写 eax 指令（全部）:
  - 0x764f1b: 8bc6 mov eax, esi | 源文本=`mov eax, esi`
- 末次 eax 写: 0x764f1b: 8bc6 mov eax, esi | 源文本=`mov eax, esi`
- ret/int3/间接跳转:
  - 0x764f27: c20800 ret 8 | 字节首=0xc2
- 直接 jcc/jmp:
  - 无
- 直接目标集合: 空

<details><summary>臂 taken 完整线性反汇编 (addr | bytes | mnemonic | operands | W eax)</summary>

| addr | bytes | mnemonic | operands | W eax |
|---:|---|---|---|---|
| 0x764f0a | 8d4c2474 | lea | ecx, [esp + 0x74] |  |
| 0x764f0e | c744247468167e00 | mov | dword ptr [esp + 0x74], 0x7e1668 |  |
| 0x764f16 | e865ccccff | call | 0x431b80 |  |
| 0x764f1b | 8bc6 | mov | eax, esi | Y |
| 0x764f1d | 5f | pop | edi |  |
| 0x764f1e | 5e | pop | esi |  |
| 0x764f1f | 5d | pop | ebp |  |
| 0x764f20 | 5b | pop | ebx |  |
| 0x764f21 | 81c4c0000000 | add | esp, 0xc0 |  |
| 0x764f27 | c20800 | ret | 8 |  |

</details>

#### 汇合判定

- 汇合半径: 0x764dbd..0x764fbd (jcc+0x200)
- 两臂直接跳转目标交集（半径内）: 空
- 共同汇合点: 无（0x200 内无共同直接跳转目标）
- 原因: taken 含 ret/int3@0x764f27; taken 提前停止 early_stop:ret@0x764f27
- 判定: H3 保留（无法形成汇合点）

### H3-1 站点 2: call 0x00778756

- 首次不可判 jcc: 0x778767: 7522 jne 0x77878b
  - VA=0x778767; 字节=`7522`; 助记符=`jne`; 操作数=`0x77878b`
  - taken 目标=0x77878b; fallthrough=0x778769
  - 跨过的写指令: 0x778769: 8d4c2468 lea ecx, [esp + 0x68]

#### 臂 fallthrough @ 0x778769
- 线性窗口 0x778769..0x7787a7; 指令 62 条; 停止: slice_end(0x100)
- 写 eax 指令（全部）:
  - 0x7787b7: 8d442444 lea eax, [esp + 0x44] | 源文本=`lea eax, [esp + 0x44]`
  - 0x77883b: 8d442418 lea eax, [esp + 0x18] | 源文本=`lea eax, [esp + 0x18]`
- 末次 eax 写: 0x77883b: 8d442418 lea eax, [esp + 0x18] | 源文本=`lea eax, [esp + 0x18]`
- ret/int3/间接跳转:
  - 无
- 直接 jcc/jmp:
  - 0x778797: 0f84ea010000 je 0x778987
  - 0x778823: 0f8455010000 je 0x77897e
- 直接目标集合: 0x77897e, 0x778987

<details><summary>臂 fallthrough 完整线性反汇编 (addr | bytes | mnemonic | operands | W eax)</summary>

| addr | bytes | mnemonic | operands | W eax |
|---:|---|---|---|---|
| 0x778769 | 8d4c2468 | lea | ecx, [esp + 0x68] |  |
| 0x77876d | e8de49eeff | call | 0x65d150 |  |
| 0x778772 | 8d4c2468 | lea | ecx, [esp + 0x68] |  |
| 0x778776 | e8459ecbff | call | 0x4325c0 |  |
| 0x77877b | 8d4c2468 | lea | ecx, [esp + 0x68] |  |
| 0x77877f | 6a01 | push | 1 |  |
| 0x778781 | 688c9f8400 | push | 0x849f8c |  |
| 0x778786 | e88527d0ff | call | 0x47af10 |  |
| 0x77878b | 53 | push | ebx |  |
| 0x77878c | 8d4c246c | lea | ecx, [esp + 0x6c] |  |
| 0x778790 | e87b97cbff | call | 0x431f10 |  |
| 0x778795 | 84c0 | test | al, al |  |
| 0x778797 | 0f84ea010000 | je | 0x778987 |  |
| 0x77879d | 8d4c2438 | lea | ecx, [esp + 0x38] |  |
| 0x7787a1 | 895c242c | mov | dword ptr [esp + 0x2c], ebx |  |
| 0x7787a5 | 895c2430 | mov | dword ptr [esp + 0x30], ebx |  |
| 0x7787a9 | e8725bc9ff | call | 0x40e320 |  |
| 0x7787ae | 8d4c2444 | lea | ecx, [esp + 0x44] |  |
| 0x7787b2 | e8695bc9ff | call | 0x40e320 |  |
| 0x7787b7 | 8d442444 | lea | eax, [esp + 0x44] | Y |
| 0x7787bb | 8d4c2438 | lea | ecx, [esp + 0x38] |  |
| 0x7787bf | 50 | push | eax |  |
| 0x7787c0 | c7442438041b7e00 | mov | dword ptr [esp + 0x38], 0x7e1b04 |  |
| 0x7787c8 | e8735bc9ff | call | 0x40e340 |  |
| 0x7787cd | 8d4c2468 | lea | ecx, [esp + 0x68] |  |
| 0x7787d1 | c7442434fc1a7e00 | mov | dword ptr [esp + 0x34], 0x7e1afc |  |
| 0x7787d9 | 53 | push | ebx |  |
| 0x7787da | 51 | push | ecx |  |
| 0x7787db | 8d4c2430 | lea | ecx, [esp + 0x30] |  |
| 0x7787df | 895c2458 | mov | dword ptr [esp + 0x58], ebx |  |
| 0x7787e3 | 895c245c | mov | dword ptr [esp + 0x5c], ebx |  |
| 0x7787e7 | 895c2460 | mov | dword ptr [esp + 0x60], ebx |  |
| 0x7787eb | 885c2464 | mov | byte ptr [esp + 0x64], bl |  |
| 0x7787ef | 895c2468 | mov | dword ptr [esp + 0x68], ebx |  |
| 0x7787f3 | 895c246c | mov | dword ptr [esp + 0x6c], ebx |  |
| 0x7787f7 | c7442430f4a57e00 | mov | dword ptr [esp + 0x30], 0x7ea5f4 |  |
| 0x7787ff | e80cd2daff | call | 0x525a10 |  |
| 0x778804 | 8d4c2468 | lea | ecx, [esp + 0x68] |  |
| 0x778808 | e8b39dcbff | call | 0x4325c0 |  |
| 0x77880d | b99035b700 | mov | ecx, 0xb73590 |  |
| 0x778812 | e829cc0300 | call | 0x7b5440 |  |
| 0x778817 | 8d4c2428 | lea | ecx, [esp + 0x28] |  |
| 0x77881b | 50 | push | eax |  |
| 0x77881c | e8efdfdaff | call | 0x526810 |  |
| 0x778821 | 85c0 | test | eax, eax |  |
| 0x778823 | 0f8455010000 | je | 0x77897e |  |
| 0x778829 | 68849f8400 | push | 0x849f84 |  |
| 0x77882e | 8d4c2414 | lea | ecx, [esp + 0x14] |  |
| 0x778832 | e8f9bd0300 | call | 0x7b4630 |  |
| 0x778837 | 8d542418 | lea | edx, [esp + 0x18] |  |
| 0x77883b | 8d442418 | lea | eax, [esp + 0x18] | Y |
| 0x77883f | 52 | push | edx |  |
| 0x778840 | 8d4c2414 | lea | ecx, [esp + 0x14] |  |
| 0x778844 | 50 | push | eax |  |
| 0x778845 | 51 | push | ecx |  |
| 0x778846 | 689035b700 | push | 0xb73590 |  |
| 0x77884b | 8d4c2438 | lea | ecx, [esp + 0x38] |  |
| 0x77884f | e8ac03dbff | call | 0x528c00 |  |
| 0x778854 | 8d4c2410 | lea | ecx, [esp + 0x10] |  |
| 0x778858 | e893be0300 | call | 0x7b46f0 |  |
| 0x77885d | 8d4c2410 | lea | ecx, [esp + 0x10] |  |
| 0x778861 | 687c9f8400 | push | 0x849f7c |  |

</details>

#### 臂 taken @ 0x77878b
- 线性窗口 0x77878b..0x7787cb; 指令 64 条; 停止: slice_end(0x100)
- 写 eax 指令（全部）:
  - 0x7787b7: 8d442444 lea eax, [esp + 0x44] | 源文本=`lea eax, [esp + 0x44]`
  - 0x77883b: 8d442418 lea eax, [esp + 0x18] | 源文本=`lea eax, [esp + 0x18]`
- 末次 eax 写: 0x77883b: 8d442418 lea eax, [esp + 0x18] | 源文本=`lea eax, [esp + 0x18]`
- ret/int3/间接跳转:
  - 无
- 直接 jcc/jmp:
  - 0x778797: 0f84ea010000 je 0x778987
  - 0x778823: 0f8455010000 je 0x77897e
- 直接目标集合: 0x77897e, 0x778987

<details><summary>臂 taken 完整线性反汇编 (addr | bytes | mnemonic | operands | W eax)</summary>

| addr | bytes | mnemonic | operands | W eax |
|---:|---|---|---|---|
| 0x77878b | 53 | push | ebx |  |
| 0x77878c | 8d4c246c | lea | ecx, [esp + 0x6c] |  |
| 0x778790 | e87b97cbff | call | 0x431f10 |  |
| 0x778795 | 84c0 | test | al, al |  |
| 0x778797 | 0f84ea010000 | je | 0x778987 |  |
| 0x77879d | 8d4c2438 | lea | ecx, [esp + 0x38] |  |
| 0x7787a1 | 895c242c | mov | dword ptr [esp + 0x2c], ebx |  |
| 0x7787a5 | 895c2430 | mov | dword ptr [esp + 0x30], ebx |  |
| 0x7787a9 | e8725bc9ff | call | 0x40e320 |  |
| 0x7787ae | 8d4c2444 | lea | ecx, [esp + 0x44] |  |
| 0x7787b2 | e8695bc9ff | call | 0x40e320 |  |
| 0x7787b7 | 8d442444 | lea | eax, [esp + 0x44] | Y |
| 0x7787bb | 8d4c2438 | lea | ecx, [esp + 0x38] |  |
| 0x7787bf | 50 | push | eax |  |
| 0x7787c0 | c7442438041b7e00 | mov | dword ptr [esp + 0x38], 0x7e1b04 |  |
| 0x7787c8 | e8735bc9ff | call | 0x40e340 |  |
| 0x7787cd | 8d4c2468 | lea | ecx, [esp + 0x68] |  |
| 0x7787d1 | c7442434fc1a7e00 | mov | dword ptr [esp + 0x34], 0x7e1afc |  |
| 0x7787d9 | 53 | push | ebx |  |
| 0x7787da | 51 | push | ecx |  |
| 0x7787db | 8d4c2430 | lea | ecx, [esp + 0x30] |  |
| 0x7787df | 895c2458 | mov | dword ptr [esp + 0x58], ebx |  |
| 0x7787e3 | 895c245c | mov | dword ptr [esp + 0x5c], ebx |  |
| 0x7787e7 | 895c2460 | mov | dword ptr [esp + 0x60], ebx |  |
| 0x7787eb | 885c2464 | mov | byte ptr [esp + 0x64], bl |  |
| 0x7787ef | 895c2468 | mov | dword ptr [esp + 0x68], ebx |  |
| 0x7787f3 | 895c246c | mov | dword ptr [esp + 0x6c], ebx |  |
| 0x7787f7 | c7442430f4a57e00 | mov | dword ptr [esp + 0x30], 0x7ea5f4 |  |
| 0x7787ff | e80cd2daff | call | 0x525a10 |  |
| 0x778804 | 8d4c2468 | lea | ecx, [esp + 0x68] |  |
| 0x778808 | e8b39dcbff | call | 0x4325c0 |  |
| 0x77880d | b99035b700 | mov | ecx, 0xb73590 |  |
| 0x778812 | e829cc0300 | call | 0x7b5440 |  |
| 0x778817 | 8d4c2428 | lea | ecx, [esp + 0x28] |  |
| 0x77881b | 50 | push | eax |  |
| 0x77881c | e8efdfdaff | call | 0x526810 |  |
| 0x778821 | 85c0 | test | eax, eax |  |
| 0x778823 | 0f8455010000 | je | 0x77897e |  |
| 0x778829 | 68849f8400 | push | 0x849f84 |  |
| 0x77882e | 8d4c2414 | lea | ecx, [esp + 0x14] |  |
| 0x778832 | e8f9bd0300 | call | 0x7b4630 |  |
| 0x778837 | 8d542418 | lea | edx, [esp + 0x18] |  |
| 0x77883b | 8d442418 | lea | eax, [esp + 0x18] | Y |
| 0x77883f | 52 | push | edx |  |
| 0x778840 | 8d4c2414 | lea | ecx, [esp + 0x14] |  |
| 0x778844 | 50 | push | eax |  |
| 0x778845 | 51 | push | ecx |  |
| 0x778846 | 689035b700 | push | 0xb73590 |  |
| 0x77884b | 8d4c2438 | lea | ecx, [esp + 0x38] |  |
| 0x77884f | e8ac03dbff | call | 0x528c00 |  |
| 0x778854 | 8d4c2410 | lea | ecx, [esp + 0x10] |  |
| 0x778858 | e893be0300 | call | 0x7b46f0 |  |
| 0x77885d | 8d4c2410 | lea | ecx, [esp + 0x10] |  |
| 0x778861 | 687c9f8400 | push | 0x849f7c |  |
| 0x778866 | e8c5bd0300 | call | 0x7b4630 |  |
| 0x77886b | 8d542410 | lea | edx, [esp + 0x10] |  |
| 0x77886f | 8d4c2428 | lea | ecx, [esp + 0x28] |  |
| 0x778873 | 53 | push | ebx |  |
| 0x778874 | 52 | push | edx |  |
| 0x778875 | 689035b700 | push | 0xb73590 |  |
| 0x77887a | e871f0daff | call | 0x5278f0 |  |
| 0x77887f | 8d4c2410 | lea | ecx, [esp + 0x10] |  |
| 0x778883 | 8bf0 | mov | esi, eax |  |
| 0x778885 | e866be0300 | call | 0x7b46f0 |  |

</details>

#### 汇合判定

- 汇合半径: 0x778767..0x778967 (jcc+0x200)
- 两臂直接跳转目标交集（半径内）: 空
- 共同汇合点: 无（0x200 内无共同直接跳转目标）
- 原因: 两臂直接目标集合无交集，且无共同汇合地址
- 判定: H3 保留（无法形成汇合点）

### H3-2 站点 3: call 0x00778a3d

- 首次不可判 jcc: 0x778a53: 752b jne 0x778a80
  - VA=0x778a53; 字节=`752b`; 助记符=`jne`; 操作数=`0x778a80`
  - taken 目标=0x778a80; fallthrough=0x778a55
  - 跨过的写指令: 0x778a55: 8d8c2484000000 lea ecx, [esp + 0x84]

#### 臂 fallthrough @ 0x778a55
- 线性窗口 0x778a55..0x778a6d; 指令 24 条; 停止: early_stop:ret@0x778aba
- 写 eax 指令（全部）:
  - 0x778aaf: 8bc6 mov eax, esi | 源文本=`mov eax, esi`
- 末次 eax 写: 0x778aaf: 8bc6 mov eax, esi | 源文本=`mov eax, esi`
- ret/int3/间接跳转:
  - 0x778aba: c3 ret | 字节首=0xc3
- 直接 jcc/jmp:
  - 0x778a8f: 752a jne 0x778abb
- 直接目标集合: 0x778abb

<details><summary>臂 fallthrough 完整线性反汇编 (addr | bytes | mnemonic | operands | W eax)</summary>

| addr | bytes | mnemonic | operands | W eax |
|---:|---|---|---|---|
| 0x778a55 | 8d8c2484000000 | lea | ecx, [esp + 0x84] |  |
| 0x778a5c | e8ef46eeff | call | 0x65d150 |  |
| 0x778a61 | 8d8c2484000000 | lea | ecx, [esp + 0x84] |  |
| 0x778a68 | e8539bcbff | call | 0x4325c0 |  |
| 0x778a6d | 8d8c2484000000 | lea | ecx, [esp + 0x84] |  |
| 0x778a74 | 6a01 | push | 1 |  |
| 0x778a76 | 688c9f8400 | push | 0x849f8c |  |
| 0x778a7b | e89024d0ff | call | 0x47af10 |  |
| 0x778a80 | 57 | push | edi |  |
| 0x778a81 | 8d8c2488000000 | lea | ecx, [esp + 0x88] |  |
| 0x778a88 | e88394cbff | call | 0x431f10 |  |
| 0x778a8d | 84c0 | test | al, al |  |
| 0x778a8f | 752a | jne | 0x778abb |  |
| 0x778a91 | 8bce | mov | ecx, esi |  |
| 0x778a93 | e878fcffff | call | 0x778710 |  |
| 0x778a98 | 8d8c2484000000 | lea | ecx, [esp + 0x84] |  |
| 0x778a9f | c784248400000068167e00 | mov | dword ptr [esp + 0x84], 0x7e1668 |  |
| 0x778aaa | e8d190cbff | call | 0x431b80 |  |
| 0x778aaf | 8bc6 | mov | eax, esi | Y |
| 0x778ab1 | 5f | pop | edi |  |
| 0x778ab2 | 5e | pop | esi |  |
| 0x778ab3 | 5b | pop | ebx |  |
| 0x778ab4 | 81c4d0000000 | add | esp, 0xd0 |  |
| 0x778aba | c3 | ret |  |  |

</details>

#### 臂 taken @ 0x778a80
- 线性窗口 0x778a80..0x778a90; 指令 16 条; 停止: early_stop:ret@0x778aba
- 写 eax 指令（全部）:
  - 0x778aaf: 8bc6 mov eax, esi | 源文本=`mov eax, esi`
- 末次 eax 写: 0x778aaf: 8bc6 mov eax, esi | 源文本=`mov eax, esi`
- ret/int3/间接跳转:
  - 0x778aba: c3 ret | 字节首=0xc3
- 直接 jcc/jmp:
  - 0x778a8f: 752a jne 0x778abb
- 直接目标集合: 0x778abb

<details><summary>臂 taken 完整线性反汇编 (addr | bytes | mnemonic | operands | W eax)</summary>

| addr | bytes | mnemonic | operands | W eax |
|---:|---|---|---|---|
| 0x778a80 | 57 | push | edi |  |
| 0x778a81 | 8d8c2488000000 | lea | ecx, [esp + 0x88] |  |
| 0x778a88 | e88394cbff | call | 0x431f10 |  |
| 0x778a8d | 84c0 | test | al, al |  |
| 0x778a8f | 752a | jne | 0x778abb |  |
| 0x778a91 | 8bce | mov | ecx, esi |  |
| 0x778a93 | e878fcffff | call | 0x778710 |  |
| 0x778a98 | 8d8c2484000000 | lea | ecx, [esp + 0x84] |  |
| 0x778a9f | c784248400000068167e00 | mov | dword ptr [esp + 0x84], 0x7e1668 |  |
| 0x778aaa | e8d190cbff | call | 0x431b80 |  |
| 0x778aaf | 8bc6 | mov | eax, esi | Y |
| 0x778ab1 | 5f | pop | edi |  |
| 0x778ab2 | 5e | pop | esi |  |
| 0x778ab3 | 5b | pop | ebx |  |
| 0x778ab4 | 81c4d0000000 | add | esp, 0xd0 |  |
| 0x778aba | c3 | ret |  |  |

</details>

#### 汇合判定

- 汇合半径: 0x778a53..0x778c53 (jcc+0x200)
- 两臂直接跳转目标交集（半径内）: 0x778abb
- 共同汇合点 VA=0x778abb
  - fallthrough 末次 eax 写: 0x778aaf: 8bc6 mov eax, esi | 源文本=`mov eax, esi`
  - taken 末次 eax 写: 0x778aaf: 8bc6 mov eax, esi | 源文本=`mov eax, esi`
- 汇合后 eax 判定: H1 支持（eax 静态收敛到相同源）

### H3-3 站点 8: call 0x00779b63

- 首次不可判 jcc: 0x779b76: 750d jne 0x779b85
  - VA=0x779b76; 字节=`750d`; 助记符=`jne`; 操作数=`0x779b85`
  - taken 目标=0x779b85; fallthrough=0x779b78
  - 跨过的写指令: 0x779b79: 8bce mov ecx, esi

#### 臂 fallthrough @ 0x779b78
- 线性窗口 0x779b78..0x779bb8; 指令 64 条; 停止: slice_end(0x100)
- 写 eax 指令（全部）:
  - 0x779b85: b80c1b7e00 mov eax, 0x7e1b0c | 源文本=`mov eax, 0x7e1b0c`
  - 0x779b96: 8d442430 lea eax, [esp + 0x30] | 源文本=`lea eax, [esp + 0x30]`
  - 0x779c29: 8d442408 lea eax, [esp + 8] | 源文本=`lea eax, [esp + 8]`
  - 0x779c54: 8d442408 lea eax, [esp + 8] | 源文本=`lea eax, [esp + 8]`
- 末次 eax 写: 0x779c54: 8d442408 lea eax, [esp + 8] | 源文本=`lea eax, [esp + 8]`
- ret/int3/间接跳转:
  - 无
- 直接 jcc/jmp:
  - 0x779b80: e9ed000000 jmp 0x779c72
- 直接目标集合: 0x779c72

<details><summary>臂 fallthrough 完整线性反汇编 (addr | bytes | mnemonic | operands | W eax)</summary>

| addr | bytes | mnemonic | operands | W eax |
|---:|---|---|---|---|
| 0x779b78 | 53 | push | ebx |  |
| 0x779b79 | 8bce | mov | ecx, esi |  |
| 0x779b7b | e8b0aa0300 | call | 0x7b4630 |  |
| 0x779b80 | e9ed000000 | jmp | 0x779c72 |  |
| 0x779b85 | b80c1b7e00 | mov | eax, 0x7e1b0c | Y |
| 0x779b8a | 8d4c2424 | lea | ecx, [esp + 0x24] |  |
| 0x779b8e | 89442424 | mov | dword ptr [esp + 0x24], eax |  |
| 0x779b92 | 89442430 | mov | dword ptr [esp + 0x30], eax |  |
| 0x779b96 | 8d442430 | lea | eax, [esp + 0x30] | Y |
| 0x779b9a | 895c2418 | mov | dword ptr [esp + 0x18], ebx |  |
| 0x779b9e | 50 | push | eax |  |
| 0x779b9f | 895c2420 | mov | dword ptr [esp + 0x20], ebx |  |
| 0x779ba3 | 895c242c | mov | dword ptr [esp + 0x2c], ebx |  |
| 0x779ba7 | 895c2430 | mov | dword ptr [esp + 0x30], ebx |  |
| 0x779bab | 895c2438 | mov | dword ptr [esp + 0x38], ebx |  |
| 0x779baf | 895c243c | mov | dword ptr [esp + 0x3c], ebx |  |
| 0x779bb3 | c7442424041b7e00 | mov | dword ptr [esp + 0x24], 0x7e1b04 |  |
| 0x779bbb | e88047c9ff | call | 0x40e340 |  |
| 0x779bc0 | 8d4c2454 | lea | ecx, [esp + 0x54] |  |
| 0x779bc4 | c7442420fc1a7e00 | mov | dword ptr [esp + 0x20], 0x7e1afc |  |
| 0x779bcc | 53 | push | ebx |  |
| 0x779bcd | 51 | push | ecx |  |
| 0x779bce | 8d4c241c | lea | ecx, [esp + 0x1c] |  |
| 0x779bd2 | 895c2444 | mov | dword ptr [esp + 0x44], ebx |  |
| 0x779bd6 | 895c2448 | mov | dword ptr [esp + 0x48], ebx |  |
| 0x779bda | 895c244c | mov | dword ptr [esp + 0x4c], ebx |  |
| 0x779bde | 885c2450 | mov | byte ptr [esp + 0x50], bl |  |
| 0x779be2 | 895c2454 | mov | dword ptr [esp + 0x54], ebx |  |
| 0x779be6 | 895c2458 | mov | dword ptr [esp + 0x58], ebx |  |
| 0x779bea | c744241cf4a57e00 | mov | dword ptr [esp + 0x1c], 0x7ea5f4 |  |
| 0x779bf2 | e819bedaff | call | 0x525a10 |  |
| 0x779bf7 | 8d4c2454 | lea | ecx, [esp + 0x54] |  |
| 0x779bfb | e8c089cbff | call | 0x4325c0 |  |
| 0x779c00 | 8d4c2408 | lea | ecx, [esp + 8] |  |
| 0x779c04 | e817aa0300 | call | 0x7b4620 |  |
| 0x779c09 | 8d4c240c | lea | ecx, [esp + 0xc] |  |
| 0x779c0d | 6820a18400 | push | 0x84a120 |  |
| 0x779c12 | e819aa0300 | call | 0x7b4630 |  |
| 0x779c17 | 8d4c2410 | lea | ecx, [esp + 0x10] |  |
| 0x779c1b | 683ca18400 | push | 0x84a13c |  |
| 0x779c20 | e80baa0300 | call | 0x7b4630 |  |
| 0x779c25 | 8d542408 | lea | edx, [esp + 8] |  |
| 0x779c29 | 8d442408 | lea | eax, [esp + 8] | Y |
| 0x779c2d | 52 | push | edx |  |
| 0x779c2e | 8d4c2410 | lea | ecx, [esp + 0x10] |  |
| 0x779c32 | 50 | push | eax |  |
| 0x779c33 | 8d542418 | lea | edx, [esp + 0x18] |  |
| 0x779c37 | 51 | push | ecx |  |
| 0x779c38 | 52 | push | edx |  |
| 0x779c39 | 8d4c2424 | lea | ecx, [esp + 0x24] |  |
| 0x779c3d | e8beefdaff | call | 0x528c00 |  |
| 0x779c42 | 8d4c2410 | lea | ecx, [esp + 0x10] |  |
| 0x779c46 | e8a5aa0300 | call | 0x7b46f0 |  |
| 0x779c4b | 8d4c240c | lea | ecx, [esp + 0xc] |  |
| 0x779c4f | e89caa0300 | call | 0x7b46f0 |  |
| 0x779c54 | 8d442408 | lea | eax, [esp + 8] | Y |
| 0x779c58 | 8bce | mov | ecx, esi |  |
| 0x779c5a | 50 | push | eax |  |
| 0x779c5b | e830aa0300 | call | 0x7b4690 |  |
| 0x779c60 | 8d4c2408 | lea | ecx, [esp + 8] |  |
| 0x779c64 | e887aa0300 | call | 0x7b46f0 |  |
| 0x779c69 | 8d4c2414 | lea | ecx, [esp + 0x14] |  |
| 0x779c6d | e87ebadaff | call | 0x5256f0 |  |
| 0x779c72 | 8d4c2454 | lea | ecx, [esp + 0x54] |  |

</details>

#### 臂 taken @ 0x779b85
- 线性窗口 0x779b85..0x779bc4; 指令 63 条; 停止: slice_end(0x100)
- 写 eax 指令（全部）:
  - 0x779b85: b80c1b7e00 mov eax, 0x7e1b0c | 源文本=`mov eax, 0x7e1b0c`
  - 0x779b96: 8d442430 lea eax, [esp + 0x30] | 源文本=`lea eax, [esp + 0x30]`
  - 0x779c29: 8d442408 lea eax, [esp + 8] | 源文本=`lea eax, [esp + 8]`
  - 0x779c54: 8d442408 lea eax, [esp + 8] | 源文本=`lea eax, [esp + 8]`
  - 0x779c83: 8bc6 mov eax, esi | 源文本=`mov eax, esi`
- 末次 eax 写: 0x779c83: 8bc6 mov eax, esi | 源文本=`mov eax, esi`
- ret/int3/间接跳转:
  - 无
- 直接 jcc/jmp:
  - 无
- 直接目标集合: 空

<details><summary>臂 taken 完整线性反汇编 (addr | bytes | mnemonic | operands | W eax)</summary>

| addr | bytes | mnemonic | operands | W eax |
|---:|---|---|---|---|
| 0x779b85 | b80c1b7e00 | mov | eax, 0x7e1b0c | Y |
| 0x779b8a | 8d4c2424 | lea | ecx, [esp + 0x24] |  |
| 0x779b8e | 89442424 | mov | dword ptr [esp + 0x24], eax |  |
| 0x779b92 | 89442430 | mov | dword ptr [esp + 0x30], eax |  |
| 0x779b96 | 8d442430 | lea | eax, [esp + 0x30] | Y |
| 0x779b9a | 895c2418 | mov | dword ptr [esp + 0x18], ebx |  |
| 0x779b9e | 50 | push | eax |  |
| 0x779b9f | 895c2420 | mov | dword ptr [esp + 0x20], ebx |  |
| 0x779ba3 | 895c242c | mov | dword ptr [esp + 0x2c], ebx |  |
| 0x779ba7 | 895c2430 | mov | dword ptr [esp + 0x30], ebx |  |
| 0x779bab | 895c2438 | mov | dword ptr [esp + 0x38], ebx |  |
| 0x779baf | 895c243c | mov | dword ptr [esp + 0x3c], ebx |  |
| 0x779bb3 | c7442424041b7e00 | mov | dword ptr [esp + 0x24], 0x7e1b04 |  |
| 0x779bbb | e88047c9ff | call | 0x40e340 |  |
| 0x779bc0 | 8d4c2454 | lea | ecx, [esp + 0x54] |  |
| 0x779bc4 | c7442420fc1a7e00 | mov | dword ptr [esp + 0x20], 0x7e1afc |  |
| 0x779bcc | 53 | push | ebx |  |
| 0x779bcd | 51 | push | ecx |  |
| 0x779bce | 8d4c241c | lea | ecx, [esp + 0x1c] |  |
| 0x779bd2 | 895c2444 | mov | dword ptr [esp + 0x44], ebx |  |
| 0x779bd6 | 895c2448 | mov | dword ptr [esp + 0x48], ebx |  |
| 0x779bda | 895c244c | mov | dword ptr [esp + 0x4c], ebx |  |
| 0x779bde | 885c2450 | mov | byte ptr [esp + 0x50], bl |  |
| 0x779be2 | 895c2454 | mov | dword ptr [esp + 0x54], ebx |  |
| 0x779be6 | 895c2458 | mov | dword ptr [esp + 0x58], ebx |  |
| 0x779bea | c744241cf4a57e00 | mov | dword ptr [esp + 0x1c], 0x7ea5f4 |  |
| 0x779bf2 | e819bedaff | call | 0x525a10 |  |
| 0x779bf7 | 8d4c2454 | lea | ecx, [esp + 0x54] |  |
| 0x779bfb | e8c089cbff | call | 0x4325c0 |  |
| 0x779c00 | 8d4c2408 | lea | ecx, [esp + 8] |  |
| 0x779c04 | e817aa0300 | call | 0x7b4620 |  |
| 0x779c09 | 8d4c240c | lea | ecx, [esp + 0xc] |  |
| 0x779c0d | 6820a18400 | push | 0x84a120 |  |
| 0x779c12 | e819aa0300 | call | 0x7b4630 |  |
| 0x779c17 | 8d4c2410 | lea | ecx, [esp + 0x10] |  |
| 0x779c1b | 683ca18400 | push | 0x84a13c |  |
| 0x779c20 | e80baa0300 | call | 0x7b4630 |  |
| 0x779c25 | 8d542408 | lea | edx, [esp + 8] |  |
| 0x779c29 | 8d442408 | lea | eax, [esp + 8] | Y |
| 0x779c2d | 52 | push | edx |  |
| 0x779c2e | 8d4c2410 | lea | ecx, [esp + 0x10] |  |
| 0x779c32 | 50 | push | eax |  |
| 0x779c33 | 8d542418 | lea | edx, [esp + 0x18] |  |
| 0x779c37 | 51 | push | ecx |  |
| 0x779c38 | 52 | push | edx |  |
| 0x779c39 | 8d4c2424 | lea | ecx, [esp + 0x24] |  |
| 0x779c3d | e8beefdaff | call | 0x528c00 |  |
| 0x779c42 | 8d4c2410 | lea | ecx, [esp + 0x10] |  |
| 0x779c46 | e8a5aa0300 | call | 0x7b46f0 |  |
| 0x779c4b | 8d4c240c | lea | ecx, [esp + 0xc] |  |
| 0x779c4f | e89caa0300 | call | 0x7b46f0 |  |
| 0x779c54 | 8d442408 | lea | eax, [esp + 8] | Y |
| 0x779c58 | 8bce | mov | ecx, esi |  |
| 0x779c5a | 50 | push | eax |  |
| 0x779c5b | e830aa0300 | call | 0x7b4690 |  |
| 0x779c60 | 8d4c2408 | lea | ecx, [esp + 8] |  |
| 0x779c64 | e887aa0300 | call | 0x7b46f0 |  |
| 0x779c69 | 8d4c2414 | lea | ecx, [esp + 0x14] |  |
| 0x779c6d | e87ebadaff | call | 0x5256f0 |  |
| 0x779c72 | 8d4c2454 | lea | ecx, [esp + 0x54] |  |
| 0x779c76 | c744245468167e00 | mov | dword ptr [esp + 0x54], 0x7e1668 |  |
| 0x779c7e | e8fd7ecbff | call | 0x431b80 |  |
| 0x779c83 | 8bc6 | mov | eax, esi | Y |

</details>

#### 汇合判定

- 汇合半径: 0x779b76..0x779d76 (jcc+0x200)
- 两臂直接跳转目标交集（半径内）: 空
- 共同汇合点: 无（0x200 内无共同直接跳转目标）
- 原因: 两臂直接目标集合无交集，且无共同汇合地址
- 判定: H3 保留（无法形成汇合点）

### H3-4 站点 9: call 0x00779ca3

- 首次不可判 jcc: 0x779cb6: 7522 jne 0x779cda
  - VA=0x779cb6; 字节=`7522`; 助记符=`jne`; 操作数=`0x779cda`
  - taken 目标=0x779cda; fallthrough=0x779cb8
  - 跨过的写指令: 0x779cb8: 8d4c2450 lea ecx, [esp + 0x50]

#### 臂 fallthrough @ 0x779cb8
- 线性窗口 0x779cb8..0x779cf8; 指令 64 条; 停止: slice_end(0x100)
- 写 eax 指令（全部）:
  - 0x779cda: b80c1b7e00 mov eax, 0x7e1b0c | 源文本=`mov eax, 0x7e1b0c`
  - 0x779ceb: 8d44242c lea eax, [esp + 0x2c] | 源文本=`lea eax, [esp + 0x2c]`
  - 0x779d7a: 8d44240c lea eax, [esp + 0xc] | 源文本=`lea eax, [esp + 0xc]`
- 末次 eax 写: 0x779d7a: 8d44240c lea eax, [esp + 0xc] | 源文本=`lea eax, [esp + 0xc]`
- ret/int3/间接跳转:
  - 无
- 直接 jcc/jmp:
  - 0x779d49: 745f je 0x779daa
- 直接目标集合: 0x779daa

<details><summary>臂 fallthrough 完整线性反汇编 (addr | bytes | mnemonic | operands | W eax)</summary>

| addr | bytes | mnemonic | operands | W eax |
|---:|---|---|---|---|
| 0x779cb8 | 8d4c2450 | lea | ecx, [esp + 0x50] |  |
| 0x779cbc | e88f34eeff | call | 0x65d150 |  |
| 0x779cc1 | 8d4c2450 | lea | ecx, [esp + 0x50] |  |
| 0x779cc5 | e8f688cbff | call | 0x4325c0 |  |
| 0x779cca | 8d4c2450 | lea | ecx, [esp + 0x50] |  |
| 0x779cce | 6a01 | push | 1 |  |
| 0x779cd0 | 688c9f8400 | push | 0x849f8c |  |
| 0x779cd5 | e83612d0ff | call | 0x47af10 |  |
| 0x779cda | b80c1b7e00 | mov | eax, 0x7e1b0c | Y |
| 0x779cdf | 8d4c2420 | lea | ecx, [esp + 0x20] |  |
| 0x779ce3 | 89442420 | mov | dword ptr [esp + 0x20], eax |  |
| 0x779ce7 | 8944242c | mov | dword ptr [esp + 0x2c], eax |  |
| 0x779ceb | 8d44242c | lea | eax, [esp + 0x2c] | Y |
| 0x779cef | 895c2414 | mov | dword ptr [esp + 0x14], ebx |  |
| 0x779cf3 | 50 | push | eax |  |
| 0x779cf4 | 895c241c | mov | dword ptr [esp + 0x1c], ebx |  |
| 0x779cf8 | 895c2428 | mov | dword ptr [esp + 0x28], ebx |  |
| 0x779cfc | 895c242c | mov | dword ptr [esp + 0x2c], ebx |  |
| 0x779d00 | 895c2434 | mov | dword ptr [esp + 0x34], ebx |  |
| 0x779d04 | 895c2438 | mov | dword ptr [esp + 0x38], ebx |  |
| 0x779d08 | c7442420041b7e00 | mov | dword ptr [esp + 0x20], 0x7e1b04 |  |
| 0x779d10 | e82b46c9ff | call | 0x40e340 |  |
| 0x779d15 | 8d4c2450 | lea | ecx, [esp + 0x50] |  |
| 0x779d19 | c744241cfc1a7e00 | mov | dword ptr [esp + 0x1c], 0x7e1afc |  |
| 0x779d21 | 53 | push | ebx |  |
| 0x779d22 | 895c243c | mov | dword ptr [esp + 0x3c], ebx |  |
| 0x779d26 | 895c2440 | mov | dword ptr [esp + 0x40], ebx |  |
| 0x779d2a | 895c2444 | mov | dword ptr [esp + 0x44], ebx |  |
| 0x779d2e | 885c2448 | mov | byte ptr [esp + 0x48], bl |  |
| 0x779d32 | 895c244c | mov | dword ptr [esp + 0x4c], ebx |  |
| 0x779d36 | 895c2450 | mov | dword ptr [esp + 0x50], ebx |  |
| 0x779d3a | c7442414f4a57e00 | mov | dword ptr [esp + 0x14], 0x7ea5f4 |  |
| 0x779d42 | e8c981cbff | call | 0x431f10 |  |
| 0x779d47 | 84c0 | test | al, al |  |
| 0x779d49 | 745f | je | 0x779daa |  |
| 0x779d4b | 8d4c2450 | lea | ecx, [esp + 0x50] |  |
| 0x779d4f | 53 | push | ebx |  |
| 0x779d50 | 51 | push | ecx |  |
| 0x779d51 | 8d4c2418 | lea | ecx, [esp + 0x18] |  |
| 0x779d55 | e8b6bcdaff | call | 0x525a10 |  |
| 0x779d5a | 8d4c2408 | lea | ecx, [esp + 8] |  |
| 0x779d5e | 6820a18400 | push | 0x84a120 |  |
| 0x779d63 | e8c8a80300 | call | 0x7b4630 |  |
| 0x779d68 | 8d4c240c | lea | ecx, [esp + 0xc] |  |
| 0x779d6c | 683ca18400 | push | 0x84a13c |  |
| 0x779d71 | e8baa80300 | call | 0x7b4630 |  |
| 0x779d76 | 8d542408 | lea | edx, [esp + 8] |  |
| 0x779d7a | 8d44240c | lea | eax, [esp + 0xc] | Y |
| 0x779d7e | 56 | push | esi |  |
| 0x779d7f | 52 | push | edx |  |
| 0x779d80 | 50 | push | eax |  |
| 0x779d81 | 8d4c241c | lea | ecx, [esp + 0x1c] |  |
| 0x779d85 | e856ecdaff | call | 0x5289e0 |  |
| 0x779d8a | 8d4c240c | lea | ecx, [esp + 0xc] |  |
| 0x779d8e | e85da90300 | call | 0x7b46f0 |  |
| 0x779d93 | 8d4c2408 | lea | ecx, [esp + 8] |  |
| 0x779d97 | e854a90300 | call | 0x7b46f0 |  |
| 0x779d9c | 8d4c2450 | lea | ecx, [esp + 0x50] |  |
| 0x779da0 | 51 | push | ecx |  |
| 0x779da1 | 8d4c2414 | lea | ecx, [esp + 0x14] |  |
| 0x779da5 | e876c6daff | call | 0x526420 |  |
| 0x779daa | 8d4c2410 | lea | ecx, [esp + 0x10] |  |
| 0x779dae | e83db9daff | call | 0x5256f0 |  |
| 0x779db3 | 8d4c2450 | lea | ecx, [esp + 0x50] |  |

</details>

#### 臂 taken @ 0x779cda
- 线性窗口 0x779cda..0x779d18; 指令 62 条; 停止: early_stop:ret@0x779dcc
- 写 eax 指令（全部）:
  - 0x779cda: b80c1b7e00 mov eax, 0x7e1b0c | 源文本=`mov eax, 0x7e1b0c`
  - 0x779ceb: 8d44242c lea eax, [esp + 0x2c] | 源文本=`lea eax, [esp + 0x2c]`
  - 0x779d7a: 8d44240c lea eax, [esp + 0xc] | 源文本=`lea eax, [esp + 0xc]`
- 末次 eax 写: 0x779d7a: 8d44240c lea eax, [esp + 0xc] | 源文本=`lea eax, [esp + 0xc]`
- ret/int3/间接跳转:
  - 0x779dcc: c3 ret | 字节首=0xc3
- 直接 jcc/jmp:
  - 0x779d49: 745f je 0x779daa
- 直接目标集合: 0x779daa

<details><summary>臂 taken 完整线性反汇编 (addr | bytes | mnemonic | operands | W eax)</summary>

| addr | bytes | mnemonic | operands | W eax |
|---:|---|---|---|---|
| 0x779cda | b80c1b7e00 | mov | eax, 0x7e1b0c | Y |
| 0x779cdf | 8d4c2420 | lea | ecx, [esp + 0x20] |  |
| 0x779ce3 | 89442420 | mov | dword ptr [esp + 0x20], eax |  |
| 0x779ce7 | 8944242c | mov | dword ptr [esp + 0x2c], eax |  |
| 0x779ceb | 8d44242c | lea | eax, [esp + 0x2c] | Y |
| 0x779cef | 895c2414 | mov | dword ptr [esp + 0x14], ebx |  |
| 0x779cf3 | 50 | push | eax |  |
| 0x779cf4 | 895c241c | mov | dword ptr [esp + 0x1c], ebx |  |
| 0x779cf8 | 895c2428 | mov | dword ptr [esp + 0x28], ebx |  |
| 0x779cfc | 895c242c | mov | dword ptr [esp + 0x2c], ebx |  |
| 0x779d00 | 895c2434 | mov | dword ptr [esp + 0x34], ebx |  |
| 0x779d04 | 895c2438 | mov | dword ptr [esp + 0x38], ebx |  |
| 0x779d08 | c7442420041b7e00 | mov | dword ptr [esp + 0x20], 0x7e1b04 |  |
| 0x779d10 | e82b46c9ff | call | 0x40e340 |  |
| 0x779d15 | 8d4c2450 | lea | ecx, [esp + 0x50] |  |
| 0x779d19 | c744241cfc1a7e00 | mov | dword ptr [esp + 0x1c], 0x7e1afc |  |
| 0x779d21 | 53 | push | ebx |  |
| 0x779d22 | 895c243c | mov | dword ptr [esp + 0x3c], ebx |  |
| 0x779d26 | 895c2440 | mov | dword ptr [esp + 0x40], ebx |  |
| 0x779d2a | 895c2444 | mov | dword ptr [esp + 0x44], ebx |  |
| 0x779d2e | 885c2448 | mov | byte ptr [esp + 0x48], bl |  |
| 0x779d32 | 895c244c | mov | dword ptr [esp + 0x4c], ebx |  |
| 0x779d36 | 895c2450 | mov | dword ptr [esp + 0x50], ebx |  |
| 0x779d3a | c7442414f4a57e00 | mov | dword ptr [esp + 0x14], 0x7ea5f4 |  |
| 0x779d42 | e8c981cbff | call | 0x431f10 |  |
| 0x779d47 | 84c0 | test | al, al |  |
| 0x779d49 | 745f | je | 0x779daa |  |
| 0x779d4b | 8d4c2450 | lea | ecx, [esp + 0x50] |  |
| 0x779d4f | 53 | push | ebx |  |
| 0x779d50 | 51 | push | ecx |  |
| 0x779d51 | 8d4c2418 | lea | ecx, [esp + 0x18] |  |
| 0x779d55 | e8b6bcdaff | call | 0x525a10 |  |
| 0x779d5a | 8d4c2408 | lea | ecx, [esp + 8] |  |
| 0x779d5e | 6820a18400 | push | 0x84a120 |  |
| 0x779d63 | e8c8a80300 | call | 0x7b4630 |  |
| 0x779d68 | 8d4c240c | lea | ecx, [esp + 0xc] |  |
| 0x779d6c | 683ca18400 | push | 0x84a13c |  |
| 0x779d71 | e8baa80300 | call | 0x7b4630 |  |
| 0x779d76 | 8d542408 | lea | edx, [esp + 8] |  |
| 0x779d7a | 8d44240c | lea | eax, [esp + 0xc] | Y |
| 0x779d7e | 56 | push | esi |  |
| 0x779d7f | 52 | push | edx |  |
| 0x779d80 | 50 | push | eax |  |
| 0x779d81 | 8d4c241c | lea | ecx, [esp + 0x1c] |  |
| 0x779d85 | e856ecdaff | call | 0x5289e0 |  |
| 0x779d8a | 8d4c240c | lea | ecx, [esp + 0xc] |  |
| 0x779d8e | e85da90300 | call | 0x7b46f0 |  |
| 0x779d93 | 8d4c2408 | lea | ecx, [esp + 8] |  |
| 0x779d97 | e854a90300 | call | 0x7b46f0 |  |
| 0x779d9c | 8d4c2450 | lea | ecx, [esp + 0x50] |  |
| 0x779da0 | 51 | push | ecx |  |
| 0x779da1 | 8d4c2414 | lea | ecx, [esp + 0x14] |  |
| 0x779da5 | e876c6daff | call | 0x526420 |  |
| 0x779daa | 8d4c2410 | lea | ecx, [esp + 0x10] |  |
| 0x779dae | e83db9daff | call | 0x5256f0 |  |
| 0x779db3 | 8d4c2450 | lea | ecx, [esp + 0x50] |  |
| 0x779db7 | c744245068167e00 | mov | dword ptr [esp + 0x50], 0x7e1668 |  |
| 0x779dbf | e8bc7dcbff | call | 0x431b80 |  |
| 0x779dc4 | 5e | pop | esi |  |
| 0x779dc5 | 5b | pop | ebx |  |
| 0x779dc6 | 81c4a0000000 | add | esp, 0xa0 |  |
| 0x779dcc | c3 | ret |  |  |

</details>

#### 汇合判定

- 汇合半径: 0x779cb6..0x779eb6 (jcc+0x200)
- 两臂直接跳转目标交集（半径内）: 0x779daa
- 共同汇合点 VA=0x779daa
  - fallthrough 末次 eax 写: 0x779d7a: 8d44240c lea eax, [esp + 0xc] | 源文本=`lea eax, [esp + 0xc]`
  - taken 末次 eax 写: 0x779d7a: 8d44240c lea eax, [esp + 0xc] | 源文本=`lea eax, [esp + 0xc]`
- 汇合后 eax 判定: H1 支持（eax 静态收敛到相同源）

### H3-5 站点 10: call 0x00779de3

- 首次不可判 jcc: 0x779df6: 750d jne 0x779e05
  - VA=0x779df6; 字节=`750d`; 助记符=`jne`; 操作数=`0x779e05`
  - taken 目标=0x779e05; fallthrough=0x779df8
  - 跨过的写指令: 0x779df9: 8bce mov ecx, esi

#### 臂 fallthrough @ 0x779df8
- 线性窗口 0x779df8..0x779e38; 指令 64 条; 停止: slice_end(0x100)
- 写 eax 指令（全部）:
  - 0x779e05: b80c1b7e00 mov eax, 0x7e1b0c | 源文本=`mov eax, 0x7e1b0c`
  - 0x779e16: 8d442430 lea eax, [esp + 0x30] | 源文本=`lea eax, [esp + 0x30]`
  - 0x779ea9: 8d442408 lea eax, [esp + 8] | 源文本=`lea eax, [esp + 8]`
  - 0x779ed4: 8d442408 lea eax, [esp + 8] | 源文本=`lea eax, [esp + 8]`
- 末次 eax 写: 0x779ed4: 8d442408 lea eax, [esp + 8] | 源文本=`lea eax, [esp + 8]`
- ret/int3/间接跳转:
  - 无
- 直接 jcc/jmp:
  - 0x779e00: e9ed000000 jmp 0x779ef2
- 直接目标集合: 0x779ef2

<details><summary>臂 fallthrough 完整线性反汇编 (addr | bytes | mnemonic | operands | W eax)</summary>

| addr | bytes | mnemonic | operands | W eax |
|---:|---|---|---|---|
| 0x779df8 | 53 | push | ebx |  |
| 0x779df9 | 8bce | mov | ecx, esi |  |
| 0x779dfb | e830a80300 | call | 0x7b4630 |  |
| 0x779e00 | e9ed000000 | jmp | 0x779ef2 |  |
| 0x779e05 | b80c1b7e00 | mov | eax, 0x7e1b0c | Y |
| 0x779e0a | 8d4c2424 | lea | ecx, [esp + 0x24] |  |
| 0x779e0e | 89442424 | mov | dword ptr [esp + 0x24], eax |  |
| 0x779e12 | 89442430 | mov | dword ptr [esp + 0x30], eax |  |
| 0x779e16 | 8d442430 | lea | eax, [esp + 0x30] | Y |
| 0x779e1a | 895c2418 | mov | dword ptr [esp + 0x18], ebx |  |
| 0x779e1e | 50 | push | eax |  |
| 0x779e1f | 895c2420 | mov | dword ptr [esp + 0x20], ebx |  |
| 0x779e23 | 895c242c | mov | dword ptr [esp + 0x2c], ebx |  |
| 0x779e27 | 895c2430 | mov | dword ptr [esp + 0x30], ebx |  |
| 0x779e2b | 895c2438 | mov | dword ptr [esp + 0x38], ebx |  |
| 0x779e2f | 895c243c | mov | dword ptr [esp + 0x3c], ebx |  |
| 0x779e33 | c7442424041b7e00 | mov | dword ptr [esp + 0x24], 0x7e1b04 |  |
| 0x779e3b | e80045c9ff | call | 0x40e340 |  |
| 0x779e40 | 8d4c2454 | lea | ecx, [esp + 0x54] |  |
| 0x779e44 | c7442420fc1a7e00 | mov | dword ptr [esp + 0x20], 0x7e1afc |  |
| 0x779e4c | 53 | push | ebx |  |
| 0x779e4d | 51 | push | ecx |  |
| 0x779e4e | 8d4c241c | lea | ecx, [esp + 0x1c] |  |
| 0x779e52 | 895c2444 | mov | dword ptr [esp + 0x44], ebx |  |
| 0x779e56 | 895c2448 | mov | dword ptr [esp + 0x48], ebx |  |
| 0x779e5a | 895c244c | mov | dword ptr [esp + 0x4c], ebx |  |
| 0x779e5e | 885c2450 | mov | byte ptr [esp + 0x50], bl |  |
| 0x779e62 | 895c2454 | mov | dword ptr [esp + 0x54], ebx |  |
| 0x779e66 | 895c2458 | mov | dword ptr [esp + 0x58], ebx |  |
| 0x779e6a | c744241cf4a57e00 | mov | dword ptr [esp + 0x1c], 0x7ea5f4 |  |
| 0x779e72 | e899bbdaff | call | 0x525a10 |  |
| 0x779e77 | 8d4c2454 | lea | ecx, [esp + 0x54] |  |
| 0x779e7b | e84087cbff | call | 0x4325c0 |  |
| 0x779e80 | 8d4c2408 | lea | ecx, [esp + 8] |  |
| 0x779e84 | e897a70300 | call | 0x7b4620 |  |
| 0x779e89 | 8d4c240c | lea | ecx, [esp + 0xc] |  |
| 0x779e8d | 684ca18400 | push | 0x84a14c |  |
| 0x779e92 | e899a70300 | call | 0x7b4630 |  |
| 0x779e97 | 8d4c2410 | lea | ecx, [esp + 0x10] |  |
| 0x779e9b | 683ca18400 | push | 0x84a13c |  |
| 0x779ea0 | e88ba70300 | call | 0x7b4630 |  |
| 0x779ea5 | 8d542408 | lea | edx, [esp + 8] |  |
| 0x779ea9 | 8d442408 | lea | eax, [esp + 8] | Y |
| 0x779ead | 52 | push | edx |  |
| 0x779eae | 8d4c2410 | lea | ecx, [esp + 0x10] |  |
| 0x779eb2 | 50 | push | eax |  |
| 0x779eb3 | 8d542418 | lea | edx, [esp + 0x18] |  |
| 0x779eb7 | 51 | push | ecx |  |
| 0x779eb8 | 52 | push | edx |  |
| 0x779eb9 | 8d4c2424 | lea | ecx, [esp + 0x24] |  |
| 0x779ebd | e83eeddaff | call | 0x528c00 |  |
| 0x779ec2 | 8d4c2410 | lea | ecx, [esp + 0x10] |  |
| 0x779ec6 | e825a80300 | call | 0x7b46f0 |  |
| 0x779ecb | 8d4c240c | lea | ecx, [esp + 0xc] |  |
| 0x779ecf | e81ca80300 | call | 0x7b46f0 |  |
| 0x779ed4 | 8d442408 | lea | eax, [esp + 8] | Y |
| 0x779ed8 | 8bce | mov | ecx, esi |  |
| 0x779eda | 50 | push | eax |  |
| 0x779edb | e8b0a70300 | call | 0x7b4690 |  |
| 0x779ee0 | 8d4c2408 | lea | ecx, [esp + 8] |  |
| 0x779ee4 | e807a80300 | call | 0x7b46f0 |  |
| 0x779ee9 | 8d4c2414 | lea | ecx, [esp + 0x14] |  |
| 0x779eed | e8feb7daff | call | 0x5256f0 |  |
| 0x779ef2 | 8d4c2454 | lea | ecx, [esp + 0x54] |  |

</details>

#### 臂 taken @ 0x779e05
- 线性窗口 0x779e05..0x779e44; 指令 63 条; 停止: slice_end(0x100)
- 写 eax 指令（全部）:
  - 0x779e05: b80c1b7e00 mov eax, 0x7e1b0c | 源文本=`mov eax, 0x7e1b0c`
  - 0x779e16: 8d442430 lea eax, [esp + 0x30] | 源文本=`lea eax, [esp + 0x30]`
  - 0x779ea9: 8d442408 lea eax, [esp + 8] | 源文本=`lea eax, [esp + 8]`
  - 0x779ed4: 8d442408 lea eax, [esp + 8] | 源文本=`lea eax, [esp + 8]`
  - 0x779f03: 8bc6 mov eax, esi | 源文本=`mov eax, esi`
- 末次 eax 写: 0x779f03: 8bc6 mov eax, esi | 源文本=`mov eax, esi`
- ret/int3/间接跳转:
  - 无
- 直接 jcc/jmp:
  - 无
- 直接目标集合: 空

<details><summary>臂 taken 完整线性反汇编 (addr | bytes | mnemonic | operands | W eax)</summary>

| addr | bytes | mnemonic | operands | W eax |
|---:|---|---|---|---|
| 0x779e05 | b80c1b7e00 | mov | eax, 0x7e1b0c | Y |
| 0x779e0a | 8d4c2424 | lea | ecx, [esp + 0x24] |  |
| 0x779e0e | 89442424 | mov | dword ptr [esp + 0x24], eax |  |
| 0x779e12 | 89442430 | mov | dword ptr [esp + 0x30], eax |  |
| 0x779e16 | 8d442430 | lea | eax, [esp + 0x30] | Y |
| 0x779e1a | 895c2418 | mov | dword ptr [esp + 0x18], ebx |  |
| 0x779e1e | 50 | push | eax |  |
| 0x779e1f | 895c2420 | mov | dword ptr [esp + 0x20], ebx |  |
| 0x779e23 | 895c242c | mov | dword ptr [esp + 0x2c], ebx |  |
| 0x779e27 | 895c2430 | mov | dword ptr [esp + 0x30], ebx |  |
| 0x779e2b | 895c2438 | mov | dword ptr [esp + 0x38], ebx |  |
| 0x779e2f | 895c243c | mov | dword ptr [esp + 0x3c], ebx |  |
| 0x779e33 | c7442424041b7e00 | mov | dword ptr [esp + 0x24], 0x7e1b04 |  |
| 0x779e3b | e80045c9ff | call | 0x40e340 |  |
| 0x779e40 | 8d4c2454 | lea | ecx, [esp + 0x54] |  |
| 0x779e44 | c7442420fc1a7e00 | mov | dword ptr [esp + 0x20], 0x7e1afc |  |
| 0x779e4c | 53 | push | ebx |  |
| 0x779e4d | 51 | push | ecx |  |
| 0x779e4e | 8d4c241c | lea | ecx, [esp + 0x1c] |  |
| 0x779e52 | 895c2444 | mov | dword ptr [esp + 0x44], ebx |  |
| 0x779e56 | 895c2448 | mov | dword ptr [esp + 0x48], ebx |  |
| 0x779e5a | 895c244c | mov | dword ptr [esp + 0x4c], ebx |  |
| 0x779e5e | 885c2450 | mov | byte ptr [esp + 0x50], bl |  |
| 0x779e62 | 895c2454 | mov | dword ptr [esp + 0x54], ebx |  |
| 0x779e66 | 895c2458 | mov | dword ptr [esp + 0x58], ebx |  |
| 0x779e6a | c744241cf4a57e00 | mov | dword ptr [esp + 0x1c], 0x7ea5f4 |  |
| 0x779e72 | e899bbdaff | call | 0x525a10 |  |
| 0x779e77 | 8d4c2454 | lea | ecx, [esp + 0x54] |  |
| 0x779e7b | e84087cbff | call | 0x4325c0 |  |
| 0x779e80 | 8d4c2408 | lea | ecx, [esp + 8] |  |
| 0x779e84 | e897a70300 | call | 0x7b4620 |  |
| 0x779e89 | 8d4c240c | lea | ecx, [esp + 0xc] |  |
| 0x779e8d | 684ca18400 | push | 0x84a14c |  |
| 0x779e92 | e899a70300 | call | 0x7b4630 |  |
| 0x779e97 | 8d4c2410 | lea | ecx, [esp + 0x10] |  |
| 0x779e9b | 683ca18400 | push | 0x84a13c |  |
| 0x779ea0 | e88ba70300 | call | 0x7b4630 |  |
| 0x779ea5 | 8d542408 | lea | edx, [esp + 8] |  |
| 0x779ea9 | 8d442408 | lea | eax, [esp + 8] | Y |
| 0x779ead | 52 | push | edx |  |
| 0x779eae | 8d4c2410 | lea | ecx, [esp + 0x10] |  |
| 0x779eb2 | 50 | push | eax |  |
| 0x779eb3 | 8d542418 | lea | edx, [esp + 0x18] |  |
| 0x779eb7 | 51 | push | ecx |  |
| 0x779eb8 | 52 | push | edx |  |
| 0x779eb9 | 8d4c2424 | lea | ecx, [esp + 0x24] |  |
| 0x779ebd | e83eeddaff | call | 0x528c00 |  |
| 0x779ec2 | 8d4c2410 | lea | ecx, [esp + 0x10] |  |
| 0x779ec6 | e825a80300 | call | 0x7b46f0 |  |
| 0x779ecb | 8d4c240c | lea | ecx, [esp + 0xc] |  |
| 0x779ecf | e81ca80300 | call | 0x7b46f0 |  |
| 0x779ed4 | 8d442408 | lea | eax, [esp + 8] | Y |
| 0x779ed8 | 8bce | mov | ecx, esi |  |
| 0x779eda | 50 | push | eax |  |
| 0x779edb | e8b0a70300 | call | 0x7b4690 |  |
| 0x779ee0 | 8d4c2408 | lea | ecx, [esp + 8] |  |
| 0x779ee4 | e807a80300 | call | 0x7b46f0 |  |
| 0x779ee9 | 8d4c2414 | lea | ecx, [esp + 0x14] |  |
| 0x779eed | e8feb7daff | call | 0x5256f0 |  |
| 0x779ef2 | 8d4c2454 | lea | ecx, [esp + 0x54] |  |
| 0x779ef6 | c744245468167e00 | mov | dword ptr [esp + 0x54], 0x7e1668 |  |
| 0x779efe | e87d7ccbff | call | 0x431b80 |  |
| 0x779f03 | 8bc6 | mov | eax, esi | Y |

</details>

#### 汇合判定

- 汇合半径: 0x779df6..0x779ff6 (jcc+0x200)
- 两臂直接跳转目标交集（半径内）: 空
- 共同汇合点: 无（0x200 内无共同直接跳转目标）
- 原因: 两臂直接目标集合无交集，且无共同汇合地址
- 判定: H3 保留（无法形成汇合点）

### H3-6 站点 11: call 0x00779f23

- 首次不可判 jcc: 0x779f36: 7522 jne 0x779f5a
  - VA=0x779f36; 字节=`7522`; 助记符=`jne`; 操作数=`0x779f5a`
  - taken 目标=0x779f5a; fallthrough=0x779f38
  - 跨过的写指令: 0x779f38: 8d4c2450 lea ecx, [esp + 0x50]

#### 臂 fallthrough @ 0x779f38
- 线性窗口 0x779f38..0x779f78; 指令 64 条; 停止: slice_end(0x100)
- 写 eax 指令（全部）:
  - 0x779f5a: b80c1b7e00 mov eax, 0x7e1b0c | 源文本=`mov eax, 0x7e1b0c`
  - 0x779f6b: 8d44242c lea eax, [esp + 0x2c] | 源文本=`lea eax, [esp + 0x2c]`
  - 0x779ffa: 8d44240c lea eax, [esp + 0xc] | 源文本=`lea eax, [esp + 0xc]`
- 末次 eax 写: 0x779ffa: 8d44240c lea eax, [esp + 0xc] | 源文本=`lea eax, [esp + 0xc]`
- ret/int3/间接跳转:
  - 无
- 直接 jcc/jmp:
  - 0x779fc9: 745f je 0x77a02a
- 直接目标集合: 0x77a02a

<details><summary>臂 fallthrough 完整线性反汇编 (addr | bytes | mnemonic | operands | W eax)</summary>

| addr | bytes | mnemonic | operands | W eax |
|---:|---|---|---|---|
| 0x779f38 | 8d4c2450 | lea | ecx, [esp + 0x50] |  |
| 0x779f3c | e80f32eeff | call | 0x65d150 |  |
| 0x779f41 | 8d4c2450 | lea | ecx, [esp + 0x50] |  |
| 0x779f45 | e87686cbff | call | 0x4325c0 |  |
| 0x779f4a | 8d4c2450 | lea | ecx, [esp + 0x50] |  |
| 0x779f4e | 6a01 | push | 1 |  |
| 0x779f50 | 688c9f8400 | push | 0x849f8c |  |
| 0x779f55 | e8b60fd0ff | call | 0x47af10 |  |
| 0x779f5a | b80c1b7e00 | mov | eax, 0x7e1b0c | Y |
| 0x779f5f | 8d4c2420 | lea | ecx, [esp + 0x20] |  |
| 0x779f63 | 89442420 | mov | dword ptr [esp + 0x20], eax |  |
| 0x779f67 | 8944242c | mov | dword ptr [esp + 0x2c], eax |  |
| 0x779f6b | 8d44242c | lea | eax, [esp + 0x2c] | Y |
| 0x779f6f | 895c2414 | mov | dword ptr [esp + 0x14], ebx |  |
| 0x779f73 | 50 | push | eax |  |
| 0x779f74 | 895c241c | mov | dword ptr [esp + 0x1c], ebx |  |
| 0x779f78 | 895c2428 | mov | dword ptr [esp + 0x28], ebx |  |
| 0x779f7c | 895c242c | mov | dword ptr [esp + 0x2c], ebx |  |
| 0x779f80 | 895c2434 | mov | dword ptr [esp + 0x34], ebx |  |
| 0x779f84 | 895c2438 | mov | dword ptr [esp + 0x38], ebx |  |
| 0x779f88 | c7442420041b7e00 | mov | dword ptr [esp + 0x20], 0x7e1b04 |  |
| 0x779f90 | e8ab43c9ff | call | 0x40e340 |  |
| 0x779f95 | 8d4c2450 | lea | ecx, [esp + 0x50] |  |
| 0x779f99 | c744241cfc1a7e00 | mov | dword ptr [esp + 0x1c], 0x7e1afc |  |
| 0x779fa1 | 53 | push | ebx |  |
| 0x779fa2 | 895c243c | mov | dword ptr [esp + 0x3c], ebx |  |
| 0x779fa6 | 895c2440 | mov | dword ptr [esp + 0x40], ebx |  |
| 0x779faa | 895c2444 | mov | dword ptr [esp + 0x44], ebx |  |
| 0x779fae | 885c2448 | mov | byte ptr [esp + 0x48], bl |  |
| 0x779fb2 | 895c244c | mov | dword ptr [esp + 0x4c], ebx |  |
| 0x779fb6 | 895c2450 | mov | dword ptr [esp + 0x50], ebx |  |
| 0x779fba | c7442414f4a57e00 | mov | dword ptr [esp + 0x14], 0x7ea5f4 |  |
| 0x779fc2 | e8497fcbff | call | 0x431f10 |  |
| 0x779fc7 | 84c0 | test | al, al |  |
| 0x779fc9 | 745f | je | 0x77a02a |  |
| 0x779fcb | 8d4c2450 | lea | ecx, [esp + 0x50] |  |
| 0x779fcf | 53 | push | ebx |  |
| 0x779fd0 | 51 | push | ecx |  |
| 0x779fd1 | 8d4c2418 | lea | ecx, [esp + 0x18] |  |
| 0x779fd5 | e836badaff | call | 0x525a10 |  |
| 0x779fda | 8d4c2408 | lea | ecx, [esp + 8] |  |
| 0x779fde | 684ca18400 | push | 0x84a14c |  |
| 0x779fe3 | e848a60300 | call | 0x7b4630 |  |
| 0x779fe8 | 8d4c240c | lea | ecx, [esp + 0xc] |  |
| 0x779fec | 683ca18400 | push | 0x84a13c |  |
| 0x779ff1 | e83aa60300 | call | 0x7b4630 |  |
| 0x779ff6 | 8d542408 | lea | edx, [esp + 8] |  |
| 0x779ffa | 8d44240c | lea | eax, [esp + 0xc] | Y |
| 0x779ffe | 56 | push | esi |  |
| 0x779fff | 52 | push | edx |  |
| 0x77a000 | 50 | push | eax |  |
| 0x77a001 | 8d4c241c | lea | ecx, [esp + 0x1c] |  |
| 0x77a005 | e8d6e9daff | call | 0x5289e0 |  |
| 0x77a00a | 8d4c240c | lea | ecx, [esp + 0xc] |  |
| 0x77a00e | e8dda60300 | call | 0x7b46f0 |  |
| 0x77a013 | 8d4c2408 | lea | ecx, [esp + 8] |  |
| 0x77a017 | e8d4a60300 | call | 0x7b46f0 |  |
| 0x77a01c | 8d4c2450 | lea | ecx, [esp + 0x50] |  |
| 0x77a020 | 51 | push | ecx |  |
| 0x77a021 | 8d4c2414 | lea | ecx, [esp + 0x14] |  |
| 0x77a025 | e8f6c3daff | call | 0x526420 |  |
| 0x77a02a | 8d4c2410 | lea | ecx, [esp + 0x10] |  |
| 0x77a02e | e8bdb6daff | call | 0x5256f0 |  |
| 0x77a033 | 8d4c2450 | lea | ecx, [esp + 0x50] |  |

</details>

#### 臂 taken @ 0x779f5a
- 线性窗口 0x779f5a..0x779f98; 指令 62 条; 停止: early_stop:ret@0x77a04c
- 写 eax 指令（全部）:
  - 0x779f5a: b80c1b7e00 mov eax, 0x7e1b0c | 源文本=`mov eax, 0x7e1b0c`
  - 0x779f6b: 8d44242c lea eax, [esp + 0x2c] | 源文本=`lea eax, [esp + 0x2c]`
  - 0x779ffa: 8d44240c lea eax, [esp + 0xc] | 源文本=`lea eax, [esp + 0xc]`
- 末次 eax 写: 0x779ffa: 8d44240c lea eax, [esp + 0xc] | 源文本=`lea eax, [esp + 0xc]`
- ret/int3/间接跳转:
  - 0x77a04c: c3 ret | 字节首=0xc3
- 直接 jcc/jmp:
  - 0x779fc9: 745f je 0x77a02a
- 直接目标集合: 0x77a02a

<details><summary>臂 taken 完整线性反汇编 (addr | bytes | mnemonic | operands | W eax)</summary>

| addr | bytes | mnemonic | operands | W eax |
|---:|---|---|---|---|
| 0x779f5a | b80c1b7e00 | mov | eax, 0x7e1b0c | Y |
| 0x779f5f | 8d4c2420 | lea | ecx, [esp + 0x20] |  |
| 0x779f63 | 89442420 | mov | dword ptr [esp + 0x20], eax |  |
| 0x779f67 | 8944242c | mov | dword ptr [esp + 0x2c], eax |  |
| 0x779f6b | 8d44242c | lea | eax, [esp + 0x2c] | Y |
| 0x779f6f | 895c2414 | mov | dword ptr [esp + 0x14], ebx |  |
| 0x779f73 | 50 | push | eax |  |
| 0x779f74 | 895c241c | mov | dword ptr [esp + 0x1c], ebx |  |
| 0x779f78 | 895c2428 | mov | dword ptr [esp + 0x28], ebx |  |
| 0x779f7c | 895c242c | mov | dword ptr [esp + 0x2c], ebx |  |
| 0x779f80 | 895c2434 | mov | dword ptr [esp + 0x34], ebx |  |
| 0x779f84 | 895c2438 | mov | dword ptr [esp + 0x38], ebx |  |
| 0x779f88 | c7442420041b7e00 | mov | dword ptr [esp + 0x20], 0x7e1b04 |  |
| 0x779f90 | e8ab43c9ff | call | 0x40e340 |  |
| 0x779f95 | 8d4c2450 | lea | ecx, [esp + 0x50] |  |
| 0x779f99 | c744241cfc1a7e00 | mov | dword ptr [esp + 0x1c], 0x7e1afc |  |
| 0x779fa1 | 53 | push | ebx |  |
| 0x779fa2 | 895c243c | mov | dword ptr [esp + 0x3c], ebx |  |
| 0x779fa6 | 895c2440 | mov | dword ptr [esp + 0x40], ebx |  |
| 0x779faa | 895c2444 | mov | dword ptr [esp + 0x44], ebx |  |
| 0x779fae | 885c2448 | mov | byte ptr [esp + 0x48], bl |  |
| 0x779fb2 | 895c244c | mov | dword ptr [esp + 0x4c], ebx |  |
| 0x779fb6 | 895c2450 | mov | dword ptr [esp + 0x50], ebx |  |
| 0x779fba | c7442414f4a57e00 | mov | dword ptr [esp + 0x14], 0x7ea5f4 |  |
| 0x779fc2 | e8497fcbff | call | 0x431f10 |  |
| 0x779fc7 | 84c0 | test | al, al |  |
| 0x779fc9 | 745f | je | 0x77a02a |  |
| 0x779fcb | 8d4c2450 | lea | ecx, [esp + 0x50] |  |
| 0x779fcf | 53 | push | ebx |  |
| 0x779fd0 | 51 | push | ecx |  |
| 0x779fd1 | 8d4c2418 | lea | ecx, [esp + 0x18] |  |
| 0x779fd5 | e836badaff | call | 0x525a10 |  |
| 0x779fda | 8d4c2408 | lea | ecx, [esp + 8] |  |
| 0x779fde | 684ca18400 | push | 0x84a14c |  |
| 0x779fe3 | e848a60300 | call | 0x7b4630 |  |
| 0x779fe8 | 8d4c240c | lea | ecx, [esp + 0xc] |  |
| 0x779fec | 683ca18400 | push | 0x84a13c |  |
| 0x779ff1 | e83aa60300 | call | 0x7b4630 |  |
| 0x779ff6 | 8d542408 | lea | edx, [esp + 8] |  |
| 0x779ffa | 8d44240c | lea | eax, [esp + 0xc] | Y |
| 0x779ffe | 56 | push | esi |  |
| 0x779fff | 52 | push | edx |  |
| 0x77a000 | 50 | push | eax |  |
| 0x77a001 | 8d4c241c | lea | ecx, [esp + 0x1c] |  |
| 0x77a005 | e8d6e9daff | call | 0x5289e0 |  |
| 0x77a00a | 8d4c240c | lea | ecx, [esp + 0xc] |  |
| 0x77a00e | e8dda60300 | call | 0x7b46f0 |  |
| 0x77a013 | 8d4c2408 | lea | ecx, [esp + 8] |  |
| 0x77a017 | e8d4a60300 | call | 0x7b46f0 |  |
| 0x77a01c | 8d4c2450 | lea | ecx, [esp + 0x50] |  |
| 0x77a020 | 51 | push | ecx |  |
| 0x77a021 | 8d4c2414 | lea | ecx, [esp + 0x14] |  |
| 0x77a025 | e8f6c3daff | call | 0x526420 |  |
| 0x77a02a | 8d4c2410 | lea | ecx, [esp + 0x10] |  |
| 0x77a02e | e8bdb6daff | call | 0x5256f0 |  |
| 0x77a033 | 8d4c2450 | lea | ecx, [esp + 0x50] |  |
| 0x77a037 | c744245068167e00 | mov | dword ptr [esp + 0x50], 0x7e1668 |  |
| 0x77a03f | e83c7bcbff | call | 0x431b80 |  |
| 0x77a044 | 5e | pop | esi |  |
| 0x77a045 | 5b | pop | ebx |  |
| 0x77a046 | 81c4a0000000 | add | esp, 0xa0 |  |
| 0x77a04c | c3 | ret |  |  |

</details>

#### 汇合判定

- 汇合半径: 0x779f36..0x77a136 (jcc+0x200)
- 两臂直接跳转目标交集（半径内）: 0x77a02a
- 共同汇合点 VA=0x77a02a
  - fallthrough 末次 eax 写: 0x779ffa: 8d44240c lea eax, [esp + 0xc] | 源文本=`lea eax, [esp + 0xc]`
  - taken 末次 eax 写: 0x779ffa: 8d44240c lea eax, [esp + 0xc] | 源文本=`lea eax, [esp + 0xc]`
- 汇合后 eax 判定: H1 支持（eax 静态收敛到相同源）

### H3-7 站点 12: call 0x0077a0f7

- 首次不可判 jcc: 0x77a108: 7522 jne 0x77a12c
  - VA=0x77a108; 字节=`7522`; 助记符=`jne`; 操作数=`0x77a12c`
  - taken 目标=0x77a12c; fallthrough=0x77a10a
  - 跨过的写指令: 0x77a10a: 8d4c245c lea ecx, [esp + 0x5c]

#### 臂 fallthrough @ 0x77a10a
- 线性窗口 0x77a10a..0x77a14c; 指令 66 条; 停止: slice_end(0x100)
- 写 eax 指令（全部）:
  - 0x77a13e: b80c1b7e00 mov eax, 0x7e1b0c | 源文本=`mov eax, 0x7e1b0c`
  - 0x77a14f: 8d442430 lea eax, [esp + 0x30] | 源文本=`lea eax, [esp + 0x30]`
  - 0x77a1c1: 8d442408 lea eax, [esp + 8] | 源文本=`lea eax, [esp + 8]`
  - 0x77a1f0: 8d44240c lea eax, [esp + 0xc] | 源文本=`lea eax, [esp + 0xc]`
- 末次 eax 写: 0x77a1f0: 8d44240c lea eax, [esp + 0xc] | 源文本=`lea eax, [esp + 0xc]`
- ret/int3/间接跳转:
  - 无
- 直接 jcc/jmp:
  - 0x77a138: 0f8435030000 je 0x77a473
- 直接目标集合: 0x77a473

<details><summary>臂 fallthrough 完整线性反汇编 (addr | bytes | mnemonic | operands | W eax)</summary>

| addr | bytes | mnemonic | operands | W eax |
|---:|---|---|---|---|
| 0x77a10a | 8d4c245c | lea | ecx, [esp + 0x5c] |  |
| 0x77a10e | e83d30eeff | call | 0x65d150 |  |
| 0x77a113 | 8d4c245c | lea | ecx, [esp + 0x5c] |  |
| 0x77a117 | e8a484cbff | call | 0x4325c0 |  |
| 0x77a11c | 6a01 | push | 1 |  |
| 0x77a11e | 688c9f8400 | push | 0x849f8c |  |
| 0x77a123 | 8d4c2464 | lea | ecx, [esp + 0x64] |  |
| 0x77a127 | e8e40dd0ff | call | 0x47af10 |  |
| 0x77a12c | 53 | push | ebx |  |
| 0x77a12d | 8d4c2460 | lea | ecx, [esp + 0x60] |  |
| 0x77a131 | e8da7dcbff | call | 0x431f10 |  |
| 0x77a136 | 84c0 | test | al, al |  |
| 0x77a138 | 0f8435030000 | je | 0x77a473 |  |
| 0x77a13e | b80c1b7e00 | mov | eax, 0x7e1b0c | Y |
| 0x77a143 | 8d4c2424 | lea | ecx, [esp + 0x24] |  |
| 0x77a147 | 89442424 | mov | dword ptr [esp + 0x24], eax |  |
| 0x77a14b | 89442430 | mov | dword ptr [esp + 0x30], eax |  |
| 0x77a14f | 8d442430 | lea | eax, [esp + 0x30] | Y |
| 0x77a153 | 895c2418 | mov | dword ptr [esp + 0x18], ebx |  |
| 0x77a157 | 50 | push | eax |  |
| 0x77a158 | 895c2420 | mov | dword ptr [esp + 0x20], ebx |  |
| 0x77a15c | 895c242c | mov | dword ptr [esp + 0x2c], ebx |  |
| 0x77a160 | 895c2430 | mov | dword ptr [esp + 0x30], ebx |  |
| 0x77a164 | 895c2438 | mov | dword ptr [esp + 0x38], ebx |  |
| 0x77a168 | 895c243c | mov | dword ptr [esp + 0x3c], ebx |  |
| 0x77a16c | c7442424041b7e00 | mov | dword ptr [esp + 0x24], 0x7e1b04 |  |
| 0x77a174 | e8c741c9ff | call | 0x40e340 |  |
| 0x77a179 | 8d4c245c | lea | ecx, [esp + 0x5c] |  |
| 0x77a17d | 53 | push | ebx |  |
| 0x77a17e | 51 | push | ecx |  |
| 0x77a17f | 8d4c241c | lea | ecx, [esp + 0x1c] |  |
| 0x77a183 | c7442428fc1a7e00 | mov | dword ptr [esp + 0x28], 0x7e1afc |  |
| 0x77a18b | 895c2444 | mov | dword ptr [esp + 0x44], ebx |  |
| 0x77a18f | 895c2448 | mov | dword ptr [esp + 0x48], ebx |  |
| 0x77a193 | 895c244c | mov | dword ptr [esp + 0x4c], ebx |  |
| 0x77a197 | 885c2450 | mov | byte ptr [esp + 0x50], bl |  |
| 0x77a19b | 895c2454 | mov | dword ptr [esp + 0x54], ebx |  |
| 0x77a19f | 895c2458 | mov | dword ptr [esp + 0x58], ebx |  |
| 0x77a1a3 | c744241cf4a57e00 | mov | dword ptr [esp + 0x1c], 0x7ea5f4 |  |
| 0x77a1ab | e860b8daff | call | 0x525a10 |  |
| 0x77a1b0 | 68849f8400 | push | 0x849f84 |  |
| 0x77a1b5 | 8d4c240c | lea | ecx, [esp + 0xc] |  |
| 0x77a1b9 | e872a40300 | call | 0x7b4630 |  |
| 0x77a1be | 8d560c | lea | edx, [esi + 0xc] |  |
| 0x77a1c1 | 8d442408 | lea | eax, [esp + 8] | Y |
| 0x77a1c5 | 52 | push | edx |  |
| 0x77a1c6 | 8d4c2410 | lea | ecx, [esp + 0x10] |  |
| 0x77a1ca | 50 | push | eax |  |
| 0x77a1cb | 51 | push | ecx |  |
| 0x77a1cc | 8d4c2420 | lea | ecx, [esp + 0x20] |  |
| 0x77a1d0 | e80be8daff | call | 0x5289e0 |  |
| 0x77a1d5 | 8d4c2408 | lea | ecx, [esp + 8] |  |
| 0x77a1d9 | e812a50300 | call | 0x7b46f0 |  |
| 0x77a1de | 687c9f8400 | push | 0x849f7c |  |
| 0x77a1e3 | 8d4c240c | lea | ecx, [esp + 0xc] |  |
| 0x77a1e7 | e844a40300 | call | 0x7b4630 |  |
| 0x77a1ec | 8b5610 | mov | edx, dword ptr [esi + 0x10] |  |
| 0x77a1ef | 53 | push | ebx |  |
| 0x77a1f0 | 8d44240c | lea | eax, [esp + 0xc] | Y |
| 0x77a1f4 | 52 | push | edx |  |
| 0x77a1f5 | 8d4c2414 | lea | ecx, [esp + 0x14] |  |
| 0x77a1f9 | 50 | push | eax |  |
| 0x77a1fa | 51 | push | ecx |  |
| 0x77a1fb | 8d4c2424 | lea | ecx, [esp + 0x24] |  |
| 0x77a1ff | e83cd4daff | call | 0x527640 |  |
| 0x77a204 | 8d4c2408 | lea | ecx, [esp + 8] |  |

</details>

#### 臂 taken @ 0x77a12c
- 线性窗口 0x77a12c..0x77a170; 指令 68 条; 停止: slice_end(0x100)
- 写 eax 指令（全部）:
  - 0x77a13e: b80c1b7e00 mov eax, 0x7e1b0c | 源文本=`mov eax, 0x7e1b0c`
  - 0x77a14f: 8d442430 lea eax, [esp + 0x30] | 源文本=`lea eax, [esp + 0x30]`
  - 0x77a1c1: 8d442408 lea eax, [esp + 8] | 源文本=`lea eax, [esp + 8]`
  - 0x77a1f0: 8d44240c lea eax, [esp + 0xc] | 源文本=`lea eax, [esp + 0xc]`
  - 0x77a21e: 8d442408 lea eax, [esp + 8] | 源文本=`lea eax, [esp + 8]`
- 末次 eax 写: 0x77a21e: 8d442408 lea eax, [esp + 8] | 源文本=`lea eax, [esp + 8]`
- ret/int3/间接跳转:
  - 无
- 直接 jcc/jmp:
  - 0x77a138: 0f8435030000 je 0x77a473
- 直接目标集合: 0x77a473

<details><summary>臂 taken 完整线性反汇编 (addr | bytes | mnemonic | operands | W eax)</summary>

| addr | bytes | mnemonic | operands | W eax |
|---:|---|---|---|---|
| 0x77a12c | 53 | push | ebx |  |
| 0x77a12d | 8d4c2460 | lea | ecx, [esp + 0x60] |  |
| 0x77a131 | e8da7dcbff | call | 0x431f10 |  |
| 0x77a136 | 84c0 | test | al, al |  |
| 0x77a138 | 0f8435030000 | je | 0x77a473 |  |
| 0x77a13e | b80c1b7e00 | mov | eax, 0x7e1b0c | Y |
| 0x77a143 | 8d4c2424 | lea | ecx, [esp + 0x24] |  |
| 0x77a147 | 89442424 | mov | dword ptr [esp + 0x24], eax |  |
| 0x77a14b | 89442430 | mov | dword ptr [esp + 0x30], eax |  |
| 0x77a14f | 8d442430 | lea | eax, [esp + 0x30] | Y |
| 0x77a153 | 895c2418 | mov | dword ptr [esp + 0x18], ebx |  |
| 0x77a157 | 50 | push | eax |  |
| 0x77a158 | 895c2420 | mov | dword ptr [esp + 0x20], ebx |  |
| 0x77a15c | 895c242c | mov | dword ptr [esp + 0x2c], ebx |  |
| 0x77a160 | 895c2430 | mov | dword ptr [esp + 0x30], ebx |  |
| 0x77a164 | 895c2438 | mov | dword ptr [esp + 0x38], ebx |  |
| 0x77a168 | 895c243c | mov | dword ptr [esp + 0x3c], ebx |  |
| 0x77a16c | c7442424041b7e00 | mov | dword ptr [esp + 0x24], 0x7e1b04 |  |
| 0x77a174 | e8c741c9ff | call | 0x40e340 |  |
| 0x77a179 | 8d4c245c | lea | ecx, [esp + 0x5c] |  |
| 0x77a17d | 53 | push | ebx |  |
| 0x77a17e | 51 | push | ecx |  |
| 0x77a17f | 8d4c241c | lea | ecx, [esp + 0x1c] |  |
| 0x77a183 | c7442428fc1a7e00 | mov | dword ptr [esp + 0x28], 0x7e1afc |  |
| 0x77a18b | 895c2444 | mov | dword ptr [esp + 0x44], ebx |  |
| 0x77a18f | 895c2448 | mov | dword ptr [esp + 0x48], ebx |  |
| 0x77a193 | 895c244c | mov | dword ptr [esp + 0x4c], ebx |  |
| 0x77a197 | 885c2450 | mov | byte ptr [esp + 0x50], bl |  |
| 0x77a19b | 895c2454 | mov | dword ptr [esp + 0x54], ebx |  |
| 0x77a19f | 895c2458 | mov | dword ptr [esp + 0x58], ebx |  |
| 0x77a1a3 | c744241cf4a57e00 | mov | dword ptr [esp + 0x1c], 0x7ea5f4 |  |
| 0x77a1ab | e860b8daff | call | 0x525a10 |  |
| 0x77a1b0 | 68849f8400 | push | 0x849f84 |  |
| 0x77a1b5 | 8d4c240c | lea | ecx, [esp + 0xc] |  |
| 0x77a1b9 | e872a40300 | call | 0x7b4630 |  |
| 0x77a1be | 8d560c | lea | edx, [esi + 0xc] |  |
| 0x77a1c1 | 8d442408 | lea | eax, [esp + 8] | Y |
| 0x77a1c5 | 52 | push | edx |  |
| 0x77a1c6 | 8d4c2410 | lea | ecx, [esp + 0x10] |  |
| 0x77a1ca | 50 | push | eax |  |
| 0x77a1cb | 51 | push | ecx |  |
| 0x77a1cc | 8d4c2420 | lea | ecx, [esp + 0x20] |  |
| 0x77a1d0 | e80be8daff | call | 0x5289e0 |  |
| 0x77a1d5 | 8d4c2408 | lea | ecx, [esp + 8] |  |
| 0x77a1d9 | e812a50300 | call | 0x7b46f0 |  |
| 0x77a1de | 687c9f8400 | push | 0x849f7c |  |
| 0x77a1e3 | 8d4c240c | lea | ecx, [esp + 0xc] |  |
| 0x77a1e7 | e844a40300 | call | 0x7b4630 |  |
| 0x77a1ec | 8b5610 | mov | edx, dword ptr [esi + 0x10] |  |
| 0x77a1ef | 53 | push | ebx |  |
| 0x77a1f0 | 8d44240c | lea | eax, [esp + 0xc] | Y |
| 0x77a1f4 | 52 | push | edx |  |
| 0x77a1f5 | 8d4c2414 | lea | ecx, [esp + 0x14] |  |
| 0x77a1f9 | 50 | push | eax |  |
| 0x77a1fa | 51 | push | ecx |  |
| 0x77a1fb | 8d4c2424 | lea | ecx, [esp + 0x24] |  |
| 0x77a1ff | e83cd4daff | call | 0x527640 |  |
| 0x77a204 | 8d4c2408 | lea | ecx, [esp + 8] |  |
| 0x77a208 | e8e3a40300 | call | 0x7b46f0 |  |
| 0x77a20d | 68cc9f8400 | push | 0x849fcc |  |
| 0x77a212 | 8d4c240c | lea | ecx, [esp + 0xc] |  |
| 0x77a216 | e815a40300 | call | 0x7b4630 |  |
| 0x77a21b | 8a5614 | mov | dl, byte ptr [esi + 0x14] |  |
| 0x77a21e | 8d442408 | lea | eax, [esp + 8] | Y |
| 0x77a222 | 52 | push | edx |  |
| 0x77a223 | 8d4c2410 | lea | ecx, [esp + 0x10] |  |
| 0x77a227 | 50 | push | eax |  |
| 0x77a228 | 51 | push | ecx |  |

</details>

#### 汇合判定

- 汇合半径: 0x77a108..0x77a308 (jcc+0x200)
- 两臂直接跳转目标交集（半径内）: 空
- 共同汇合点: 无（0x200 内无共同直接跳转目标）
- 原因: 两臂直接目标集合无交集，且无共同汇合地址
- 判定: H3 保留（无法形成汇合点）

## 4. 结论表

| idx | call VA | 分类(0x300) | 首次不可判地址:指令 | 两臂 eax 末次写 | 汇合点 | 判定 | 静态可判/不可判分界 |
|---:|---:|:--:|---|---|---|---|---|
| 1 | 0x764daa | H3 | 0x764dbd je 0x764f0a | fall=lea eax, [esi + 0x48] / taken=mov eax, esi | none | H3 保留（无共同汇合点） | 不可判@0x764dbd |
| 2 | 0x778756 | H3 | 0x778767 jne 0x77878b | fall=lea eax, [esp + 0x18] / taken=lea eax, [esp + 0x18] | none | H3 保留（无共同汇合点） | 不可判@0x778767 |
| 3 | 0x778a3d | H3 | 0x778a53 jne 0x778a80 | fall=mov eax, esi / taken=mov eax, esi | 0x778abb | H1 支持（eax 静态收敛到相同源） | 不可判@0x778a53 |
| 8 | 0x779b63 | H3 | 0x779b76 jne 0x779b85 | fall=lea eax, [esp + 8] / taken=mov eax, esi | none | H3 保留（无共同汇合点） | 不可判@0x779b76 |
| 9 | 0x779ca3 | H3 | 0x779cb6 jne 0x779cda | fall=lea eax, [esp + 0xc] / taken=lea eax, [esp + 0xc] | 0x779daa | H1 支持（eax 静态收敛到相同源） | 不可判@0x779cb6 |
| 10 | 0x779de3 | H3 | 0x779df6 jne 0x779e05 | fall=lea eax, [esp + 8] / taken=mov eax, esi | none | H3 保留（无共同汇合点） | 不可判@0x779df6 |
| 11 | 0x779f23 | H3 | 0x779f36 jne 0x779f5a | fall=lea eax, [esp + 0xc] / taken=lea eax, [esp + 0xc] | 0x77a02a | H1 支持（eax 静态收敛到相同源） | 不可判@0x779f36 |
| 12 | 0x77a0f7 | H3 | 0x77a108 jne 0x77a12c | fall=lea eax, [esp + 0xc] / taken=lea eax, [esp + 8] | none | H3 保留（无共同汇合点） | 不可判@0x77a108 |


- 聚合计数（13 站点 0x300 口径）: H1=0 / H2=5 / H3=8
- 8 个 H3 双目标展开结果: H1 支持=3, H2 保留=0, H3 保留=5

### 仍缺证据

- 未做控制流图完整可达性分析：只按卡面要求做首次不可判 jcc 两目标各 0x100 线性展开与直接跳转目标交集汇合判定。
- 未对间接跳转目标做静态求值：间接 jmp/call 只记录存在与地址，不推测目标。
- 未做寄存器值传播/dataflow：eax 末次写仅记录文本，不断言常量传播结果。
- 未启动 gamemd.exe，未做运行期采样或调用约定推测；H1/H2/H3 分界仅为静态边界。

## 5. 正反控 (同命令输出)

### 正控 0x764dbd
- 字节(16): `0f84470100008d4c2440897c2438897c`
- 首指令: 0x764dbd: 0f8447010000 je 0x764f0a
- je 目标=0x764f0a (期望 0x764f0a) -> PASS
- 目标 0x764f0a 文件偏移=0x364f0a; 段内存在 -> PASS
- 目标处首指令: 0x764f0a: 8d4c2474 lea ecx, [esp + 0x74]

### 反控1 错锚 0x764dbe (jcc 第二字节)
- 0x764dbd 字节: `0f84470100008d4c`
- 0x764dbe 字节: `84470100008d4c24`
- 解码: 0x764dbe: 844701 test byte ptr [edi + 1], al
- 是否为 E8 call 起点: 否
- 错锚仅作控制，不作为 jcc 起点采信。

### 反控2 nop/int3 填充区 eax 写计数
- 区间 0x7df781..0x7df7a1 字节(0xcc): `cccccccccccccccccccccccccccccccc`
- 指令 32 条, eax 写计数=0 -> PASS
- 仅作控制，不采信。

## 6. 回填占位字段

| 字段 | 值 |
|---|---|
| 实际轮数 |  |
| 脚本实测耗时(秒) | 4.26 |
| 是否 OVERTIME |  |
| 主会话复算结论 |  |


## 主会话回填（实测调度结果）
- 实际轮次: 1
- 耗时: 3.87 min
- OVERTIME: No
- 主会话复算结论: verify_cards.py 45/45 PASS（A/B/C 合并），recompute_baseline.py 28/28 PASS
