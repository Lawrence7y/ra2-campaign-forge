# S427-R427-B EVIDENCE — 0x47a9d0 调用点 H3 站点 0x300 跨块切片

> 单脚本 `collect.py` 一次性运行生成；所有数字均为本机实测。
> 分判规则与 R426-A 一致（在 0x180 复算 H1=0/H2=5/H3=8），本轮将窗口扩至 0x300。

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

## 2. R426 复算 (0x180)

- H1=0 / H2=5 / H3=8 (R426 实测 0/5/8) -> MATCH

## 3. 逐点 0x300 跨块切片 (H1=0 / H2=5 / H3=8)

### 站点 0: call 0x00764a33

- 切片: 0x764a33..0x764a34; 指令 55 条; 停止: early_stop:ret@0x764b0a
- mov ecx,eax=0 mov [esp+X],eax=0 push eax=0
- 首个 eax 读: 0x764a44 +0x11
- 首个 eax 写: 0x00764a66 +0x33 lea eax, [esp + 0x28] ; unrelated_to_this=True
- jcc=1 FF-indirect=0 branch_merge=YES
- 首次不可判边界: jcc 0x764a46: 0f84bf000000 je 0x764b0b 跨过 0x764a4c: 8d4c241c lea ecx, [esp + 0x1c]
- jcc/jmp 基本块边界及边界后 eax 状态:
  - 0x764a46: 0f84bf000000 je 0x764b0b
- E8 直接 / FF 间接调用:
  - 0x764a3f +0xc E8/direct target=0x431f10
  - 0x764a58 +0x25 E8/direct target=0x40e320
  - 0x764a61 +0x2e E8/direct target=0x40e320
  - 0x764a77 +0x44 E8/direct target=0x40e340
  - 0x764aae +0x7b E8/direct target=0x525a10
  - 0x764ab7 +0x84 E8/direct target=0x4325c0
  - 0x764ac5 +0x92 E8/direct target=0x7b4630
  - 0x764ad6 +0xa3 E8/direct target=0x5278f0
  - 0x764ae1 +0xae E8/direct target=0x7b46f0
  - 0x764aea +0xb7 E8/direct target=0x5256f0
  - 0x764afb +0xc8 E8/direct target=0x431b80
- eax 消费候选 -> +0x100 最近 call:
  - 无
- **分类: H2**

<details><summary>完整 0x300 线性反汇编 (addr | bytes | mnemonic | operands | W eax | R eax | kind)</summary>

| addr | bytes | mnemonic | operands | W eax | R eax | kind |
|---:|---|---|---|---|---|---|
| 0x764a33 | e8985fd1ff | call | 0x47a9d0 |  |  | call |
| 0x764a38 | 33db | xor | ebx, ebx |  |  |  |
| 0x764a3a | 8d4c244c | lea | ecx, [esp + 0x4c] |  |  |  |
| 0x764a3e | 53 | push | ebx |  |  |  |
| 0x764a3f | e8ccd4ccff | call | 0x431f10 |  |  | call |
| 0x764a44 | 84c0 | test | al, al |  | Y |  |
| 0x764a46 | 0f84bf000000 | je | 0x764b0b |  |  | jcc |
| 0x764a4c | 8d4c241c | lea | ecx, [esp + 0x1c] |  |  |  |
| 0x764a50 | 895c2410 | mov | dword ptr [esp + 0x10], ebx |  |  |  |
| 0x764a54 | 895c2414 | mov | dword ptr [esp + 0x14], ebx |  |  |  |
| 0x764a58 | e8c398caff | call | 0x40e320 |  |  | call |
| 0x764a5d | 8d4c2428 | lea | ecx, [esp + 0x28] |  |  |  |
| 0x764a61 | e8ba98caff | call | 0x40e320 |  |  | call |
| 0x764a66 | 8d442428 | lea | eax, [esp + 0x28] | Y |  |  |
| 0x764a6a | 8d4c241c | lea | ecx, [esp + 0x1c] |  |  |  |
| 0x764a6e | 50 | push | eax |  | Y |  |
| 0x764a6f | c744241c041b7e00 | mov | dword ptr [esp + 0x1c], 0x7e1b04 |  |  |  |
| 0x764a77 | e8c498caff | call | 0x40e340 |  |  | call |
| 0x764a7c | 8d4c244c | lea | ecx, [esp + 0x4c] |  |  |  |
| 0x764a80 | c7442418fc1a7e00 | mov | dword ptr [esp + 0x18], 0x7e1afc |  |  |  |
| 0x764a88 | 53 | push | ebx |  |  |  |
| 0x764a89 | 51 | push | ecx |  |  |  |
| 0x764a8a | 8d4c2414 | lea | ecx, [esp + 0x14] |  |  |  |
| 0x764a8e | 895c243c | mov | dword ptr [esp + 0x3c], ebx |  |  |  |
| 0x764a92 | 895c2440 | mov | dword ptr [esp + 0x40], ebx |  |  |  |
| 0x764a96 | 895c2444 | mov | dword ptr [esp + 0x44], ebx |  |  |  |
| 0x764a9a | 885c2448 | mov | byte ptr [esp + 0x48], bl |  |  |  |
| 0x764a9e | 895c244c | mov | dword ptr [esp + 0x4c], ebx |  |  |  |
| 0x764aa2 | 895c2450 | mov | dword ptr [esp + 0x50], ebx |  |  |  |
| 0x764aa6 | c7442414f4a57e00 | mov | dword ptr [esp + 0x14], 0x7ea5f4 |  |  |  |
| 0x764aae | e85d0fdcff | call | 0x525a10 |  |  | call |
| 0x764ab3 | 8d4c244c | lea | ecx, [esp + 0x4c] |  |  |  |
| 0x764ab7 | e804dbccff | call | 0x4325c0 |  |  | call |
| 0x764abc | 8d4c2408 | lea | ecx, [esp + 8] |  |  |  |
| 0x764ac0 | 68d07f8400 | push | 0x847fd0 |  |  |  |
| 0x764ac5 | e866fb0400 | call | 0x7b4630 |  |  | call |
| 0x764aca | 8d542408 | lea | edx, [esp + 8] |  |  |  |
| 0x764ace | 8d4c240c | lea | ecx, [esp + 0xc] |  |  |  |
| 0x764ad2 | 6aff | push | -1 |  |  |  |
| 0x764ad4 | 52 | push | edx |  |  |  |
| 0x764ad5 | 56 | push | esi |  |  |  |
| 0x764ad6 | e8152edcff | call | 0x5278f0 |  |  | call |
| 0x764adb | 8d4c2408 | lea | ecx, [esp + 8] |  |  |  |
| 0x764adf | 8bf0 | mov | esi, eax |  | Y |  |
| 0x764ae1 | e80afc0400 | call | 0x7b46f0 |  |  | call |
| 0x764ae6 | 8d4c240c | lea | ecx, [esp + 0xc] |  |  |  |
| 0x764aea | e8010cdcff | call | 0x5256f0 |  |  | call |
| 0x764aef | 8d4c244c | lea | ecx, [esp + 0x4c] |  |  |  |
| 0x764af3 | c744244c68167e00 | mov | dword ptr [esp + 0x4c], 0x7e1668 |  |  |  |
| 0x764afb | e880d0ccff | call | 0x431b80 |  |  | call |
| 0x764b00 | 8bc6 | mov | eax, esi | Y |  |  |
| 0x764b02 | 5e | pop | esi |  |  |  |
| 0x764b03 | 5b | pop | ebx |  |  |  |
| 0x764b04 | 81c49c000000 | add | esp, 0x9c |  |  |  |
| 0x764b0a | c3 | ret |  |  |  |  |

</details>

### 站点 1: call 0x00764daa

- 切片: 0x764daa..0x764dad; 指令 113 条; 停止: early_stop:ret@0x764f27
- mov ecx,eax=1 mov [esp+X],eax=0 push eax=6
- 首个 eax 读: 0x764dbb +0x11
- 首个 eax 写: 0x00764dd4 +0x2a lea eax, [esp + 0x74] ; unrelated_to_this=True
- jcc=3 FF-indirect=0 branch_merge=YES
- 首次不可判边界: jcc 0x764dbd: 0f8447010000 je 0x764f0a 跨过 0x764dc3: 8d4c2440 lea ecx, [esp + 0x40]
- jcc/jmp 基本块边界及边界后 eax 状态:
  - 0x764dbd: 0f8447010000 je 0x764f0a
  - 0x764e5a: 0f8593000000 jne 0x764ef3
  - 0x764ebf: 7ca2 jl 0x764e63
  - 0x764ef1: eb0e jmp 0x764f01
- E8 直接 / FF 间接调用:
  - 0x764db6 +0xc E8/direct target=0x431f10
  - 0x764dcf +0x25 E8/direct target=0x52ace0
  - 0x764e07 +0x5d E8/direct target=0x525a10
  - 0x764e10 +0x66 E8/direct target=0x4325c0
  - 0x764e1e +0x74 E8/direct target=0x7b4630
  - 0x764e32 +0x88 E8/direct target=0x5278f0
  - 0x764e3d +0x93 E8/direct target=0x7b46f0
  - 0x764e52 +0xa8 E8/direct target=0x76bfa0
  - 0x764e65 +0xbb E8/direct target=0x7af3d0
  - 0x764e79 +0xcf E8/direct target=0x7b4630
  - 0x764e80 +0xd6 E8/direct target=0x7b4ed0
  - 0x764e89 +0xdf E8/direct target=0x7b46f0
  - 0x764e9d +0xf3 E8/direct target=0x5278f0
  - 0x764eb3 +0x109 E8/direct target=0x7b46f0
  - 0x764eca +0x120 E8/direct target=0x7b4630
  - 0x764ee0 +0x136 E8/direct target=0x5278f0
  - 0x764eec +0x142 E8/direct target=0x7b46f0
  - 0x764f05 +0x15b E8/direct target=0x5256f0
  - 0x764f16 +0x16c E8/direct target=0x431b80
- eax 消费候选 -> +0x100 最近 call:
  - 0x764e2d push eax -> nearest 0x764e32 target=0x5278f0; verdict=other:0x5278f0; AF10_this_slot=none
  - 0x764e6a push eax -> nearest 0x764e79 target=0x7b4630; verdict=other:0x7b4630; AF10_this_slot=none
  - 0x764e6f push eax -> nearest 0x764e79 target=0x7b4630; verdict=other:0x7b4630; AF10_this_slot=none
  - 0x764e7e mov ecx,eax -> nearest 0x764e80 target=0x7b4ed0; verdict=other:0x7b4ed0; AF10_this_slot=none
  - 0x764e98 push eax -> nearest 0x764e9d target=0x5278f0; verdict=other:0x5278f0; AF10_this_slot=none
  - 0x764ed6 push eax -> nearest 0x764ee0 target=0x5278f0; verdict=other:0x5278f0; AF10_this_slot=none
  - 0x764edb push eax -> nearest 0x764ee0 target=0x5278f0; verdict=other:0x5278f0; AF10_this_slot=none
- **分类: H3**

<details><summary>完整 0x300 线性反汇编 (addr | bytes | mnemonic | operands | W eax | R eax | kind)</summary>

| addr | bytes | mnemonic | operands | W eax | R eax | kind |
|---:|---|---|---|---|---|---|
| 0x764daa | e8215cd1ff | call | 0x47a9d0 |  |  | call |
| 0x764daf | 33ff | xor | edi, edi |  |  |  |
| 0x764db1 | 8d4c2474 | lea | ecx, [esp + 0x74] |  |  |  |
| 0x764db5 | 57 | push | edi |  |  |  |
| 0x764db6 | e855d1ccff | call | 0x431f10 |  |  | call |
| 0x764dbb | 84c0 | test | al, al |  | Y |  |
| 0x764dbd | 0f8447010000 | je | 0x764f0a |  |  | jcc |
| 0x764dc3 | 8d4c2440 | lea | ecx, [esp + 0x40] |  |  |  |
| 0x764dc7 | 897c2438 | mov | dword ptr [esp + 0x38], edi |  |  |  |
| 0x764dcb | 897c243c | mov | dword ptr [esp + 0x3c], edi |  |  |  |
| 0x764dcf | e80c5fdcff | call | 0x52ace0 |  |  | call |
| 0x764dd4 | 8d442474 | lea | eax, [esp + 0x74] | Y |  |  |
| 0x764dd8 | 57 | push | edi |  |  |  |
| 0x764dd9 | 50 | push | eax |  | Y |  |
| 0x764dda | 8d4c243c | lea | ecx, [esp + 0x3c] |  |  |  |
| 0x764dde | c7442448fc1a7e00 | mov | dword ptr [esp + 0x48], 0x7e1afc |  |  |  |
| 0x764de6 | 897c2464 | mov | dword ptr [esp + 0x64], edi |  |  |  |
| 0x764dea | 897c2468 | mov | dword ptr [esp + 0x68], edi |  |  |  |
| 0x764dee | 897c246c | mov | dword ptr [esp + 0x6c], edi |  |  |  |
| 0x764df2 | c644247000 | mov | byte ptr [esp + 0x70], 0 |  |  |  |
| 0x764df7 | 897c2474 | mov | dword ptr [esp + 0x74], edi |  |  |  |
| 0x764dfb | 897c2478 | mov | dword ptr [esp + 0x78], edi |  |  |  |
| 0x764dff | c744243cf4a57e00 | mov | dword ptr [esp + 0x3c], 0x7ea5f4 |  |  |  |
| 0x764e07 | e8040cdcff | call | 0x525a10 |  |  | call |
| 0x764e0c | 8d4c2474 | lea | ecx, [esp + 0x74] |  |  |  |
| 0x764e10 | e8abd7ccff | call | 0x4325c0 |  |  | call |
| 0x764e15 | 68d07f8400 | push | 0x847fd0 |  |  |  |
| 0x764e1a | 8d4c2414 | lea | ecx, [esp + 0x14] |  |  |  |
| 0x764e1e | e80df80400 | call | 0x7b4630 |  |  | call |
| 0x764e23 | 8d4c2410 | lea | ecx, [esp + 0x10] |  |  |  |
| 0x764e27 | 6aff | push | -1 |  |  |  |
| 0x764e29 | 8d4648 | lea | eax, [esi + 0x48] | Y |  |  |
| 0x764e2c | 51 | push | ecx |  |  |  |
| 0x764e2d | 50 | push | eax |  | Y |  |
| 0x764e2e | 8d4c2440 | lea | ecx, [esp + 0x40] |  |  |  |
| 0x764e32 | e8b92adcff | call | 0x5278f0 |  |  | call |
| 0x764e37 | 8d4c2410 | lea | ecx, [esp + 0x10] |  |  |  |
| 0x764e3b | 8be8 | mov | ebp, eax |  | Y |  |
| 0x764e3d | e8aef80400 | call | 0x7b46f0 |  |  | call |
| 0x764e42 | 33d2 | xor | edx, edx |  |  |  |
| 0x764e44 | 3bef | cmp | ebp, edi |  |  |  |
| 0x764e46 | 0f9cc2 | setl | dl |  |  |  |
| 0x764e49 | 4a | dec | edx |  |  |  |
| 0x764e4a | 23d5 | and | edx, ebp |  |  |  |
| 0x764e4c | 895630 | mov | dword ptr [esi + 0x30], edx |  |  |  |
| 0x764e4f | 8b4b04 | mov | ecx, dword ptr [ebx + 4] |  |  |  |
| 0x764e52 | e849710000 | call | 0x76bfa0 |  |  | call |
| 0x764e57 | 394630 | cmp | dword ptr [esi + 0x30], eax |  | Y |  |
| 0x764e5a | 0f8593000000 | jne | 0x764ef3 |  |  | jcc |
| 0x764e60 | 8d6e34 | lea | ebp, [esi + 0x34] |  |  |  |
| 0x764e63 | 8bcf | mov | ecx, edi |  |  |  |
| 0x764e65 | e866a50400 | call | 0x7af3d0 |  |  | call |
| 0x764e6a | 50 | push | eax |  | Y |  |
| 0x764e6b | 8d442414 | lea | eax, [esp + 0x14] | Y |  |  |
| 0x764e6f | 50 | push | eax |  | Y |  |
| 0x764e70 | 68ac818400 | push | 0x8481ac |  |  |  |
| 0x764e75 | 8d4c2420 | lea | ecx, [esp + 0x20] |  |  |  |
| 0x764e79 | e8b2f70400 | call | 0x7b4630 |  |  | call |
| 0x764e7e | 8bc8 | mov | ecx, eax |  | Y |  |
| 0x764e80 | e84b000500 | call | 0x7b4ed0 |  |  | call |
| 0x764e85 | 8d4c2414 | lea | ecx, [esp + 0x14] |  |  |  |
| 0x764e89 | e862f80400 | call | 0x7b46f0 |  |  | call |
| 0x764e8e | 8d4c2410 | lea | ecx, [esp + 0x10] |  |  |  |
| 0x764e92 | 6a00 | push | 0 |  |  |  |
| 0x764e94 | 8d4648 | lea | eax, [esi + 0x48] | Y |  |  |
| 0x764e97 | 51 | push | ecx |  |  |  |
| 0x764e98 | 50 | push | eax |  | Y |  |
| 0x764e99 | 8d4c2440 | lea | ecx, [esp + 0x40] |  |  |  |
| 0x764e9d | e84e2adcff | call | 0x5278f0 |  |  | call |
| 0x764ea2 | 33d2 | xor | edx, edx |  |  |  |
| 0x764ea4 | 8d4c2410 | lea | ecx, [esp + 0x10] |  |  |  |
| 0x764ea8 | 85c0 | test | eax, eax |  | Y |  |
| 0x764eaa | 0f9cc2 | setl | dl |  |  |  |
| 0x764ead | 4a | dec | edx |  |  |  |
| 0x764eae | 23d0 | and | edx, eax |  | Y |  |
| 0x764eb0 | 895500 | mov | dword ptr [ebp], edx |  |  |  |
| 0x764eb3 | e838f80400 | call | 0x7b46f0 |  |  | call |
| 0x764eb8 | 47 | inc | edi |  |  |  |
| 0x764eb9 | 83c504 | add | ebp, 4 |  |  |  |
| 0x764ebc | 83ff04 | cmp | edi, 4 |  |  |  |
| 0x764ebf | 7ca2 | jl | 0x764e63 |  |  | jcc |
| 0x764ec1 | 689c818400 | push | 0x84819c |  |  |  |
| 0x764ec6 | 8d4c2414 | lea | ecx, [esp + 0x14] |  |  |  |
| 0x764eca | e861f70400 | call | 0x7b4630 |  |  | call |
| 0x764ecf | 8b4644 | mov | eax, dword ptr [esi + 0x44] | Y |  |  |
| 0x764ed2 | 8d4c2410 | lea | ecx, [esp + 0x10] |  |  |  |
| 0x764ed6 | 50 | push | eax |  | Y |  |
| 0x764ed7 | 8d4648 | lea | eax, [esi + 0x48] | Y |  |  |
| 0x764eda | 51 | push | ecx |  |  |  |
| 0x764edb | 50 | push | eax |  | Y |  |
| 0x764edc | 8d4c2440 | lea | ecx, [esp + 0x40] |  |  |  |
| 0x764ee0 | e80b2adcff | call | 0x5278f0 |  |  | call |
| 0x764ee5 | 8d4c2410 | lea | ecx, [esp + 0x10] |  |  |  |
| 0x764ee9 | 894644 | mov | dword ptr [esi + 0x44], eax |  | Y |  |
| 0x764eec | e8fff70400 | call | 0x7b46f0 |  |  | call |
| 0x764ef1 | eb0e | jmp | 0x764f01 |  |  | jmp |
| 0x764ef3 | 33d2 | xor | edx, edx |  |  |  |
| 0x764ef5 | 895634 | mov | dword ptr [esi + 0x34], edx |  |  |  |
| 0x764ef8 | 895638 | mov | dword ptr [esi + 0x38], edx |  |  |  |
| 0x764efb | 89563c | mov | dword ptr [esi + 0x3c], edx |  |  |  |
| 0x764efe | 895640 | mov | dword ptr [esi + 0x40], edx |  |  |  |
| 0x764f01 | 8d4c2434 | lea | ecx, [esp + 0x34] |  |  |  |
| 0x764f05 | e8e607dcff | call | 0x5256f0 |  |  | call |
| 0x764f0a | 8d4c2474 | lea | ecx, [esp + 0x74] |  |  |  |
| 0x764f0e | c744247468167e00 | mov | dword ptr [esp + 0x74], 0x7e1668 |  |  |  |
| 0x764f16 | e865ccccff | call | 0x431b80 |  |  | call |
| 0x764f1b | 8bc6 | mov | eax, esi | Y |  |  |
| 0x764f1d | 5f | pop | edi |  |  |  |
| 0x764f1e | 5e | pop | esi |  |  |  |
| 0x764f1f | 5d | pop | ebp |  |  |  |
| 0x764f20 | 5b | pop | ebx |  |  |  |
| 0x764f21 | 81c4c0000000 | add | esp, 0xc0 |  |  |  |
| 0x764f27 | c20800 | ret | 8 |  |  |  |

</details>

### 站点 2: call 0x00778756

- 切片: 0x778756..0x778757; 指令 196 条; 停止: early_stop:ret@0x778a1c
- mov ecx,eax=2 mov [esp+X],eax=0 push eax=7
- 首个 eax 读: 0x778765 +0xf
- 首个 eax 写: none ; unrelated_to_this=False
- jcc=4 FF-indirect=0 branch_merge=YES
- 首次不可判边界: jcc 0x778767: 7522 jne 0x77878b 跨过 0x778769: 8d4c2468 lea ecx, [esp + 0x68]
- jcc/jmp 基本块边界及边界后 eax 状态:
  - 0x778767: 7522 jne 0x77878b
  - 0x778797: 0f84ea010000 je 0x778987
  - 0x778823: 0f8455010000 je 0x77897e
  - 0x778993: 742b je 0x7789c0
  - 0x7789be: eb02 jmp 0x7789c2
- E8 直接 / FF 间接调用:
  - 0x778760 +0xa E8/direct target=0x431f10
  - 0x77876d +0x17 E8/direct target=0x65d150
  - 0x778776 +0x20 E8/direct target=0x4325c0
  - 0x778786 +0x30 E8/direct target=0x47af10
  - 0x778790 +0x3a E8/direct target=0x431f10
  - 0x7787a9 +0x53 E8/direct target=0x40e320
  - 0x7787b2 +0x5c E8/direct target=0x40e320
  - 0x7787c8 +0x72 E8/direct target=0x40e340
  - 0x7787ff +0xa9 E8/direct target=0x525a10
  - 0x778808 +0xb2 E8/direct target=0x4325c0
  - 0x778812 +0xbc E8/direct target=0x7b5440
  - 0x77881c +0xc6 E8/direct target=0x526810
  - 0x778832 +0xdc E8/direct target=0x7b4630
  - 0x77884f +0xf9 E8/direct target=0x528c00
  - 0x778858 +0x102 E8/direct target=0x7b46f0
  - 0x778866 +0x110 E8/direct target=0x7b4630
  - 0x77887a +0x124 E8/direct target=0x5278f0
  - 0x778885 +0x12f E8/direct target=0x7b46f0
  - 0x778893 +0x13d E8/direct target=0x7b4630
  - 0x7788a8 +0x152 E8/direct target=0x5278f0
  - 0x7788b3 +0x15d E8/direct target=0x7b46f0
  - 0x7788c1 +0x16b E8/direct target=0x7b4630
  - 0x7788d6 +0x180 E8/direct target=0x5278f0
  - 0x7788e1 +0x18b E8/direct target=0x7b46f0
  - 0x7788ef +0x199 E8/direct target=0x7b4630
  - 0x77890c +0x1b6 E8/direct target=0x528c00
  - 0x778915 +0x1bf E8/direct target=0x7b46f0
  - 0x778922 +0x1cc E8/direct target=0x778f30
  - 0x77892b +0x1d5 E8/direct target=0x7b5340
  - 0x778939 +0x1e3 E8/direct target=0x7b4630
  - 0x778956 +0x200 E8/direct target=0x528c00
  - 0x77895f +0x209 E8/direct target=0x7b46f0
  - 0x778968 +0x212 E8/direct target=0x7b5440
  - 0x77896f +0x219 E8/direct target=0x735120
  - 0x778979 +0x223 E8/direct target=0x7b7600
  - 0x778982 +0x22c E8/direct target=0x5256f0
  - 0x778989 +0x233 E8/direct target=0x7c8e17
  - 0x7789b7 +0x261 E8/direct target=0x779690
  - 0x7789c8 +0x272 E8/direct target=0x65d430
  - 0x7789d6 +0x280 E8/direct target=0x65d480
  - 0x7789e7 +0x291 E8/direct target=0x431b80
  - 0x7789f0 +0x29a E8/direct target=0x7b6760
  - 0x7789f9 +0x2a3 E8/direct target=0x7b6760
  - 0x778a02 +0x2ac E8/direct target=0x7b46f0
  - 0x778a0b +0x2b5 E8/direct target=0x7b46f0
- eax 消费候选 -> +0x100 最近 call:
  - 0x7787bf push eax -> nearest 0x7787c8 target=0x40e340; verdict=other:0x40e340; AF10_this_slot=none
  - 0x77881b push eax -> nearest 0x77881c target=0x526810; verdict=other:0x526810; AF10_this_slot=none
  - 0x778844 push eax -> nearest 0x77884f target=0x528c00; verdict=other:0x528c00; AF10_this_slot=none
  - 0x7788a2 push eax -> nearest 0x7788a8 target=0x5278f0; verdict=other:0x5278f0; AF10_this_slot=none
  - 0x778901 push eax -> nearest 0x77890c target=0x528c00; verdict=other:0x528c00; AF10_this_slot=none
  - 0x77894b push eax -> nearest 0x778956 target=0x528c00; verdict=other:0x528c00; AF10_this_slot=none
  - 0x77896d mov ecx,eax -> nearest 0x77896f target=0x735120; verdict=other:0x735120; AF10_this_slot=none
  - 0x778978 push eax -> nearest 0x778979 target=0x7b7600; verdict=other:0x7b7600; AF10_this_slot=none
  - 0x7789b5 mov ecx,eax -> nearest 0x7789b7 target=0x779690; verdict=other:0x779690; AF10_this_slot=none
- **分类: H3**

<details><summary>完整 0x300 线性反汇编 (addr | bytes | mnemonic | operands | W eax | R eax | kind)</summary>

| addr | bytes | mnemonic | operands | W eax | R eax | kind |
|---:|---|---|---|---|---|---|
| 0x778756 | e87522d0ff | call | 0x47a9d0 |  |  | call |
| 0x77875b | 8d4c2468 | lea | ecx, [esp + 0x68] |  |  |  |
| 0x77875f | 53 | push | ebx |  |  |  |
| 0x778760 | e8ab97cbff | call | 0x431f10 |  |  | call |
| 0x778765 | 84c0 | test | al, al |  | Y |  |
| 0x778767 | 7522 | jne | 0x77878b |  |  | jcc |
| 0x778769 | 8d4c2468 | lea | ecx, [esp + 0x68] |  |  |  |
| 0x77876d | e8de49eeff | call | 0x65d150 |  |  | call |
| 0x778772 | 8d4c2468 | lea | ecx, [esp + 0x68] |  |  |  |
| 0x778776 | e8459ecbff | call | 0x4325c0 |  |  | call |
| 0x77877b | 8d4c2468 | lea | ecx, [esp + 0x68] |  |  |  |
| 0x77877f | 6a01 | push | 1 |  |  |  |
| 0x778781 | 688c9f8400 | push | 0x849f8c |  |  |  |
| 0x778786 | e88527d0ff | call | 0x47af10 |  |  | call |
| 0x77878b | 53 | push | ebx |  |  |  |
| 0x77878c | 8d4c246c | lea | ecx, [esp + 0x6c] |  |  |  |
| 0x778790 | e87b97cbff | call | 0x431f10 |  |  | call |
| 0x778795 | 84c0 | test | al, al |  | Y |  |
| 0x778797 | 0f84ea010000 | je | 0x778987 |  |  | jcc |
| 0x77879d | 8d4c2438 | lea | ecx, [esp + 0x38] |  |  |  |
| 0x7787a1 | 895c242c | mov | dword ptr [esp + 0x2c], ebx |  |  |  |
| 0x7787a5 | 895c2430 | mov | dword ptr [esp + 0x30], ebx |  |  |  |
| 0x7787a9 | e8725bc9ff | call | 0x40e320 |  |  | call |
| 0x7787ae | 8d4c2444 | lea | ecx, [esp + 0x44] |  |  |  |
| 0x7787b2 | e8695bc9ff | call | 0x40e320 |  |  | call |
| 0x7787b7 | 8d442444 | lea | eax, [esp + 0x44] | Y |  |  |
| 0x7787bb | 8d4c2438 | lea | ecx, [esp + 0x38] |  |  |  |
| 0x7787bf | 50 | push | eax |  | Y |  |
| 0x7787c0 | c7442438041b7e00 | mov | dword ptr [esp + 0x38], 0x7e1b04 |  |  |  |
| 0x7787c8 | e8735bc9ff | call | 0x40e340 |  |  | call |
| 0x7787cd | 8d4c2468 | lea | ecx, [esp + 0x68] |  |  |  |
| 0x7787d1 | c7442434fc1a7e00 | mov | dword ptr [esp + 0x34], 0x7e1afc |  |  |  |
| 0x7787d9 | 53 | push | ebx |  |  |  |
| 0x7787da | 51 | push | ecx |  |  |  |
| 0x7787db | 8d4c2430 | lea | ecx, [esp + 0x30] |  |  |  |
| 0x7787df | 895c2458 | mov | dword ptr [esp + 0x58], ebx |  |  |  |
| 0x7787e3 | 895c245c | mov | dword ptr [esp + 0x5c], ebx |  |  |  |
| 0x7787e7 | 895c2460 | mov | dword ptr [esp + 0x60], ebx |  |  |  |
| 0x7787eb | 885c2464 | mov | byte ptr [esp + 0x64], bl |  |  |  |
| 0x7787ef | 895c2468 | mov | dword ptr [esp + 0x68], ebx |  |  |  |
| 0x7787f3 | 895c246c | mov | dword ptr [esp + 0x6c], ebx |  |  |  |
| 0x7787f7 | c7442430f4a57e00 | mov | dword ptr [esp + 0x30], 0x7ea5f4 |  |  |  |
| 0x7787ff | e80cd2daff | call | 0x525a10 |  |  | call |
| 0x778804 | 8d4c2468 | lea | ecx, [esp + 0x68] |  |  |  |
| 0x778808 | e8b39dcbff | call | 0x4325c0 |  |  | call |
| 0x77880d | b99035b700 | mov | ecx, 0xb73590 |  |  |  |
| 0x778812 | e829cc0300 | call | 0x7b5440 |  |  | call |
| 0x778817 | 8d4c2428 | lea | ecx, [esp + 0x28] |  |  |  |
| 0x77881b | 50 | push | eax |  | Y |  |
| 0x77881c | e8efdfdaff | call | 0x526810 |  |  | call |
| 0x778821 | 85c0 | test | eax, eax |  | Y |  |
| 0x778823 | 0f8455010000 | je | 0x77897e |  |  | jcc |
| 0x778829 | 68849f8400 | push | 0x849f84 |  |  |  |
| 0x77882e | 8d4c2414 | lea | ecx, [esp + 0x14] |  |  |  |
| 0x778832 | e8f9bd0300 | call | 0x7b4630 |  |  | call |
| 0x778837 | 8d542418 | lea | edx, [esp + 0x18] |  |  |  |
| 0x77883b | 8d442418 | lea | eax, [esp + 0x18] | Y |  |  |
| 0x77883f | 52 | push | edx |  |  |  |
| 0x778840 | 8d4c2414 | lea | ecx, [esp + 0x14] |  |  |  |
| 0x778844 | 50 | push | eax |  | Y |  |
| 0x778845 | 51 | push | ecx |  |  |  |
| 0x778846 | 689035b700 | push | 0xb73590 |  |  |  |
| 0x77884b | 8d4c2438 | lea | ecx, [esp + 0x38] |  |  |  |
| 0x77884f | e8ac03dbff | call | 0x528c00 |  |  | call |
| 0x778854 | 8d4c2410 | lea | ecx, [esp + 0x10] |  |  |  |
| 0x778858 | e893be0300 | call | 0x7b46f0 |  |  | call |
| 0x77885d | 8d4c2410 | lea | ecx, [esp + 0x10] |  |  |  |
| 0x778861 | 687c9f8400 | push | 0x849f7c |  |  |  |
| 0x778866 | e8c5bd0300 | call | 0x7b4630 |  |  | call |
| 0x77886b | 8d542410 | lea | edx, [esp + 0x10] |  |  |  |
| 0x77886f | 8d4c2428 | lea | ecx, [esp + 0x28] |  |  |  |
| 0x778873 | 53 | push | ebx |  |  |  |
| 0x778874 | 52 | push | edx |  |  |  |
| 0x778875 | 689035b700 | push | 0xb73590 |  |  |  |
| 0x77887a | e871f0daff | call | 0x5278f0 |  |  | call |
| 0x77887f | 8d4c2410 | lea | ecx, [esp + 0x10] |  |  |  |
| 0x778883 | 8bf0 | mov | esi, eax |  | Y |  |
| 0x778885 | e866be0300 | call | 0x7b46f0 |  |  | call |
| 0x77888a | 8d4c2410 | lea | ecx, [esp + 0x10] |  |  |  |
| 0x77888e | 684c4d8200 | push | 0x824d4c |  |  |  |
| 0x778893 | e898bd0300 | call | 0x7b4630 |  |  | call |
| 0x778898 | 8d442410 | lea | eax, [esp + 0x10] | Y |  |  |
| 0x77889c | 8d4c2428 | lea | ecx, [esp + 0x28] |  |  |  |
| 0x7788a0 | 6afe | push | -2 |  |  |  |
| 0x7788a2 | 50 | push | eax |  | Y |  |
| 0x7788a3 | 689035b700 | push | 0xb73590 |  |  |  |
| 0x7788a8 | e843f0daff | call | 0x5278f0 |  |  | call |
| 0x7788ad | 8d4c2410 | lea | ecx, [esp + 0x10] |  |  |  |
| 0x7788b1 | 8bf8 | mov | edi, eax |  | Y |  |
| 0x7788b3 | e838be0300 | call | 0x7b46f0 |  |  | call |
| 0x7788b8 | 8d4c2410 | lea | ecx, [esp + 0x10] |  |  |  |
| 0x7788bc | 6838b18100 | push | 0x81b138 |  |  |  |
| 0x7788c1 | e86abd0300 | call | 0x7b4630 |  |  | call |
| 0x7788c6 | 8d4c2410 | lea | ecx, [esp + 0x10] |  |  |  |
| 0x7788ca | 6afe | push | -2 |  |  |  |
| 0x7788cc | 51 | push | ecx |  |  |  |
| 0x7788cd | 689035b700 | push | 0xb73590 |  |  |  |
| 0x7788d2 | 8d4c2434 | lea | ecx, [esp + 0x34] |  |  |  |
| 0x7788d6 | e815f0daff | call | 0x5278f0 |  |  | call |
| 0x7788db | 8d4c2410 | lea | ecx, [esp + 0x10] |  |  |  |
| 0x7788df | 8be8 | mov | ebp, eax |  | Y |  |
| 0x7788e1 | e80abe0300 | call | 0x7b46f0 |  |  | call |
| 0x7788e6 | 8d4c2410 | lea | ecx, [esp + 0x10] |  |  |  |
| 0x7788ea | 68709f8400 | push | 0x849f70 |  |  |  |
| 0x7788ef | e83cbd0300 | call | 0x7b4630 |  |  | call |
| 0x7788f4 | 8d542414 | lea | edx, [esp + 0x14] |  |  |  |
| 0x7788f8 | 8d442414 | lea | eax, [esp + 0x14] | Y |  |  |
| 0x7788fc | 52 | push | edx |  |  |  |
| 0x7788fd | 8d4c2414 | lea | ecx, [esp + 0x14] |  |  |  |
| 0x778901 | 50 | push | eax |  | Y |  |
| 0x778902 | 51 | push | ecx |  |  |  |
| 0x778903 | 689035b700 | push | 0xb73590 |  |  |  |
| 0x778908 | 8d4c2438 | lea | ecx, [esp + 0x38] |  |  |  |
| 0x77890c | e8ef02dbff | call | 0x528c00 |  |  | call |
| 0x778911 | 8d4c2410 | lea | ecx, [esp + 0x10] |  |  |  |
| 0x778915 | e8d6bd0300 | call | 0x7b46f0 |  |  | call |
| 0x77891a | 8d54241c | lea | edx, [esp + 0x1c] |  |  |  |
| 0x77891e | 8d4c2414 | lea | ecx, [esp + 0x14] |  |  |  |
| 0x778922 | e809060000 | call | 0x778f30 |  |  | call |
| 0x778927 | 8d4c2414 | lea | ecx, [esp + 0x14] |  |  |  |
| 0x77892b | e810ca0300 | call | 0x7b5340 |  |  | call |
| 0x778930 | 8d4c2410 | lea | ecx, [esp + 0x10] |  |  |  |
| 0x778934 | 68649f8400 | push | 0x849f64 |  |  |  |
| 0x778939 | e8f2bc0300 | call | 0x7b4630 |  |  | call |
| 0x77893e | 8d542414 | lea | edx, [esp + 0x14] |  |  |  |
| 0x778942 | 8d442414 | lea | eax, [esp + 0x14] | Y |  |  |
| 0x778946 | 52 | push | edx |  |  |  |
| 0x778947 | 8d4c2414 | lea | ecx, [esp + 0x14] |  |  |  |
| 0x77894b | 50 | push | eax |  | Y |  |
| 0x77894c | 51 | push | ecx |  |  |  |
| 0x77894d | 689035b700 | push | 0xb73590 |  |  |  |
| 0x778952 | 8d4c2438 | lea | ecx, [esp + 0x38] |  |  |  |
| 0x778956 | e8a502dbff | call | 0x528c00 |  |  | call |
| 0x77895b | 8d4c2410 | lea | ecx, [esp + 0x10] |  |  |  |
| 0x77895f | e88cbd0300 | call | 0x7b46f0 |  |  | call |
| 0x778964 | 8d4c2414 | lea | ecx, [esp + 0x14] |  |  |  |
| 0x778968 | e8d3ca0300 | call | 0x7b5440 |  |  | call |
| 0x77896d | 8bc8 | mov | ecx, eax |  | Y |  |
| 0x77896f | e8acc7fbff | call | 0x735120 |  |  | call |
| 0x778974 | 8d4c2420 | lea | ecx, [esp + 0x20] |  |  |  |
| 0x778978 | 50 | push | eax |  | Y |  |
| 0x778979 | e882ec0300 | call | 0x7b7600 |  |  | call |
| 0x77897e | 8d4c2428 | lea | ecx, [esp + 0x28] |  |  |  |
| 0x778982 | e869cddaff | call | 0x5256f0 |  |  | call |
| 0x778987 | 6a44 | push | 0x44 |  |  |  |
| 0x778989 | e889040500 | call | 0x7c8e17 |  |  | call |
| 0x77898e | 83c404 | add | esp, 4 |  |  |  |
| 0x778991 | 3bc3 | cmp | eax, ebx |  | Y |  |
| 0x778993 | 742b | je | 0x7789c0 |  |  | jcc |
| 0x778995 | 8d54241c | lea | edx, [esp + 0x1c] |  |  |  |
| 0x778999 | 8d4c2420 | lea | ecx, [esp + 0x20] |  |  |  |
| 0x77899d | 52 | push | edx |  |  |  |
| 0x77899e | 51 | push | ecx |  |  |  |
| 0x77899f | 6a01 | push | 1 |  |  |  |
| 0x7789a1 | 6aff | push | -1 |  |  |  |
| 0x7789a3 | 6aff | push | -1 |  |  |  |
| 0x7789a5 | 6aff | push | -1 |  |  |  |
| 0x7789a7 | 6aff | push | -1 |  |  |  |
| 0x7789a9 | 6aff | push | -1 |  |  |  |
| 0x7789ab | 55 | push | ebp |  |  |  |
| 0x7789ac | 57 | push | edi |  |  |  |
| 0x7789ad | 53 | push | ebx |  |  |  |
| 0x7789ae | 53 | push | ebx |  |  |  |
| 0x7789af | 8d542448 | lea | edx, [esp + 0x48] |  |  |  |
| 0x7789b3 | 56 | push | esi |  |  |  |
| 0x7789b4 | 52 | push | edx |  |  |  |
| 0x7789b5 | 8bc8 | mov | ecx, eax |  | Y |  |
| 0x7789b7 | e8d40c0000 | call | 0x779690 |  |  | call |
| 0x7789bc | 8bf0 | mov | esi, eax |  | Y |  |
| 0x7789be | eb02 | jmp | 0x7789c2 |  |  | jmp |
| 0x7789c0 | 33f6 | xor | esi, esi |  |  |  |
| 0x7789c2 | 8b7c2424 | mov | edi, dword ptr [esp + 0x24] |  |  |  |
| 0x7789c6 | 8bcf | mov | ecx, edi |  |  |  |
| 0x7789c8 | e8634aeeff | call | 0x65d430 |  |  | call |
| 0x7789cd | 8bcf | mov | ecx, edi |  |  |  |
| 0x7789cf | c707443f7f00 | mov | dword ptr [edi], 0x7f3f44 |  |  |  |
| 0x7789d5 | 56 | push | esi |  |  |  |
| 0x7789d6 | e8a54aeeff | call | 0x65d480 |  |  | call |
| 0x7789db | 8d4c2468 | lea | ecx, [esp + 0x68] |  |  |  |
| 0x7789df | c744246868167e00 | mov | dword ptr [esp + 0x68], 0x7e1668 |  |  |  |
| 0x7789e7 | e89491cbff | call | 0x431b80 |  |  | call |
| 0x7789ec | 8d4c2420 | lea | ecx, [esp + 0x20] |  |  |  |
| 0x7789f0 | e86bdd0300 | call | 0x7b6760 |  |  | call |
| 0x7789f5 | 8d4c241c | lea | ecx, [esp + 0x1c] |  |  |  |
| 0x7789f9 | e862dd0300 | call | 0x7b6760 |  |  | call |
| 0x7789fe | 8d4c2414 | lea | ecx, [esp + 0x14] |  |  |  |
| 0x778a02 | e8e9bc0300 | call | 0x7b46f0 |  |  | call |
| 0x778a07 | 8d4c2418 | lea | ecx, [esp + 0x18] |  |  |  |
| 0x778a0b | e8e0bc0300 | call | 0x7b46f0 |  |  | call |
| 0x778a10 | 8bc7 | mov | eax, edi | Y |  |  |
| 0x778a12 | 5f | pop | edi |  |  |  |
| 0x778a13 | 5e | pop | esi |  |  |  |
| 0x778a14 | 5d | pop | ebp |  |  |  |
| 0x778a15 | 5b | pop | ebx |  |  |  |
| 0x778a16 | 81c4b0000000 | add | esp, 0xb0 |  |  |  |
| 0x778a1c | c3 | ret |  |  |  |  |

</details>

### 站点 3: call 0x00778a3d

- 切片: 0x778a3d..0x778a3e; 指令 31 条; 停止: early_stop:ret@0x778aba
- mov ecx,eax=0 mov [esp+X],eax=0 push eax=0
- 首个 eax 读: 0x778a51 +0x14
- 首个 eax 写: none ; unrelated_to_this=False
- jcc=2 FF-indirect=0 branch_merge=YES
- 首次不可判边界: jcc 0x778a53: 752b jne 0x778a80 跨过 0x778a55: 8d8c2484000000 lea ecx, [esp + 0x84]
- jcc/jmp 基本块边界及边界后 eax 状态:
  - 0x778a53: 752b jne 0x778a80
  - 0x778a8f: 752a jne 0x778abb
- E8 直接 / FF 间接调用:
  - 0x778a4c +0xf E8/direct target=0x431f10
  - 0x778a5c +0x1f E8/direct target=0x65d150
  - 0x778a68 +0x2b E8/direct target=0x4325c0
  - 0x778a7b +0x3e E8/direct target=0x47af10
  - 0x778a88 +0x4b E8/direct target=0x431f10
  - 0x778a93 +0x56 E8/direct target=0x778710
  - 0x778aaa +0x6d E8/direct target=0x431b80
- eax 消费候选 -> +0x100 最近 call:
  - 无
- **分类: H3**

<details><summary>完整 0x300 线性反汇编 (addr | bytes | mnemonic | operands | W eax | R eax | kind)</summary>

| addr | bytes | mnemonic | operands | W eax | R eax | kind |
|---:|---|---|---|---|---|---|
| 0x778a3d | e88e1fd0ff | call | 0x47a9d0 |  |  | call |
| 0x778a42 | 33ff | xor | edi, edi |  |  |  |
| 0x778a44 | 8d8c2484000000 | lea | ecx, [esp + 0x84] |  |  |  |
| 0x778a4b | 57 | push | edi |  |  |  |
| 0x778a4c | e8bf94cbff | call | 0x431f10 |  |  | call |
| 0x778a51 | 84c0 | test | al, al |  | Y |  |
| 0x778a53 | 752b | jne | 0x778a80 |  |  | jcc |
| 0x778a55 | 8d8c2484000000 | lea | ecx, [esp + 0x84] |  |  |  |
| 0x778a5c | e8ef46eeff | call | 0x65d150 |  |  | call |
| 0x778a61 | 8d8c2484000000 | lea | ecx, [esp + 0x84] |  |  |  |
| 0x778a68 | e8539bcbff | call | 0x4325c0 |  |  | call |
| 0x778a6d | 8d8c2484000000 | lea | ecx, [esp + 0x84] |  |  |  |
| 0x778a74 | 6a01 | push | 1 |  |  |  |
| 0x778a76 | 688c9f8400 | push | 0x849f8c |  |  |  |
| 0x778a7b | e89024d0ff | call | 0x47af10 |  |  | call |
| 0x778a80 | 57 | push | edi |  |  |  |
| 0x778a81 | 8d8c2488000000 | lea | ecx, [esp + 0x88] |  |  |  |
| 0x778a88 | e88394cbff | call | 0x431f10 |  |  | call |
| 0x778a8d | 84c0 | test | al, al |  | Y |  |
| 0x778a8f | 752a | jne | 0x778abb |  |  | jcc |
| 0x778a91 | 8bce | mov | ecx, esi |  |  |  |
| 0x778a93 | e878fcffff | call | 0x778710 |  |  | call |
| 0x778a98 | 8d8c2484000000 | lea | ecx, [esp + 0x84] |  |  |  |
| 0x778a9f | c784248400000068167e00 | mov | dword ptr [esp + 0x84], 0x7e1668 |  |  |  |
| 0x778aaa | e8d190cbff | call | 0x431b80 |  |  | call |
| 0x778aaf | 8bc6 | mov | eax, esi | Y |  |  |
| 0x778ab1 | 5f | pop | edi |  |  |  |
| 0x778ab2 | 5e | pop | esi |  |  |  |
| 0x778ab3 | 5b | pop | ebx |  |  |  |
| 0x778ab4 | 81c4d0000000 | add | esp, 0xd0 |  |  |  |
| 0x778aba | c3 | ret |  |  |  |  |

</details>

### 站点 4: call 0x00779740

- 切片: 0x779740..0x779741; 指令 14 条; 停止: early_stop:ret@0x77976f
- mov ecx,eax=0 mov [esp+X],eax=0 push eax=0
- 首个 eax 读: 0x779751 +0x11
- 首个 eax 写: 0x00779766 +0x26 xor al, al ; unrelated_to_this=True
- jcc=1 FF-indirect=0 branch_merge=YES
- 首次不可判边界: jcc 0x779753: 751b jne 0x779770 跨过 0x779755: 8d4c2444 lea ecx, [esp + 0x44]
- jcc/jmp 基本块边界及边界后 eax 状态:
  - 0x779753: 751b jne 0x779770
- E8 直接 / FF 间接调用:
  - 0x77974c +0xc E8/direct target=0x431f10
  - 0x779761 +0x21 E8/direct target=0x431b80
- eax 消费候选 -> +0x100 最近 call:
  - 无
- **分类: H2**

<details><summary>完整 0x300 线性反汇编 (addr | bytes | mnemonic | operands | W eax | R eax | kind)</summary>

| addr | bytes | mnemonic | operands | W eax | R eax | kind |
|---:|---|---|---|---|---|---|
| 0x779740 | e88b12d0ff | call | 0x47a9d0 |  |  | call |
| 0x779745 | 33db | xor | ebx, ebx |  |  |  |
| 0x779747 | 8d4c2444 | lea | ecx, [esp + 0x44] |  |  |  |
| 0x77974b | 53 | push | ebx |  |  |  |
| 0x77974c | e8bf87cbff | call | 0x431f10 |  |  | call |
| 0x779751 | 84c0 | test | al, al |  | Y |  |
| 0x779753 | 751b | jne | 0x779770 |  |  | jcc |
| 0x779755 | 8d4c2444 | lea | ecx, [esp + 0x44] |  |  |  |
| 0x779759 | c744244468167e00 | mov | dword ptr [esp + 0x44], 0x7e1668 |  |  |  |
| 0x779761 | e81a84cbff | call | 0x431b80 |  |  | call |
| 0x779766 | 32c0 | xor | al, al | Y | Y |  |
| 0x779768 | 5b | pop | ebx |  |  |  |
| 0x779769 | 81c498000000 | add | esp, 0x98 |  |  |  |
| 0x77976f | c3 | ret |  |  |  |  |

</details>

### 站点 5: call 0x00779843

- 切片: 0x779843..0x779844; 指令 65 条; 停止: early_stop:ret@0x77993e
- mov ecx,eax=0 mov [esp+X],eax=0 push eax=0
- 首个 eax 读: 0x779854 +0x11
- 首个 eax 写: 0x0077987a +0x37 mov eax, 0x7e1b0c ; unrelated_to_this=True
- jcc=2 FF-indirect=0 branch_merge=YES
- 首次不可判边界: jcc 0x779856: 7522 jne 0x77987a 跨过 0x779858: 8d4c2448 lea ecx, [esp + 0x48]
- jcc/jmp 基本块边界及边界后 eax 状态:
  - 0x779856: 7522 jne 0x77987a
  - 0x7798e9: 7431 je 0x77991c
- E8 直接 / FF 间接调用:
  - 0x77984f +0xc E8/direct target=0x431f10
  - 0x77985c +0x19 E8/direct target=0x65d150
  - 0x779865 +0x22 E8/direct target=0x4325c0
  - 0x779875 +0x32 E8/direct target=0x47af10
  - 0x7798b0 +0x6d E8/direct target=0x40e340
  - 0x7798e2 +0x9f E8/direct target=0x431f10
  - 0x7798f5 +0xb2 E8/direct target=0x525a10
  - 0x779909 +0xc6 E8/direct target=0x529560
  - 0x779917 +0xd4 E8/direct target=0x526420
  - 0x779920 +0xdd E8/direct target=0x5256f0
  - 0x779931 +0xee E8/direct target=0x431b80
- eax 消费候选 -> +0x100 最近 call:
  - 无
- **分类: H2**

<details><summary>完整 0x300 线性反汇编 (addr | bytes | mnemonic | operands | W eax | R eax | kind)</summary>

| addr | bytes | mnemonic | operands | W eax | R eax | kind |
|---:|---|---|---|---|---|---|
| 0x779843 | e88811d0ff | call | 0x47a9d0 |  |  | call |
| 0x779848 | 33db | xor | ebx, ebx |  |  |  |
| 0x77984a | 8d4c2448 | lea | ecx, [esp + 0x48] |  |  |  |
| 0x77984e | 53 | push | ebx |  |  |  |
| 0x77984f | e8bc86cbff | call | 0x431f10 |  |  | call |
| 0x779854 | 84c0 | test | al, al |  | Y |  |
| 0x779856 | 7522 | jne | 0x77987a |  |  | jcc |
| 0x779858 | 8d4c2448 | lea | ecx, [esp + 0x48] |  |  |  |
| 0x77985c | e8ef38eeff | call | 0x65d150 |  |  | call |
| 0x779861 | 8d4c2448 | lea | ecx, [esp + 0x48] |  |  |  |
| 0x779865 | e8568dcbff | call | 0x4325c0 |  |  | call |
| 0x77986a | 8d4c2448 | lea | ecx, [esp + 0x48] |  |  |  |
| 0x77986e | 6a01 | push | 1 |  |  |  |
| 0x779870 | 688c9f8400 | push | 0x849f8c |  |  |  |
| 0x779875 | e89616d0ff | call | 0x47af10 |  |  | call |
| 0x77987a | b80c1b7e00 | mov | eax, 0x7e1b0c | Y |  |  |
| 0x77987f | 8d4c2418 | lea | ecx, [esp + 0x18] |  |  |  |
| 0x779883 | 89442418 | mov | dword ptr [esp + 0x18], eax |  | Y |  |
| 0x779887 | 89442424 | mov | dword ptr [esp + 0x24], eax |  | Y |  |
| 0x77988b | 8d442424 | lea | eax, [esp + 0x24] | Y |  |  |
| 0x77988f | 895c240c | mov | dword ptr [esp + 0xc], ebx |  |  |  |
| 0x779893 | 50 | push | eax |  | Y |  |
| 0x779894 | 895c2414 | mov | dword ptr [esp + 0x14], ebx |  |  |  |
| 0x779898 | 895c2420 | mov | dword ptr [esp + 0x20], ebx |  |  |  |
| 0x77989c | 895c2424 | mov | dword ptr [esp + 0x24], ebx |  |  |  |
| 0x7798a0 | 895c242c | mov | dword ptr [esp + 0x2c], ebx |  |  |  |
| 0x7798a4 | 895c2430 | mov | dword ptr [esp + 0x30], ebx |  |  |  |
| 0x7798a8 | c7442418041b7e00 | mov | dword ptr [esp + 0x18], 0x7e1b04 |  |  |  |
| 0x7798b0 | e88b4ac9ff | call | 0x40e340 |  |  | call |
| 0x7798b5 | 8d4c2448 | lea | ecx, [esp + 0x48] |  |  |  |
| 0x7798b9 | c7442414fc1a7e00 | mov | dword ptr [esp + 0x14], 0x7e1afc |  |  |  |
| 0x7798c1 | 53 | push | ebx |  |  |  |
| 0x7798c2 | 895c2434 | mov | dword ptr [esp + 0x34], ebx |  |  |  |
| 0x7798c6 | 895c2438 | mov | dword ptr [esp + 0x38], ebx |  |  |  |
| 0x7798ca | 895c243c | mov | dword ptr [esp + 0x3c], ebx |  |  |  |
| 0x7798ce | 885c2440 | mov | byte ptr [esp + 0x40], bl |  |  |  |
| 0x7798d2 | 895c2444 | mov | dword ptr [esp + 0x44], ebx |  |  |  |
| 0x7798d6 | 895c2448 | mov | dword ptr [esp + 0x48], ebx |  |  |  |
| 0x7798da | c744240cf4a57e00 | mov | dword ptr [esp + 0xc], 0x7ea5f4 |  |  |  |
| 0x7798e2 | e82986cbff | call | 0x431f10 |  |  | call |
| 0x7798e7 | 84c0 | test | al, al |  | Y |  |
| 0x7798e9 | 7431 | je | 0x77991c |  |  | jcc |
| 0x7798eb | 8d4c2448 | lea | ecx, [esp + 0x48] |  |  |  |
| 0x7798ef | 53 | push | ebx |  |  |  |
| 0x7798f0 | 51 | push | ecx |  |  |  |
| 0x7798f1 | 8d4c2410 | lea | ecx, [esp + 0x10] |  |  |  |
| 0x7798f5 | e816c1daff | call | 0x525a10 |  |  | call |
| 0x7798fa | 8d4c2408 | lea | ecx, [esp + 8] |  |  |  |
| 0x7798fe | 56 | push | esi |  |  |  |
| 0x7798ff | 6820a18400 | push | 0x84a120 |  |  |  |
| 0x779904 | 681ca18400 | push | 0x84a11c |  |  |  |
| 0x779909 | e852fcdaff | call | 0x529560 |  |  | call |
| 0x77990e | 8d542448 | lea | edx, [esp + 0x48] |  |  |  |
| 0x779912 | 8d4c2408 | lea | ecx, [esp + 8] |  |  |  |
| 0x779916 | 52 | push | edx |  |  |  |
| 0x779917 | e804cbdaff | call | 0x526420 |  |  | call |
| 0x77991c | 8d4c2408 | lea | ecx, [esp + 8] |  |  |  |
| 0x779920 | e8cbbddaff | call | 0x5256f0 |  |  | call |
| 0x779925 | 8d4c2448 | lea | ecx, [esp + 0x48] |  |  |  |
| 0x779929 | c744244868167e00 | mov | dword ptr [esp + 0x48], 0x7e1668 |  |  |  |
| 0x779931 | e84a82cbff | call | 0x431b80 |  |  | call |
| 0x779936 | 5e | pop | esi |  |  |  |
| 0x779937 | 5b | pop | ebx |  |  |  |
| 0x779938 | 81c498000000 | add | esp, 0x98 |  |  |  |
| 0x77993e | c3 | ret |  |  |  |  |

</details>

### 站点 6: call 0x00779950

- 切片: 0x779950..0x779951; 指令 14 条; 停止: early_stop:ret@0x77997f
- mov ecx,eax=0 mov [esp+X],eax=0 push eax=0
- 首个 eax 读: 0x779961 +0x11
- 首个 eax 写: 0x00779976 +0x26 xor al, al ; unrelated_to_this=True
- jcc=1 FF-indirect=0 branch_merge=YES
- 首次不可判边界: jcc 0x779963: 751b jne 0x779980 跨过 0x779965: 8d4c2444 lea ecx, [esp + 0x44]
- jcc/jmp 基本块边界及边界后 eax 状态:
  - 0x779963: 751b jne 0x779980
- E8 直接 / FF 间接调用:
  - 0x77995c +0xc E8/direct target=0x431f10
  - 0x779971 +0x21 E8/direct target=0x431b80
- eax 消费候选 -> +0x100 最近 call:
  - 无
- **分类: H2**

<details><summary>完整 0x300 线性反汇编 (addr | bytes | mnemonic | operands | W eax | R eax | kind)</summary>

| addr | bytes | mnemonic | operands | W eax | R eax | kind |
|---:|---|---|---|---|---|---|
| 0x779950 | e87b10d0ff | call | 0x47a9d0 |  |  | call |
| 0x779955 | 33db | xor | ebx, ebx |  |  |  |
| 0x779957 | 8d4c2444 | lea | ecx, [esp + 0x44] |  |  |  |
| 0x77995b | 53 | push | ebx |  |  |  |
| 0x77995c | e8af85cbff | call | 0x431f10 |  |  | call |
| 0x779961 | 84c0 | test | al, al |  | Y |  |
| 0x779963 | 751b | jne | 0x779980 |  |  | jcc |
| 0x779965 | 8d4c2444 | lea | ecx, [esp + 0x44] |  |  |  |
| 0x779969 | c744244468167e00 | mov | dword ptr [esp + 0x44], 0x7e1668 |  |  |  |
| 0x779971 | e80a82cbff | call | 0x431b80 |  |  | call |
| 0x779976 | 32c0 | xor | al, al | Y | Y |  |
| 0x779978 | 5b | pop | ebx |  |  |  |
| 0x779979 | 81c498000000 | add | esp, 0x98 |  |  |  |
| 0x77997f | c3 | ret |  |  |  |  |

</details>

### 站点 7: call 0x00779a53

- 切片: 0x779a53..0x779a54; 指令 65 条; 停止: early_stop:ret@0x779b4e
- mov ecx,eax=0 mov [esp+X],eax=0 push eax=0
- 首个 eax 读: 0x779a64 +0x11
- 首个 eax 写: 0x00779a8a +0x37 mov eax, 0x7e1b0c ; unrelated_to_this=True
- jcc=2 FF-indirect=0 branch_merge=YES
- 首次不可判边界: jcc 0x779a66: 7522 jne 0x779a8a 跨过 0x779a68: 8d4c2448 lea ecx, [esp + 0x48]
- jcc/jmp 基本块边界及边界后 eax 状态:
  - 0x779a66: 7522 jne 0x779a8a
  - 0x779af9: 7431 je 0x779b2c
- E8 直接 / FF 间接调用:
  - 0x779a5f +0xc E8/direct target=0x431f10
  - 0x779a6c +0x19 E8/direct target=0x65d150
  - 0x779a75 +0x22 E8/direct target=0x4325c0
  - 0x779a85 +0x32 E8/direct target=0x47af10
  - 0x779ac0 +0x6d E8/direct target=0x40e340
  - 0x779af2 +0x9f E8/direct target=0x431f10
  - 0x779b05 +0xb2 E8/direct target=0x525a10
  - 0x779b19 +0xc6 E8/direct target=0x529560
  - 0x779b27 +0xd4 E8/direct target=0x526420
  - 0x779b30 +0xdd E8/direct target=0x5256f0
  - 0x779b41 +0xee E8/direct target=0x431b80
- eax 消费候选 -> +0x100 最近 call:
  - 无
- **分类: H2**

<details><summary>完整 0x300 线性反汇编 (addr | bytes | mnemonic | operands | W eax | R eax | kind)</summary>

| addr | bytes | mnemonic | operands | W eax | R eax | kind |
|---:|---|---|---|---|---|---|
| 0x779a53 | e8780fd0ff | call | 0x47a9d0 |  |  | call |
| 0x779a58 | 33db | xor | ebx, ebx |  |  |  |
| 0x779a5a | 8d4c2448 | lea | ecx, [esp + 0x48] |  |  |  |
| 0x779a5e | 53 | push | ebx |  |  |  |
| 0x779a5f | e8ac84cbff | call | 0x431f10 |  |  | call |
| 0x779a64 | 84c0 | test | al, al |  | Y |  |
| 0x779a66 | 7522 | jne | 0x779a8a |  |  | jcc |
| 0x779a68 | 8d4c2448 | lea | ecx, [esp + 0x48] |  |  |  |
| 0x779a6c | e8df36eeff | call | 0x65d150 |  |  | call |
| 0x779a71 | 8d4c2448 | lea | ecx, [esp + 0x48] |  |  |  |
| 0x779a75 | e8468bcbff | call | 0x4325c0 |  |  | call |
| 0x779a7a | 8d4c2448 | lea | ecx, [esp + 0x48] |  |  |  |
| 0x779a7e | 6a01 | push | 1 |  |  |  |
| 0x779a80 | 688c9f8400 | push | 0x849f8c |  |  |  |
| 0x779a85 | e88614d0ff | call | 0x47af10 |  |  | call |
| 0x779a8a | b80c1b7e00 | mov | eax, 0x7e1b0c | Y |  |  |
| 0x779a8f | 8d4c2418 | lea | ecx, [esp + 0x18] |  |  |  |
| 0x779a93 | 89442418 | mov | dword ptr [esp + 0x18], eax |  | Y |  |
| 0x779a97 | 89442424 | mov | dword ptr [esp + 0x24], eax |  | Y |  |
| 0x779a9b | 8d442424 | lea | eax, [esp + 0x24] | Y |  |  |
| 0x779a9f | 895c240c | mov | dword ptr [esp + 0xc], ebx |  |  |  |
| 0x779aa3 | 50 | push | eax |  | Y |  |
| 0x779aa4 | 895c2414 | mov | dword ptr [esp + 0x14], ebx |  |  |  |
| 0x779aa8 | 895c2420 | mov | dword ptr [esp + 0x20], ebx |  |  |  |
| 0x779aac | 895c2424 | mov | dword ptr [esp + 0x24], ebx |  |  |  |
| 0x779ab0 | 895c242c | mov | dword ptr [esp + 0x2c], ebx |  |  |  |
| 0x779ab4 | 895c2430 | mov | dword ptr [esp + 0x30], ebx |  |  |  |
| 0x779ab8 | c7442418041b7e00 | mov | dword ptr [esp + 0x18], 0x7e1b04 |  |  |  |
| 0x779ac0 | e87b48c9ff | call | 0x40e340 |  |  | call |
| 0x779ac5 | 8d4c2448 | lea | ecx, [esp + 0x48] |  |  |  |
| 0x779ac9 | c7442414fc1a7e00 | mov | dword ptr [esp + 0x14], 0x7e1afc |  |  |  |
| 0x779ad1 | 53 | push | ebx |  |  |  |
| 0x779ad2 | 895c2434 | mov | dword ptr [esp + 0x34], ebx |  |  |  |
| 0x779ad6 | 895c2438 | mov | dword ptr [esp + 0x38], ebx |  |  |  |
| 0x779ada | 895c243c | mov | dword ptr [esp + 0x3c], ebx |  |  |  |
| 0x779ade | 885c2440 | mov | byte ptr [esp + 0x40], bl |  |  |  |
| 0x779ae2 | 895c2444 | mov | dword ptr [esp + 0x44], ebx |  |  |  |
| 0x779ae6 | 895c2448 | mov | dword ptr [esp + 0x48], ebx |  |  |  |
| 0x779aea | c744240cf4a57e00 | mov | dword ptr [esp + 0xc], 0x7ea5f4 |  |  |  |
| 0x779af2 | e81984cbff | call | 0x431f10 |  |  | call |
| 0x779af7 | 84c0 | test | al, al |  | Y |  |
| 0x779af9 | 7431 | je | 0x779b2c |  |  | jcc |
| 0x779afb | 8d4c2448 | lea | ecx, [esp + 0x48] |  |  |  |
| 0x779aff | 53 | push | ebx |  |  |  |
| 0x779b00 | 51 | push | ecx |  |  |  |
| 0x779b01 | 8d4c2410 | lea | ecx, [esp + 0x10] |  |  |  |
| 0x779b05 | e806bfdaff | call | 0x525a10 |  |  | call |
| 0x779b0a | 8d4c2408 | lea | ecx, [esp + 8] |  |  |  |
| 0x779b0e | 56 | push | esi |  |  |  |
| 0x779b0f | 682ca18400 | push | 0x84a12c |  |  |  |
| 0x779b14 | 681ca18400 | push | 0x84a11c |  |  |  |
| 0x779b19 | e842fadaff | call | 0x529560 |  |  | call |
| 0x779b1e | 8d542448 | lea | edx, [esp + 0x48] |  |  |  |
| 0x779b22 | 8d4c2408 | lea | ecx, [esp + 8] |  |  |  |
| 0x779b26 | 52 | push | edx |  |  |  |
| 0x779b27 | e8f4c8daff | call | 0x526420 |  |  | call |
| 0x779b2c | 8d4c2408 | lea | ecx, [esp + 8] |  |  |  |
| 0x779b30 | e8bbbbdaff | call | 0x5256f0 |  |  | call |
| 0x779b35 | 8d4c2448 | lea | ecx, [esp + 0x48] |  |  |  |
| 0x779b39 | c744244868167e00 | mov | dword ptr [esp + 0x48], 0x7e1668 |  |  |  |
| 0x779b41 | e83a80cbff | call | 0x431b80 |  |  | call |
| 0x779b46 | 5e | pop | esi |  |  |  |
| 0x779b47 | 5b | pop | ebx |  |  |  |
| 0x779b48 | 81c498000000 | add | esp, 0x98 |  |  |  |
| 0x779b4e | c3 | ret |  |  |  |  |

</details>

### 站点 8: call 0x00779b63

- 切片: 0x779b63..0x779b64; 指令 78 条; 停止: early_stop:ret@0x779c8d
- mov ecx,eax=0 mov [esp+X],eax=0 push eax=2
- 首个 eax 读: 0x779b74 +0x11
- 首个 eax 写: 0x00779b85 +0x22 mov eax, 0x7e1b0c ; unrelated_to_this=True
- jcc=1 FF-indirect=0 branch_merge=YES
- 首次不可判边界: jcc 0x779b76: 750d jne 0x779b85 跨过 0x779b79: 8bce mov ecx, esi
- jcc/jmp 基本块边界及边界后 eax 状态:
  - 0x779b76: 750d jne 0x779b85
  - 0x779b80: e9ed000000 jmp 0x779c72
- E8 直接 / FF 间接调用:
  - 0x779b6f +0xc E8/direct target=0x431f10
  - 0x779b7b +0x18 E8/direct target=0x7b4630
  - 0x779bbb +0x58 E8/direct target=0x40e340
  - 0x779bf2 +0x8f E8/direct target=0x525a10
  - 0x779bfb +0x98 E8/direct target=0x4325c0
  - 0x779c04 +0xa1 E8/direct target=0x7b4620
  - 0x779c12 +0xaf E8/direct target=0x7b4630
  - 0x779c20 +0xbd E8/direct target=0x7b4630
  - 0x779c3d +0xda E8/direct target=0x528c00
  - 0x779c46 +0xe3 E8/direct target=0x7b46f0
  - 0x779c4f +0xec E8/direct target=0x7b46f0
  - 0x779c5b +0xf8 E8/direct target=0x7b4690
  - 0x779c64 +0x101 E8/direct target=0x7b46f0
  - 0x779c6d +0x10a E8/direct target=0x5256f0
  - 0x779c7e +0x11b E8/direct target=0x431b80
- eax 消费候选 -> +0x100 最近 call:
  - 0x779c32 push eax -> nearest 0x779c3d target=0x528c00; verdict=other:0x528c00; AF10_this_slot=none
  - 0x779c5a push eax -> nearest 0x779c5b target=0x7b4690; verdict=other:0x7b4690; AF10_this_slot=none
- **分类: H3**

<details><summary>完整 0x300 线性反汇编 (addr | bytes | mnemonic | operands | W eax | R eax | kind)</summary>

| addr | bytes | mnemonic | operands | W eax | R eax | kind |
|---:|---|---|---|---|---|---|
| 0x779b63 | e8680ed0ff | call | 0x47a9d0 |  |  | call |
| 0x779b68 | 33db | xor | ebx, ebx |  |  |  |
| 0x779b6a | 8d4c2454 | lea | ecx, [esp + 0x54] |  |  |  |
| 0x779b6e | 53 | push | ebx |  |  |  |
| 0x779b6f | e89c83cbff | call | 0x431f10 |  |  | call |
| 0x779b74 | 84c0 | test | al, al |  | Y |  |
| 0x779b76 | 750d | jne | 0x779b85 |  |  | jcc |
| 0x779b78 | 53 | push | ebx |  |  |  |
| 0x779b79 | 8bce | mov | ecx, esi |  |  |  |
| 0x779b7b | e8b0aa0300 | call | 0x7b4630 |  |  | call |
| 0x779b80 | e9ed000000 | jmp | 0x779c72 |  |  | jmp |
| 0x779b85 | b80c1b7e00 | mov | eax, 0x7e1b0c | Y |  |  |
| 0x779b8a | 8d4c2424 | lea | ecx, [esp + 0x24] |  |  |  |
| 0x779b8e | 89442424 | mov | dword ptr [esp + 0x24], eax |  | Y |  |
| 0x779b92 | 89442430 | mov | dword ptr [esp + 0x30], eax |  | Y |  |
| 0x779b96 | 8d442430 | lea | eax, [esp + 0x30] | Y |  |  |
| 0x779b9a | 895c2418 | mov | dword ptr [esp + 0x18], ebx |  |  |  |
| 0x779b9e | 50 | push | eax |  | Y |  |
| 0x779b9f | 895c2420 | mov | dword ptr [esp + 0x20], ebx |  |  |  |
| 0x779ba3 | 895c242c | mov | dword ptr [esp + 0x2c], ebx |  |  |  |
| 0x779ba7 | 895c2430 | mov | dword ptr [esp + 0x30], ebx |  |  |  |
| 0x779bab | 895c2438 | mov | dword ptr [esp + 0x38], ebx |  |  |  |
| 0x779baf | 895c243c | mov | dword ptr [esp + 0x3c], ebx |  |  |  |
| 0x779bb3 | c7442424041b7e00 | mov | dword ptr [esp + 0x24], 0x7e1b04 |  |  |  |
| 0x779bbb | e88047c9ff | call | 0x40e340 |  |  | call |
| 0x779bc0 | 8d4c2454 | lea | ecx, [esp + 0x54] |  |  |  |
| 0x779bc4 | c7442420fc1a7e00 | mov | dword ptr [esp + 0x20], 0x7e1afc |  |  |  |
| 0x779bcc | 53 | push | ebx |  |  |  |
| 0x779bcd | 51 | push | ecx |  |  |  |
| 0x779bce | 8d4c241c | lea | ecx, [esp + 0x1c] |  |  |  |
| 0x779bd2 | 895c2444 | mov | dword ptr [esp + 0x44], ebx |  |  |  |
| 0x779bd6 | 895c2448 | mov | dword ptr [esp + 0x48], ebx |  |  |  |
| 0x779bda | 895c244c | mov | dword ptr [esp + 0x4c], ebx |  |  |  |
| 0x779bde | 885c2450 | mov | byte ptr [esp + 0x50], bl |  |  |  |
| 0x779be2 | 895c2454 | mov | dword ptr [esp + 0x54], ebx |  |  |  |
| 0x779be6 | 895c2458 | mov | dword ptr [esp + 0x58], ebx |  |  |  |
| 0x779bea | c744241cf4a57e00 | mov | dword ptr [esp + 0x1c], 0x7ea5f4 |  |  |  |
| 0x779bf2 | e819bedaff | call | 0x525a10 |  |  | call |
| 0x779bf7 | 8d4c2454 | lea | ecx, [esp + 0x54] |  |  |  |
| 0x779bfb | e8c089cbff | call | 0x4325c0 |  |  | call |
| 0x779c00 | 8d4c2408 | lea | ecx, [esp + 8] |  |  |  |
| 0x779c04 | e817aa0300 | call | 0x7b4620 |  |  | call |
| 0x779c09 | 8d4c240c | lea | ecx, [esp + 0xc] |  |  |  |
| 0x779c0d | 6820a18400 | push | 0x84a120 |  |  |  |
| 0x779c12 | e819aa0300 | call | 0x7b4630 |  |  | call |
| 0x779c17 | 8d4c2410 | lea | ecx, [esp + 0x10] |  |  |  |
| 0x779c1b | 683ca18400 | push | 0x84a13c |  |  |  |
| 0x779c20 | e80baa0300 | call | 0x7b4630 |  |  | call |
| 0x779c25 | 8d542408 | lea | edx, [esp + 8] |  |  |  |
| 0x779c29 | 8d442408 | lea | eax, [esp + 8] | Y |  |  |
| 0x779c2d | 52 | push | edx |  |  |  |
| 0x779c2e | 8d4c2410 | lea | ecx, [esp + 0x10] |  |  |  |
| 0x779c32 | 50 | push | eax |  | Y |  |
| 0x779c33 | 8d542418 | lea | edx, [esp + 0x18] |  |  |  |
| 0x779c37 | 51 | push | ecx |  |  |  |
| 0x779c38 | 52 | push | edx |  |  |  |
| 0x779c39 | 8d4c2424 | lea | ecx, [esp + 0x24] |  |  |  |
| 0x779c3d | e8beefdaff | call | 0x528c00 |  |  | call |
| 0x779c42 | 8d4c2410 | lea | ecx, [esp + 0x10] |  |  |  |
| 0x779c46 | e8a5aa0300 | call | 0x7b46f0 |  |  | call |
| 0x779c4b | 8d4c240c | lea | ecx, [esp + 0xc] |  |  |  |
| 0x779c4f | e89caa0300 | call | 0x7b46f0 |  |  | call |
| 0x779c54 | 8d442408 | lea | eax, [esp + 8] | Y |  |  |
| 0x779c58 | 8bce | mov | ecx, esi |  |  |  |
| 0x779c5a | 50 | push | eax |  | Y |  |
| 0x779c5b | e830aa0300 | call | 0x7b4690 |  |  | call |
| 0x779c60 | 8d4c2408 | lea | ecx, [esp + 8] |  |  |  |
| 0x779c64 | e887aa0300 | call | 0x7b46f0 |  |  | call |
| 0x779c69 | 8d4c2414 | lea | ecx, [esp + 0x14] |  |  |  |
| 0x779c6d | e87ebadaff | call | 0x5256f0 |  |  | call |
| 0x779c72 | 8d4c2454 | lea | ecx, [esp + 0x54] |  |  |  |
| 0x779c76 | c744245468167e00 | mov | dword ptr [esp + 0x54], 0x7e1668 |  |  |  |
| 0x779c7e | e8fd7ecbff | call | 0x431b80 |  |  | call |
| 0x779c83 | 8bc6 | mov | eax, esi | Y |  |  |
| 0x779c85 | 5e | pop | esi |  |  |  |
| 0x779c86 | 5b | pop | ebx |  |  |  |
| 0x779c87 | 81c4a4000000 | add | esp, 0xa4 |  |  |  |
| 0x779c8d | c3 | ret |  |  |  |  |

</details>

### 站点 9: call 0x00779ca3

- 切片: 0x779ca3..0x779ca4; 指令 77 条; 停止: early_stop:ret@0x779dcc
- mov ecx,eax=0 mov [esp+X],eax=0 push eax=1
- 首个 eax 读: 0x779cb4 +0x11
- 首个 eax 写: 0x00779cda +0x37 mov eax, 0x7e1b0c ; unrelated_to_this=True
- jcc=2 FF-indirect=0 branch_merge=YES
- 首次不可判边界: jcc 0x779cb6: 7522 jne 0x779cda 跨过 0x779cb8: 8d4c2450 lea ecx, [esp + 0x50]
- jcc/jmp 基本块边界及边界后 eax 状态:
  - 0x779cb6: 7522 jne 0x779cda
  - 0x779d49: 745f je 0x779daa
- E8 直接 / FF 间接调用:
  - 0x779caf +0xc E8/direct target=0x431f10
  - 0x779cbc +0x19 E8/direct target=0x65d150
  - 0x779cc5 +0x22 E8/direct target=0x4325c0
  - 0x779cd5 +0x32 E8/direct target=0x47af10
  - 0x779d10 +0x6d E8/direct target=0x40e340
  - 0x779d42 +0x9f E8/direct target=0x431f10
  - 0x779d55 +0xb2 E8/direct target=0x525a10
  - 0x779d63 +0xc0 E8/direct target=0x7b4630
  - 0x779d71 +0xce E8/direct target=0x7b4630
  - 0x779d85 +0xe2 E8/direct target=0x5289e0
  - 0x779d8e +0xeb E8/direct target=0x7b46f0
  - 0x779d97 +0xf4 E8/direct target=0x7b46f0
  - 0x779da5 +0x102 E8/direct target=0x526420
  - 0x779dae +0x10b E8/direct target=0x5256f0
  - 0x779dbf +0x11c E8/direct target=0x431b80
- eax 消费候选 -> +0x100 最近 call:
  - 0x779d80 push eax -> nearest 0x779d85 target=0x5289e0; verdict=other:0x5289e0; AF10_this_slot=none
- **分类: H3**

<details><summary>完整 0x300 线性反汇编 (addr | bytes | mnemonic | operands | W eax | R eax | kind)</summary>

| addr | bytes | mnemonic | operands | W eax | R eax | kind |
|---:|---|---|---|---|---|---|
| 0x779ca3 | e8280dd0ff | call | 0x47a9d0 |  |  | call |
| 0x779ca8 | 33db | xor | ebx, ebx |  |  |  |
| 0x779caa | 8d4c2450 | lea | ecx, [esp + 0x50] |  |  |  |
| 0x779cae | 53 | push | ebx |  |  |  |
| 0x779caf | e85c82cbff | call | 0x431f10 |  |  | call |
| 0x779cb4 | 84c0 | test | al, al |  | Y |  |
| 0x779cb6 | 7522 | jne | 0x779cda |  |  | jcc |
| 0x779cb8 | 8d4c2450 | lea | ecx, [esp + 0x50] |  |  |  |
| 0x779cbc | e88f34eeff | call | 0x65d150 |  |  | call |
| 0x779cc1 | 8d4c2450 | lea | ecx, [esp + 0x50] |  |  |  |
| 0x779cc5 | e8f688cbff | call | 0x4325c0 |  |  | call |
| 0x779cca | 8d4c2450 | lea | ecx, [esp + 0x50] |  |  |  |
| 0x779cce | 6a01 | push | 1 |  |  |  |
| 0x779cd0 | 688c9f8400 | push | 0x849f8c |  |  |  |
| 0x779cd5 | e83612d0ff | call | 0x47af10 |  |  | call |
| 0x779cda | b80c1b7e00 | mov | eax, 0x7e1b0c | Y |  |  |
| 0x779cdf | 8d4c2420 | lea | ecx, [esp + 0x20] |  |  |  |
| 0x779ce3 | 89442420 | mov | dword ptr [esp + 0x20], eax |  | Y |  |
| 0x779ce7 | 8944242c | mov | dword ptr [esp + 0x2c], eax |  | Y |  |
| 0x779ceb | 8d44242c | lea | eax, [esp + 0x2c] | Y |  |  |
| 0x779cef | 895c2414 | mov | dword ptr [esp + 0x14], ebx |  |  |  |
| 0x779cf3 | 50 | push | eax |  | Y |  |
| 0x779cf4 | 895c241c | mov | dword ptr [esp + 0x1c], ebx |  |  |  |
| 0x779cf8 | 895c2428 | mov | dword ptr [esp + 0x28], ebx |  |  |  |
| 0x779cfc | 895c242c | mov | dword ptr [esp + 0x2c], ebx |  |  |  |
| 0x779d00 | 895c2434 | mov | dword ptr [esp + 0x34], ebx |  |  |  |
| 0x779d04 | 895c2438 | mov | dword ptr [esp + 0x38], ebx |  |  |  |
| 0x779d08 | c7442420041b7e00 | mov | dword ptr [esp + 0x20], 0x7e1b04 |  |  |  |
| 0x779d10 | e82b46c9ff | call | 0x40e340 |  |  | call |
| 0x779d15 | 8d4c2450 | lea | ecx, [esp + 0x50] |  |  |  |
| 0x779d19 | c744241cfc1a7e00 | mov | dword ptr [esp + 0x1c], 0x7e1afc |  |  |  |
| 0x779d21 | 53 | push | ebx |  |  |  |
| 0x779d22 | 895c243c | mov | dword ptr [esp + 0x3c], ebx |  |  |  |
| 0x779d26 | 895c2440 | mov | dword ptr [esp + 0x40], ebx |  |  |  |
| 0x779d2a | 895c2444 | mov | dword ptr [esp + 0x44], ebx |  |  |  |
| 0x779d2e | 885c2448 | mov | byte ptr [esp + 0x48], bl |  |  |  |
| 0x779d32 | 895c244c | mov | dword ptr [esp + 0x4c], ebx |  |  |  |
| 0x779d36 | 895c2450 | mov | dword ptr [esp + 0x50], ebx |  |  |  |
| 0x779d3a | c7442414f4a57e00 | mov | dword ptr [esp + 0x14], 0x7ea5f4 |  |  |  |
| 0x779d42 | e8c981cbff | call | 0x431f10 |  |  | call |
| 0x779d47 | 84c0 | test | al, al |  | Y |  |
| 0x779d49 | 745f | je | 0x779daa |  |  | jcc |
| 0x779d4b | 8d4c2450 | lea | ecx, [esp + 0x50] |  |  |  |
| 0x779d4f | 53 | push | ebx |  |  |  |
| 0x779d50 | 51 | push | ecx |  |  |  |
| 0x779d51 | 8d4c2418 | lea | ecx, [esp + 0x18] |  |  |  |
| 0x779d55 | e8b6bcdaff | call | 0x525a10 |  |  | call |
| 0x779d5a | 8d4c2408 | lea | ecx, [esp + 8] |  |  |  |
| 0x779d5e | 6820a18400 | push | 0x84a120 |  |  |  |
| 0x779d63 | e8c8a80300 | call | 0x7b4630 |  |  | call |
| 0x779d68 | 8d4c240c | lea | ecx, [esp + 0xc] |  |  |  |
| 0x779d6c | 683ca18400 | push | 0x84a13c |  |  |  |
| 0x779d71 | e8baa80300 | call | 0x7b4630 |  |  | call |
| 0x779d76 | 8d542408 | lea | edx, [esp + 8] |  |  |  |
| 0x779d7a | 8d44240c | lea | eax, [esp + 0xc] | Y |  |  |
| 0x779d7e | 56 | push | esi |  |  |  |
| 0x779d7f | 52 | push | edx |  |  |  |
| 0x779d80 | 50 | push | eax |  | Y |  |
| 0x779d81 | 8d4c241c | lea | ecx, [esp + 0x1c] |  |  |  |
| 0x779d85 | e856ecdaff | call | 0x5289e0 |  |  | call |
| 0x779d8a | 8d4c240c | lea | ecx, [esp + 0xc] |  |  |  |
| 0x779d8e | e85da90300 | call | 0x7b46f0 |  |  | call |
| 0x779d93 | 8d4c2408 | lea | ecx, [esp + 8] |  |  |  |
| 0x779d97 | e854a90300 | call | 0x7b46f0 |  |  | call |
| 0x779d9c | 8d4c2450 | lea | ecx, [esp + 0x50] |  |  |  |
| 0x779da0 | 51 | push | ecx |  |  |  |
| 0x779da1 | 8d4c2414 | lea | ecx, [esp + 0x14] |  |  |  |
| 0x779da5 | e876c6daff | call | 0x526420 |  |  | call |
| 0x779daa | 8d4c2410 | lea | ecx, [esp + 0x10] |  |  |  |
| 0x779dae | e83db9daff | call | 0x5256f0 |  |  | call |
| 0x779db3 | 8d4c2450 | lea | ecx, [esp + 0x50] |  |  |  |
| 0x779db7 | c744245068167e00 | mov | dword ptr [esp + 0x50], 0x7e1668 |  |  |  |
| 0x779dbf | e8bc7dcbff | call | 0x431b80 |  |  | call |
| 0x779dc4 | 5e | pop | esi |  |  |  |
| 0x779dc5 | 5b | pop | ebx |  |  |  |
| 0x779dc6 | 81c4a0000000 | add | esp, 0xa0 |  |  |  |
| 0x779dcc | c3 | ret |  |  |  |  |

</details>

### 站点 10: call 0x00779de3

- 切片: 0x779de3..0x779de4; 指令 78 条; 停止: early_stop:ret@0x779f0d
- mov ecx,eax=0 mov [esp+X],eax=0 push eax=2
- 首个 eax 读: 0x779df4 +0x11
- 首个 eax 写: 0x00779e05 +0x22 mov eax, 0x7e1b0c ; unrelated_to_this=True
- jcc=1 FF-indirect=0 branch_merge=YES
- 首次不可判边界: jcc 0x779df6: 750d jne 0x779e05 跨过 0x779df9: 8bce mov ecx, esi
- jcc/jmp 基本块边界及边界后 eax 状态:
  - 0x779df6: 750d jne 0x779e05
  - 0x779e00: e9ed000000 jmp 0x779ef2
- E8 直接 / FF 间接调用:
  - 0x779def +0xc E8/direct target=0x431f10
  - 0x779dfb +0x18 E8/direct target=0x7b4630
  - 0x779e3b +0x58 E8/direct target=0x40e340
  - 0x779e72 +0x8f E8/direct target=0x525a10
  - 0x779e7b +0x98 E8/direct target=0x4325c0
  - 0x779e84 +0xa1 E8/direct target=0x7b4620
  - 0x779e92 +0xaf E8/direct target=0x7b4630
  - 0x779ea0 +0xbd E8/direct target=0x7b4630
  - 0x779ebd +0xda E8/direct target=0x528c00
  - 0x779ec6 +0xe3 E8/direct target=0x7b46f0
  - 0x779ecf +0xec E8/direct target=0x7b46f0
  - 0x779edb +0xf8 E8/direct target=0x7b4690
  - 0x779ee4 +0x101 E8/direct target=0x7b46f0
  - 0x779eed +0x10a E8/direct target=0x5256f0
  - 0x779efe +0x11b E8/direct target=0x431b80
- eax 消费候选 -> +0x100 最近 call:
  - 0x779eb2 push eax -> nearest 0x779ebd target=0x528c00; verdict=other:0x528c00; AF10_this_slot=none
  - 0x779eda push eax -> nearest 0x779edb target=0x7b4690; verdict=other:0x7b4690; AF10_this_slot=none
- **分类: H3**

<details><summary>完整 0x300 线性反汇编 (addr | bytes | mnemonic | operands | W eax | R eax | kind)</summary>

| addr | bytes | mnemonic | operands | W eax | R eax | kind |
|---:|---|---|---|---|---|---|
| 0x779de3 | e8e80bd0ff | call | 0x47a9d0 |  |  | call |
| 0x779de8 | 33db | xor | ebx, ebx |  |  |  |
| 0x779dea | 8d4c2454 | lea | ecx, [esp + 0x54] |  |  |  |
| 0x779dee | 53 | push | ebx |  |  |  |
| 0x779def | e81c81cbff | call | 0x431f10 |  |  | call |
| 0x779df4 | 84c0 | test | al, al |  | Y |  |
| 0x779df6 | 750d | jne | 0x779e05 |  |  | jcc |
| 0x779df8 | 53 | push | ebx |  |  |  |
| 0x779df9 | 8bce | mov | ecx, esi |  |  |  |
| 0x779dfb | e830a80300 | call | 0x7b4630 |  |  | call |
| 0x779e00 | e9ed000000 | jmp | 0x779ef2 |  |  | jmp |
| 0x779e05 | b80c1b7e00 | mov | eax, 0x7e1b0c | Y |  |  |
| 0x779e0a | 8d4c2424 | lea | ecx, [esp + 0x24] |  |  |  |
| 0x779e0e | 89442424 | mov | dword ptr [esp + 0x24], eax |  | Y |  |
| 0x779e12 | 89442430 | mov | dword ptr [esp + 0x30], eax |  | Y |  |
| 0x779e16 | 8d442430 | lea | eax, [esp + 0x30] | Y |  |  |
| 0x779e1a | 895c2418 | mov | dword ptr [esp + 0x18], ebx |  |  |  |
| 0x779e1e | 50 | push | eax |  | Y |  |
| 0x779e1f | 895c2420 | mov | dword ptr [esp + 0x20], ebx |  |  |  |
| 0x779e23 | 895c242c | mov | dword ptr [esp + 0x2c], ebx |  |  |  |
| 0x779e27 | 895c2430 | mov | dword ptr [esp + 0x30], ebx |  |  |  |
| 0x779e2b | 895c2438 | mov | dword ptr [esp + 0x38], ebx |  |  |  |
| 0x779e2f | 895c243c | mov | dword ptr [esp + 0x3c], ebx |  |  |  |
| 0x779e33 | c7442424041b7e00 | mov | dword ptr [esp + 0x24], 0x7e1b04 |  |  |  |
| 0x779e3b | e80045c9ff | call | 0x40e340 |  |  | call |
| 0x779e40 | 8d4c2454 | lea | ecx, [esp + 0x54] |  |  |  |
| 0x779e44 | c7442420fc1a7e00 | mov | dword ptr [esp + 0x20], 0x7e1afc |  |  |  |
| 0x779e4c | 53 | push | ebx |  |  |  |
| 0x779e4d | 51 | push | ecx |  |  |  |
| 0x779e4e | 8d4c241c | lea | ecx, [esp + 0x1c] |  |  |  |
| 0x779e52 | 895c2444 | mov | dword ptr [esp + 0x44], ebx |  |  |  |
| 0x779e56 | 895c2448 | mov | dword ptr [esp + 0x48], ebx |  |  |  |
| 0x779e5a | 895c244c | mov | dword ptr [esp + 0x4c], ebx |  |  |  |
| 0x779e5e | 885c2450 | mov | byte ptr [esp + 0x50], bl |  |  |  |
| 0x779e62 | 895c2454 | mov | dword ptr [esp + 0x54], ebx |  |  |  |
| 0x779e66 | 895c2458 | mov | dword ptr [esp + 0x58], ebx |  |  |  |
| 0x779e6a | c744241cf4a57e00 | mov | dword ptr [esp + 0x1c], 0x7ea5f4 |  |  |  |
| 0x779e72 | e899bbdaff | call | 0x525a10 |  |  | call |
| 0x779e77 | 8d4c2454 | lea | ecx, [esp + 0x54] |  |  |  |
| 0x779e7b | e84087cbff | call | 0x4325c0 |  |  | call |
| 0x779e80 | 8d4c2408 | lea | ecx, [esp + 8] |  |  |  |
| 0x779e84 | e897a70300 | call | 0x7b4620 |  |  | call |
| 0x779e89 | 8d4c240c | lea | ecx, [esp + 0xc] |  |  |  |
| 0x779e8d | 684ca18400 | push | 0x84a14c |  |  |  |
| 0x779e92 | e899a70300 | call | 0x7b4630 |  |  | call |
| 0x779e97 | 8d4c2410 | lea | ecx, [esp + 0x10] |  |  |  |
| 0x779e9b | 683ca18400 | push | 0x84a13c |  |  |  |
| 0x779ea0 | e88ba70300 | call | 0x7b4630 |  |  | call |
| 0x779ea5 | 8d542408 | lea | edx, [esp + 8] |  |  |  |
| 0x779ea9 | 8d442408 | lea | eax, [esp + 8] | Y |  |  |
| 0x779ead | 52 | push | edx |  |  |  |
| 0x779eae | 8d4c2410 | lea | ecx, [esp + 0x10] |  |  |  |
| 0x779eb2 | 50 | push | eax |  | Y |  |
| 0x779eb3 | 8d542418 | lea | edx, [esp + 0x18] |  |  |  |
| 0x779eb7 | 51 | push | ecx |  |  |  |
| 0x779eb8 | 52 | push | edx |  |  |  |
| 0x779eb9 | 8d4c2424 | lea | ecx, [esp + 0x24] |  |  |  |
| 0x779ebd | e83eeddaff | call | 0x528c00 |  |  | call |
| 0x779ec2 | 8d4c2410 | lea | ecx, [esp + 0x10] |  |  |  |
| 0x779ec6 | e825a80300 | call | 0x7b46f0 |  |  | call |
| 0x779ecb | 8d4c240c | lea | ecx, [esp + 0xc] |  |  |  |
| 0x779ecf | e81ca80300 | call | 0x7b46f0 |  |  | call |
| 0x779ed4 | 8d442408 | lea | eax, [esp + 8] | Y |  |  |
| 0x779ed8 | 8bce | mov | ecx, esi |  |  |  |
| 0x779eda | 50 | push | eax |  | Y |  |
| 0x779edb | e8b0a70300 | call | 0x7b4690 |  |  | call |
| 0x779ee0 | 8d4c2408 | lea | ecx, [esp + 8] |  |  |  |
| 0x779ee4 | e807a80300 | call | 0x7b46f0 |  |  | call |
| 0x779ee9 | 8d4c2414 | lea | ecx, [esp + 0x14] |  |  |  |
| 0x779eed | e8feb7daff | call | 0x5256f0 |  |  | call |
| 0x779ef2 | 8d4c2454 | lea | ecx, [esp + 0x54] |  |  |  |
| 0x779ef6 | c744245468167e00 | mov | dword ptr [esp + 0x54], 0x7e1668 |  |  |  |
| 0x779efe | e87d7ccbff | call | 0x431b80 |  |  | call |
| 0x779f03 | 8bc6 | mov | eax, esi | Y |  |  |
| 0x779f05 | 5e | pop | esi |  |  |  |
| 0x779f06 | 5b | pop | ebx |  |  |  |
| 0x779f07 | 81c4a4000000 | add | esp, 0xa4 |  |  |  |
| 0x779f0d | c3 | ret |  |  |  |  |

</details>

### 站点 11: call 0x00779f23

- 切片: 0x779f23..0x779f24; 指令 77 条; 停止: early_stop:ret@0x77a04c
- mov ecx,eax=0 mov [esp+X],eax=0 push eax=1
- 首个 eax 读: 0x779f34 +0x11
- 首个 eax 写: 0x00779f5a +0x37 mov eax, 0x7e1b0c ; unrelated_to_this=True
- jcc=2 FF-indirect=0 branch_merge=YES
- 首次不可判边界: jcc 0x779f36: 7522 jne 0x779f5a 跨过 0x779f38: 8d4c2450 lea ecx, [esp + 0x50]
- jcc/jmp 基本块边界及边界后 eax 状态:
  - 0x779f36: 7522 jne 0x779f5a
  - 0x779fc9: 745f je 0x77a02a
- E8 直接 / FF 间接调用:
  - 0x779f2f +0xc E8/direct target=0x431f10
  - 0x779f3c +0x19 E8/direct target=0x65d150
  - 0x779f45 +0x22 E8/direct target=0x4325c0
  - 0x779f55 +0x32 E8/direct target=0x47af10
  - 0x779f90 +0x6d E8/direct target=0x40e340
  - 0x779fc2 +0x9f E8/direct target=0x431f10
  - 0x779fd5 +0xb2 E8/direct target=0x525a10
  - 0x779fe3 +0xc0 E8/direct target=0x7b4630
  - 0x779ff1 +0xce E8/direct target=0x7b4630
  - 0x77a005 +0xe2 E8/direct target=0x5289e0
  - 0x77a00e +0xeb E8/direct target=0x7b46f0
  - 0x77a017 +0xf4 E8/direct target=0x7b46f0
  - 0x77a025 +0x102 E8/direct target=0x526420
  - 0x77a02e +0x10b E8/direct target=0x5256f0
  - 0x77a03f +0x11c E8/direct target=0x431b80
- eax 消费候选 -> +0x100 最近 call:
  - 0x77a000 push eax -> nearest 0x77a005 target=0x5289e0; verdict=other:0x5289e0; AF10_this_slot=none
- **分类: H3**

<details><summary>完整 0x300 线性反汇编 (addr | bytes | mnemonic | operands | W eax | R eax | kind)</summary>

| addr | bytes | mnemonic | operands | W eax | R eax | kind |
|---:|---|---|---|---|---|---|
| 0x779f23 | e8a80ad0ff | call | 0x47a9d0 |  |  | call |
| 0x779f28 | 33db | xor | ebx, ebx |  |  |  |
| 0x779f2a | 8d4c2450 | lea | ecx, [esp + 0x50] |  |  |  |
| 0x779f2e | 53 | push | ebx |  |  |  |
| 0x779f2f | e8dc7fcbff | call | 0x431f10 |  |  | call |
| 0x779f34 | 84c0 | test | al, al |  | Y |  |
| 0x779f36 | 7522 | jne | 0x779f5a |  |  | jcc |
| 0x779f38 | 8d4c2450 | lea | ecx, [esp + 0x50] |  |  |  |
| 0x779f3c | e80f32eeff | call | 0x65d150 |  |  | call |
| 0x779f41 | 8d4c2450 | lea | ecx, [esp + 0x50] |  |  |  |
| 0x779f45 | e87686cbff | call | 0x4325c0 |  |  | call |
| 0x779f4a | 8d4c2450 | lea | ecx, [esp + 0x50] |  |  |  |
| 0x779f4e | 6a01 | push | 1 |  |  |  |
| 0x779f50 | 688c9f8400 | push | 0x849f8c |  |  |  |
| 0x779f55 | e8b60fd0ff | call | 0x47af10 |  |  | call |
| 0x779f5a | b80c1b7e00 | mov | eax, 0x7e1b0c | Y |  |  |
| 0x779f5f | 8d4c2420 | lea | ecx, [esp + 0x20] |  |  |  |
| 0x779f63 | 89442420 | mov | dword ptr [esp + 0x20], eax |  | Y |  |
| 0x779f67 | 8944242c | mov | dword ptr [esp + 0x2c], eax |  | Y |  |
| 0x779f6b | 8d44242c | lea | eax, [esp + 0x2c] | Y |  |  |
| 0x779f6f | 895c2414 | mov | dword ptr [esp + 0x14], ebx |  |  |  |
| 0x779f73 | 50 | push | eax |  | Y |  |
| 0x779f74 | 895c241c | mov | dword ptr [esp + 0x1c], ebx |  |  |  |
| 0x779f78 | 895c2428 | mov | dword ptr [esp + 0x28], ebx |  |  |  |
| 0x779f7c | 895c242c | mov | dword ptr [esp + 0x2c], ebx |  |  |  |
| 0x779f80 | 895c2434 | mov | dword ptr [esp + 0x34], ebx |  |  |  |
| 0x779f84 | 895c2438 | mov | dword ptr [esp + 0x38], ebx |  |  |  |
| 0x779f88 | c7442420041b7e00 | mov | dword ptr [esp + 0x20], 0x7e1b04 |  |  |  |
| 0x779f90 | e8ab43c9ff | call | 0x40e340 |  |  | call |
| 0x779f95 | 8d4c2450 | lea | ecx, [esp + 0x50] |  |  |  |
| 0x779f99 | c744241cfc1a7e00 | mov | dword ptr [esp + 0x1c], 0x7e1afc |  |  |  |
| 0x779fa1 | 53 | push | ebx |  |  |  |
| 0x779fa2 | 895c243c | mov | dword ptr [esp + 0x3c], ebx |  |  |  |
| 0x779fa6 | 895c2440 | mov | dword ptr [esp + 0x40], ebx |  |  |  |
| 0x779faa | 895c2444 | mov | dword ptr [esp + 0x44], ebx |  |  |  |
| 0x779fae | 885c2448 | mov | byte ptr [esp + 0x48], bl |  |  |  |
| 0x779fb2 | 895c244c | mov | dword ptr [esp + 0x4c], ebx |  |  |  |
| 0x779fb6 | 895c2450 | mov | dword ptr [esp + 0x50], ebx |  |  |  |
| 0x779fba | c7442414f4a57e00 | mov | dword ptr [esp + 0x14], 0x7ea5f4 |  |  |  |
| 0x779fc2 | e8497fcbff | call | 0x431f10 |  |  | call |
| 0x779fc7 | 84c0 | test | al, al |  | Y |  |
| 0x779fc9 | 745f | je | 0x77a02a |  |  | jcc |
| 0x779fcb | 8d4c2450 | lea | ecx, [esp + 0x50] |  |  |  |
| 0x779fcf | 53 | push | ebx |  |  |  |
| 0x779fd0 | 51 | push | ecx |  |  |  |
| 0x779fd1 | 8d4c2418 | lea | ecx, [esp + 0x18] |  |  |  |
| 0x779fd5 | e836badaff | call | 0x525a10 |  |  | call |
| 0x779fda | 8d4c2408 | lea | ecx, [esp + 8] |  |  |  |
| 0x779fde | 684ca18400 | push | 0x84a14c |  |  |  |
| 0x779fe3 | e848a60300 | call | 0x7b4630 |  |  | call |
| 0x779fe8 | 8d4c240c | lea | ecx, [esp + 0xc] |  |  |  |
| 0x779fec | 683ca18400 | push | 0x84a13c |  |  |  |
| 0x779ff1 | e83aa60300 | call | 0x7b4630 |  |  | call |
| 0x779ff6 | 8d542408 | lea | edx, [esp + 8] |  |  |  |
| 0x779ffa | 8d44240c | lea | eax, [esp + 0xc] | Y |  |  |
| 0x779ffe | 56 | push | esi |  |  |  |
| 0x779fff | 52 | push | edx |  |  |  |
| 0x77a000 | 50 | push | eax |  | Y |  |
| 0x77a001 | 8d4c241c | lea | ecx, [esp + 0x1c] |  |  |  |
| 0x77a005 | e8d6e9daff | call | 0x5289e0 |  |  | call |
| 0x77a00a | 8d4c240c | lea | ecx, [esp + 0xc] |  |  |  |
| 0x77a00e | e8dda60300 | call | 0x7b46f0 |  |  | call |
| 0x77a013 | 8d4c2408 | lea | ecx, [esp + 8] |  |  |  |
| 0x77a017 | e8d4a60300 | call | 0x7b46f0 |  |  | call |
| 0x77a01c | 8d4c2450 | lea | ecx, [esp + 0x50] |  |  |  |
| 0x77a020 | 51 | push | ecx |  |  |  |
| 0x77a021 | 8d4c2414 | lea | ecx, [esp + 0x14] |  |  |  |
| 0x77a025 | e8f6c3daff | call | 0x526420 |  |  | call |
| 0x77a02a | 8d4c2410 | lea | ecx, [esp + 0x10] |  |  |  |
| 0x77a02e | e8bdb6daff | call | 0x5256f0 |  |  | call |
| 0x77a033 | 8d4c2450 | lea | ecx, [esp + 0x50] |  |  |  |
| 0x77a037 | c744245068167e00 | mov | dword ptr [esp + 0x50], 0x7e1668 |  |  |  |
| 0x77a03f | e83c7bcbff | call | 0x431b80 |  |  | call |
| 0x77a044 | 5e | pop | esi |  |  |  |
| 0x77a045 | 5b | pop | ebx |  |  |  |
| 0x77a046 | 81c4a0000000 | add | esp, 0xa0 |  |  |  |
| 0x77a04c | c3 | ret |  |  |  |  |

</details>

### 站点 12: call 0x0077a0f7

- 切片: 0x77a0f7..0x77a0fc; 指令 215 条; 停止: slice_end(0x300)
- mov ecx,eax=0 mov [esp+X],eax=0 push eax=13
- 首个 eax 读: 0x77a106 +0xf
- 首个 eax 写: 0x0077a13e +0x47 mov eax, 0x7e1b0c ; unrelated_to_this=True
- jcc=2 FF-indirect=0 branch_merge=YES
- 首次不可判边界: jcc 0x77a108: 7522 jne 0x77a12c 跨过 0x77a10a: 8d4c245c lea ecx, [esp + 0x5c]
- jcc/jmp 基本块边界及边界后 eax 状态:
  - 0x77a108: 7522 jne 0x77a12c
  - 0x77a138: 0f8435030000 je 0x77a473
- E8 直接 / FF 间接调用:
  - 0x77a101 +0xa E8/direct target=0x431f10
  - 0x77a10e +0x17 E8/direct target=0x65d150
  - 0x77a117 +0x20 E8/direct target=0x4325c0
  - 0x77a127 +0x30 E8/direct target=0x47af10
  - 0x77a131 +0x3a E8/direct target=0x431f10
  - 0x77a174 +0x7d E8/direct target=0x40e340
  - 0x77a1ab +0xb4 E8/direct target=0x525a10
  - 0x77a1b9 +0xc2 E8/direct target=0x7b4630
  - 0x77a1d0 +0xd9 E8/direct target=0x5289e0
  - 0x77a1d9 +0xe2 E8/direct target=0x7b46f0
  - 0x77a1e7 +0xf0 E8/direct target=0x7b4630
  - 0x77a1ff +0x108 E8/direct target=0x527640
  - 0x77a208 +0x111 E8/direct target=0x7b46f0
  - 0x77a216 +0x11f E8/direct target=0x7b4630
  - 0x77a22d +0x136 E8/direct target=0x5295a0
  - 0x77a236 +0x13f E8/direct target=0x7b46f0
  - 0x77a244 +0x14d E8/direct target=0x7b4630
  - 0x77a25c +0x165 E8/direct target=0x527640
  - 0x77a265 +0x16e E8/direct target=0x7b46f0
  - 0x77a273 +0x17c E8/direct target=0x7b4630
  - 0x77a28b +0x194 E8/direct target=0x527640
  - 0x77a294 +0x19d E8/direct target=0x7b46f0
  - 0x77a2a2 +0x1ab E8/direct target=0x7b4630
  - 0x77a2ba +0x1c3 E8/direct target=0x527640
  - 0x77a2c3 +0x1cc E8/direct target=0x7b46f0
  - 0x77a2d1 +0x1da E8/direct target=0x7b4630
  - 0x77a2e9 +0x1f2 E8/direct target=0x527640
  - 0x77a2f2 +0x1fb E8/direct target=0x7b46f0
  - 0x77a300 +0x209 E8/direct target=0x7b4630
  - 0x77a318 +0x221 E8/direct target=0x527640
  - 0x77a321 +0x22a E8/direct target=0x7b46f0
  - 0x77a32f +0x238 E8/direct target=0x7b4630
  - 0x77a347 +0x250 E8/direct target=0x527640
  - 0x77a350 +0x259 E8/direct target=0x7b46f0
  - 0x77a35e +0x267 E8/direct target=0x7b4630
  - 0x77a376 +0x27f E8/direct target=0x527640
  - 0x77a37f +0x288 E8/direct target=0x7b46f0
  - 0x77a38d +0x296 E8/direct target=0x7b4630
  - 0x77a3a4 +0x2ad E8/direct target=0x5295a0
  - 0x77a3ad +0x2b6 E8/direct target=0x7b46f0
  - 0x77a3b6 +0x2bf E8/direct target=0x7b4620
  - 0x77a3c2 +0x2cb E8/direct target=0x779230
  - 0x77a3d0 +0x2d9 E8/direct target=0x7b4630
  - 0x77a3e8 +0x2f1 E8/direct target=0x5289e0
  - 0x77a3f1 +0x2fa E8/direct target=0x7b46f0
- eax 消费候选 -> +0x100 最近 call:
  - 0x77a157 push eax -> nearest 0x77a174 target=0x40e340; verdict=other:0x40e340; AF10_this_slot=none
  - 0x77a1ca push eax -> nearest 0x77a1d0 target=0x5289e0; verdict=other:0x5289e0; AF10_this_slot=none
  - 0x77a1f9 push eax -> nearest 0x77a1ff target=0x527640; verdict=other:0x527640; AF10_this_slot=none
  - 0x77a227 push eax -> nearest 0x77a22d target=0x5295a0; verdict=other:0x5295a0; AF10_this_slot=none
  - 0x77a256 push eax -> nearest 0x77a25c target=0x527640; verdict=other:0x527640; AF10_this_slot=none
  - 0x77a285 push eax -> nearest 0x77a28b target=0x527640; verdict=other:0x527640; AF10_this_slot=none
  - 0x77a2b4 push eax -> nearest 0x77a2ba target=0x527640; verdict=other:0x527640; AF10_this_slot=none
  - 0x77a2e3 push eax -> nearest 0x77a2e9 target=0x527640; verdict=other:0x527640; AF10_this_slot=none
  - 0x77a312 push eax -> nearest 0x77a318 target=0x527640; verdict=other:0x527640; AF10_this_slot=none
  - 0x77a341 push eax -> nearest 0x77a347 target=0x527640; verdict=other:0x527640; AF10_this_slot=none
  - 0x77a370 push eax -> nearest 0x77a376 target=0x527640; verdict=other:0x527640; AF10_this_slot=none
  - 0x77a39e push eax -> nearest 0x77a3a4 target=0x5295a0; verdict=other:0x5295a0; AF10_this_slot=none
  - 0x77a3e2 push eax -> nearest 0x77a3e8 target=0x5289e0; verdict=other:0x5289e0; AF10_this_slot=none
- **分类: H3**

<details><summary>完整 0x300 线性反汇编 (addr | bytes | mnemonic | operands | W eax | R eax | kind)</summary>

| addr | bytes | mnemonic | operands | W eax | R eax | kind |
|---:|---|---|---|---|---|---|
| 0x77a0f7 | e8d408d0ff | call | 0x47a9d0 |  |  | call |
| 0x77a0fc | 53 | push | ebx |  |  |  |
| 0x77a0fd | 8d4c2460 | lea | ecx, [esp + 0x60] |  |  |  |
| 0x77a101 | e80a7ecbff | call | 0x431f10 |  |  | call |
| 0x77a106 | 84c0 | test | al, al |  | Y |  |
| 0x77a108 | 7522 | jne | 0x77a12c |  |  | jcc |
| 0x77a10a | 8d4c245c | lea | ecx, [esp + 0x5c] |  |  |  |
| 0x77a10e | e83d30eeff | call | 0x65d150 |  |  | call |
| 0x77a113 | 8d4c245c | lea | ecx, [esp + 0x5c] |  |  |  |
| 0x77a117 | e8a484cbff | call | 0x4325c0 |  |  | call |
| 0x77a11c | 6a01 | push | 1 |  |  |  |
| 0x77a11e | 688c9f8400 | push | 0x849f8c |  |  |  |
| 0x77a123 | 8d4c2464 | lea | ecx, [esp + 0x64] |  |  |  |
| 0x77a127 | e8e40dd0ff | call | 0x47af10 |  |  | call |
| 0x77a12c | 53 | push | ebx |  |  |  |
| 0x77a12d | 8d4c2460 | lea | ecx, [esp + 0x60] |  |  |  |
| 0x77a131 | e8da7dcbff | call | 0x431f10 |  |  | call |
| 0x77a136 | 84c0 | test | al, al |  | Y |  |
| 0x77a138 | 0f8435030000 | je | 0x77a473 |  |  | jcc |
| 0x77a13e | b80c1b7e00 | mov | eax, 0x7e1b0c | Y |  |  |
| 0x77a143 | 8d4c2424 | lea | ecx, [esp + 0x24] |  |  |  |
| 0x77a147 | 89442424 | mov | dword ptr [esp + 0x24], eax |  | Y |  |
| 0x77a14b | 89442430 | mov | dword ptr [esp + 0x30], eax |  | Y |  |
| 0x77a14f | 8d442430 | lea | eax, [esp + 0x30] | Y |  |  |
| 0x77a153 | 895c2418 | mov | dword ptr [esp + 0x18], ebx |  |  |  |
| 0x77a157 | 50 | push | eax |  | Y |  |
| 0x77a158 | 895c2420 | mov | dword ptr [esp + 0x20], ebx |  |  |  |
| 0x77a15c | 895c242c | mov | dword ptr [esp + 0x2c], ebx |  |  |  |
| 0x77a160 | 895c2430 | mov | dword ptr [esp + 0x30], ebx |  |  |  |
| 0x77a164 | 895c2438 | mov | dword ptr [esp + 0x38], ebx |  |  |  |
| 0x77a168 | 895c243c | mov | dword ptr [esp + 0x3c], ebx |  |  |  |
| 0x77a16c | c7442424041b7e00 | mov | dword ptr [esp + 0x24], 0x7e1b04 |  |  |  |
| 0x77a174 | e8c741c9ff | call | 0x40e340 |  |  | call |
| 0x77a179 | 8d4c245c | lea | ecx, [esp + 0x5c] |  |  |  |
| 0x77a17d | 53 | push | ebx |  |  |  |
| 0x77a17e | 51 | push | ecx |  |  |  |
| 0x77a17f | 8d4c241c | lea | ecx, [esp + 0x1c] |  |  |  |
| 0x77a183 | c7442428fc1a7e00 | mov | dword ptr [esp + 0x28], 0x7e1afc |  |  |  |
| 0x77a18b | 895c2444 | mov | dword ptr [esp + 0x44], ebx |  |  |  |
| 0x77a18f | 895c2448 | mov | dword ptr [esp + 0x48], ebx |  |  |  |
| 0x77a193 | 895c244c | mov | dword ptr [esp + 0x4c], ebx |  |  |  |
| 0x77a197 | 885c2450 | mov | byte ptr [esp + 0x50], bl |  |  |  |
| 0x77a19b | 895c2454 | mov | dword ptr [esp + 0x54], ebx |  |  |  |
| 0x77a19f | 895c2458 | mov | dword ptr [esp + 0x58], ebx |  |  |  |
| 0x77a1a3 | c744241cf4a57e00 | mov | dword ptr [esp + 0x1c], 0x7ea5f4 |  |  |  |
| 0x77a1ab | e860b8daff | call | 0x525a10 |  |  | call |
| 0x77a1b0 | 68849f8400 | push | 0x849f84 |  |  |  |
| 0x77a1b5 | 8d4c240c | lea | ecx, [esp + 0xc] |  |  |  |
| 0x77a1b9 | e872a40300 | call | 0x7b4630 |  |  | call |
| 0x77a1be | 8d560c | lea | edx, [esi + 0xc] |  |  |  |
| 0x77a1c1 | 8d442408 | lea | eax, [esp + 8] | Y |  |  |
| 0x77a1c5 | 52 | push | edx |  |  |  |
| 0x77a1c6 | 8d4c2410 | lea | ecx, [esp + 0x10] |  |  |  |
| 0x77a1ca | 50 | push | eax |  | Y |  |
| 0x77a1cb | 51 | push | ecx |  |  |  |
| 0x77a1cc | 8d4c2420 | lea | ecx, [esp + 0x20] |  |  |  |
| 0x77a1d0 | e80be8daff | call | 0x5289e0 |  |  | call |
| 0x77a1d5 | 8d4c2408 | lea | ecx, [esp + 8] |  |  |  |
| 0x77a1d9 | e812a50300 | call | 0x7b46f0 |  |  | call |
| 0x77a1de | 687c9f8400 | push | 0x849f7c |  |  |  |
| 0x77a1e3 | 8d4c240c | lea | ecx, [esp + 0xc] |  |  |  |
| 0x77a1e7 | e844a40300 | call | 0x7b4630 |  |  | call |
| 0x77a1ec | 8b5610 | mov | edx, dword ptr [esi + 0x10] |  |  |  |
| 0x77a1ef | 53 | push | ebx |  |  |  |
| 0x77a1f0 | 8d44240c | lea | eax, [esp + 0xc] | Y |  |  |
| 0x77a1f4 | 52 | push | edx |  |  |  |
| 0x77a1f5 | 8d4c2414 | lea | ecx, [esp + 0x14] |  |  |  |
| 0x77a1f9 | 50 | push | eax |  | Y |  |
| 0x77a1fa | 51 | push | ecx |  |  |  |
| 0x77a1fb | 8d4c2424 | lea | ecx, [esp + 0x24] |  |  |  |
| 0x77a1ff | e83cd4daff | call | 0x527640 |  |  | call |
| 0x77a204 | 8d4c2408 | lea | ecx, [esp + 8] |  |  |  |
| 0x77a208 | e8e3a40300 | call | 0x7b46f0 |  |  | call |
| 0x77a20d | 68cc9f8400 | push | 0x849fcc |  |  |  |
| 0x77a212 | 8d4c240c | lea | ecx, [esp + 0xc] |  |  |  |
| 0x77a216 | e815a40300 | call | 0x7b4630 |  |  | call |
| 0x77a21b | 8a5614 | mov | dl, byte ptr [esi + 0x14] |  |  |  |
| 0x77a21e | 8d442408 | lea | eax, [esp + 8] | Y |  |  |
| 0x77a222 | 52 | push | edx |  |  |  |
| 0x77a223 | 8d4c2410 | lea | ecx, [esp + 0x10] |  |  |  |
| 0x77a227 | 50 | push | eax |  | Y |  |
| 0x77a228 | 51 | push | ecx |  |  |  |
| 0x77a229 | 8d4c2420 | lea | ecx, [esp + 0x20] |  |  |  |
| 0x77a22d | e86ef3daff | call | 0x5295a0 |  |  | call |
| 0x77a232 | 8d4c2408 | lea | ecx, [esp + 8] |  |  |  |
| 0x77a236 | e8b5a40300 | call | 0x7b46f0 |  |  | call |
| 0x77a23b | 684c4d8200 | push | 0x824d4c |  |  |  |
| 0x77a240 | 8d4c240c | lea | ecx, [esp + 0xc] |  |  |  |
| 0x77a244 | e8e7a30300 | call | 0x7b4630 |  |  | call |
| 0x77a249 | 8b561c | mov | edx, dword ptr [esi + 0x1c] |  |  |  |
| 0x77a24c | 53 | push | ebx |  |  |  |
| 0x77a24d | 8d44240c | lea | eax, [esp + 0xc] | Y |  |  |
| 0x77a251 | 52 | push | edx |  |  |  |
| 0x77a252 | 8d4c2414 | lea | ecx, [esp + 0x14] |  |  |  |
| 0x77a256 | 50 | push | eax |  | Y |  |
| 0x77a257 | 51 | push | ecx |  |  |  |
| 0x77a258 | 8d4c2424 | lea | ecx, [esp + 0x24] |  |  |  |
| 0x77a25c | e8dfd3daff | call | 0x527640 |  |  | call |
| 0x77a261 | 8d4c2408 | lea | ecx, [esp + 8] |  |  |  |
| 0x77a265 | e886a40300 | call | 0x7b46f0 |  |  | call |
| 0x77a26a | 6838b18100 | push | 0x81b138 |  |  |  |
| 0x77a26f | 8d4c240c | lea | ecx, [esp + 0xc] |  |  |  |
| 0x77a273 | e8b8a30300 | call | 0x7b4630 |  |  | call |
| 0x77a278 | 8b5620 | mov | edx, dword ptr [esi + 0x20] |  |  |  |
| 0x77a27b | 53 | push | ebx |  |  |  |
| 0x77a27c | 8d44240c | lea | eax, [esp + 0xc] | Y |  |  |
| 0x77a280 | 52 | push | edx |  |  |  |
| 0x77a281 | 8d4c2414 | lea | ecx, [esp + 0x14] |  |  |  |
| 0x77a285 | 50 | push | eax |  | Y |  |
| 0x77a286 | 51 | push | ecx |  |  |  |
| 0x77a287 | 8d4c2424 | lea | ecx, [esp + 0x24] |  |  |  |
| 0x77a28b | e8b0d3daff | call | 0x527640 |  |  | call |
| 0x77a290 | 8d4c2408 | lea | ecx, [esp + 8] |  |  |  |
| 0x77a294 | e857a40300 | call | 0x7b46f0 |  |  | call |
| 0x77a299 | 68c49f8400 | push | 0x849fc4 |  |  |  |
| 0x77a29e | 8d4c240c | lea | ecx, [esp + 0xc] |  |  |  |
| 0x77a2a2 | e889a30300 | call | 0x7b4630 |  |  | call |
| 0x77a2a7 | 8b5624 | mov | edx, dword ptr [esi + 0x24] |  |  |  |
| 0x77a2aa | 53 | push | ebx |  |  |  |
| 0x77a2ab | 8d44240c | lea | eax, [esp + 0xc] | Y |  |  |
| 0x77a2af | 52 | push | edx |  |  |  |
| 0x77a2b0 | 8d4c2414 | lea | ecx, [esp + 0x14] |  |  |  |
| 0x77a2b4 | 50 | push | eax |  | Y |  |
| 0x77a2b5 | 51 | push | ecx |  |  |  |
| 0x77a2b6 | 8d4c2424 | lea | ecx, [esp + 0x24] |  |  |  |
| 0x77a2ba | e881d3daff | call | 0x527640 |  |  | call |
| 0x77a2bf | 8d4c2408 | lea | ecx, [esp + 8] |  |  |  |
| 0x77a2c3 | e828a40300 | call | 0x7b46f0 |  |  | call |
| 0x77a2c8 | 68a8398400 | push | 0x8439a8 |  |  |  |
| 0x77a2cd | 8d4c240c | lea | ecx, [esp + 0xc] |  |  |  |
| 0x77a2d1 | e85aa30300 | call | 0x7b4630 |  |  | call |
| 0x77a2d6 | 8b5628 | mov | edx, dword ptr [esi + 0x28] |  |  |  |
| 0x77a2d9 | 53 | push | ebx |  |  |  |
| 0x77a2da | 8d44240c | lea | eax, [esp + 0xc] | Y |  |  |
| 0x77a2de | 52 | push | edx |  |  |  |
| 0x77a2df | 8d4c2414 | lea | ecx, [esp + 0x14] |  |  |  |
| 0x77a2e3 | 50 | push | eax |  | Y |  |
| 0x77a2e4 | 51 | push | ecx |  |  |  |
| 0x77a2e5 | 8d4c2424 | lea | ecx, [esp + 0x24] |  |  |  |
| 0x77a2e9 | e852d3daff | call | 0x527640 |  |  | call |
| 0x77a2ee | 8d4c2408 | lea | ecx, [esp + 8] |  |  |  |
| 0x77a2f2 | e8f9a30300 | call | 0x7b46f0 |  |  | call |
| 0x77a2f7 | 68bc9f8400 | push | 0x849fbc |  |  |  |
| 0x77a2fc | 8d4c240c | lea | ecx, [esp + 0xc] |  |  |  |
| 0x77a300 | e82ba30300 | call | 0x7b4630 |  |  | call |
| 0x77a305 | 8b562c | mov | edx, dword ptr [esi + 0x2c] |  |  |  |
| 0x77a308 | 53 | push | ebx |  |  |  |
| 0x77a309 | 8d44240c | lea | eax, [esp + 0xc] | Y |  |  |
| 0x77a30d | 52 | push | edx |  |  |  |
| 0x77a30e | 8d4c2414 | lea | ecx, [esp + 0x14] |  |  |  |
| 0x77a312 | 50 | push | eax |  | Y |  |
| 0x77a313 | 51 | push | ecx |  |  |  |
| 0x77a314 | 8d4c2424 | lea | ecx, [esp + 0x24] |  |  |  |
| 0x77a318 | e823d3daff | call | 0x527640 |  |  | call |
| 0x77a31d | 8d4c2408 | lea | ecx, [esp + 8] |  |  |  |
| 0x77a321 | e8caa30300 | call | 0x7b46f0 |  |  | call |
| 0x77a326 | 68b49f8400 | push | 0x849fb4 |  |  |  |
| 0x77a32b | 8d4c240c | lea | ecx, [esp + 0xc] |  |  |  |
| 0x77a32f | e8fca20300 | call | 0x7b4630 |  |  | call |
| 0x77a334 | 8b5630 | mov | edx, dword ptr [esi + 0x30] |  |  |  |
| 0x77a337 | 53 | push | ebx |  |  |  |
| 0x77a338 | 8d44240c | lea | eax, [esp + 0xc] | Y |  |  |
| 0x77a33c | 52 | push | edx |  |  |  |
| 0x77a33d | 8d4c2414 | lea | ecx, [esp + 0x14] |  |  |  |
| 0x77a341 | 50 | push | eax |  | Y |  |
| 0x77a342 | 51 | push | ecx |  |  |  |
| 0x77a343 | 8d4c2424 | lea | ecx, [esp + 0x24] |  |  |  |
| 0x77a347 | e8f4d2daff | call | 0x527640 |  |  | call |
| 0x77a34c | 8d4c2408 | lea | ecx, [esp + 8] |  |  |  |
| 0x77a350 | e89ba30300 | call | 0x7b46f0 |  |  | call |
| 0x77a355 | 68a89f8400 | push | 0x849fa8 |  |  |  |
| 0x77a35a | 8d4c240c | lea | ecx, [esp + 0xc] |  |  |  |
| 0x77a35e | e8cda20300 | call | 0x7b4630 |  |  | call |
| 0x77a363 | 8b5634 | mov | edx, dword ptr [esi + 0x34] |  |  |  |
| 0x77a366 | 53 | push | ebx |  |  |  |
| 0x77a367 | 8d44240c | lea | eax, [esp + 0xc] | Y |  |  |
| 0x77a36b | 52 | push | edx |  |  |  |
| 0x77a36c | 8d4c2414 | lea | ecx, [esp + 0x14] |  |  |  |
| 0x77a370 | 50 | push | eax |  | Y |  |
| 0x77a371 | 51 | push | ecx |  |  |  |
| 0x77a372 | 8d4c2424 | lea | ecx, [esp + 0x24] |  |  |  |
| 0x77a376 | e8c5d2daff | call | 0x527640 |  |  | call |
| 0x77a37b | 8d4c2408 | lea | ecx, [esp + 8] |  |  |  |
| 0x77a37f | e86ca30300 | call | 0x7b46f0 |  |  | call |
| 0x77a384 | 689c9f8400 | push | 0x849f9c |  |  |  |
| 0x77a389 | 8d4c240c | lea | ecx, [esp + 0xc] |  |  |  |
| 0x77a38d | e89ea20300 | call | 0x7b4630 |  |  | call |
| 0x77a392 | 8a5638 | mov | dl, byte ptr [esi + 0x38] |  |  |  |
| 0x77a395 | 8d442408 | lea | eax, [esp + 8] | Y |  |  |
| 0x77a399 | 52 | push | edx |  |  |  |
| 0x77a39a | 8d4c2410 | lea | ecx, [esp + 0x10] |  |  |  |
| 0x77a39e | 50 | push | eax |  | Y |  |
| 0x77a39f | 51 | push | ecx |  |  |  |
| 0x77a3a0 | 8d4c2420 | lea | ecx, [esp + 0x20] |  |  |  |
| 0x77a3a4 | e8f7f1daff | call | 0x5295a0 |  |  | call |
| 0x77a3a9 | 8d4c2408 | lea | ecx, [esp + 8] |  |  |  |
| 0x77a3ad | e83ea30300 | call | 0x7b46f0 |  |  | call |
| 0x77a3b2 | 8d4c2410 | lea | ecx, [esp + 0x10] |  |  |  |
| 0x77a3b6 | e865a20300 | call | 0x7b4620 |  |  | call |
| 0x77a3bb | 8d542410 | lea | edx, [esp + 0x10] |  |  |  |
| 0x77a3bf | 8d4e3c | lea | ecx, [esi + 0x3c] |  |  |  |
| 0x77a3c2 | e869eeffff | call | 0x779230 |  |  | call |
| 0x77a3c7 | 68709f8400 | push | 0x849f70 |  |  |  |
| 0x77a3cc | 8d4c240c | lea | ecx, [esp + 0xc] |  |  |  |
| 0x77a3d0 | e85ba20300 | call | 0x7b4630 |  |  | call |
| 0x77a3d5 | 8d542410 | lea | edx, [esp + 0x10] |  |  |  |
| 0x77a3d9 | 8d442408 | lea | eax, [esp + 8] | Y |  |  |
| 0x77a3dd | 52 | push | edx |  |  |  |
| 0x77a3de | 8d4c2410 | lea | ecx, [esp + 0x10] |  |  |  |
| 0x77a3e2 | 50 | push | eax |  | Y |  |
| 0x77a3e3 | 51 | push | ecx |  |  |  |
| 0x77a3e4 | 8d4c2420 | lea | ecx, [esp + 0x20] |  |  |  |
| 0x77a3e8 | e8f3e5daff | call | 0x5289e0 |  |  | call |
| 0x77a3ed | 8d4c2408 | lea | ecx, [esp + 8] |  |  |  |
| 0x77a3f1 | e8faa20300 | call | 0x7b46f0 |  |  | call |

</details>

## 4. 结论表

| idx | call VA | 分类 | 首次不可判地址:指令 | 首个 eax 写 (unrelated) | 消费候选/最近 call 判定 | 停止原因 | 静态可判/不可判分界 |
|---:|---:|:--:|---|---|---|---|---|
| 0 | 0x764a33 | H2 | 0x764a46 je 0x764b0b | 0x00764a66 +0x33 lea eax, [esp + 0x28] / True | none | early_stop:ret@0x764b0a | 不可判@0x764a46 |
| 1 | 0x764daa | H3 | 0x764dbd je 0x764f0a | 0x00764dd4 +0x2a lea eax, [esp + 0x74] / True | other:0x5278f0;other:0x7b4630;other:0x7b4630;other:0x7b4ed0;other:0x5278f0;other:0x5278f0;other:0x5278f0 | early_stop:ret@0x764f27 | 不可判@0x764dbd |
| 2 | 0x778756 | H3 | 0x778767 jne 0x77878b | none / False | other:0x40e340;other:0x526810;other:0x528c00;other:0x5278f0;other:0x528c00;other:0x528c00;other:0x735120;other:0x7b7600;other:0x779690 | early_stop:ret@0x778a1c | 不可判@0x778767 |
| 3 | 0x778a3d | H3 | 0x778a53 jne 0x778a80 | none / False | none | early_stop:ret@0x778aba | 不可判@0x778a53 |
| 4 | 0x779740 | H2 | 0x779753 jne 0x779770 | 0x00779766 +0x26 xor al, al / True | none | early_stop:ret@0x77976f | 不可判@0x779753 |
| 5 | 0x779843 | H2 | 0x779856 jne 0x77987a | 0x0077987a +0x37 mov eax, 0x7e1b0c / True | none | early_stop:ret@0x77993e | 不可判@0x779856 |
| 6 | 0x779950 | H2 | 0x779963 jne 0x779980 | 0x00779976 +0x26 xor al, al / True | none | early_stop:ret@0x77997f | 不可判@0x779963 |
| 7 | 0x779a53 | H2 | 0x779a66 jne 0x779a8a | 0x00779a8a +0x37 mov eax, 0x7e1b0c / True | none | early_stop:ret@0x779b4e | 不可判@0x779a66 |
| 8 | 0x779b63 | H3 | 0x779b76 jne 0x779b85 | 0x00779b85 +0x22 mov eax, 0x7e1b0c / True | other:0x528c00;other:0x7b4690 | early_stop:ret@0x779c8d | 不可判@0x779b76 |
| 9 | 0x779ca3 | H3 | 0x779cb6 jne 0x779cda | 0x00779cda +0x37 mov eax, 0x7e1b0c / True | other:0x5289e0 | early_stop:ret@0x779dcc | 不可判@0x779cb6 |
| 10 | 0x779de3 | H3 | 0x779df6 jne 0x779e05 | 0x00779e05 +0x22 mov eax, 0x7e1b0c / True | other:0x528c00;other:0x7b4690 | early_stop:ret@0x779f0d | 不可判@0x779df6 |
| 11 | 0x779f23 | H3 | 0x779f36 jne 0x779f5a | 0x00779f5a +0x37 mov eax, 0x7e1b0c / True | other:0x5289e0 | early_stop:ret@0x77a04c | 不可判@0x779f36 |
| 12 | 0x77a0f7 | H3 | 0x77a108 jne 0x77a12c | 0x0077a13e +0x47 mov eax, 0x7e1b0c / True | other:0x40e340;other:0x5289e0;other:0x527640;other:0x5295a0;other:0x527640;other:0x527640;other:0x527640;other:0x527640;other:0x527640;other:0x527640;other:0x527640;other:0x5295a0;other:0x5289e0 | slice_end(0x300) | 不可判@0x77a108 |

聚合 (0x300): H1=0 / H2=5 / H3=8 (总 13)

R426 的 8 个 H3 站点在 0x300 窗口: 编号 [1, 2, 3, 8, 9, 10, 11, 12]
其中 H1=0 / H2=0 / H3=8
禁止强行闭合：所有 branch_merge 站点保留 H3 并给出首次不可判地址，不按调用约定推测。

## 5. 正反控 (同命令输出)

### 正控 0x47a9e9
- 字节: `e8220400008bc65ec204009090909090`
  - 0x47a9e9: e822040000 call 0x47ae10
  - 0x47a9ee: 8bc6 mov eax, esi
  - 0x47a9f0: 5e pop esi
  - 0x47a9f1: c20400 ret 4
  - 0x47a9f4: 90 nop
  - 0x47a9f5: 90 nop
- 首指令 call 目标=0x47ae10 (期望 0x47ae10) -> PASS
- 后续 mov eax,esi: 0x47a9ee: 8bc6 mov eax, esi

### 反控1 错锚 0x47a9d1
- 0x47a9d0 字节: `568bf1e84871fbff`
- 0x47a9d1 字节: `8bf1e84871fbff8b`
- 解码: 0x47a9d1: 8bf1 mov esi, ecx -> 非 E8 call 起点: PASS
- 0x47a9d1=TARGET+1, 仅作错锚控制, 不采信。

### 反控2 nop/int3 填充区
- 区间 0x7df781..0x7df7a1 字节(0xcc): `cccccccccccccccccccccccccccccccc`
- 指令 32 条, eax 读计数=0 -> PASS
- 仅作控制, 不采信。

## 6. 回填占位字段

| 字段 | 值 |
|---|---|
| 实际轮数 | 28轮/4.82min/NO |
| 脚本实测耗时(秒) | 4.09 |
| 是否 OVERTIME | 28轮/4.82min/NO |
| 主会话复算结论 | 28轮/4.82min/NO |

