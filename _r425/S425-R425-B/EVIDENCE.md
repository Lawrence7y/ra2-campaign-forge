# S425-R425-B 静态证据

- 文件: `/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe`
- 大小: 4825360 字节
- sha256 实测: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- sha256 期望: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- sha256 校验: **PASS**
- ImageBase: 0x400000
- capstone: 5.0.7 / pefile: 2024.8.26

## 段表 (pefile)

| Name | VA(start) | VSize | RawPtr | RawSize |
|---|---|---|---|---|
| .text | 0x00401000 | 0x3df38d | 0x1000 | 0x3e0000 |
| .rdata | 0x007e1000 | 0x30074 | 0x3e1000 | 0x31000 |
| .data | 0x00812000 | 0x367be4 | 0x412000 | 0x6c000 |
| .rsrc | 0x00b7a000 | 0x18128 | 0x47e000 | 0x19000 |
| .detour | 0x00b93000 | 0x2718 | 0x497000 | 0x3000 |

.text VA=0x401000 raw=[0x1000,0x3e1000) size=0x3e0000

## 1. 0x47ae10 入口->ret 逐指令反汇编 (窗口 0x300B, 单函数 detail=True)

函数文件偏移: 0x7ae10

| # | VA | Bytes | Mnem | Operands | 标记 |
|---|---|---|---|---|---|
| 1 | 0x47ae10 | 8b442404 | mov | eax, dword ptr [esp + 4] |  |
| 2 | 0x47ae14 | 81ec04010000 | sub | esp, 0x104 |  |
| 3 | 0x47ae1a | 53 | push | ebx |  |
| 4 | 0x47ae1b | 55 | push | ebp |  |
| 5 | 0x47ae1c | 56 | push | esi |  |
| 6 | 0x47ae1d | 57 | push | edi |  |
| 7 | 0x47ae1e | 8bd9 | mov | ebx, ecx |  |
| 8 | 0x47ae20 | 50 | push | eax |  |
| 9 | 0x47ae21 | e85a70fbff | call | 0x431e80 | CALL_E8 |
| 10 | 0x47ae26 | 8a4354 | mov | al, byte ptr [ebx + 0x54] |  |
| 11 | 0x47ae29 | 84c0 | test | al, al |  |
| 12 | 0x47ae2b | 0f85bf000000 | jne | 0x47aef0 |  |
| 13 | 0x47ae31 | a110e48900 | mov | eax, dword ptr [0x89e410] |  |
| 14 | 0x47ae36 | 85c0 | test | eax, eax |  |
| 15 | 0x47ae38 | 0f84b2000000 | je | 0x47aef0 |  |
| 16 | 0x47ae3e | 6a00 | push | 0 |  |
| 17 | 0x47ae40 | 8bcb | mov | ecx, ebx |  |
| 18 | 0x47ae42 | e8c970fbff | call | 0x431f10 | CALL_E8 |
| 19 | 0x47ae47 | 84c0 | test | al, al |  |
| 20 | 0x47ae49 | 0f85a1000000 | jne | 0x47aef0 |  |
| 21 | 0x47ae4f | 8b2d10e48900 | mov | ebp, dword ptr [0x89e410] |  |
| 22 | 0x47ae55 | 85ed | test | ebp, ebp |  |
| 23 | 0x47ae57 | 7474 | je | 0x47aecd |  |
| 24 | 0x47ae59 | 8b7d04 | mov | edi, dword ptr [ebp + 4] |  |
| 25 | 0x47ae5c | 83c9ff | or | ecx, 0xffffffff |  |
| 26 | 0x47ae5f | 33c0 | xor | eax, eax |  |
| 27 | 0x47ae61 | 8d542410 | lea | edx, [esp + 0x10] |  |
| 28 | 0x47ae65 | f2ae | repne scasb | al, byte ptr es:[edi] |  |
| 29 | 0x47ae67 | f7d1 | not | ecx |  |
| 30 | 0x47ae69 | 2bf9 | sub | edi, ecx |  |
| 31 | 0x47ae6b | 8bc1 | mov | eax, ecx |  |
| 32 | 0x47ae6d | 8bf7 | mov | esi, edi |  |
| 33 | 0x47ae6f | 8bfa | mov | edi, edx |  |
| 34 | 0x47ae71 | 8d542410 | lea | edx, [esp + 0x10] |  |
| 35 | 0x47ae75 | c1e902 | shr | ecx, 2 |  |
| 36 | 0x47ae78 | f3a5 | rep movsd | dword ptr es:[edi], dword ptr [esi] | MEM[esi]R |
| 37 | 0x47ae7a | 8bc8 | mov | ecx, eax |  |
| 38 | 0x47ae7c | 33c0 | xor | eax, eax |  |
| 39 | 0x47ae7e | 83e103 | and | ecx, 3 |  |
| 40 | 0x47ae81 | f3a4 | rep movsb | byte ptr es:[edi], byte ptr [esi] | MEM[esi]R |
| 41 | 0x47ae83 | 8bbc2418010000 | mov | edi, dword ptr [esp + 0x118] |  |
| 42 | 0x47ae8a | 83c9ff | or | ecx, 0xffffffff |  |
| 43 | 0x47ae8d | f2ae | repne scasb | al, byte ptr es:[edi] |  |
| 44 | 0x47ae8f | f7d1 | not | ecx |  |
| 45 | 0x47ae91 | 2bf9 | sub | edi, ecx |  |
| 46 | 0x47ae93 | 8bf7 | mov | esi, edi |  |
| 47 | 0x47ae95 | 8bfa | mov | edi, edx |  |
| 48 | 0x47ae97 | 8bd1 | mov | edx, ecx |  |
| 49 | 0x47ae99 | 83c9ff | or | ecx, 0xffffffff |  |
| 50 | 0x47ae9c | f2ae | repne scasb | al, byte ptr es:[edi] |  |
| 51 | 0x47ae9e | 8bca | mov | ecx, edx |  |
| 52 | 0x47aea0 | 4f | dec | edi |  |
| 53 | 0x47aea1 | c1e902 | shr | ecx, 2 |  |
| 54 | 0x47aea4 | f3a5 | rep movsd | dword ptr es:[edi], dword ptr [esi] | MEM[esi]R |
| 55 | 0x47aea6 | 8bca | mov | ecx, edx |  |
| 56 | 0x47aea8 | 8d442410 | lea | eax, [esp + 0x10] |  |
| 57 | 0x47aeac | 83e103 | and | ecx, 3 |  |
| 58 | 0x47aeaf | 50 | push | eax |  |
| 59 | 0x47aeb0 | f3a4 | rep movsb | byte ptr es:[edi], byte ptr [esi] | MEM[esi]R |
| 60 | 0x47aeb2 | 8bcb | mov | ecx, ebx |  |
| 61 | 0x47aeb4 | e8c76ffbff | call | 0x431e80 | CALL_E8 |
| 62 | 0x47aeb9 | 6a00 | push | 0 |  |
| 63 | 0x47aebb | 8bcb | mov | ecx, ebx |  |
| 64 | 0x47aebd | e84e70fbff | call | 0x431f10 | CALL_E8 |
| 65 | 0x47aec2 | 84c0 | test | al, al |  |
| 66 | 0x47aec4 | 7516 | jne | 0x47aedc |  |
| 67 | 0x47aec6 | 8b6d00 | mov | ebp, dword ptr [ebp] |  |
| 68 | 0x47aec9 | 85ed | test | ebp, ebp |  |
| 69 | 0x47aecb | 758c | jne | 0x47ae59 |  |
| 70 | 0x47aecd | 8b842418010000 | mov | eax, dword ptr [esp + 0x118] |  |
| 71 | 0x47aed4 | 8bcb | mov | ecx, ebx |  |
| 72 | 0x47aed6 | 50 | push | eax |  |
| 73 | 0x47aed7 | e8a46ffbff | call | 0x431e80 | CALL_E8 |
| 74 | 0x47aedc | 8b13 | mov | edx, dword ptr [ebx] |  |
| 75 | 0x47aede | 8bcb | mov | ecx, ebx |  |
| 76 | 0x47aee0 | ff5204 | call | dword ptr [edx + 4] | MEM[edx]R,CALL_FF |
| 77 | 0x47aee3 | 5f | pop | edi |  |
| 78 | 0x47aee4 | 5e | pop | esi |  |
| 79 | 0x47aee5 | 5d | pop | ebp |  |
| 80 | 0x47aee6 | 5b | pop | ebx |  |
| 81 | 0x47aee7 | 81c404010000 | add | esp, 0x104 |  |
| 82 | 0x47aeed | c20400 | ret | 4 | RET |

指令数(至 ret): 82

## 1b. 入口 this 来源 (前 10 条指令)

```
0x47ae10: mov eax, dword ptr [esp + 4]
0x47ae14: sub esp, 0x104
0x47ae1a: push ebx
0x47ae1b: push ebp
0x47ae1c: push esi
0x47ae1d: push edi
0x47ae1e: mov ebx, ecx
0x47ae20: push eax
0x47ae21: call 0x431e80
0x47ae26: mov al, byte ptr [ebx + 0x54]
```

## 1c. 0x7e1668 / 0x7e16b0 / 0x7e3a2c 写入命中统计 (函数窗口内)

- 0x7e1668: c705(mov [addr],imm32) 写命中=0; 地址立即数字节出现=0
- 0x7e16b0: c705(mov [addr],imm32) 写命中=0; 地址立即数字节出现=0
- 0x7e3a2c: c705(mov [addr],imm32) 写命中=0; 地址立即数字节出现=0
说明: 命中为 0 即按 0 记录, 不推断符号名。

## 2. 全 .text 指向 0x47ae10 的直接 E8 调用点

实测总数: 7 (期望 7, 以实测为准)
地址列表: 0x473a1f, 0x473a6b, 0x473eb9, 0x473f71, 0x473fcc, 0x47a9e9, 0x47aa1e

## 2b. 逐点上下文 (前 0x80B / 后 0x40B) 与 this 来源 / 栈槽 / esp 配平

约定: 0x47ae10 为 ret 4 (stdcall 1 参数), 调用者 push 1 个 dword 后 call, 清栈由被调函数 ret4 完成, 调用者不需 add esp,4。

### 点1 @ 0x473a1f
- E8 字节 `e8ec730000` rel32=0x73ec -> 0x47ae10 (=0x47ae10)
- 有效前文起点: 0x47399f
- 前文最近 12 条(倒序):
  ```
  0x473a18: mov dword ptr [esi + 0x68], 0
  0x473a12: mov dword ptr [esi], 0x7e16b0
  0x473a0b: mov dword ptr [esi + 0x64], 0
  0x473a0a: push eax   <== PUSH
  0x473a08: mov ecx, esi
  0x473a04: mov eax, dword ptr [esp + 8]
  0x4739ff: call 0x43ad00
  0x4739fc: lea ecx, [esi + 0x58]
  0x4739fa: push 0   <== PUSH
  0x4739f8: push 0   <== PUSH
  0x4739f3: call 0x47aa30
  0x4739f1: mov esi, ecx
  ```
- call 处及后 8 条:
  ```
  0x473a1f: call 0x47ae10
  0x473a24: mov eax, esi
  0x473a26: pop esi
  0x473a27: ret 4
  0x473a2a: nop 
  0x473a2b: nop 
  0x473a2c: nop 
  0x473a2d: nop 
  ```
- 最近 push(this/参数来源): 0x473a0a push eax; 0x4739fa push 0; 0x4739f8 push 0; 0x4739f0 push esi; 0x4739a4 push ecx
- 邻近栈槽 mov: eax, dword ptr [esp + 8]

### 点2 @ 0x473a6b
- E8 字节 `e8a0730000` rel32=0x73a0 -> 0x47ae10 (=0x47ae10)
- 有效前文起点: 0x4739eb
- 前文最近 12 条(倒序):
  ```
  0x473a64: mov dword ptr [esi + 0x68], 0
  0x473a62: mov ecx, esi
  0x473a61: push eax   <== PUSH
  0x473a5c: call 0x7b5440
  0x473a55: mov dword ptr [esi + 0x68], 0
  0x473a4f: mov dword ptr [esi], 0x7e16b0
  0x473a48: mov dword ptr [esi + 0x64], 0
  0x473a44: mov ecx, dword ptr [esp + 8]
  0x473a3f: call 0x43ad00
  0x473a3c: lea ecx, [esi + 0x58]
  0x473a3a: push 0   <== PUSH
  0x473a38: push 0   <== PUSH
  ```
- call 处及后 8 条:
  ```
  0x473a6b: call 0x47ae10
  0x473a70: mov eax, esi
  0x473a72: pop esi
  0x473a73: ret 4
  0x473a76: nop 
  0x473a77: nop 
  0x473a78: nop 
  0x473a79: nop 
  ```
- 最近 push(this/参数来源): 0x473a61 push eax; 0x473a3a push 0; 0x473a38 push 0; 0x473a30 push esi; 0x473a0a push eax
- 邻近栈槽 mov: ecx, dword ptr [esp + 8]; eax, dword ptr [esp + 8]

### 点3 @ 0x473eb9
- E8 字节 `e8526f0000` rel32=0x6f52 -> 0x47ae10 (=0x47ae10)
- 有效前文起点: 0x473e39
- 前文最近 12 条(倒序):
  ```
  0x473eb5: mov dword ptr [esp + 0x7c], edi
  0x473eb1: mov dword ptr [esp + 0x14], ebx
  0x473ead: mov dword ptr [esp + 0x78], edi
  0x473ea9: lea ecx, [esp + 0x14]
  0x473ea8: push esi   <== PUSH
  0x473ea3: mov ebx, 0x7e16b0
  0x473e9e: call 0x43ad00
  0x473e9a: lea ecx, [esp + 0x70]
  0x473e99: push edi   <== PUSH
  0x473e98: push edi   <== PUSH
  0x473e93: call 0x47aa30
  0x473e90: mov esi, dword ptr [eax + 0xc]
  ```
- call 处及后 8 条:
  ```
  0x473eb9: call 0x47ae10
  0x473ebe: mov edx, dword ptr [esp + 0x10]
  0x473ec2: lea ecx, [esp + 0x10]
  0x473ec6: call dword ptr [edx + 0x38]
  0x473ec9: lea ecx, [esp + 0x68]
  0x473ecd: mov esi, eax
  0x473ecf: mov dword ptr [esp + 0x10], ebx
  0x473ed3: mov dword ptr [esp + 0x74], edi
  ```
- 最近 push(this/参数来源): 0x473ea8 push esi; 0x473e99 push edi; 0x473e98 push edi; 0x473e75 push eax; 0x473e74 push edi
- 邻近栈槽 mov: dword ptr [esp + 0x7c], edi; dword ptr [esp + 0x14], ebx; dword ptr [esp + 0x78], edi; eax, dword ptr [esp + 0xc]

### 点4 @ 0x473f71
- E8 字节 `e89a6e0000` rel32=0x6e9a -> 0x47ae10 (=0x47ae10)
- 有效前文起点: 0x473ef1
- 前文最近 12 条(倒序):
  ```
  0x473f6a: mov dword ptr [esp + 0x80], edi
  0x473f62: mov dword ptr [esp + 0x18], 0x7e16b0
  0x473f5e: mov dword ptr [esp + 0x7c], edi
  0x473f5a: lea ecx, [esp + 0x18]
  0x473f59: push esi   <== PUSH
  0x473f54: call 0x43ad00
  0x473f50: lea ecx, [esp + 0x74]
  0x473f4f: push edi   <== PUSH
  0x473f4e: push edi   <== PUSH
  0x473f49: call 0x47aa30
  0x473f46: mov esi, dword ptr [eax + 0xc]
  0x473f42: lea ecx, [esp + 0x14]
  ```
- call 处及后 8 条:
  ```
  0x473f71: call 0x47ae10
  0x473f76: mov edx, dword ptr [esp + 0x14]
  0x473f7a: push ebp
  0x473f7b: lea ecx, [esp + 0x18]
  0x473f7f: call dword ptr [edx + 0x3c]
  0x473f82: lea ecx, [esp + 0x6c]
  0x473f86: mov bl, al
  0x473f88: mov dword ptr [esp + 0x14], 0x7e16b0
  ```
- 最近 push(this/参数来源): 0x473f59 push esi; 0x473f4f push edi; 0x473f4e push edi; 0x473f2b push eax; 0x473f2a push edi
- 邻近栈槽 mov: dword ptr [esp + 0x80], edi; dword ptr [esp + 0x18], 0x7e16b0; dword ptr [esp + 0x7c], edi; eax, dword ptr [esp + 0x10]

### 点5 @ 0x473fcc
- E8 字节 `e83f6e0000` rel32=0x6e3f -> 0x47ae10 (=0x47ae10)
- 有效前文起点: 0x473f4c
- 前文最近 12 条(倒序):
  ```
  0x473fcb: push eax   <== PUSH
  0x473fc4: mov dword ptr [ecx + 0x68], 0
  0x473fc0: mov eax, dword ptr [esp + 4]
  0x473fbf: nop 
  0x473fbe: nop 
  0x473fbd: nop 
  0x473fbc: nop 
  0x473fbb: nop 
  0x473fba: nop 
  0x473fb9: nop 
  0x473fb8: nop 
  0x473fb7: nop 
  ```
- call 处及后 8 条:
  ```
  0x473fcc: call 0x47ae10
  0x473fd1: ret 4
  0x473fd4: nop 
  0x473fd5: nop 
  0x473fd6: nop 
  0x473fd7: nop 
  0x473fd8: nop 
  0x473fd9: nop 
  ```
- 最近 push(this/参数来源): 0x473fcb push eax; 0x473f7a push ebp; 0x473f59 push esi; 0x473f4f push edi; 0x473f4e push edi
- 邻近栈槽 mov: eax, dword ptr [esp + 4]; dword ptr [esp + 0x14], 0x7e1668; dword ptr [esp + 0x78], edi; dword ptr [esp + 0x14], 0x7e16b0

### 点6 @ 0x47a9e9
- E8 字节 `e822040000` rel32=0x422 -> 0x47ae10 (=0x47ae10)
- 有效前文起点: 0x47a969
- 前文最近 12 条(倒序):
  ```
  0x47a9e3: mov dword ptr [esi], 0x7e1668
  0x47a9df: mov byte ptr [esi + 0x54], 0
  0x47a9de: push eax   <== PUSH
  0x47a9dc: mov ecx, esi
  0x47a9d8: mov eax, dword ptr [esp + 8]
  0x47a9d3: call 0x431b20
  0x47a9d1: mov esi, ecx
  0x47a9d0: push esi   <== PUSH
  0x47a9cf: nop 
  0x47a9ce: nop 
  0x47a9cd: nop 
  0x47a9cc: nop 
  ```
- call 处及后 8 条:
  ```
  0x47a9e9: call 0x47ae10
  0x47a9ee: mov eax, esi
  0x47a9f0: pop esi
  0x47a9f1: ret 4
  0x47a9f4: nop 
  0x47a9f5: nop 
  0x47a9f6: nop 
  0x47a9f7: nop 
  ```
- 最近 push(this/参数来源): 0x47a9de push eax; 0x47a9d0 push esi; 0x47a996 push 0x81c51c; 0x47a995 push eax; 0x47a98d push 0
- 邻近栈槽 mov: eax, dword ptr [esp + 8]; dword ptr [esp + 0x30], ebp; dword ptr [esp + 0x3c], 0x440d

### 点7 @ 0x47aa1e
- E8 字节 `e8ed030000` rel32=0x3ed -> 0x47ae10 (=0x47ae10)
- 有效前文起点: 0x47a99e
- 前文最近 12 条(倒序):
  ```
  0x47aa1c: mov ecx, esi
  0x47aa1b: push eax   <== PUSH
  0x47aa16: call 0x7b5440
  0x47aa10: mov dword ptr [esi], 0x7e1668
  0x47aa0c: mov byte ptr [esi + 0x54], 0
  0x47aa08: mov ecx, dword ptr [esp + 8]
  0x47aa03: call 0x431b20
  0x47aa01: mov esi, ecx
  0x47aa00: push esi   <== PUSH
  0x47a9ff: nop 
  0x47a9fe: nop 
  0x47a9fd: nop 
  ```
- call 处及后 8 条:
  ```
  0x47aa1e: call 0x47ae10
  0x47aa23: mov eax, esi
  0x47aa25: pop esi
  0x47aa26: ret 4
  0x47aa29: nop 
  0x47aa2a: nop 
  0x47aa2b: nop 
  0x47aa2c: nop 
  ```
- 最近 push(this/参数来源): 0x47aa1b push eax; 0x47aa00 push esi; 0x47a9de push eax; 0x47a9d0 push esi
- 邻近栈槽 mov: ecx, dword ptr [esp + 8]; eax, dword ptr [esp + 8]

## 3. 字节模式: mov eax,[esi];call [eax+0x40] / mov edx,[esi];call [edx+8]


### mov eax,[esi] -> call [eax+0x40]
全 .text 命中: 20
- load=0x41eb14 call=0x41eb1a gap=4B bytes=8b0655578bceff5040
- load=0x41ecfe call=0x41ed03 gap=3B bytes=8b06558bceff5040
- load=0x41eeb4 call=0x41eeba gap=4B bytes=8b0655578bceff5040
- load=0x431c22 call=0x431c2a gap=6B bytes=8b0653536a168bceff5040
- load=0x431d75 call=0x431d7d gap=6B bytes=8b0653536a0c8bceff5040
- load=0x47af22 call=0x47af2a gap=6B bytes=8b0653536a028bceff5040  <== 0x47af10 窗口内
- load=0x4fb70c call=0x4fb710 gap=2B bytes=8b068bceff5040
- load=0x4fb747 call=0x4fb74b gap=2B bytes=8b068bceff5040
- load=0x4fb77f call=0x4fb783 gap=2B bytes=8b068bceff5040
- load=0x4fb7ab call=0x4fb7af gap=2B bytes=8b068bceff5040
- load=0x50b483 call=0x50b487 gap=2B bytes=8b068bceff5040
- load=0x5d6263 call=0x5d6267 gap=2B bytes=8b068bceff5040
- load=0x65cb13 call=0x65cb1c gap=7B bytes=8b06576a006a0c8bceff5040
- load=0x65ce61 call=0x65ce6a gap=7B bytes=8b06516a006a098bceff5040
- load=0x65cead call=0x65ceb6 gap=7B bytes=8b06516a006a098bceff5040
- load=0x65cf58 call=0x65cf61 gap=7B bytes=8b06516a006a098bceff5040
- load=0x65cfbd call=0x65cfc6 gap=7B bytes=8b06516a006a098bceff5040
- load=0x65d00d call=0x65d016 gap=7B bytes=8b06516a006a098bceff5040
- load=0x65d069 call=0x65d072 gap=7B bytes=8b06516a006a098bceff5040
- load=0x71ed98 call=0x71ed9c gap=2B bytes=8b068bceff5040

### mov edx,[esi] -> call [edx+8]
全 .text 命中: 245
(口径说明: 开局问题提及"21 个 0x47af10 点"; 本次实测全 .text 该字节模式为 245 个, 其中 0x47af10 函数窗口 [0x47af10, 0x47af10+0x300) 内仅 1 个 @ 0x47af3d。"21 个"非本次实测口径, 由主会话核对其记账来源, 本证据不做对齐假设。)
- load=0x41290a call=0x412910 gap=4B bytes=8b1653578bceff5208
- load=0x412a08 call=0x412a11 gap=7B bytes=8b1603c86a00518bceff5208
- load=0x413566 call=0x41356f gap=7B bytes=8b1603c86a00518bceff5208
- load=0x413817 call=0x41381e gap=5B bytes=8b166a00578bceff5208
- load=0x41383e call=0x413845 gap=5B bytes=8b166a00578bceff5208
- load=0x413a01 call=0x413a0a gap=7B bytes=8b1603c86a00518bceff5208
- load=0x413a8f call=0x413a98 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x4268f7 call=0x4268fb gap=2B bytes=8b168bceff5208
- load=0x42cf55 call=0x42cf5e gap=7B bytes=8b1603c86a00518bceff5208
- load=0x42d120 call=0x42d129 gap=7B bytes=8b1603c86a00518bceff5208
- load=0x42d84f call=0x42d858 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x42ecfd call=0x42ed06 gap=7B bytes=8b1603c86a00518bceff5208
- load=0x42eef9 call=0x42ef02 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x42ef99 call=0x42efa2 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x42f018 call=0x42f021 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x43904f call=0x439058 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x4390a0 call=0x4390a9 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x439123 call=0x43912a gap=5B bytes=8b166a00578bceff5208
- load=0x43913b call=0x439142 gap=5B bytes=8b166a00578bceff5208
- load=0x43936a call=0x439373 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x43a732 call=0x43a73b gap=7B bytes=8b1603c86a00518bceff5208
- load=0x44e0e8 call=0x44e0eb gap=1B bytes=8b1656ff5208
- load=0x44e12b call=0x44e12e gap=1B bytes=8b1656ff5208
- load=0x452879 call=0x452882 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x454020 call=0x454029 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x4540cf call=0x4540d8 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x4561a1 call=0x4561aa gap=7B bytes=8b1603c86a00518bceff5208
- load=0x4564cf call=0x4564d8 gap=7B bytes=8b1603c86a00518bceff5208
- load=0x457bcd call=0x457bd5 gap=6B bytes=8b1603c153508bceff5208
- load=0x457c45 call=0x457c4d gap=6B bytes=8b1603c853518bceff5208
- load=0x47285e call=0x472867 gap=7B bytes=8b1603c86a00518bceff5208
- load=0x477edf call=0x477ee8 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x47af3d call=0x47af42 gap=3B bytes=8b16538bceff5208  <== 0x47af10 窗口内
- load=0x48887c call=0x488885 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x49bdfa call=0x49be03 gap=7B bytes=8b1603c86a00518bceff5208
- load=0x49e035 call=0x49e03e gap=7B bytes=8b1603c86a00518bceff5208
- load=0x49e0d5 call=0x49e0de gap=7B bytes=8b1603c86a00518bceff5208
- load=0x49e24c call=0x49e255 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x49e2ec call=0x49e2f5 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x49fc96 call=0x49fca0 gap=8B bytes=8b1683c00a6a00508bceff5208
- load=0x4a06a0 call=0x4a06a9 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x4a488c call=0x4a4895 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x4a7fff call=0x4a8008 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x4ad2fb call=0x4ad303 gap=6B bytes=8b1603c153508bceff5208
- load=0x4af90f call=0x4af912 gap=1B bytes=8b1656ff5208
- load=0x4b63df call=0x4b63e2 gap=1B bytes=8b1656ff5208
- load=0x4c9d12 call=0x4c9d1b gap=7B bytes=8b1603c16a00508bceff5208
- load=0x4ca341 call=0x4ca349 gap=6B bytes=8b1603c153508bceff5208
- load=0x4d1135 call=0x4d113e gap=7B bytes=8b1603c16a00508bceff5208
- load=0x4d12c2 call=0x4d12cb gap=7B bytes=8b1603c86a00518bceff5208
- load=0x4d25fd call=0x4d2605 gap=6B bytes=8b1603c155508bceff5208
- load=0x4da0bc call=0x4da0c5 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x4da13b call=0x4da144 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x4e0c5f call=0x4e0c68 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x4e14cc call=0x4e14d0 gap=2B bytes=8b168bceff5208
- load=0x4f26b0 call=0x4f26b9 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x4f3cd3 call=0x4f3cdb gap=6B bytes=8b1603c153508bceff5208
- load=0x4f6502 call=0x4f650a gap=6B bytes=8b1603c153508bceff5208
- load=0x4fc5e8 call=0x4fc5ec gap=2B bytes=8b168bceff5208
- load=0x50503f call=0x505048 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x505e00 call=0x505e09 gap=7B bytes=8b1603c86a00518bceff5208
- load=0x505e7a call=0x505e83 gap=7B bytes=8b1603c86a00518bceff5208
- load=0x5070a0 call=0x5070a9 gap=7B bytes=8b1603c86a00518bceff5208
- load=0x508ae3 call=0x508aec gap=7B bytes=8b1603c16a00508bceff5208
- load=0x508b5f call=0x508b68 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x50ad52 call=0x50ad5b gap=7B bytes=8b1603c16a00508bceff5208
- load=0x50c4e0 call=0x50c4e9 gap=7B bytes=8b1603c86a00518bceff5208
- load=0x50c58a call=0x50c593 gap=7B bytes=8b1603c86a00518bceff5208
- load=0x50c670 call=0x50c679 gap=7B bytes=8b1603c86a00518bceff5208
- load=0x50c719 call=0x50c722 gap=7B bytes=8b1603c86a00518bceff5208
- load=0x50d59f call=0x50d5a8 gap=7B bytes=8b1603c86a00518bceff5208
- load=0x50d68c call=0x50d695 gap=7B bytes=8b1603c86a00518bceff5208
- load=0x50eb8f call=0x50eb98 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x50ff6f call=0x50ff78 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x51212a call=0x512133 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x512f3f call=0x512f48 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x51330f call=0x513318 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x5136df call=0x5136e8 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x51adef call=0x51adf8 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x5253cf call=0x5253d8 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x53879f call=0x5387a8 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x54da2f call=0x54da32 gap=1B bytes=8b1656ff5208
- load=0x54e4a8 call=0x54e4b1 gap=7B bytes=8b1603c86a00518bceff5208
- load=0x54e847 call=0x54e850 gap=7B bytes=8b1603c86a00518bceff5208
- load=0x5519eb call=0x5519f4 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x551aaf call=0x551ab8 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x551c02 call=0x551c0b gap=7B bytes=8b1603c16a00508bceff5208
- load=0x5576cc call=0x5576d5 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x56b932 call=0x56b93f gap=11B bytes=8b168d831a0100006a01508bceff5208
- load=0x56b942 call=0x56b94f gap=11B bytes=8b1681c31b0100006a01538bceff5208
- load=0x56c7a9 call=0x56c7b2 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x56cf60 call=0x56cf69 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x56d0b4 call=0x56d0bd gap=7B bytes=8b1603c16a00508bceff5208
- load=0x5823df call=0x5823e8 gap=7B bytes=8b1603c86a00518bceff5208
- load=0x582438 call=0x582441 gap=7B bytes=8b1603c86a00518bceff5208
- load=0x582a86 call=0x582a8f gap=7B bytes=8b1603c86a00518bceff5208
- load=0x582cd0 call=0x582cd9 gap=7B bytes=8b1603c86a00518bceff5208
- load=0x5844cb call=0x5844d4 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x584bcf call=0x584bd8 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x584c2c call=0x584c35 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x589c6f call=0x589c78 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x589e67 call=0x589e70 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x58af9f call=0x58afa8 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x58e49a call=0x58e4a3 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x58ecd8 call=0x58ece1 gap=7B bytes=8b1603c86a00518bceff5208
- load=0x58f231 call=0x58f23a gap=7B bytes=8b1603c16a00508bceff5208
- load=0x59456f call=0x594578 gap=7B bytes=8b1603c86a00518bceff5208
- load=0x595171 call=0x59517a gap=7B bytes=8b1603c86a00518bceff5208
- load=0x595208 call=0x595211 gap=7B bytes=8b1603c86a00518bceff5208
- load=0x5953af call=0x5953b8 gap=7B bytes=8b1603c86a00518bceff5208
- load=0x59abf9 call=0x59ac02 gap=7B bytes=8b1603c86a00518bceff5208
- load=0x5ad7ef call=0x5ad7f8 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x5be438 call=0x5be440 gap=6B bytes=8b1603c853518bceff5208
- load=0x5be55a call=0x5be562 gap=6B bytes=8b1603c853518bceff5208
- load=0x5be5ed call=0x5be5f5 gap=6B bytes=8b1603c853518bceff5208
- load=0x5c15a0 call=0x5c15a6 gap=4B bytes=8b1653558bceff5208
- load=0x5c1607 call=0x5c160f gap=6B bytes=8b1603c853518bceff5208
- load=0x5c1948 call=0x5c1951 gap=7B bytes=8b1603c86a00518bceff5208
- load=0x5c3c21 call=0x5c3c2a gap=7B bytes=8b1603c86a00518bceff5208
- load=0x5ca9ed call=0x5ca9f6 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x5caa43 call=0x5caa4c gap=7B bytes=8b1603c16a00508bceff5208
- load=0x5caa99 call=0x5caaa2 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x5cf347 call=0x5cf350 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x5cf54d call=0x5cf556 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x5cfdee call=0x5cfdf7 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x5d1c48 call=0x5d1c51 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x5d1cc0 call=0x5d1cc9 gap=7B bytes=8b1603c86a00518bceff5208
- load=0x5d2621 call=0x5d262a gap=7B bytes=8b1603c16a00508bceff5208
- load=0x5d66ce call=0x5d66d7 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x5d6720 call=0x5d6729 gap=7B bytes=8b1603c86a00518bceff5208
- load=0x5eee5f call=0x5eee68 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x62422d call=0x624231 gap=2B bytes=8b168bceff5208
- load=0x624288 call=0x62428c gap=2B bytes=8b168bceff5208
- load=0x626be3 call=0x626bec gap=7B bytes=8b1603c86a00518bceff5208
- load=0x626c26 call=0x626c2f gap=7B bytes=8b1603c16a00508bceff5208
- load=0x627800 call=0x627809 gap=7B bytes=8b1603c86a00518bceff5208
- load=0x627871 call=0x62787a gap=7B bytes=8b1603c86a00518bceff5208
- load=0x6279b2 call=0x6279bb gap=7B bytes=8b1603c16a00508bceff5208
- load=0x628d2f call=0x628d38 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x62e3fe call=0x62e407 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x62e48a call=0x62e493 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x62e554 call=0x62e55d gap=7B bytes=8b1603c16a00508bceff5208
- load=0x62e7cc call=0x62e7d5 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x63002a call=0x630032 gap=6B bytes=8b1603c153508bceff5208
- load=0x63026f call=0x630278 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x634064 call=0x63406d gap=7B bytes=8b1603c86a00518bceff5208
- load=0x634f13 call=0x634f1c gap=7B bytes=8b1603c86a00518bceff5208
- load=0x63662d call=0x636636 gap=7B bytes=8b1603c86a00518bceff5208
- load=0x63691a call=0x636923 gap=7B bytes=8b1603c86a00518bceff5208
- load=0x636ae8 call=0x636af1 gap=7B bytes=8b1603c86a00518bceff5208
- load=0x636e23 call=0x636e2c gap=7B bytes=8b1603c16a00508bceff5208
- load=0x639b59 call=0x639b62 gap=7B bytes=8b1603c86a00518bceff5208
- load=0x63e55f call=0x63e568 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x63e89f call=0x63e8a8 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x63eb9f call=0x63eba8 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x64573f call=0x645747 gap=6B bytes=8b1603c153508bceff5208
- load=0x65521d call=0x655226 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x65568e call=0x655697 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x6556ea call=0x6556f3 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x65636d call=0x656376 gap=7B bytes=8b1603c86a00518bceff5208
- load=0x65651a call=0x656523 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x656945 call=0x65694d gap=6B bytes=8b1603c153508bceff5208
- load=0x6569f3 call=0x6569fb gap=6B bytes=8b1603c153508bceff5208
- load=0x65abd7 call=0x65abde gap=5B bytes=8b166a00508bceff5208
- load=0x65f197 call=0x65f19a gap=1B bytes=8b1656ff5208
- load=0x663c8a call=0x663c93 gap=7B bytes=8b1603c86a00518bceff5208
- load=0x67ad9f call=0x67ada8 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x67b11f call=0x67b128 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x67b49f call=0x67b4a8 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x684e83 call=0x684e8c gap=7B bytes=8b1603c16a00508bceff5208
- load=0x68c27f call=0x68c288 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x68ebb0 call=0x68ebb9 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x69117f call=0x691188 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x697808 call=0x697811 gap=7B bytes=8b1603c86a00518bceff5208
- load=0x69f01f call=0x69f022 gap=1B bytes=8b1656ff5208
- load=0x6a485d call=0x6a4865 gap=6B bytes=8b1603c853518bceff5208
- load=0x6b1281 call=0x6b128a gap=7B bytes=8b1603c16a00508bceff5208
- load=0x6b8017 call=0x6b8020 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x6c641f call=0x6c6428 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x6cf285 call=0x6cf28e gap=7B bytes=8b1603c16a00508bceff5208
- load=0x6cf2ee call=0x6cf2f7 gap=7B bytes=8b1603c86a00518bceff5208
- load=0x6ef521 call=0x6ef52a gap=7B bytes=8b1603c16a00508bceff5208
- load=0x6f25ff call=0x6f2608 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x717cef call=0x717cf8 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x719ebf call=0x719ec2 gap=1B bytes=8b1656ff5208
- load=0x7206c8 call=0x7206d1 gap=7B bytes=8b1603c86a00518bceff5208
- load=0x7240d3 call=0x7240db gap=6B bytes=8b168d4618508bceff5208
- load=0x7241c9 call=0x7241d1 gap=6B bytes=8b168d4618508bceff5208
- load=0x72428c call=0x724294 gap=6B bytes=8b168d4618508bceff5208
- load=0x731f31 call=0x731f39 gap=6B bytes=8b1603c153508bceff5208
- load=0x73200c call=0x732014 gap=6B bytes=8b1603c153508bceff5208
- load=0x7320cb call=0x7320d3 gap=6B bytes=8b1603c153508bceff5208
- load=0x732684 call=0x73268d gap=7B bytes=8b1603c16a00508bceff5208
- load=0x732865 call=0x73286e gap=7B bytes=8b1603c16a00508bceff5208
- load=0x73307c call=0x733085 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x733239 call=0x733242 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x73333e call=0x733347 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x7343af call=0x7343b8 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x741f63 call=0x741f6c gap=7B bytes=8b1603c86a00518bceff5208
- load=0x74234a call=0x742353 gap=7B bytes=8b1603c86a00518bceff5208
- load=0x742749 call=0x74274c gap=1B bytes=8b1656ff5208
- load=0x74278c call=0x74278f gap=1B bytes=8b1656ff5208
- load=0x742b92 call=0x742b95 gap=1B bytes=8b1656ff5208
- load=0x744a13 call=0x744a1b gap=6B bytes=8b1603c153508bceff5208
- load=0x744acf call=0x744ad7 gap=6B bytes=8b1603c153508bceff5208
- load=0x744b9c call=0x744ba4 gap=6B bytes=8b1603c153508bceff5208
- load=0x744be9 call=0x744bf1 gap=6B bytes=8b1603c853518bceff5208
- load=0x744da3 call=0x744dab gap=6B bytes=8b1603c153508bceff5208
- load=0x7450c6 call=0x7450ce gap=6B bytes=8b1603c853518bceff5208
- load=0x7451dd call=0x7451e5 gap=6B bytes=8b1603c853518bceff5208
- load=0x74588e call=0x745896 gap=6B bytes=8b1603c153508bceff5208
- load=0x7459a5 call=0x7459ad gap=6B bytes=8b1603c153508bceff5208
- load=0x745d63 call=0x745d6b gap=6B bytes=8b1603c153508bceff5208
- load=0x745db4 call=0x745dbc gap=6B bytes=8b1603c153508bceff5208
- load=0x745eaa call=0x745eb2 gap=6B bytes=8b1603c153508bceff5208
- load=0x75c87f call=0x75c882 gap=1B bytes=8b1656ff5208
- load=0x75f50d call=0x75f516 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x75f765 call=0x75f76e gap=7B bytes=8b1603c16a00508bceff5208
- load=0x76334f call=0x763358 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x763a15 call=0x763a1e gap=7B bytes=8b1603c16a00508bceff5208
- load=0x763d3a call=0x763d42 gap=6B bytes=8b1603c153508bceff5208
- load=0x766eff call=0x766f08 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x76927c call=0x769285 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x76cb85 call=0x76cb8e gap=7B bytes=8b1603c16a00508bceff5208
- load=0x7706c0 call=0x7706c9 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x7707dd call=0x7707e6 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x770910 call=0x770919 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x770dc8 call=0x770dd1 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x771185 call=0x77118e gap=7B bytes=8b1603c16a00508bceff5208
- load=0x771260 call=0x771269 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x7713be call=0x7713c7 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x771460 call=0x771469 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x7b243b call=0x7b2444 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x7b2481 call=0x7b248a gap=7B bytes=8b1603c16a00508bceff5208
- load=0x7b2544 call=0x7b254d gap=7B bytes=8b1603c16a00508bceff5208
- load=0x7b258a call=0x7b2593 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x7b307a call=0x7b3083 gap=7B bytes=8b1603c86a00518bceff5208
- load=0x7b35b5 call=0x7b35be gap=7B bytes=8b1603c86a00518bceff5208
- load=0x7b37d4 call=0x7b37dd gap=7B bytes=8b1603c16a00508bceff5208
- load=0x7b381a call=0x7b3823 gap=7B bytes=8b1603c16a00508bceff5208
- load=0x7b8a54 call=0x7b8a58 gap=2B bytes=8b168bceff5208
- load=0x7b9abc call=0x7b9ac4 gap=6B bytes=8b168bcec6461001ff5208
- load=0x7b9c8b call=0x7b9c93 gap=6B bytes=8b168bcec6461000ff5208
- load=0x7b9e9b call=0x7b9e9f gap=2B bytes=8b168bceff5208
- load=0x7ba229 call=0x7ba22d gap=2B bytes=8b168bceff5208

## 3b. 0x47af10 内两组间接调用的 this/游标来源


### call [eax+0x40] @ 0x47af2a (字节 ff5040)
```
0x47af10: push ebx
0x47af11: push esi
0x47af12: push edi
0x47af13: mov esi, ecx
0x47af15: call 0x4325c0
0x47af1a: mov ebx, dword ptr [esp + 0x10]
0x47af1e: test ebx, ebx
0x47af20: jne 0x47af2d
0x47af22: mov eax, dword ptr [esi]
0x47af24: push ebx
0x47af25: push ebx
0x47af26: push 2
0x47af28: mov ecx, esi
0x47af2a: call dword ptr [eax + 0x40]  <== CALL
0x47af2d: mov al, byte ptr [esi + 0x54]
0x47af30: mov edi, dword ptr [esp + 0x14]
```

### call [edx+8] @ 0x47af42 (字节 ff5208)
```
0x47af10: push ebx
0x47af11: push esi
0x47af12: push edi
0x47af13: mov esi, ecx
0x47af15: call 0x4325c0
0x47af1a: mov ebx, dword ptr [esp + 0x10]
0x47af1e: test ebx, ebx
0x47af20: jne 0x47af2d
0x47af22: mov eax, dword ptr [esi]
0x47af24: push ebx
0x47af25: push ebx
0x47af26: push 2
0x47af28: mov ecx, esi
0x47af2a: call dword ptr [eax + 0x40]
0x47af2d: mov al, byte ptr [esi + 0x54]
0x47af30: mov edi, dword ptr [esp + 0x14]
0x47af34: test al, al
0x47af36: jne 0x47af53
0x47af38: cmp edi, 2
0x47af3b: je 0x47af53
0x47af3d: mov edx, dword ptr [esi]
0x47af3f: push ebx
0x47af40: mov ecx, esi
0x47af42: call dword ptr [edx + 8]  <== CALL
0x47af45: push edi
0x47af46: mov ecx, esi
0x47af48: call 0x431f70
```

## 4. 0x7e1668 起始连续 dword 内容 (小端, 20 个) + 字段偏移对应

文件偏移: 0x3e1668
| # | VA | dword(hex) | dword(dec) |
|---|---|---|---|
| 0 | 0x7e1668 | 0x00401950 | 4200784 |
| 1 | 0x7e166c | 0x00401940 | 4200768 |
| 2 | 0x7e1670 | 0x0047ae10 | 4697616 |
| 3 | 0x7e1674 | 0x0065d150 | 6672720 |
| 4 | 0x7e1678 | 0x0065d190 | 6672784 |
| 5 | 0x7e167c | 0x00431f10 | 4398864 |
| 6 | 0x7e1680 | 0x00431f30 | 4398896 |
| 7 | 0x7e1684 | 0x0047aab0 | 4696752 |
| 8 | 0x7e1688 | 0x0047af10 | 4697872 |
| 9 | 0x7e168c | 0x004322a0 | 4399776 |
| 10 | 0x7e1690 | 0x004324b0 | 4400304 |
| 11 | 0x7e1694 | 0x004325a0 | 4400544 |
| 12 | 0x7e1698 | 0x00432050 | 4399184 |
| 13 | 0x7e169c | 0x004325c0 | 4400576 |
| 14 | 0x7e16a0 | 0x0065d1f0 | 6672880 |
| 15 | 0x7e16a4 | 0x0065d240 | 6672960 |
| 16 | 0x7e16a8 | 0x0065ca70 | 6670960 |
| 17 | 0x7e16ac | 0x007fa590 | 8365456 |
| 18 | 0x7e16b0 | 0x004019a0 | 4200864 |
| 19 | 0x7e16b4 | 0x00401940 | 4200768 |

偏移对应(仅地址算术, 不解释为符号/函数名/vtable):
- 0x47af10 的 call [eax+0x40] 读偏移 -> VA 0x7e16a8 (对应上表 #16, 内容 0x0065ca70)
- 0x47af10 的 call [edx+8]     读偏移 -> VA 0x7e1670 (对应上表 #2, 内容 0x0047ae10)

交叉字节事实(不推断符号/对象身份, 仅陈述内容相等关系):
- 上表 #2 的 dword 内容 0x0047ae10 数值上等于本任务函数 0x47ae10 入口地址; 即若某对象 [this] 装载 0x7e1668, 则其 [this+8] 处 dword 内容为 0x0047ae10。此仅为"内容==地址"的字节相等, 不能据此断言 0x7e1668 是 vtable 或 0x0047ae10 是某方法。
- 上表 #8 的 dword 内容 0x0047af10 数值上等于 0x47af10 入口地址; 同理仅字节相等陈述。
- call [edx+8] @ 0x47af42: edx=[esi]=[this]. 若 [this]=0x7e1668, 则目标地址=0x7e1668+8=0x7e1670, 该处 dword=0x0047ae10, 即**间接调用目标内容恰为 0x47ae10 入口(本函数)**。这是全局数据区的"内容==地址"等价, 不是调用者级的静态调用边。
- call [eax+0x40] @ 0x47af2a: eax=[esi]=[this]. 若 [this]=0x7e1668, 则目标地址=0x7e1668+0x40=0x7e16a8, 该处 dword=0x0065ca70。
- 结论表所要求的"0x47ae10 函数体内写出 0x7e1668/0x7e16b0/0x7e3a2c"写入命中为 0(见 1c); 因此上述相等关系并非由 0x47ae10 函数体内写常量建立, 其值来自静态数据区 0x7e1668 的内容(点6=0x47a9e9、点7=0x47aa1e 的调用者函数体写 `mov [esi],0x7e1668`, 但那不在 0x47ae10 内)。此点对 H1 的"由 0x47ae10 该函数初始化同一对象"链条是不利事实。

## 5. 结论表 H1 / H2 / H3

| 假设 | 支持证据(实测) | 仍缺证据 | 判定 |
|---|---|---|---|
| H1: 0x47ae10 的某调用点把同一对象初始化为可被 0x47af10 间接调用的布局 | 7 个 E8 直接调用点(其中点6=0x47a9e9、点7=0x47aa1e 前文实测 `mov dword ptr [esi], 0x7e1668` 后设 `mov ecx, esi` 调 0x47ae10); 0x47af10 内两组 load+indirect-call 字节实测; 0x7e1668+8 内容==0x47ae10 入口(全局数据等价) | 0x47ae10 函数体内三个表常量写命中=0(见 1c), H1 所需"由该函数写 vptr 初始化"前提不成立; 7 个 E8 点与 0x47af10 之间无静态调用边, [this]=0x7e1668 由调用者函数体写入而非 0x47ae10 写入; 经 esp 配平后 this 同槽实例未找到 | 不支持闭合 |
| H2: 0x47ae10 只做通用字段处理, 与 0x47af10 vptr 读无静态关系 | 1c 三常量写命中=0; 0x47ae10 仅读 [ebx]、[ebp]、[esp] 字段并做字符串复制/回调, 无mov写 [obj]/[obj+off]; 静态调用图中 7 个 E8 点与 0x47af10 无连接 | 无法排除二者经同一静态数据区(0x7e1668 内容)发生间接关联 | 相对 H1 证据更强, 但仍不闭合 |
| H3: 证据不足, 只能给字节事实不能定对象身份 | 逐指令/调用点/模式/dword 全部实测字节; 无符号名或类名臆断 | 缺运行时对象身份; 缺静态同槽证据 | 保留(主结论) |

同槽实例判定: 7 个 E8 点的 this 槽与 0x47af10 间接调用点 this 槽, 在静态可及范围内**未发现**经 esp 配平后相同的实例(0x47af10 入口 `mov esi, ecx`, 入口 this 来自其自身调用者的 ecx, 与 0x47ae10 的 7 个 E8 点之间无静态调用边)。0x47af10 窗口内只有 2 组间接调用(0x47af2a、0x47af42), 非开局问题所称 21 个; 该差异见第 3 节口径说明。本证据不对对象身份或符号名做闭合断言, 强制闭合禁止。

## 6. 正反控 (同命令输出)

### 正控
- 0x47a9e9 字节 `e822040000`; E8 rel32=0x422 -> 0x47ae10; 命中 0x47ae10
- 0x47af10 内 call [eax+0x40] (ff5040) 首现: 0x47af2a
### 反控
- 0x47ae11 起始 8 字节: `44240481ec040100`
- 0x47ae10 首条: 0x47ae10 `8b442404` mov eax, dword ptr [esp + 4] len=4
- 0x47ae11 是否指令起点: 否(落在首条指令中间)
- 函数窗口内 c706 且 imm=0x7e1669 写命中: 0 (仅控制, 不采信)

## 7. 回填占位字段

- 实际轮次: <待主会话回填>
- 耗时: <待主会话回填> (脚本内实测 0.76 秒)
- OVERTIME: <待主会话回填>
