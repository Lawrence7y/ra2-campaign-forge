# S446-R446-A EVIDENCE — 0x7CF7E8 三直接调用点 ebp8 实参构造链静态取证

> 生成方式：单进程一次性取证（`evidence.py` 一次运行），仅静态读取 `gamemd.exe` 字节与 Capstone 线性反汇编；未启动 `gamemd.exe`，未做运行期推断。

## 1. 样本与工具正控

| 项目 | 实测值 |
|---|---|
| EXE 路径 | `/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe` |
| 文件大小 | 4825360 bytes |
| SHA-256（实测） | `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` |
| SHA-256（期望） | `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` |
| SHA 匹配 | PASS |
| VA→raw 映射 | `VA - 0x400000` |
| Capstone 版本 | 5.0.7 |

## 2. 全文件 E8 rel32 扫描：0x7CF7E8 直接调用点

扫描公式：`dst = insn_va + 5 + rel32`；命中 3 处。

| Caller VA | File offset | rel32 | 调用字节码 |
|---|---|---|---|
| 0x7c9406 | 0x3c9406 | 0x63dd | E8 DD 63 00 00 |
| 0x7d0fd8 | 0x3d0fd8 | 0xffffe80b | E8 0B E8 FF FF |
| 0x7d101c | 0x3d101c | 0xffffe7c7 | E8 C7 E7 FF FF |

- 必需调用点 0x7c9406：FOUND
- 必需调用点 0x7d0fd8：FOUND
- 必需调用点 0x7d101c：FOUND

## 3. 三个调用点窗口静态解码（调用前 0x60 / 调用后 0x10）

### 调用点 0x7c9406

调用指令字节：`E8 DD 63 00 00`（E8 rel32）

#### window: VA 0x7c93a6..0x7c941b (117 bytes) - detail=True

| VA | Bytes | Instruction | regs_read | regs_write |
|---|---|---|---|---|
| 0x7c93a6 | 24 14 | and al, 0x14 | - | eflags |
| 0x7c93a8 | 8B 54 24 10 | mov edx, dword ptr [esp + 0x10] | - | - |
| 0x7c93ac | 8B 44 24 0C | mov eax, dword ptr [esp + 0xc] | - | - |
| 0x7c93b0 | D1 E9 | shr ecx, 1 | - | eflags |
| 0x7c93b2 | D1 DB | rcr ebx, 1 | - | eflags |
| 0x7c93b4 | D1 EA | shr edx, 1 | - | eflags |
| 0x7c93b6 | D1 D8 | rcr eax, 1 | - | eflags |
| 0x7c93b8 | 0B C9 | or ecx, ecx | - | eflags |
| 0x7c93ba | 75 F4 | jne 0x7c93b0 | eflags | - |
| 0x7c93bc | F7 F3 | div ebx | eax, edx | eax, edx, eflags |
| 0x7c93be | 8B F0 | mov esi, eax | - | - |
| 0x7c93c0 | F7 64 24 18 | mul dword ptr [esp + 0x18] | eax | eax, edx, eflags |
| 0x7c93c4 | 8B C8 | mov ecx, eax | - | - |
| 0x7c93c6 | 8B 44 24 14 | mov eax, dword ptr [esp + 0x14] | - | - |
| 0x7c93ca | F7 E6 | mul esi | eax | eax, edx, eflags |
| 0x7c93cc | 03 D1 | add edx, ecx | - | eflags |
| 0x7c93ce | 72 0E | jb 0x7c93de | eflags | - |
| 0x7c93d0 | 3B 54 24 10 | cmp edx, dword ptr [esp + 0x10] | - | eflags |
| 0x7c93d4 | 77 08 | ja 0x7c93de | eflags | - |
| 0x7c93d6 | 72 07 | jb 0x7c93df | eflags | - |
| 0x7c93d8 | 3B 44 24 0C | cmp eax, dword ptr [esp + 0xc] | - | eflags |
| 0x7c93dc | 76 01 | jbe 0x7c93df | eflags | - |
| 0x7c93de | 4E | dec esi | - | eflags |
| 0x7c93df | 33 D2 | xor edx, edx | - | eflags |
| 0x7c93e1 | 8B C6 | mov eax, esi | - | - |
| 0x7c93e3 | 5E | pop esi | esp | esp |
| 0x7c93e4 | 5B | pop ebx | esp | esp |
| 0x7c93e5 | C2 10 00 | ret 0x10 | esp | esp |
| 0x7c93e8 | 56 | push esi | esp | esp |
| 0x7c93e9 | 8B 74 24 08 | mov esi, dword ptr [esp + 8] | - | - |
| 0x7c93ed | 85 F6 | test esi, esi | - | eflags |
| 0x7c93ef | 74 3D | je 0x7c942e | eflags | - |
| 0x7c93f1 | 6A 09 | push 9 | esp | esp |
| 0x7c93f3 | E8 FD 45 00 00 | call 0x7cd9f5 | esp, eip | esp |
| 0x7c93f8 | 56 | push esi | esp | esp |
| 0x7c93f9 | E8 BF 63 00 00 | call 0x7cf7bd | esp, eip | esp |
| 0x7c93fe | 59 | pop ecx | esp | esp |
| 0x7c93ff | 85 C0 | test eax, eax | - | eflags |
| 0x7c9401 | 59 | pop ecx | esp | esp |
| 0x7c9402 | 74 13 | je 0x7c9417 | eflags | - |
| 0x7c9404 | 56 | push esi | esp | esp |
| 0x7c9405 | 50 | push eax | esp | esp |
| 0x7c9406 | E8 DD 63 00 00 | call 0x7cf7e8 | esp, eip | esp |
| 0x7c940b | 6A 09 | push 9 | esp | esp |
| 0x7c940d | E8 44 46 00 00 | call 0x7cda56 | esp, eip | esp |
| 0x7c9412 | 83 C4 0C | add esp, 0xc | - | eflags |
| 0x7c9415 | 5E | pop esi | esp | esp |
| 0x7c9416 | C3 | ret  | esp | esp |
| 0x7c9417 | 6A 09 | push 9 | esp | esp |

### 调用点 0x7d0fd8

调用指令字节：`E8 0B E8 FF FF`（E8 rel32）

#### window: VA 0x7d0f78..0x7d0fed (117 bytes) - detail=True

| VA | Bytes | Instruction | regs_read | regs_write |
|---|---|---|---|---|

### 调用点 0x7d101c

调用指令字节：`E8 C7 E7 FF FF`（E8 rel32）

#### window: VA 0x7d0fbc..0x7d1031 (117 bytes) - detail=True

| VA | Bytes | Instruction | regs_read | regs_write |
|---|---|---|---|---|
| 0x7d0fbc | F8 | clc  | - | eflags |
| 0x7d0fbd | 59 | pop ecx | esp | esp |
| 0x7d0fbe | 85 FF | test edi, edi | - | eflags |
| 0x7d0fc0 | 74 22 | je 0x7d0fe4 | eflags | - |
| 0x7d0fc2 | 8B 43 FC | mov eax, dword ptr [ebx - 4] | - | - |
| 0x7d0fc5 | 48 | dec eax | - | eflags |
| 0x7d0fc6 | 3B C6 | cmp eax, esi | - | eflags |
| 0x7d0fc8 | 72 02 | jb 0x7d0fcc | eflags | - |
| 0x7d0fca | 8B C6 | mov eax, esi | - | - |
| 0x7d0fcc | 50 | push eax | esp | esp |
| 0x7d0fcd | 53 | push ebx | esp | esp |
| 0x7d0fce | 57 | push edi | esp | esp |
| 0x7d0fcf | E8 4C FA FF FF | call 0x7d0a20 | esp, eip | esp |
| 0x7d0fd4 | 53 | push ebx | esp | esp |
| 0x7d0fd5 | FF 75 0C | push dword ptr [ebp + 0xc] | esp | esp |
| 0x7d0fd8 | E8 0B E8 FF FF | call 0x7cf7e8 | esp, eip | esp |
| 0x7d0fdd | 83 C4 14 | add esp, 0x14 | - | eflags |
| 0x7d0fe0 | 85 FF | test edi, edi | - | eflags |
| 0x7d0fe2 | 75 40 | jne 0x7d1024 | eflags | - |
| 0x7d0fe4 | 85 F6 | test esi, esi | - | eflags |
| 0x7d0fe6 | 75 03 | jne 0x7d0feb | eflags | - |
| 0x7d0fe8 | 6A 01 | push 1 | esp | esp |
| 0x7d0fea | 5E | pop esi | esp | esp |
| 0x7d0feb | 83 C6 0F | add esi, 0xf | - | eflags |
| 0x7d0fee | 83 E6 F0 | and esi, 0xfffffff0 | - | eflags |
| 0x7d0ff1 | 56 | push esi | esp | esp |
| 0x7d0ff2 | 6A 00 | push 0 | esp | esp |
| 0x7d0ff4 | FF 35 9C 8B B7 00 | push dword ptr [0xb78b9c] | esp | esp |
| 0x7d0ffa | FF 15 78 12 7E 00 | call dword ptr [0x7e1278] | esp | esp |
| 0x7d1000 | 8B F8 | mov edi, eax | - | - |
| 0x7d1002 | 85 FF | test edi, edi | - | eflags |
| 0x7d1004 | 74 1E | je 0x7d1024 | eflags | - |
| 0x7d1006 | 8B 43 FC | mov eax, dword ptr [ebx - 4] | - | - |
| 0x7d1009 | 48 | dec eax | - | eflags |
| 0x7d100a | 3B C6 | cmp eax, esi | - | eflags |
| 0x7d100c | 72 02 | jb 0x7d1010 | eflags | - |
| 0x7d100e | 8B C6 | mov eax, esi | - | - |
| 0x7d1010 | 50 | push eax | esp | esp |
| 0x7d1011 | 53 | push ebx | esp | esp |
| 0x7d1012 | 57 | push edi | esp | esp |
| 0x7d1013 | E8 08 FA FF FF | call 0x7d0a20 | esp, eip | esp |
| 0x7d1018 | 53 | push ebx | esp | esp |
| 0x7d1019 | FF 75 0C | push dword ptr [ebp + 0xc] | esp | esp |
| 0x7d101c | E8 C7 E7 FF FF | call 0x7cf7e8 | esp, eip | esp |
| 0x7d1021 | 83 C4 14 | add esp, 0x14 | - | eflags |
| 0x7d1024 | 6A 09 | push 9 | esp | esp |
| 0x7d1026 | E8 2B CA FF FF | call 0x7cda56 | esp, eip | esp |
| 0x7d102b | 59 | pop ecx | esp | esp |
| 0x7d102c | EB 27 | jmp 0x7d1055 | - | - |
| 0x7d102e | 6A 09 | push 9 | esp | esp |

## 4. 局部覆盖解码：调用方函数体

### 4.1 0x7C9380..0x7C9416（覆盖 0x7C9406 调用点）

#### caller body 1: VA 0x7c9380..0x7c9416 (150 bytes) - detail=True

| VA | Bytes | Instruction | regs_read | regs_write |
|---|---|---|---|---|
| 0x7c9380 | 53 | push ebx | esp | esp |
| 0x7c9381 | 56 | push esi | esp | esp |
| 0x7c9382 | 8B 44 24 18 | mov eax, dword ptr [esp + 0x18] | - | - |
| 0x7c9386 | 0B C0 | or eax, eax | - | eflags |
| 0x7c9388 | 75 18 | jne 0x7c93a2 | eflags | - |
| 0x7c938a | 8B 4C 24 14 | mov ecx, dword ptr [esp + 0x14] | - | - |
| 0x7c938e | 8B 44 24 10 | mov eax, dword ptr [esp + 0x10] | - | - |
| 0x7c9392 | 33 D2 | xor edx, edx | - | eflags |
| 0x7c9394 | F7 F1 | div ecx | eax, edx | eax, edx, eflags |
| 0x7c9396 | 8B D8 | mov ebx, eax | - | - |
| 0x7c9398 | 8B 44 24 0C | mov eax, dword ptr [esp + 0xc] | - | - |
| 0x7c939c | F7 F1 | div ecx | eax, edx | eax, edx, eflags |
| 0x7c939e | 8B D3 | mov edx, ebx | - | - |
| 0x7c93a0 | EB 41 | jmp 0x7c93e3 | - | - |
| 0x7c93a2 | 8B C8 | mov ecx, eax | - | - |
| 0x7c93a4 | 8B 5C 24 14 | mov ebx, dword ptr [esp + 0x14] | - | - |
| 0x7c93a8 | 8B 54 24 10 | mov edx, dword ptr [esp + 0x10] | - | - |
| 0x7c93ac | 8B 44 24 0C | mov eax, dword ptr [esp + 0xc] | - | - |
| 0x7c93b0 | D1 E9 | shr ecx, 1 | - | eflags |
| 0x7c93b2 | D1 DB | rcr ebx, 1 | - | eflags |
| 0x7c93b4 | D1 EA | shr edx, 1 | - | eflags |
| 0x7c93b6 | D1 D8 | rcr eax, 1 | - | eflags |
| 0x7c93b8 | 0B C9 | or ecx, ecx | - | eflags |
| 0x7c93ba | 75 F4 | jne 0x7c93b0 | eflags | - |
| 0x7c93bc | F7 F3 | div ebx | eax, edx | eax, edx, eflags |
| 0x7c93be | 8B F0 | mov esi, eax | - | - |
| 0x7c93c0 | F7 64 24 18 | mul dword ptr [esp + 0x18] | eax | eax, edx, eflags |
| 0x7c93c4 | 8B C8 | mov ecx, eax | - | - |
| 0x7c93c6 | 8B 44 24 14 | mov eax, dword ptr [esp + 0x14] | - | - |
| 0x7c93ca | F7 E6 | mul esi | eax | eax, edx, eflags |
| 0x7c93cc | 03 D1 | add edx, ecx | - | eflags |
| 0x7c93ce | 72 0E | jb 0x7c93de | eflags | - |
| 0x7c93d0 | 3B 54 24 10 | cmp edx, dword ptr [esp + 0x10] | - | eflags |
| 0x7c93d4 | 77 08 | ja 0x7c93de | eflags | - |
| 0x7c93d6 | 72 07 | jb 0x7c93df | eflags | - |
| 0x7c93d8 | 3B 44 24 0C | cmp eax, dword ptr [esp + 0xc] | - | eflags |
| 0x7c93dc | 76 01 | jbe 0x7c93df | eflags | - |
| 0x7c93de | 4E | dec esi | - | eflags |
| 0x7c93df | 33 D2 | xor edx, edx | - | eflags |
| 0x7c93e1 | 8B C6 | mov eax, esi | - | - |
| 0x7c93e3 | 5E | pop esi | esp | esp |
| 0x7c93e4 | 5B | pop ebx | esp | esp |
| 0x7c93e5 | C2 10 00 | ret 0x10 | esp | esp |
| 0x7c93e8 | 56 | push esi | esp | esp |
| 0x7c93e9 | 8B 74 24 08 | mov esi, dword ptr [esp + 8] | - | - |
| 0x7c93ed | 85 F6 | test esi, esi | - | eflags |
| 0x7c93ef | 74 3D | je 0x7c942e | eflags | - |
| 0x7c93f1 | 6A 09 | push 9 | esp | esp |
| 0x7c93f3 | E8 FD 45 00 00 | call 0x7cd9f5 | esp, eip | esp |
| 0x7c93f8 | 56 | push esi | esp | esp |
| 0x7c93f9 | E8 BF 63 00 00 | call 0x7cf7bd | esp, eip | esp |
| 0x7c93fe | 59 | pop ecx | esp | esp |
| 0x7c93ff | 85 C0 | test eax, eax | - | eflags |
| 0x7c9401 | 59 | pop ecx | esp | esp |
| 0x7c9402 | 74 13 | je 0x7c9417 | eflags | - |
| 0x7c9404 | 56 | push esi | esp | esp |
| 0x7c9405 | 50 | push eax | esp | esp |
| 0x7c9406 | E8 DD 63 00 00 | call 0x7cf7e8 | esp, eip | esp |
| 0x7c940b | 6A 09 | push 9 | esp | esp |
| 0x7c940d | E8 44 46 00 00 | call 0x7cda56 | esp, eip | esp |
| 0x7c9412 | 83 C4 0C | add esp, 0xc | - | eflags |
| 0x7c9415 | 5E | pop esi | esp | esp |

### 4.2 0x7D0F80..0x7D1020（覆盖 0x7D0FD8 / 0x7D101C 调用点）

#### caller body 2: VA 0x7d0f80..0x7d1020 (160 bytes) - detail=True

| VA | Bytes | Instruction | regs_read | regs_write |
|---|---|---|---|---|
| 0x7d0f80 | 6A 09 | push 9 | esp | esp |
| 0x7d0f82 | E8 6E CA FF FF | call 0x7cd9f5 | esp, eip | esp |
| 0x7d0f87 | 53 | push ebx | esp | esp |
| 0x7d0f88 | E8 30 E8 FF FF | call 0x7cf7bd | esp, eip | esp |
| 0x7d0f8d | 59 | pop ecx | esp | esp |
| 0x7d0f8e | 89 45 0C | mov dword ptr [ebp + 0xc], eax | - | - |
| 0x7d0f91 | 85 C0 | test eax, eax | - | eflags |
| 0x7d0f93 | 59 | pop ecx | esp | esp |
| 0x7d0f94 | 0F 84 94 00 00 00 | je 0x7d102e | eflags | - |
| 0x7d0f9a | 3B 35 84 C5 87 00 | cmp esi, dword ptr [0x87c584] | - | eflags |
| 0x7d0fa0 | 77 42 | ja 0x7d0fe4 | eflags | - |
| 0x7d0fa2 | 56 | push esi | esp | esp |
| 0x7d0fa3 | 53 | push ebx | esp | esp |
| 0x7d0fa4 | 50 | push eax | esp | esp |
| 0x7d0fa5 | E8 1E F0 FF FF | call 0x7cffc8 | esp, eip | esp |
| 0x7d0faa | 83 C4 0C | add esp, 0xc | - | eflags |
| 0x7d0fad | 85 C0 | test eax, eax | - | eflags |
| 0x7d0faf | 74 04 | je 0x7d0fb5 | eflags | - |
| 0x7d0fb1 | 8B FB | mov edi, ebx | - | - |
| 0x7d0fb3 | EB 2B | jmp 0x7d0fe0 | - | - |
| 0x7d0fb5 | 56 | push esi | esp | esp |
| 0x7d0fb6 | E8 58 EB FF FF | call 0x7cfb13 | esp, eip | esp |
| 0x7d0fbb | 8B F8 | mov edi, eax | - | - |
| 0x7d0fbd | 59 | pop ecx | esp | esp |
| 0x7d0fbe | 85 FF | test edi, edi | - | eflags |
| 0x7d0fc0 | 74 22 | je 0x7d0fe4 | eflags | - |
| 0x7d0fc2 | 8B 43 FC | mov eax, dword ptr [ebx - 4] | - | - |
| 0x7d0fc5 | 48 | dec eax | - | eflags |
| 0x7d0fc6 | 3B C6 | cmp eax, esi | - | eflags |
| 0x7d0fc8 | 72 02 | jb 0x7d0fcc | eflags | - |
| 0x7d0fca | 8B C6 | mov eax, esi | - | - |
| 0x7d0fcc | 50 | push eax | esp | esp |
| 0x7d0fcd | 53 | push ebx | esp | esp |
| 0x7d0fce | 57 | push edi | esp | esp |
| 0x7d0fcf | E8 4C FA FF FF | call 0x7d0a20 | esp, eip | esp |
| 0x7d0fd4 | 53 | push ebx | esp | esp |
| 0x7d0fd5 | FF 75 0C | push dword ptr [ebp + 0xc] | esp | esp |
| 0x7d0fd8 | E8 0B E8 FF FF | call 0x7cf7e8 | esp, eip | esp |
| 0x7d0fdd | 83 C4 14 | add esp, 0x14 | - | eflags |
| 0x7d0fe0 | 85 FF | test edi, edi | - | eflags |
| 0x7d0fe2 | 75 40 | jne 0x7d1024 | eflags | - |
| 0x7d0fe4 | 85 F6 | test esi, esi | - | eflags |
| 0x7d0fe6 | 75 03 | jne 0x7d0feb | eflags | - |
| 0x7d0fe8 | 6A 01 | push 1 | esp | esp |
| 0x7d0fea | 5E | pop esi | esp | esp |
| 0x7d0feb | 83 C6 0F | add esi, 0xf | - | eflags |
| 0x7d0fee | 83 E6 F0 | and esi, 0xfffffff0 | - | eflags |
| 0x7d0ff1 | 56 | push esi | esp | esp |
| 0x7d0ff2 | 6A 00 | push 0 | esp | esp |
| 0x7d0ff4 | FF 35 9C 8B B7 00 | push dword ptr [0xb78b9c] | esp | esp |
| 0x7d0ffa | FF 15 78 12 7E 00 | call dword ptr [0x7e1278] | esp | esp |
| 0x7d1000 | 8B F8 | mov edi, eax | - | - |
| 0x7d1002 | 85 FF | test edi, edi | - | eflags |
| 0x7d1004 | 74 1E | je 0x7d1024 | eflags | - |
| 0x7d1006 | 8B 43 FC | mov eax, dword ptr [ebx - 4] | - | - |
| 0x7d1009 | 48 | dec eax | - | eflags |
| 0x7d100a | 3B C6 | cmp eax, esi | - | eflags |
| 0x7d100c | 72 02 | jb 0x7d1010 | eflags | - |
| 0x7d100e | 8B C6 | mov eax, esi | - | - |
| 0x7d1010 | 50 | push eax | esp | esp |
| 0x7d1011 | 53 | push ebx | esp | esp |
| 0x7d1012 | 57 | push edi | esp | esp |
| 0x7d1013 | E8 08 FA FF FF | call 0x7d0a20 | esp, eip | esp |
| 0x7d1018 | 53 | push ebx | esp | esp |
| 0x7d1019 | FF 75 0C | push dword ptr [ebp + 0xc] | esp | esp |

## 5. 三处 ebp8 实参链重构（静态字节归因）

规则：cdecl 调用前最后一个 `push` 对应被调函数 `[ebp+8]`。调度卡要求向上最多回溯 0x80 字节；实测固定 `site-0x80` 起点会落在 `E8` 操作码中间导致线性反汇编失步（见 0x7D0FD8 初版 no-push 假象），因此改用第 4 节已确认的**函数体起点**作回溯下界（0x7C93E8 / 0x7D0F80），覆盖长度略大于 0x80 但字节边界唯一。

### 0x7c9406：紧邻 call 前最后一个 push

- 回溯下界（函数体起点）：`0x7c93e8`
- push VA: `0x7c9405`，字节 `50`，指令 `push eax`
- 操作数静态类别：`reg:eax`
- 归因类别：`E8-return:0x7c93f9`
- 函数体内对该源/槽的写入或定义（从函数体起点起）：
  - 无显式 mov 定义；`eax` 来自 `E8-return:0x7c93f9` 的隐式 E8 返回值（后续 `test eax,eax` / `pop ecx` 未覆盖 eax）

### 0x7d0fd8：紧邻 call 前最后一个 push

- 回溯下界（函数体起点）：`0x7d0f80`
- push VA: `0x7d0fd5`，字节 `FF 75 0C`，指令 `push dword ptr [ebp + 0xc]`
- 操作数静态类别：`mem:[ebp+0xc]`
- 归因类别：`E8-return:0x7d0f88->slot`
- 函数体内对该源/槽的写入或定义（从函数体起点起）：
  - `0x7d0f8e`: `mov dword ptr [ebp + 0xc], eax`（89 45 0C）

### 0x7d101c：紧邻 call 前最后一个 push

- 回溯下界（函数体起点）：`0x7d0f80`
- push VA: `0x7d1019`，字节 `FF 75 0C`，指令 `push dword ptr [ebp + 0xc]`
- 操作数静态类别：`mem:[ebp+0xc]`
- 归因类别：`E8-return:0x7d0f88->slot`
- 函数体内对该源/槽的写入或定义（从函数体起点起）：
  - `0x7d0f8e`: `mov dword ptr [ebp + 0xc], eax`（89 45 0C）

## 6. 被调函数 0x7CF7E8 入口与已知状态槽写回

### 6.1 0x7CF7E8 入口字节（前 0x40）

#### callee entry: VA 0x7cf7e8..0x7cf828 (64 bytes) - detail=True

| VA | Bytes | Instruction | regs_read | regs_write |
|---|---|---|---|---|
| 0x7cf7e8 | 55 | push ebp | esp | esp |
| 0x7cf7e9 | 8B EC | mov ebp, esp | - | - |
| 0x7cf7eb | 83 EC 14 | sub esp, 0x14 | - | eflags |
| 0x7cf7ee | 8B 55 0C | mov edx, dword ptr [ebp + 0xc] | - | - |
| 0x7cf7f1 | 8B 4D 08 | mov ecx, dword ptr [ebp + 8] | - | - |
| 0x7cf7f4 | 53 | push ebx | esp | esp |
| 0x7cf7f5 | 56 | push esi | esp | esp |
| 0x7cf7f6 | 8B 41 10 | mov eax, dword ptr [ecx + 0x10] | - | - |
| 0x7cf7f9 | 8B F2 | mov esi, edx | - | - |
| 0x7cf7fb | 2B 71 0C | sub esi, dword ptr [ecx + 0xc] | - | eflags |
| 0x7cf7fe | 8B 5A FC | mov ebx, dword ptr [edx - 4] | - | - |
| 0x7cf801 | 83 C2 FC | add edx, -4 | - | eflags |
| 0x7cf804 | 57 | push edi | esp | esp |
| 0x7cf805 | C1 EE 0F | shr esi, 0xf | - | eflags |
| 0x7cf808 | 8B CE | mov ecx, esi | - | - |
| 0x7cf80a | 8B 7A FC | mov edi, dword ptr [edx - 4] | - | - |
| 0x7cf80d | 69 C9 04 02 00 00 | imul ecx, ecx, 0x204 | - | eflags |
| 0x7cf813 | 4B | dec ebx | - | eflags |
| 0x7cf814 | 89 7D FC | mov dword ptr [ebp - 4], edi | - | - |
| 0x7cf817 | 8D 8C 01 44 01 00 00 | lea ecx, [ecx + eax + 0x144] | - | - |
| 0x7cf81e | 89 5D F4 | mov dword ptr [ebp - 0xc], ebx | - | - |
| 0x7cf821 | 89 4D F0 | mov dword ptr [ebp - 0x10], ecx | - | - |
| 0x7cf824 | 8B 0C 13 | mov ecx, dword ptr [ebx + edx] | - | - |

### 6.2 R445 已知写回点

- `0x7cfb00`: bytes `8B 45 08 A3 90 8B B7 00` | mov eax, dword ptr [ebp + 8]
- `0x7cfb03`: bytes `A3 90 8B B7 00 89 35 88` | mov dword ptr [0xb78b90], eax
- `0x7cfb08`: bytes `89 35 88 8B B7 00 5F 5E` | mov dword ptr [0xb78b88], esi

## 7. 状态槽字面全文件计数（正控 / 反控）

注意：`0xB78B90/0xB78B88/0xB78B8C/0xB78B8E` 是指针**数值**（raw little-endian immediate），不是映射到本文件 4MB 空间的 VA；按小端 4 字节在原文件字节流中直接搜索，不套用 `VA-0x400000`。这本身表明它们是跨段指针常量而非本模块代码 VA。

| 槽 VA | 字面字节（小端） | 出现次数 | 前若干命中 VA |
|---|---|---|---|
| 0xb78b90 | 90 8B B7 00 | 21 | 0x7cf79e, 0x7cfa15, 0x7cfa48, 0x7cfa57, 0x7cfa6d, 0x7cfa78, 0x7cfa8a, 0x7cfa9d, 0x7cfac6, 0x7cfae9, 0x7cfb04, 0x7cfdf7 |
| 0xb78b88 | 88 8B B7 00 | 8 | 0x7cfa23, 0x7cfa43, 0x7cfa5d, 0x7cfb0a, 0x7cfe02, 0x7d02cd, 0x7d02ea, 0x7d0304 |
| 0xb78b8c | 8C 8B B7 00 | 4 | 0x7cf7ad, 0x7cfafa, 0x7cfb64, 0x7cfc0a |
| 0xb78b8e | 8E 8B B7 00 | 0 | — |

反控说明：`0xB78B8E` 为虚构/错位槽（0xB78B8C+2），零命中支持字面槽对齐特异性。

## 8. 反控：虚构地址 0x7D0FD7 局部解码不等同真实调用点

- 虚构地址 `0x7d0fd7` 前 0x20/后 0x20 字节：
- bytes @fake: `0C E8 0B E8 FF FF 83 C4 14 85 FF 75 40 85 F6 75`
#### fake-site decode: VA 0x7d0fcf..0x7d0ff7 (40 bytes) - detail=True

| VA | Bytes | Instruction | regs_read | regs_write |
|---|---|---|---|---|
| 0x7d0fcf | E8 4C FA FF FF | call 0x7d0a20 | esp, eip | esp |
| 0x7d0fd4 | 53 | push ebx | esp | esp |
| 0x7d0fd5 | FF 75 0C | push dword ptr [ebp + 0xc] | esp | esp |
| 0x7d0fd8 | E8 0B E8 FF FF | call 0x7cf7e8 | esp, eip | esp |
| 0x7d0fdd | 83 C4 14 | add esp, 0x14 | - | eflags |
| 0x7d0fe0 | 85 FF | test edi, edi | - | eflags |
| 0x7d0fe2 | 75 40 | jne 0x7d1024 | eflags | - |
| 0x7d0fe4 | 85 F6 | test esi, esi | - | eflags |
| 0x7d0fe6 | 75 03 | jne 0x7d0feb | eflags | - |
| 0x7d0fe8 | 6A 01 | push 1 | esp | esp |
| 0x7d0fea | 5E | pop esi | esp | esp |
| 0x7d0feb | 83 C6 0F | add esi, 0xf | - | eflags |
| 0x7d0fee | 83 E6 F0 | and esi, 0xfffffff0 | - | eflags |
| 0x7d0ff1 | 56 | push esi | esp | esp |
| 0x7d0ff2 | 6A 00 | push 0 | esp | esp |

- 真实调用点 `0x7d0fd8` 字节：`E8 0B E8 FF FF`；虚构地址起解码不得作为调用点证据。

## 9. 候选解释静态评估（仅字节级，不升格语义）

叶子目标集合：`0x7c9406→0x7cf7bd, 0x7d0fd8→0x7cf7bd, 0x7d101c→0x7cf7bd`。

三处 ebp8 实参的静态源头为**同一叶子入口 `0x7cf7bd`** 的 E8 返回值（调用指令 VA 不同但目标相同）；其中一处直接 `push eax`，两处经 `[ebp+0xc]` 栈槽中转。这满足 H1 的「同一可静态定位叶子返回值」条件。

**H1 字段读取佐证（第 6 节已见）**：`0x7cf7f1 mov ecx,[ebp+8]` 后，`0x7cf7f6 mov eax,[ecx+0x10]`、`0x7cf7fb sub esi,[ecx+0xc]` 把 `[ebp+8]` 当作对象基址读字段；`0x7cfb00..0x7cfb08` 将 `[ebp+8]` 写回全局槽 `0xB78B90`。字节级证据完整，但不升格运行期对象身份（同 R445 结论，运行期身份留 win-main 动态卡）。

- H1 单一静态来源：同一叶子 `0x7cf7bd` 返回值，有直接/栈槽两条传递路径；字段读取佐证待主会话复核。
- H2 多源异源：仅在叶子入口不同或存在字面/全局槽异源时成立；本证据不支持。
- H3 静态不可判：`0xB78B90` 系列为跨段指针常量（非本模块映射 VA），指令边界已由函数体起点对齐解码消除失步；来源可唯一归因。

## 10. 轮次与回填占位

- 实际取证轮次：__TBD_BY_LEAD__
- OVERTIME：__TBD_BY_LEAD__
- 本文件仅由 S446-R446-A executor 写入；未触碰 COMMON/LEAD_LOCK/LEDGER/STATUS_BOARD/BOARD_ARCHIVE。

