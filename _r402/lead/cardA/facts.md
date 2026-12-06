# R402 Card A · 0x408610 传参对象落点追踪（静态取证）

## 取证摘要

- 二进制：`/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe`
- SHA256：`73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- 映像基址 `0x400000`，`.text` `0x401000`–`0x7e038d`
- 交叉引用扫描：`.text` 原始字节 E8 rel32 扫描（未整段 disasm），命中 `3` 处：0x401837 (e8d46d0000), 0x407c51 (e8ba090000), 0x7208b8 (e8537dceff)
- 与调度卡预期一致：`True`

## 三处上层入口逐条传参证据

### 入口 0x4016f0 → call 0x401837

- call 原始字节：`e8d46d0000`；反汇编：`00401837  e8d46d0000           call 0x408610`
- call 前寄存器回溯快照：
```json
{
  "edx": {
    "kind": "lea",
    "base": "esp",
    "index": null,
    "scale": 1,
    "disp": 20,
    "at": "0x401830",
    "disasm": "00401830  8d542414             lea edx, [esp + 0x14]"
  },
  "ecx": {
    "kind": "lea",
    "base": "esp",
    "index": null,
    "scale": 1,
    "disp": 16,
    "at": "0x40182c",
    "disasm": "0040182c  8d4c2410             lea ecx, [esp + 0x10]"
  },
  "esp": {
    "kind": "imm",
    "value": "0x4",
    "at": "0x4017e9",
    "disasm": "004017e9  83c404               add esp, 4"
  },
  "edi": {
    "kind": "imm",
    "value": "0x815e90",
    "at": "0x4017bc",
    "disasm": "004017bc  bf905e8100           mov edi, 0x815e90"
  },
  "ebp": {
    "kind": "lea",
    "base": "ecx",
    "index": "eax",
    "scale": 4,
    "disp": 0,
    "at": "0x40170a",
    "disasm": "0040170a  8d2c81               lea ebp, [ecx + eax*4]"
  },
  "eax": {
    "kind": "lea",
    "base": "edx",
    "index": "edx",
    "scale": 8,
    "disp": 0,
    "at": "0x4016f9",
    "disasm": "004016f9  8d04d2               lea eax, [edx + edx*8]"
  }
}
```
- call 前 push 序列（按地址顺序）：
  - `00401834  51                   push ecx`  kind=reg

#### 入口到 call 的反汇编（detail=True）
```asm
004016f0  81ec2c010000         sub esp, 0x12c
004016f6  53                   push ebx
004016f7  8bd9                 mov ebx, ecx
004016f9  8d04d2               lea eax, [edx + edx*8]
004016fc  55                   push ebp
004016fd  8b0b                 mov ecx, dword ptr [ebx]
004016ff  56                   push esi
00401700  33f6                 xor esi, esi
00401702  c744240c01000000     mov dword ptr [esp + 0xc], 1
0040170a  8d2c81               lea ebp, [ecx + eax*4]
0040170d  8b8b10010000         mov ecx, dword ptr [ebx + 0x110]
00401713  3bce                 cmp ecx, esi
00401715  89b318010000         mov dword ptr [ebx + 0x118], esi
0040171b  740c                 je 0x401729
0040171d  8b11                 mov edx, dword ptr [ecx]
0040171f  6a01                 push 1
00401721  ff12                 call dword ptr [edx]
00401723  89b310010000         mov dword ptr [ebx + 0x110], esi
00401729  8b8b0c010000         mov ecx, dword ptr [ebx + 0x10c]
0040172f  56                   push esi
00401730  898b18010000         mov dword ptr [ebx + 0x118], ecx
00401736  8b4514               mov eax, dword ptr [ebp + 0x14]
00401739  89831c010000         mov dword ptr [ebx + 0x11c], eax
0040173f  8b4510               mov eax, dword ptr [ebp + 0x10]
00401742  8b11                 mov edx, dword ptr [ecx]
00401744  50                   push eax
00401745  ff5228               call dword ptr [edx + 0x28]
00401748  3b4510               cmp eax, dword ptr [ebp + 0x10]
0040174b  7404                 je 0x401751
0040174d  8974240c             mov dword ptr [esp + 0xc], esi
00401751  397514               cmp dword ptr [ebp + 0x14], esi
00401754  7504                 jne 0x40175a
00401756  8974240c             mov dword ptr [esp + 0xc], esi
0040175a  39b314010000         cmp dword ptr [ebx + 0x114], esi
00401760  0f8445010000         je 0x4018ab
00401766  57                   push edi
00401767  83c9ff               or ecx, 0xffffffff
0040176a  8d7b08               lea edi, [ebx + 8]
0040176d  33c0                 xor eax, eax
0040176f  f2ae                 repne scasb al, byte ptr es:[edi]
00401771  f7d1                 not ecx
00401773  2bf9                 sub edi, ecx
00401775  8d542438             lea edx, [esp + 0x38]
00401779  8bc1                 mov eax, ecx
0040177b  8bf7                 mov esi, edi
0040177d  8bfa                 mov edi, edx
0040177f  8d542438             lea edx, [esp + 0x38]
00401783  c1e902               shr ecx, 2
00401786  f3a5                 rep movsd dword ptr es:[edi], dword ptr [esi]
00401788  8bc8                 mov ecx, eax
0040178a  33c0                 xor eax, eax
0040178c  83e103               and ecx, 3
0040178f  6a24                 push 0x24
00401791  f3a4                 rep movsb byte ptr es:[edi], byte ptr [esi]
00401793  8bfd                 mov edi, ebp
00401795  83c9ff               or ecx, 0xffffffff
00401798  f2ae                 repne scasb al, byte ptr es:[edi]
0040179a  f7d1                 not ecx
0040179c  2bf9                 sub edi, ecx
0040179e  8bf7                 mov esi, edi
004017a0  8bfa                 mov edi, edx
004017a2  8bd1                 mov edx, ecx
004017a4  83c9ff               or ecx, 0xffffffff
004017a7  f2ae                 repne scasb al, byte ptr es:[edi]
004017a9  8bca                 mov ecx, edx
004017ab  4f                   dec edi
004017ac  c1e902               shr ecx, 2
004017af  f3a5                 rep movsd dword ptr es:[edi], dword ptr [esi]
004017b1  8bca                 mov ecx, edx
004017b3  8d54243c             lea edx, [esp + 0x3c]
004017b7  83e103               and ecx, 3
004017ba  f3a4                 rep movsb byte ptr es:[edi], byte ptr [esi]
004017bc  bf905e8100           mov edi, 0x815e90
004017c1  83c9ff               or ecx, 0xffffffff
004017c4  f2ae                 repne scasb al, byte ptr es:[edi]
004017c6  f7d1                 not ecx
004017c8  2bf9                 sub edi, ecx
004017ca  8bf7                 mov esi, edi
004017cc  8bfa                 mov edi, edx
004017ce  8bd1                 mov edx, ecx
004017d0  83c9ff               or ecx, 0xffffffff
004017d3  f2ae                 repne scasb al, byte ptr es:[edi]
004017d5  8bca                 mov ecx, edx
004017d7  4f                   dec edi
004017d8  c1e902               shr ecx, 2
004017db  f3a5                 rep movsd dword ptr es:[edi], dword ptr [esi]
004017dd  8bca                 mov ecx, edx
004017df  83e103               and ecx, 3
004017e2  f3a4                 rep movsb byte ptr es:[edi], byte ptr [esi]
004017e4  e82e763c00           call 0x7c8e17
004017e9  83c404               add esp, 4
004017ec  85c0                 test eax, eax
004017ee  5f                   pop edi
004017ef  7410                 je 0x401801
004017f1  8d4c2434             lea ecx, [esp + 0x34]
004017f5  51                   push ecx
004017f6  8bc8                 mov ecx, eax
004017f8  e883b22500           call 0x65ca80
004017fd  8bf0                 mov esi, eax
004017ff  eb02                 jmp 0x401803
00401801  33f6                 xor esi, esi
00401803  89b310010000         mov dword ptr [ebx + 0x110], esi
00401809  8b16                 mov edx, dword ptr [esi]
0040180b  6a00                 push 0
0040180d  8bce                 mov ecx, esi
0040180f  ff5214               call dword ptr [edx + 0x14]
00401812  84c0                 test al, al
00401814  747b                 je 0x401891
00401816  8b06                 mov eax, dword ptr [esi]
00401818  6a01                 push 1
0040181a  8bce                 mov ecx, esi
0040181c  ff501c               call dword ptr [eax + 0x1c]
0040181f  85c0                 test eax, eax
00401821  746e                 je 0x401891
00401823  8d4c2414             lea ecx, [esp + 0x14]
00401827  e8746d0000           call 0x4085a0
0040182c  8d4c2410             lea ecx, [esp + 0x10]
00401830  8d542414             lea edx, [esp + 0x14]
00401834  51                   push ecx
00401835  8bce                 mov ecx, esi
00401837  e8d46d0000           call 0x408610
```

#### call 后 0x80 反汇编
```asm
00401837  e8d46d0000           call 0x408610
0040183c  85c0                 test eax, eax
0040183e  7451                 je 0x401891
00401840  b802000000           mov eax, 2
00401845  89451c               mov dword ptr [ebp + 0x1c], eax
00401848  8b4c2424             mov ecx, dword ptr [esp + 0x24]
0040184c  3bc8                 cmp ecx, eax
0040184e  7507                 jne 0x401857
00401850  c7451c06000000       mov dword ptr [ebp + 0x1c], 6
00401857  39442420             cmp dword ptr [esp + 0x20], eax
0040185b  7508                 jne 0x401865
0040185d  8b451c               mov eax, dword ptr [ebp + 0x1c]
00401860  0c01                 or al, 1
00401862  89451c               mov dword ptr [ebp + 0x1c], eax
00401865  8b54241c             mov edx, dword ptr [esp + 0x1c]
00401869  5e                   pop esi
0040186a  895518               mov dword ptr [ebp + 0x18], edx
0040186d  8b44240c             mov eax, dword ptr [esp + 0xc]
00401871  8b8b10010000         mov ecx, dword ptr [ebx + 0x110]
00401877  89831c010000         mov dword ptr [ebx + 0x11c], eax
0040187d  898b18010000         mov dword ptr [ebx + 0x118], ecx
00401883  5d                   pop ebp
00401884  b801000000           mov eax, 1
00401889  5b                   pop ebx
0040188a  81c42c010000         add esp, 0x12c
00401890  c3                   ret 
00401891  8b8b10010000         mov ecx, dword ptr [ebx + 0x110]
00401897  85c9                 test ecx, ecx
00401899  7410                 je 0x4018ab
0040189b  8b11                 mov edx, dword ptr [ecx]
0040189d  6a01                 push 1
0040189f  ff12                 call dword ptr [edx]
004018a1  c7831001000000000000 mov dword ptr [ebx + 0x110], 0
004018ab  8b44240c             mov eax, dword ptr [esp + 0xc]
004018af  5e                   pop esi
004018b0  5d                   pop ebp
004018b1  5b                   pop ebx
004018b2  81c42c010000         add esp, 0x12c
```

#### call 后 0x80 内内存操作数（17 条）
- `00401845  89451c               mov dword ptr [ebp + 0x1c], eax`
- `00401848  8b4c2424             mov ecx, dword ptr [esp + 0x24]`
- `00401850  c7451c06000000       mov dword ptr [ebp + 0x1c], 6`
- `00401857  39442420             cmp dword ptr [esp + 0x20], eax`
- `0040185d  8b451c               mov eax, dword ptr [ebp + 0x1c]`
- `00401862  89451c               mov dword ptr [ebp + 0x1c], eax`
- `00401865  8b54241c             mov edx, dword ptr [esp + 0x1c]`
- `0040186a  895518               mov dword ptr [ebp + 0x18], edx`
- `0040186d  8b44240c             mov eax, dword ptr [esp + 0xc]`
- `00401871  8b8b10010000         mov ecx, dword ptr [ebx + 0x110]`
- `00401877  89831c010000         mov dword ptr [ebx + 0x11c], eax`
- `0040187d  898b18010000         mov dword ptr [ebx + 0x118], ecx`
- `00401891  8b8b10010000         mov ecx, dword ptr [ebx + 0x110]`
- `0040189b  8b11                 mov edx, dword ptr [ecx]`
- `0040189f  ff12                 call dword ptr [edx]`
- `004018a1  c7831001000000000000 mov dword ptr [ebx + 0x110], 0`
- `004018ab  8b44240c             mov eax, dword ptr [esp + 0xc]`

### 入口 0x407b61 → call 0x407c51

- call 原始字节：`e8ba090000`；反汇编：`00407c51  e8ba090000           call 0x408610`
- call 前寄存器回溯快照：
```json
{
  "ebx": {
    "kind": "lea",
    "base": "esi",
    "index": null,
    "scale": 1,
    "disp": 92,
    "at": "0x407c44",
    "disasm": "00407c44  8d5e5c               lea ebx, [esi + 0x5c]"
  },
  "edi": {
    "kind": "lea",
    "base": "esi",
    "index": null,
    "scale": 1,
    "disp": 148,
    "at": "0x407c3e",
    "disasm": "00407c3e  8dbe94000000         lea edi, [esi + 0x94]"
  },
  "esp": {
    "kind": "imm",
    "value": "0x4",
    "at": "0x407bfa",
    "disasm": "00407bfa  83c404               add esp, 4"
  }
}
```
- call 前 push 序列（按地址顺序）：
  - `00407c47  57                   push edi`  kind=reg

#### 入口到 call 的反汇编（detail=True）
```asm
00407b61  55                   push ebp
00407b62  56                   push esi
00407b63  8bf1                 mov esi, ecx
00407b65  57                   push edi
00407b66  8bfa                 mov edi, edx
00407b68  33ed                 xor ebp, ebp
00407b6a  8b8688000000         mov eax, dword ptr [esi + 0x88]
00407b70  3bc5                 cmp eax, ebp
00407b72  0f857a030000         jne 0x407ef2
00407b78  396e14               cmp dword ptr [esi + 0x14], ebp
00407b7b  741e                 je 0x407b9b
00407b7d  68f8e78700           push 0x87e7f8
00407b82  ff15e8117e00         call dword ptr [0x7e11e8]
00407b88  8b4e14               mov ecx, dword ptr [esi + 0x14]
00407b8b  e820aaffff           call 0x4025b0
00407b90  68f8e78700           push 0x87e7f8
00407b95  ff15ec117e00         call dword ptr [0x7e11ec]
00407b9b  8b4e7c               mov ecx, dword ptr [esi + 0x7c]
00407b9e  3bcd                 cmp ecx, ebp
00407ba0  7409                 je 0x407bab
00407ba2  8b01                 mov eax, dword ptr [ecx]
00407ba4  6a01                 push 1
00407ba6  ff10                 call dword ptr [eax]
00407ba8  896e7c               mov dword ptr [esi + 0x7c], ebp
00407bab  396c2414             cmp dword ptr [esp + 0x14], ebp
00407baf  753d                 jne 0x407bee
00407bb1  6a24                 push 0x24
00407bb3  e85f123c00           call 0x7c8e17
00407bb8  83c404               add esp, 4
00407bbb  3bc5                 cmp eax, ebp
00407bbd  740a                 je 0x407bc9
00407bbf  57                   push edi
00407bc0  8bc8                 mov ecx, eax
00407bc2  e8b94e2500           call 0x65ca80
00407bc7  eb02                 jmp 0x407bcb
00407bc9  33c0                 xor eax, eax
00407bcb  3bc5                 cmp eax, ebp
00407bcd  89467c               mov dword ptr [esi + 0x7c], eax
00407bd0  741c                 je 0x407bee
00407bd2  8b10                 mov edx, dword ptr [eax]
00407bd4  55                   push ebp
00407bd5  8bc8                 mov ecx, eax
00407bd7  ff5214               call dword ptr [edx + 0x14]
00407bda  84c0                 test al, al
00407bdc  7510                 jne 0x407bee
00407bde  8b4e7c               mov ecx, dword ptr [esi + 0x7c]
00407be1  3bcd                 cmp ecx, ebp
00407be3  7406                 je 0x407beb
00407be5  8b01                 mov eax, dword ptr [ecx]
00407be7  6a01                 push 1
00407be9  ff10                 call dword ptr [eax]
00407beb  896e7c               mov dword ptr [esi + 0x7c], ebp
00407bee  396e7c               cmp dword ptr [esi + 0x7c], ebp
00407bf1  751d                 jne 0x407c10
00407bf3  6a6c                 push 0x6c
00407bf5  e81d123c00           call 0x7c8e17
00407bfa  83c404               add esp, 4
00407bfd  3bc5                 cmp eax, ebp
00407bff  740a                 je 0x407c0b
00407c01  57                   push edi
00407c02  8bc8                 mov ecx, eax
00407c04  e8e7bd0600           call 0x4739f0
00407c09  eb02                 jmp 0x407c0d
00407c0b  33c0                 xor eax, eax
00407c0d  89467c               mov dword ptr [esi + 0x7c], eax
00407c10  8b4e7c               mov ecx, dword ptr [esi + 0x7c]
00407c13  3bcd                 cmp ecx, ebp
00407c15  0f84b9020000         je 0x407ed4
00407c1b  8b11                 mov edx, dword ptr [ecx]
00407c1d  55                   push ebp
00407c1e  ff5214               call dword ptr [edx + 0x14]
00407c21  84c0                 test al, al
00407c23  0f84fa020000         je 0x407f23
00407c29  8b4e7c               mov ecx, dword ptr [esi + 0x7c]
00407c2c  6a01                 push 1
00407c2e  8b01                 mov eax, dword ptr [ecx]
00407c30  ff501c               call dword ptr [eax + 0x1c]
00407c33  85c0                 test eax, eax
00407c35  0f84e8020000         je 0x407f23
00407c3b  8b4e7c               mov ecx, dword ptr [esi + 0x7c]
00407c3e  8dbe94000000         lea edi, [esi + 0x94]
00407c44  8d5e5c               lea ebx, [esi + 0x5c]
00407c47  57                   push edi
00407c48  c6410401             mov byte ptr [ecx + 4], 1
00407c4c  8b4e7c               mov ecx, dword ptr [esi + 0x7c]
00407c4f  8bd3                 mov edx, ebx
00407c51  e8ba090000           call 0x408610
```

#### call 后 0x80 反汇编
```asm
00407c51  e8ba090000           call 0x408610
00407c56  85c0                 test eax, eax
00407c58  0f8476020000         je 0x407ed4
00407c5e  8b17                 mov edx, dword ptr [edi]
00407c60  8b4e7c               mov ecx, dword ptr [esi + 0x7c]
00407c63  89969c000000         mov dword ptr [esi + 0x9c], edx
00407c69  6a01                 push 1
00407c6b  8b01                 mov eax, dword ptr [ecx]
00407c6d  55                   push ebp
00407c6e  ff5028               call dword ptr [eax + 0x28]
00407c71  8b4e34               mov ecx, dword ptr [esi + 0x34]
00407c74  898698000000         mov dword ptr [esi + 0x98], eax
00407c7a  3bcd                 cmp ecx, ebp
00407c7c  7408                 je 0x407c86
00407c7e  e8ed110000           call 0x408e70
00407c83  896e34               mov dword ptr [esi + 0x34], ebp
00407c86  8b4e38               mov ecx, dword ptr [esi + 0x38]
00407c89  3bcd                 cmp ecx, ebp
00407c8b  7408                 je 0x407c95
00407c8d  e8de110000           call 0x408e70
00407c92  896e38               mov dword ptr [esi + 0x38], ebp
00407c95  8b4e1c               mov ecx, dword ptr [esi + 0x1c]
00407c98  8b4618               mov eax, dword ptr [esi + 0x18]
00407c9b  8b7e30               mov edi, dword ptr [esi + 0x30]
00407c9e  51                   push ecx
00407c9f  50                   push eax
00407ca0  8bcb                 mov ecx, ebx
00407ca2  e899080000           call 0x408540
00407ca7  8b4e14               mov ecx, dword ptr [esi + 0x14]
00407caa  8be8                 mov ebp, eax
00407cac  6a00                 push 0
00407cae  6a02                 push 2
00407cb0  8b91ac010000         mov edx, dword ptr [ecx + 0x1ac]
00407cb6  52                   push edx
00407cb7  8b81a8010000         mov eax, dword ptr [ecx + 0x1a8]
00407cbd  50                   push eax
00407cbe  e8fd113c00           call 0x7c8ec0
00407cc3  8bcb                 mov ecx, ebx
00407cc5  52                   push edx
00407cc6  50                   push eax
00407cc7  e874080000           call 0x408540
00407ccc  8bcf                 mov ecx, edi
00407cce  8986a0000000         mov dword ptr [esi + 0xa0], eax
```

#### call 后 0x80 内内存操作数（17 条）
- `00407c5e  8b17                 mov edx, dword ptr [edi]`
- `00407c60  8b4e7c               mov ecx, dword ptr [esi + 0x7c]`
- `00407c63  89969c000000         mov dword ptr [esi + 0x9c], edx`
- `00407c6b  8b01                 mov eax, dword ptr [ecx]`
- `00407c6e  ff5028               call dword ptr [eax + 0x28]`
- `00407c71  8b4e34               mov ecx, dword ptr [esi + 0x34]`
- `00407c74  898698000000         mov dword ptr [esi + 0x98], eax`
- `00407c83  896e34               mov dword ptr [esi + 0x34], ebp`
- `00407c86  8b4e38               mov ecx, dword ptr [esi + 0x38]`
- `00407c92  896e38               mov dword ptr [esi + 0x38], ebp`
- `00407c95  8b4e1c               mov ecx, dword ptr [esi + 0x1c]`
- `00407c98  8b4618               mov eax, dword ptr [esi + 0x18]`
- `00407c9b  8b7e30               mov edi, dword ptr [esi + 0x30]`
- `00407ca7  8b4e14               mov ecx, dword ptr [esi + 0x14]`
- `00407cb0  8b91ac010000         mov edx, dword ptr [ecx + 0x1ac]`
- `00407cb7  8b81a8010000         mov eax, dword ptr [ecx + 0x1a8]`
- `00407cce  8986a0000000         mov dword ptr [esi + 0xa0], eax`

### 入口 0x7207f5 → call 0x7208b8

- call 原始字节：`e8537dceff`；反汇编：`007208b8  e8537dceff           call 0x408610`
- call 前寄存器回溯快照：
```json
{
  "ecx": {
    "kind": "lea",
    "base": "esp",
    "index": null,
    "scale": 1,
    "disp": 60,
    "at": "0x7208b4",
    "disasm": "007208b4  8d4c243c             lea ecx, [esp + 0x3c]"
  },
  "edx": {
    "kind": "lea",
    "base": "esp",
    "index": null,
    "scale": 1,
    "disp": 24,
    "at": "0x7208af",
    "disasm": "007208af  8d542418             lea edx, [esp + 0x18]"
  },
  "eax": {
    "kind": "lea",
    "base": "esp",
    "index": null,
    "scale": 1,
    "disp": 164,
    "at": "0x72085d",
    "disasm": "0072085d  8d8424a4000000       lea eax, [esp + 0xa4]"
  },
  "esp": {
    "kind": "imm",
    "value": "0x14",
    "at": "0x72085a",
    "disasm": "0072085a  83c414               add esp, 0x14"
  },
  "esi": {
    "kind": "lea",
    "base": null,
    "index": "ebx",
    "scale": 4,
    "disp": 0,
    "at": "0x720833",
    "disasm": "00720833  8d349d00000000       lea esi, [ebx*4]"
  },
  "al": {
    "kind": "global",
    "disp": "0xa8ed64",
    "at": "0x720814",
    "disasm": "00720814  a064eda800           mov al, byte ptr [0xa8ed64]"
  }
}
```
- call 前 push 序列（按地址顺序）：
  - `007208b3  51                   push ecx`  kind=reg

#### 入口到 call 的反汇编（detail=True）
```asm
007207f5  81ec94020000         sub esp, 0x294
007207fb  84c0                 test al, al
007207fd  53                   push ebx
007207fe  57                   push edi
007207ff  8bf9                 mov edi, ecx
00720801  0f8429010000         je 0x720930
00720807  e8f467ceff           call 0x407000
0072080c  85c0                 test eax, eax
0072080e  0f841c010000         je 0x720930
00720814  a064eda800           mov al, byte ptr [0xa8ed64]
00720819  84c0                 test al, al
0072081b  0f850f010000         jne 0x720930
00720821  8b4724               mov eax, dword ptr [edi + 0x24]
00720824  33db                 xor ebx, ebx
00720826  85c0                 test eax, eax
00720828  0f8e02010000         jle 0x720930
0072082e  55                   push ebp
0072082f  56                   push esi
00720830  8b4718               mov eax, dword ptr [edi + 0x18]
00720833  8d349d00000000       lea esi, [ebx*4]
0072083a  6868478400           push 0x844768
0072083f  8d9424a8000000       lea edx, [esp + 0xa8]
00720846  8b0c30               mov ecx, dword ptr [eax + esi]
00720849  81c100010000         add ecx, 0x100
0072084f  51                   push ecx
00720850  6a00                 push 0
00720852  6a00                 push 0
00720854  52                   push edx
00720855  e896970a00           call 0x7c9ff0
0072085a  83c414               add esp, 0x14
0072085d  8d8424a4000000       lea eax, [esp + 0xa4]
00720864  8d4c2438             lea ecx, [esp + 0x38]
00720868  50                   push eax
00720869  e88231d5ff           call 0x4739f0
0072086e  8b6f18               mov ebp, dword ptr [edi + 0x18]
00720871  6a00                 push 0
00720873  8d4c243c             lea ecx, [esp + 0x3c]
00720877  03ee                 add ebp, esi
00720879  e8d233d5ff           call 0x473c50
0072087e  8b4d00               mov ecx, dword ptr [ebp]
00720881  88818a020000         mov byte ptr [ecx + 0x28a], al
00720887  8b5718               mov edx, dword ptr [edi + 0x18]
0072088a  8b0432               mov eax, dword ptr [edx + esi]
0072088d  8a888a020000         mov cl, byte ptr [eax + 0x28a]
00720893  84c9                 test cl, cl
00720895  745b                 je 0x7208f2
00720897  8d4c2418             lea ecx, [esp + 0x18]
0072089b  e8007dceff           call 0x4085a0
007208a0  6a01                 push 1
007208a2  8d4c243c             lea ecx, [esp + 0x3c]
007208a6  e86534d5ff           call 0x473d10
007208ab  8d4c2410             lea ecx, [esp + 0x10]
007208af  8d542418             lea edx, [esp + 0x18]
007208b3  51                   push ecx
007208b4  8d4c243c             lea ecx, [esp + 0x3c]
007208b8  e8537dceff           call 0x408610
```

#### call 后 0x80 反汇编
```asm
007208b8  e8537dceff           call 0x408610
007208bd  85c0                 test eax, eax
007208bf  7431                 je 0x7208f2
007208c1  8b6f18               mov ebp, dword ptr [edi + 0x18]
007208c4  8b542410             mov edx, dword ptr [esp + 0x10]
007208c8  8d4c2418             lea ecx, [esp + 0x18]
007208cc  03ee                 add ebp, esi
007208ce  e88d7cceff           call 0x408560
007208d3  6a00                 push 0
007208d5  68e8030000           push 0x3e8
007208da  52                   push edx
007208db  50                   push eax
007208dc  e89f8a0a00           call 0x7c9380
007208e1  8b5500               mov edx, dword ptr [ebp]
007208e4  89442414             mov dword ptr [esp + 0x14], eax
007208e8  db442414             fild dword ptr [esp + 0x14]
007208ec  d99a84020000         fstp dword ptr [edx + 0x284]
007208f2  8d8c2490000000       lea ecx, [esp + 0x90]
007208f9  c7442438b0167e00     mov dword ptr [esp + 0x38], 0x7e16b0
00720901  c784249c00000000000000 mov dword ptr [esp + 0x9c], 0
0072090c  e83fa5d1ff           call 0x43ae50
00720911  8d4c2438             lea ecx, [esp + 0x38]
00720915  c744243868167e00     mov dword ptr [esp + 0x38], 0x7e1668
0072091d  e85e12d1ff           call 0x431b80
00720922  8b4724               mov eax, dword ptr [edi + 0x24]
00720925  43                   inc ebx
00720926  3bd8                 cmp ebx, eax
00720928  0f8c02ffffff         jl 0x720830
0072092e  5e                   pop esi
0072092f  5d                   pop ebp
00720930  5f                   pop edi
00720931  5b                   pop ebx
00720932  81c494020000         add esp, 0x294
```

#### call 后 0x80 内内存操作数（13 条）
- `007208c1  8b6f18               mov ebp, dword ptr [edi + 0x18]`
- `007208c4  8b542410             mov edx, dword ptr [esp + 0x10]`
- `007208c8  8d4c2418             lea ecx, [esp + 0x18]`
- `007208e1  8b5500               mov edx, dword ptr [ebp]`
- `007208e4  89442414             mov dword ptr [esp + 0x14], eax`
- `007208e8  db442414             fild dword ptr [esp + 0x14]`
- `007208ec  d99a84020000         fstp dword ptr [edx + 0x284]`
- `007208f2  8d8c2490000000       lea ecx, [esp + 0x90]`
- `007208f9  c7442438b0167e00     mov dword ptr [esp + 0x38], 0x7e16b0`
- `00720901  c784249c00000000000000 mov dword ptr [esp + 0x9c], 0`
- `00720911  8d4c2438             lea ecx, [esp + 0x38]`
- `00720915  c744243868167e00     mov dword ptr [esp + 0x38], 0x7e1668`
- `00720922  8b4724               mov eax, dword ptr [edi + 0x24]`

## 被调函数字段写入区 0x408610–0x408810

指令数 `171`，内存操作数（前 120 条）：
- `00408613  8b44241c             mov eax, dword ptr [esp + 0x1c]`
- `00408625  897c2410             mov dword ptr [esp + 0x10], edi`
- `0040862b  8938                 mov dword ptr [eax], edi`
- `00408635  8b4500               mov eax, dword ptr [ebp]`
- `0040863e  ff5028               call dword ptr [eax + 0x28]`
- `00408641  8b5500               mov edx, dword ptr [ebp]`
- `00408644  8d44241c             lea eax, [esp + 0x1c]`
- `0040864d  ff5224               call dword ptr [edx + 0x24]`
- `00408659  817c241c52494646     cmp dword ptr [esp + 0x1c], 0x46464952`
- `00408667  817c242457415645     cmp dword ptr [esp + 0x24], 0x45564157`
- `00408675  8b5500               mov edx, dword ptr [ebp]`
- `0040867a  ff5218               call dword ptr [edx + 0x18]`
- `00408685  8b4500               mov eax, dword ptr [ebp]`
- `00408688  8d4c2414             lea ecx, [esp + 0x14]`
- `00408691  ff5024               call dword ptr [eax + 0x24]`
- `0040869d  8b442414             mov eax, dword ptr [esp + 0x14]`
- `004086b3  8b442418             mov eax, dword ptr [esp + 0x18]`
- `004086b7  8b5500               mov edx, dword ptr [ebp]`
- `004086bf  ff5228               call dword ptr [edx + 0x28]`
- `004086c4  8b442418             mov eax, dword ptr [esp + 0x18]`
- `004086dd  890a                 mov dword ptr [edx], ecx`
- `004086df  894a04               mov dword ptr [edx + 4], ecx`
- `004086e2  894a08               mov dword ptr [edx + 8], ecx`
- `004086e5  894a0c               mov dword ptr [edx + 0xc], ecx`
- `004086e8  66894a10             mov word ptr [edx + 0x10], cx`
- `004086f4  8b4c241c             mov ecx, dword ptr [esp + 0x1c]`
- `00408706  f3ab                 rep stosd dword ptr es:[edi], eax`
- `0040870d  f3aa                 rep stosb byte ptr es:[edi], al`
- `0040870f  8b7c2410             mov edi, dword ptr [esp + 0x10]`
- `00408713  8b4c2418             mov ecx, dword ptr [esp + 0x18]`
- `00408717  8b4500               mov eax, dword ptr [ebp]`
- `0040871e  ff5024               call dword ptr [eax + 0x24]`
- `00408721  668b542418           mov dx, word ptr [esp + 0x18]`
- `00408726  66895610             mov word ptr [esi + 0x10], dx`
- `0040872a  8b4500               mov eax, dword ptr [ebp]`
- `0040872f  ff5018               call dword ptr [eax + 0x18]`
- `0040873f  8b54242c             mov edx, dword ptr [esp + 0x2c]`
- `00408743  8b4c2418             mov ecx, dword ptr [esp + 0x18]`
- `00408749  890a                 mov dword ptr [edx], ecx`
- `00408751  668b06               mov ax, word ptr [esi]`
- `0040875c  668b460c             mov ax, word ptr [esi + 0xc]`
- `00408760  c7430401000000       mov dword ptr [ebx + 4], 1`
- `00408767  894318               mov dword ptr [ebx + 0x18], eax`
- `0040876a  c7431002000000       mov dword ptr [ebx + 0x10], 2`
- `0040877b  c7430400000000       mov dword ptr [ebx + 4], 0`
- `00408782  668b4e0e             mov cx, word ptr [esi + 0xe]`
- `00408789  894b10               mov dword ptr [ebx + 0x10], ecx`
- `0040878e  668b5602             mov dx, word ptr [esi + 2]`
- `00408792  89530c               mov dword ptr [ebx + 0xc], edx`
- `00408795  8b4608               mov eax, dword ptr [esi + 8]`
- `00408798  894314               mov dword ptr [ebx + 0x14], eax`
- `0040879b  8b4310               mov eax, dword ptr [ebx + 0x10]`
- `004087a1  8b4e04               mov ecx, dword ptr [esi + 4]`
- `004087a4  c70304000000         mov dword ptr [ebx], 4`
- `004087ad  894b08               mov dword ptr [ebx + 8], ecx`
- `004087b0  8b4b04               mov ecx, dword ptr [ebx + 4]`
- `004087b6  894314               mov dword ptr [ebx + 0x14], eax`
- `004087c3  894314               mov dword ptr [ebx + 0x14], eax`
- `004087c6  c744241001000000     mov dword ptr [esp + 0x10], 1`
- `004087ce  8b7c2410             mov edi, dword ptr [esp + 0x10]`
- `00408807  f3ab                 rep stosd dword ptr es:[edi], eax`
- `0040880c  8d4e04               lea ecx, [esi + 4]`

## 正反控（静态模式计数）

- 正面窗口：{"0x4016f0": {"range": ["0x4016f0", "0x4018b7"], "insn_count": 157, "call_count": 9, "lea_count": 10, "push_count": 13, "rep_movs_count": 6, "mem_write_count": 15}, "0x407b61": {"range": ["0x407b61", "0x407cd1"], "insn_count": 128, "call_count": 19, "lea_count": 2, "push_count": 25, "rep_movs_count": 0, "mem_write_count": 9}, "0x7207f5": {"range": ["0x7207f5", "0x720938"], "insn_count": 88, "call_count": 11, "lea_count": 13, "push_count": 17, "rep_movs_count": 0, "mem_write_count": 5}}
- 反面窗口：[{"range": ["0x401000", "0x401300"], "insn_count": 299, "call_count": 23, "lea_count": 21, "push_count": 28, "rep_movs_count": 6, "mem_write_count": 7}, {"range": ["0x407b00", "0x407d00"], "insn_count": 192, "call_count": 27, "lea_count": 2, "push_count": 28, "rep_movs_count": 0, "mem_write_count": 12}, {"range": ["0x720700", "0x720900"], "insn_count": 170, "call_count": 20, "lea_count": 13, "push_count": 21, "rep_movs_count": 0, "mem_write_count": 7}]

## 源码/产物

- 脚本：`forensic_a.py`
- 完整证据：`evidence.json`
- 裁决依据：见 `evidence.json.verdict`，由上游结合上述逐条地址/字节/反汇编定 H1/H2/H3。
