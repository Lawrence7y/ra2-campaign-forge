# S443-R443-B 取证记录（单次运行生成）

生成脚本：`evidence.py`（同目录）。EXE sha256 实测 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`（MATCH）。VA→raw = VA-0x400000（.text VA 0x401000 / raw 0x1000）。

```text
=== 0. 环境与控制 ===
EXE: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
sha256实测: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 期望: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 PASS
ImageBase: 0x400000 文件大小: 0x49a110
.text VA=0x401000 raw=0x1000 SizeOfRawData=0x3e0000 VirtualSize=0x3df38d
正控P1 0x7C9430 期望 ff35c482b700 实测 ff35c482b700 PASS
正控P2 0x7C9442 入口期望 837c2404e0 实测 837c2404e0 PASS
反控N1 .text 内字面 c582b700 (0xB782C5) 命中数: 0 PASS

=== (1) 0x7C9442 detail 反汇编 0x2C 字节 ===
指令条数: 16 实测覆盖字节: 44
>>0x7c9442 837c2404e0           cmp      MEM:[esp + -*1 + 0x4] ; IMM:0xffffffe0 | dword ptr [esp + 4], -0x20
>>0x7c9447 7722                 ja       IMM:0x7c946b                 | 0x7c946b
      [JCC] 目标=0x7c946b  rel=7722
0x7c9449 ff742404             push     MEM:[esp + -*1 + 0x4]        | dword ptr [esp + 4]
>>0x7c944d e81c000000           call     IMM:0x7c946e                 | 0x7c946e
      [E8 ] rel32验算: 0x7c944d + 5 + 28 = 0x7c946e (capstone op_str=0x7c946e)
0x7c9452 85c0                 test     REG:eax ; REG:eax            | eax, eax
0x7c9454 59                   pop      REG:ecx                      | ecx
>>0x7c9455 7516                 jne      IMM:0x7c946d                 | 0x7c946d
      [JCC] 目标=0x7c946d  rel=7516
0x7c9457 39442408             cmp      MEM:[esp + -*1 + 0x8] ; REG:eax | dword ptr [esp + 8], eax
>>0x7c945b 7410                 je       IMM:0x7c946d                 | 0x7c946d
      [JCC] 目标=0x7c946d  rel=7410
0x7c945d ff742404             push     MEM:[esp + -*1 + 0x4]        | dword ptr [esp + 4]
>>0x7c9461 e882720000           call     IMM:0x7d06e8                 | 0x7d06e8
      [E8 ] rel32验算: 0x7c9461 + 5 + 29314 = 0x7d06e8 (capstone op_str=0x7d06e8)
0x7c9466 85c0                 test     REG:eax ; REG:eax            | eax, eax
0x7c9468 59                   pop      REG:ecx                      | ecx
>>0x7c9469 75de                 jne      IMM:0x7c9449                 | 0x7c9449
      [JCC] 目标=0x7c9449  rel=75de
0x7c946b 33c0                 xor      REG:eax ; REG:eax            | eax, eax
0x7c946d c3                   ret                                   | 

=== (2) .text 直接 E8 调用 0x7C9442 扫描 ===
disasm_lite 命中数: 0 命中VA: []
字节级E8交叉验证命中数: 2 命中VA: ['0x7c8e1d', '0x7c943a']
两法是否一致: NO（disasm_lite 在本 capstone 版本跳过部分 x86 指令，字节级 E8 扫描为准）
0x7C943A 为真实调用点: YES
0x7C8E1D 为真实调用点: YES

=== (3) 0x7C8E1D 周边 0x80 detail 窗口 ===
窗口 VA=0x7c8d9d..0x7c8e9d 指令数=121
0x7c8d9d ff00                 inc      MEM:[eax + -*1 + 0x0]        | dword ptr [eax]
0x7c8d9f 0000                 add      MEM:[eax + -*1 + 0x0] ; REG:al | byte ptr [eax], al
0x7c8da1 33db                 xor      REG:ebx ; REG:ebx            | ebx, ebx
0x7c8da3 90                   nop                                   | 
0x7c8da4 0ac0                 or       REG:al ; REG:al              | al, al
0x7c8da6 7427                 je       IMM:0x7c8dcf                 | 0x7c8dcf
0x7c8da8 8a06                 mov      REG:al ; MEM:[esi + -*1 + 0x0] | al, byte ptr [esi]
0x7c8daa 46                   inc      REG:esi                      | esi
0x7c8dab 8a1f                 mov      REG:bl ; MEM:[edi + -*1 + 0x0] | bl, byte ptr [edi]
0x7c8dad 47                   inc      REG:edi                      | edi
0x7c8dae 38d8                 cmp      REG:al ; REG:bl              | al, bl
0x7c8db0 74f2                 je       IMM:0x7c8da4                 | 0x7c8da4
0x7c8db2 50                   push     REG:eax                      | eax
0x7c8db3 53                   push     REG:ebx                      | ebx
0x7c8db4 e8aa220000           call     IMM:0x7cb063                 | 0x7cb063
0x7c8db9 8bd8                 mov      REG:ebx ; REG:eax            | ebx, eax
0x7c8dbb 83c404               add      REG:esp ; IMM:0x4            | esp, 4
0x7c8dbe e8a0220000           call     IMM:0x7cb063                 | 0x7cb063
0x7c8dc3 83c404               add      REG:esp ; IMM:0x4            | esp, 4
0x7c8dc6 38c3                 cmp      REG:bl ; REG:al              | bl, al
0x7c8dc8 74da                 je       IMM:0x7c8da4                 | 0x7c8da4
0x7c8dca 1bc0                 sbb      REG:eax ; REG:eax            | eax, eax
0x7c8dcc 83d8ff               sbb      REG:eax ; IMM:0xffffffff     | eax, -1
0x7c8dcf 8bd8                 mov      REG:ebx ; REG:eax            | ebx, eax
0x7c8dd1 58                   pop      REG:eax                      | eax
0x7c8dd2 0bc0                 or       REG:eax ; REG:eax            | eax, eax
0x7c8dd4 7509                 jne      IMM:0x7c8ddf                 | 0x7c8ddf
0x7c8dd6 f0ff0da48bb700       lock dec MEM:[- + -*1 + 0xb78ba4]     | dword ptr [0xb78ba4]
0x7c8ddd eb0a                 jmp      IMM:0x7c8de9                 | 0x7c8de9
0x7c8ddf 6a13                 push     IMM:0x13                     | 0x13
0x7c8de1 e8704c0000           call     IMM:0x7cda56                 | 0x7cda56
0x7c8de6 83c404               add      REG:esp ; IMM:0x4            | esp, 4
0x7c8de9 8bc3                 mov      REG:eax ; REG:ebx            | eax, ebx
0x7c8deb 5b                   pop      REG:ebx                      | ebx
0x7c8dec 5e                   pop      REG:esi                      | esi
0x7c8ded 5f                   pop      REG:edi                      | edi
0x7c8dee c9                   leave                                 | 
0x7c8def c3                   ret                                   | 
0x7c8df0 55                   push     REG:ebp                      | ebp
0x7c8df1 8bec                 mov      REG:ebp ; REG:esp            | ebp, esp
0x7c8df3 57                   push     REG:edi                      | edi
0x7c8df4 8b7d08               mov      REG:edi ; MEM:[ebp + -*1 + 0x8] | edi, dword ptr [ebp + 8]
0x7c8df7 33c0                 xor      REG:eax ; REG:eax            | eax, eax
0x7c8df9 83c9ff               or       REG:ecx ; IMM:0xffffffff     | ecx, 0xffffffff
0x7c8dfc f2ae                 repne scasb REG:al ; MEM:[edi + -*1 + 0x0] | al, byte ptr es:[edi]
0x7c8dfe 41                   inc      REG:ecx                      | ecx
0x7c8dff f7d9                 neg      REG:ecx                      | ecx
0x7c8e01 4f                   dec      REG:edi                      | edi
0x7c8e02 8a450c               mov      REG:al ; MEM:[ebp + -*1 + 0xc] | al, byte ptr [ebp + 0xc]
0x7c8e05 fd                   std                                   | 
0x7c8e06 f2ae                 repne scasb REG:al ; MEM:[edi + -*1 + 0x0] | al, byte ptr es:[edi]
0x7c8e08 47                   inc      REG:edi                      | edi
0x7c8e09 3807                 cmp      MEM:[edi + -*1 + 0x0] ; REG:al | byte ptr [edi], al
0x7c8e0b 7404                 je       IMM:0x7c8e11                 | 0x7c8e11
0x7c8e0d 33c0                 xor      REG:eax ; REG:eax            | eax, eax
0x7c8e0f eb02                 jmp      IMM:0x7c8e13                 | 0x7c8e13
0x7c8e11 8bc7                 mov      REG:eax ; REG:edi            | eax, edi
0x7c8e13 fc                   cld                                   | 
0x7c8e14 5f                   pop      REG:edi                      | edi
0x7c8e15 c9                   leave                                 | 
0x7c8e16 c3                   ret                                   | 
0x7c8e17 6a01                 push     IMM:0x1                      | 1
0x7c8e19 ff742408             push     MEM:[esp + -*1 + 0x8]        | dword ptr [esp + 8]
>>0x7c8e1d e820060000           call     IMM:0x7c9442                 | 0x7c9442
0x7c8e22 59                   pop      REG:ecx                      | ecx
0x7c8e23 59                   pop      REG:ecx                      | ecx
0x7c8e24 c3                   ret                                   | 
0x7c8e25 55                   push     REG:ebp                      | ebp
0x7c8e26 8bec                 mov      REG:ebp ; REG:esp            | ebp, esp
0x7c8e28 8b4510               mov      REG:eax ; MEM:[ebp + -*1 + 0x10] | eax, dword ptr [ebp + 0x10]
0x7c8e2b 53                   push     REG:ebx                      | ebx
0x7c8e2c 56                   push     REG:esi                      | esi
0x7c8e2d 57                   push     REG:edi                      | edi
0x7c8e2e 8d78ff               lea      REG:edi ; MEM:[eax + -*1 + 0xffffffff] | edi, [eax - 1]
0x7c8e31 8b4d0c               mov      REG:ecx ; MEM:[ebp + -*1 + 0xc] | ecx, dword ptr [ebp + 0xc]
0x7c8e34 0faf7d14             imul     REG:edi ; MEM:[ebp + -*1 + 0x14] | edi, dword ptr [ebp + 0x14]
0x7c8e38 03f9                 add      REG:edi ; REG:ecx            | edi, ecx
0x7c8e3a 894d0c               mov      MEM:[ebp + -*1 + 0xc] ; REG:ecx | dword ptr [ebp + 0xc], ecx
0x7c8e3d 3bcf                 cmp      REG:ecx ; REG:edi            | ecx, edi
0x7c8e3f 774b                 ja       IMM:0x7c8e8c                 | 0x7c8e8c
0x7c8e41 8bd8                 mov      REG:ebx ; REG:eax            | ebx, eax
0x7c8e43 d1eb                 shr      REG:ebx ; IMM:0x1            | ebx, 1
0x7c8e45 7450                 je       IMM:0x7c8e97                 | 0x7c8e97
0x7c8e47 894510               mov      MEM:[ebp + -*1 + 0x10] ; REG:eax | dword ptr [ebp + 0x10], eax
0x7c8e4a 8bc3                 mov      REG:eax ; REG:ebx            | eax, ebx
0x7c8e4c 83651001             and      MEM:[ebp + -*1 + 0x10] ; IMM:0x1 | dword ptr [ebp + 0x10], 1
0x7c8e50 7503                 jne      IMM:0x7c8e55                 | 0x7c8e55
0x7c8e52 8d43ff               lea      REG:eax ; MEM:[ebx + -*1 + 0xffffffff] | eax, [ebx - 1]
0x7c8e55 0faf4514             imul     REG:eax ; MEM:[ebp + -*1 + 0x14] | eax, dword ptr [ebp + 0x14]
0x7c8e59 03450c               add      REG:eax ; MEM:[ebp + -*1 + 0xc] | eax, dword ptr [ebp + 0xc]
0x7c8e5c 8bf0                 mov      REG:esi ; REG:eax            | esi, eax
0x7c8e5e 56                   push     REG:esi                      | esi
0x7c8e5f ff7508               push     MEM:[ebp + -*1 + 0x8]        | dword ptr [ebp + 8]
0x7c8e62 ff5518               call     MEM:[ebp + -*1 + 0x18]       | dword ptr [ebp + 0x18]
0x7c8e65 59                   pop      REG:ecx                      | ecx
0x7c8e66 85c0                 test     REG:eax ; REG:eax            | eax, eax
0x7c8e68 59                   pop      REG:ecx                      | ecx
0x7c8e69 7428                 je       IMM:0x7c8e93                 | 0x7c8e93
0x7c8e6b 7d10                 jge      IMM:0x7c8e7d                 | 0x7c8e7d
0x7c8e6d 2b7514               sub      REG:esi ; MEM:[ebp + -*1 + 0x14] | esi, dword ptr [ebp + 0x14]
0x7c8e70 837d1000             cmp      MEM:[ebp + -*1 + 0x10] ; IMM:0x0 | dword ptr [ebp + 0x10], 0
0x7c8e74 8bfe                 mov      REG:edi ; REG:esi            | edi, esi
0x7c8e76 750d                 jne      IMM:0x7c8e85                 | 0x7c8e85
0x7c8e78 8d43ff               lea      REG:eax ; MEM:[ebx + -*1 + 0xffffffff] | eax, [ebx - 1]
0x7c8e7b eb0a                 jmp      IMM:0x7c8e87                 | 0x7c8e87
0x7c8e7d 8b4514               mov      REG:eax ; MEM:[ebp + -*1 + 0x14] | eax, dword ptr [ebp + 0x14]
0x7c8e80 03f0                 add      REG:esi ; REG:eax            | esi, eax
0x7c8e82 89750c               mov      MEM:[ebp + -*1 + 0xc] ; REG:esi | dword ptr [ebp + 0xc], esi
0x7c8e85 8bc3                 mov      REG:eax ; REG:ebx            | eax, ebx
0x7c8e87 397d0c               cmp      MEM:[ebp + -*1 + 0xc] ; REG:edi | dword ptr [ebp + 0xc], edi
0x7c8e8a 76b5                 jbe      IMM:0x7c8e41                 | 0x7c8e41
0x7c8e8c 33c0                 xor      REG:eax ; REG:eax            | eax, eax
0x7c8e8e 5f                   pop      REG:edi                      | edi
0x7c8e8f 5e                   pop      REG:esi                      | esi
0x7c8e90 5b                   pop      REG:ebx                      | ebx
0x7c8e91 5d                   pop      REG:ebp                      | ebp
0x7c8e92 c3                   ret                                   | 
0x7c8e93 8bc6                 mov      REG:eax ; REG:esi            | eax, esi
0x7c8e95 ebf7                 jmp      IMM:0x7c8e8e                 | 0x7c8e8e
0x7c8e97 85c0                 test     REG:eax ; REG:eax            | eax, eax
0x7c8e99 74f1                 je       IMM:0x7c8e8c                 | 0x7c8e8c

窗口内 E8 调用目标清单: [('0x7c8db4', '0x7cb063'), ('0x7c8dbe', '0x7cb063'), ('0x7c8de1', '0x7cda56'), ('0x7c8e1d', '0x7c9442')]
窗口内 push [0xB782C4] 字面出现: []
--- callee 体特征（不靠符号名）---
  call@0x7c8db4 -> 0x7cb063 入口16B=558bec51833da082 push_ebp=True mov_ebp_esp=True ret8off=None ret4off=None first_c3off=None
  call@0x7c8dbe -> 0x7cb063 入口16B=558bec51833da082 push_ebp=True mov_ebp_esp=True ret8off=None ret4off=None first_c3off=None
  call@0x7c8de1 -> 0x7cda56 入口16B=558bec8b4508ff34 push_ebp=True mov_ebp_esp=True ret8off=None ret4off=None first_c3off=0x14
  call@0x7c8e1d -> 0x7c9442 入口16B=837c2404e07722ff push_ebp=False mov_ebp_esp=False ret8off=None ret4off=None first_c3off=0x2b

=== 3b. 下游 callee 与调用点实参深挖（不靠符号名）===
call@0x7c944d -> 0x7c946e 入口/关键指令:
  0x7c946e 56                   push     REG:esi                      | esi
  0x7c946f 8b742408             mov      REG:esi ; MEM:[esp + -*1 + 0x8] | esi, dword ptr [esp + 8]
  0x7c9473 3b3584c58700         cmp      REG:esi ; MEM:[- + -*1 + 0x87c584] | esi, dword ptr [0x87c584]
  0x7c9479 57                   push     REG:edi                      | edi
  0x7c947a 7721                 ja       IMM:0x7c949d                 | 0x7c949d
  0x7c947c 6a09                 push     IMM:0x9                      | 9
  0x7c947e e872450000           call     IMM:0x7cd9f5                 | 0x7cd9f5
  0x7c9483 56                   push     REG:esi                      | esi
  0x7c9484 e88a660000           call     IMM:0x7cfb13                 | 0x7cfb13
  0x7c9489 6a09                 push     IMM:0x9                      | 9
  0x7c948b 8bf8                 mov      REG:edi ; REG:eax            | edi, eax
  0x7c948d e8c4450000           call     IMM:0x7cda56                 | 0x7cda56
  0x7c9492 83c40c               add      REG:esp ; IMM:0xc            | esp, 0xc
  0x7c9495 85ff                 test     REG:edi ; REG:edi            | edi, edi
  0x7c9497 7404                 je       IMM:0x7c949d                 | 0x7c949d
  0x7c9499 8bc7                 mov      REG:eax ; REG:edi            | eax, edi
  0x7c949b eb1c                 jmp      IMM:0x7c94b9                 | 0x7c94b9
  0x7c949d 85f6                 test     REG:esi ; REG:esi            | esi, esi
  0x7c949f 7503                 jne      IMM:0x7c94a4                 | 0x7c94a4
  0x7c94a1 6a01                 push     IMM:0x1                      | 1
  0x7c94a3 5e                   pop      REG:esi                      | esi
  0x7c94a4 83c60f               add      REG:esi ; IMM:0xf            | esi, 0xf
  形态: push_ebp=False mov_ebp_esp=False
call@0x7c9461 -> 0x7d06e8 入口/关键指令:
  0x7d06e8 a1c882b700           mov      REG:eax ; MEM:[- + -*1 + 0xb782c8] | eax, dword ptr [0xb782c8]
  0x7d06ed 85c0                 test     REG:eax ; REG:eax            | eax, eax
  0x7d06ef 740f                 je       IMM:0x7d0700                 | 0x7d0700
  0x7d06f1 ff742404             push     MEM:[esp + -*1 + 0x4]        | dword ptr [esp + 4]
  0x7d06f5 ffd0                 call     REG:eax                      | eax
  0x7d06f7 85c0                 test     REG:eax ; REG:eax            | eax, eax
  0x7d06f9 59                   pop      REG:ecx                      | ecx
  0x7d06fa 7404                 je       IMM:0x7d0700                 | 0x7d0700
  0x7d06fc 6a01                 push     IMM:0x1                      | 1
  0x7d06fe 58                   pop      REG:eax                      | eax
  0x7d06ff c3                   ret                                   | 
  0x7d0700 33c0                 xor      REG:eax ; REG:eax            | eax, eax
  0x7d0702 c3                   ret                                   | 
  0x7d0703 56                   push     REG:esi                      | esi
  0x7d0704 8b742408             mov      REG:esi ; MEM:[esp + -*1 + 0x8] | esi, dword ptr [esp + 8]
  0x7d0708 8b460c               mov      REG:eax ; MEM:[esi + -*1 + 0xc] | eax, dword ptr [esi + 0xc]
  0x7d070b a883                 test     REG:al ; IMM:0x83            | al, 0x83
  0x7d070d 0f84c7000000         je       IMM:0x7d07da                 | 0x7d07da
  0x7d0713 a840                 test     REG:al ; IMM:0x40            | al, 0x40
  0x7d0715 0f85bf000000         jne      IMM:0x7d07da                 | 0x7d07da
  0x7d071b a802                 test     REG:al ; IMM:0x2             | al, 2
  0x7d071d 740a                 je       IMM:0x7d0729                 | 0x7d0729
  形态: push_ebp=False mov_ebp_esp=False
调用点 0x7c943a 实参与前序: [('0x7c9430', 'push', 'dword ptr [0xb782c4]'), ('0x7c9436', 'push', 'dword ptr [esp + 8]'), ('0x7c943a', 'call', '0x7c9442')]
调用点 0x7c8e1d 实参与前序: [('0x7c8e17', 'push', '1'), ('0x7c8e19', 'push', 'dword ptr [esp + 8]'), ('0x7c8e1d', 'call', '0x7c9442'), ('0x7c8e22', 'pop', 'ecx'), ('0x7c8e23', 'pop', 'ecx'), ('0x7c8e24', 'ret', '')]

=== 4. 事实归纳（供主会话复核）===
cmp [esp+4],-0x20 出现: 1
其后条件跳转: [('ja', 8164459), ('jne', 8164461), ('je', 8164461), ('jne', 8164425)]
0x7C9442 体内 E8 调用数: 2
有界跳转语义: ja -> 0x7c946b = xor eax,eax; ret（超限短路返回0），非循环上界
0x7C9442 首 ret: [('0x7c946d', 'c3')]
分配族判据:下游调用点紧邻 push 尺寸至 callee 且 callee 有 push ebp/mov ebp,esp + ret 8/ret 4
实际轮次: <MAIN_FILL>
OVERTIME: <MAIN_FILL>
```

## 占位
- 实际轮次：`<MAIN_FILL>`
- OVERTIME：`<MAIN_FILL>`
