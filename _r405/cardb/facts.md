# Card B · R405 静态取证事实记录

- PE: `ra2bench/gamemd.exe` size `4825360` bytes
- SHA256: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- ImageBase `0x400000`, section `.text` VA `0x401000` raw `0x1000` size `0x3e0000`

## 函数 0x720830–0x720938 完整反汇编（detail）

```
0x00720830: 8b4718               mov eax, dword ptr [edi + 0x18]
0x00720833: 8d349d00000000       lea esi, [ebx*4]
0x0072083a: 6868478400           push 0x844768
0x0072083f: 8d9424a8000000       lea edx, [esp + 0xa8]
0x00720846: 8b0c30               mov ecx, dword ptr [eax + esi]
0x00720849: 81c100010000         add ecx, 0x100
0x0072084f: 51                   push ecx
0x00720850: 6a00                 push 0
0x00720852: 6a00                 push 0
0x00720854: 52                   push edx
0x00720855: e896970a00           call 0x7c9ff0
0x0072085a: 83c414               add esp, 0x14
0x0072085d: 8d8424a4000000       lea eax, [esp + 0xa4]
0x00720864: 8d4c2438             lea ecx, [esp + 0x38]
0x00720868: 50                   push eax
0x00720869: e88231d5ff           call 0x4739f0
0x0072086e: 8b6f18               mov ebp, dword ptr [edi + 0x18]
0x00720871: 6a00                 push 0
0x00720873: 8d4c243c             lea ecx, [esp + 0x3c]
0x00720877: 03ee                 add ebp, esi
0x00720879: e8d233d5ff           call 0x473c50
0x0072087e: 8b4d00               mov ecx, dword ptr [ebp]
0x00720881: 88818a020000         mov byte ptr [ecx + 0x28a], al
0x00720887: 8b5718               mov edx, dword ptr [edi + 0x18]
0x0072088a: 8b0432               mov eax, dword ptr [edx + esi]
0x0072088d: 8a888a020000         mov cl, byte ptr [eax + 0x28a]
0x00720893: 84c9                 test cl, cl
0x00720895: 745b                 je 0x7208f2
0x00720897: 8d4c2418             lea ecx, [esp + 0x18]
0x0072089b: e8007dceff           call 0x4085a0
0x007208a0: 6a01                 push 1
0x007208a2: 8d4c243c             lea ecx, [esp + 0x3c]
0x007208a6: e86534d5ff           call 0x473d10
0x007208ab: 8d4c2410             lea ecx, [esp + 0x10]
0x007208af: 8d542418             lea edx, [esp + 0x18]
0x007208b3: 51                   push ecx
0x007208b4: 8d4c243c             lea ecx, [esp + 0x3c]
0x007208b8: e8537dceff           call 0x408610
0x007208bd: 85c0                 test eax, eax
0x007208bf: 7431                 je 0x7208f2
0x007208c1: 8b6f18               mov ebp, dword ptr [edi + 0x18]
0x007208c4: 8b542410             mov edx, dword ptr [esp + 0x10]
0x007208c8: 8d4c2418             lea ecx, [esp + 0x18]
0x007208cc: 03ee                 add ebp, esi
0x007208ce: e88d7cceff           call 0x408560
0x007208d3: 6a00                 push 0
0x007208d5: 68e8030000           push 0x3e8
0x007208da: 52                   push edx
0x007208db: 50                   push eax
0x007208dc: e89f8a0a00           call 0x7c9380
0x007208e1: 8b5500               mov edx, dword ptr [ebp]
0x007208e4: 89442414             mov dword ptr [esp + 0x14], eax
0x007208e8: db442414             fild dword ptr [esp + 0x14]
0x007208ec: d99a84020000         fstp dword ptr [edx + 0x284]
0x007208f2: 8d8c2490000000       lea ecx, [esp + 0x90]
0x007208f9: c7442438b0167e00     mov dword ptr [esp + 0x38], 0x7e16b0
0x00720901: c784249c00000000000000 mov dword ptr [esp + 0x9c], 0
0x0072090c: e83fa5d1ff           call 0x43ae50
0x00720911: 8d4c2438             lea ecx, [esp + 0x38]
0x00720915: c744243868167e00     mov dword ptr [esp + 0x38], 0x7e1668
0x0072091d: e85e12d1ff           call 0x431b80
0x00720922: 8b4724               mov eax, dword ptr [edi + 0x24]
0x00720925: 43                   inc ebx
0x00720926: 3bd8                 cmp ebx, eax
0x00720928: 0f8c02ffffff         jl 0x720830
0x0072092e: 5e                   pop esi
0x0072092f: 5d                   pop ebp
0x00720930: 5f                   pop edi
0x00720931: 5b                   pop ebx
0x00720932: 81c494020000         add esp, 0x294
0x00720938: c3                   ret
```

## 相关读写/寄存器赋值链（自动筛选）

- `0x720830` `8b4718` `mov eax, dword ptr [edi + 0x18]` tags=eax,write:eax write_slots=[]
- `0x72083f` `8d9424a8000000` `lea edx, [esp + 0xa8]` tags=edx,write:edx write_slots=[]
- `0x720846` `8b0c30` `mov ecx, dword ptr [eax + esi]` tags=ecx,read:eax,write:ecx write_slots=[]
- `0x720849` `81c100010000` `add ecx, 0x100` tags=ecx,read:ecx,write:ecx write_slots=[]
- `0x72084f` `51` `push ecx` tags=ecx,read:ecx write_slots=[]
- `0x720854` `52` `push edx` tags=edx,read:edx write_slots=[]
- `0x720855` `e896970a00` `call 0x7c9ff0` tags=call->0x7c9ff0 write_slots=[]
- `0x72085d` `8d8424a4000000` `lea eax, [esp + 0xa4]` tags=eax,write:eax write_slots=[]
- `0x720864` `8d4c2438` `lea ecx, [esp + 0x38]` tags=ecx,write:ecx write_slots=[]
- `0x720868` `50` `push eax` tags=eax,read:eax write_slots=[]
- `0x720869` `e88231d5ff` `call 0x4739f0` tags=call->0x4739f0 write_slots=[]
- `0x720873` `8d4c243c` `lea ecx, [esp + 0x3c]` tags=ecx,write:ecx write_slots=[]
- `0x720879` `e8d233d5ff` `call 0x473c50` tags=call->0x473c50 write_slots=[]
- `0x72087e` `8b4d00` `mov ecx, dword ptr [ebp]` tags=ecx,write:ecx write_slots=[]
- `0x720881` `88818a020000` `mov byte ptr [ecx + 0x28a], al` tags=read:ecx write_slots=[]
- `0x720887` `8b5718` `mov edx, dword ptr [edi + 0x18]` tags=edx,write:edx write_slots=[]
- `0x72088a` `8b0432` `mov eax, dword ptr [edx + esi]` tags=eax,read:edx,write:eax write_slots=[]
- `0x72088d` `8a888a020000` `mov cl, byte ptr [eax + 0x28a]` tags=read:eax write_slots=[]
- `0x720897` `8d4c2418` `lea ecx, [esp + 0x18]` tags=ecx,esp+0x18,write:ecx write_slots=['0x18']
- `0x72089b` `e8007dceff` `call 0x4085a0` tags=call->0x4085a0 write_slots=[]
- `0x7208a2` `8d4c243c` `lea ecx, [esp + 0x3c]` tags=ecx,write:ecx write_slots=[]
- `0x7208a6` `e86534d5ff` `call 0x473d10` tags=call->0x473d10 write_slots=[]
- `0x7208ab` `8d4c2410` `lea ecx, [esp + 0x10]` tags=ecx,esp+0x10,write:ecx write_slots=['0x10']
- `0x7208af` `8d542418` `lea edx, [esp + 0x18]` tags=edx,esp+0x18,write:edx write_slots=['0x18']
- `0x7208b3` `51` `push ecx` tags=ecx,read:ecx write_slots=[]
- `0x7208b4` `8d4c243c` `lea ecx, [esp + 0x3c]` tags=ecx,write:ecx write_slots=[]
- `0x7208b8` `e8537dceff` `call 0x408610` tags=call->0x408610 write_slots=[]
- `0x7208bd` `85c0` `test eax, eax` tags=eax,read:eax write_slots=[]
- `0x7208c4` `8b542410` `mov edx, dword ptr [esp + 0x10]` tags=edx,esp+0x10,write:edx write_slots=['0x10']
- `0x7208c8` `8d4c2418` `lea ecx, [esp + 0x18]` tags=ecx,esp+0x18,write:ecx write_slots=['0x18']
- `0x7208ce` `e88d7cceff` `call 0x408560` tags=call->0x408560 write_slots=[]
- `0x7208da` `52` `push edx` tags=edx,read:edx write_slots=[]
- `0x7208db` `50` `push eax` tags=eax,read:eax write_slots=[]
- `0x7208dc` `e89f8a0a00` `call 0x7c9380` tags=call->0x7c9380 write_slots=[]
- `0x7208e1` `8b5500` `mov edx, dword ptr [ebp]` tags=edx,write:edx write_slots=[]
- `0x7208e4` `89442414` `mov dword ptr [esp + 0x14], eax` tags=eax,esp+0x14,read:eax write_slots=['0x14']
- `0x7208e8` `db442414` `fild dword ptr [esp + 0x14]` tags=esp+0x14 write_slots=['0x14']
- `0x7208ec` `d99a84020000` `fstp dword ptr [edx + 0x284]` tags=edx+0x284,read:edx write_slots=[]
- `0x7208f2` `8d8c2490000000` `lea ecx, [esp + 0x90]` tags=ecx,write:ecx write_slots=[]
- `0x72090c` `e83fa5d1ff` `call 0x43ae50` tags=call->0x43ae50 write_slots=[]
- `0x720911` `8d4c2438` `lea ecx, [esp + 0x38]` tags=ecx,write:ecx write_slots=[]
- `0x72091d` `e85e12d1ff` `call 0x431b80` tags=call->0x431b80 write_slots=[]
- `0x720922` `8b4724` `mov eax, dword ptr [edi + 0x24]` tags=eax,write:eax write_slots=[]
- `0x720926` `3bd8` `cmp ebx, eax` tags=eax,read:eax write_slots=[]

## [esp+0x18] / [esp+0x2c] 及 reg+0x14 的全部访问（函数内）

- `0x720897` `8d4c2418` `lea ecx, [esp + 0x18]` slot=0x18 (raw disp; see asm for direction)
- `0x7208af` `8d542418` `lea edx, [esp + 0x18]` slot=0x18 (raw disp; see asm for direction)
- `0x7208c8` `8d4c2418` `lea ecx, [esp + 0x18]` slot=0x18 (raw disp; see asm for direction)

## 被调函数 0x408560–0x408592 detail 反汇编

```
0x00408560: 56                   push esi
0x00408561: 8b7114               mov esi, dword ptr [ecx + 0x14]
0x00408564: 85f6                 test esi, esi
0x00408566: 8bc2                 mov eax, edx
0x00408568: 7423                 je 0x40858d
0x0040856a: 57                   push edi
0x0040856b: 6a00                 push 0
0x0040856d: 99                   cdq
0x0040856e: 68e8030000           push 0x3e8
0x00408573: 52                   push edx
0x00408574: 50                   push eax
0x00408575: e846093c00           call 0x7c8ec0
0x0040857a: 8bc8                 mov ecx, eax
0x0040857c: 8bc6                 mov eax, esi
0x0040857e: 8bfa                 mov edi, edx
0x00408580: 99                   cdq
0x00408581: 52                   push edx
0x00408582: 50                   push eax
0x00408583: 57                   push edi
0x00408584: 51                   push ecx
0x00408585: e8f60d3c00           call 0x7c9380
0x0040858a: 5f                   pop edi
0x0040858b: 5e                   pop esi
0x0040858c: c3                   ret
0x0040858d: 33c0                 xor eax, eax
0x0040858f: 33d2                 xor edx, edx
0x00408591: 5e                   pop esi
0x00408592: c3                   ret
```

## 0x408610 RIFF walker 中 [ebx+0x14] 写与 ebx 赋值链

- `0x40861f` `8bda` `mov ebx, edx` (ebx assignment (not a [ebx+0x14] write))
- `0x408798` `894314` `mov dword ptr [ebx + 0x14], eax`
- `0x4087b6` `894314` `mov dword ptr [ebx + 0x14], eax`
- `0x4087c3` `894314` `mov dword ptr [ebx + 0x14], eax`

`eax` 来源链 detail 反汇编（0x408777–0x4087c7）：

```
0x00408777: 7559                 jne 0x4087d2
0x00408779: 33c9                 xor ecx, ecx
0x0040877b: c7430400000000       mov dword ptr [ebx + 4], 0
0x00408782: 668b4e0e             mov cx, word ptr [esi + 0xe]
0x00408786: c1e903               shr ecx, 3
0x00408789: 894b10               mov dword ptr [ebx + 0x10], ecx
0x0040878c: 33d2                 xor edx, edx
0x0040878e: 668b5602             mov dx, word ptr [esi + 2]
0x00408792: 89530c               mov dword ptr [ebx + 0xc], edx
0x00408795: 8b4608               mov eax, dword ptr [esi + 8]
0x00408798: 894314               mov dword ptr [ebx + 0x14], eax
0x0040879b: 8b4310               mov eax, dword ptr [ebx + 0x10]
0x0040879e: 0fafc2               imul eax, edx
0x004087a1: 8b4e04               mov ecx, dword ptr [esi + 4]
0x004087a4: c70304000000         mov dword ptr [ebx], 4
0x004087aa: 0fafc1               imul eax, ecx
0x004087ad: 894b08               mov dword ptr [ebx + 8], ecx
0x004087b0: 8b4b04               mov ecx, dword ptr [ebx + 4]
0x004087b3: 83f901               cmp ecx, 1
0x004087b6: 894314               mov dword ptr [ebx + 0x14], eax
0x004087b9: 7405                 je 0x4087c0
0x004087bb: 83f902               cmp ecx, 2
0x004087be: 7506                 jne 0x4087c6
0x004087c0: c1f802               sar eax, 2
0x004087c3: 894314               mov dword ptr [ebx + 0x14], eax
```

## 交叉引用

- `.text` 内 E8 rel32 解析到 `0x408560` 的调用点数量：**1**
  - `0x7208ce` `e88d7cceff`
- 全文件字节序列 `8b 71 14`（`mov esi,[ecx+0x14]`）出现次数：**11**
  - VA `0x408561` off `0x8561` section=.text
  - VA `0x408940` off `0x8940` section=.text
  - VA `0x408d07` off `0x8d07` section=.text
  - VA `0x4092c0` off `0x92c0` section=.text
  - VA `0x42f345` off `0x2f345` section=.text
  - VA `0x48ba29` off `0x8ba29` section=.text
  - VA `0x4a515b` off `0xa515b` section=.text
  - VA `0x4a52fb` off `0xa52fb` section=.text
  - VA `0x4e1416` off `0xe1416` section=.text
  - VA `0x5af9e8` off `0x1af9e8` section=.text
  - VA `0x639cc4` off `0x239cc4` section=.text

## 正控

- `0x7208e8` `db442414` `fild dword ptr [esp + 0x14]`
- `0x7208ec` `d99a84020000` `fstp dword ptr [edx + 0x284]`

## 反控（伪造地址 lite 解码）

- `0x7208f8`:
  - 0x007208f8: 00c7                 add bh, al
  - 0x007208fa: 44                   inc esp
  - 0x007208fb: 2438                 and al, 0x38
  - 0x007208fd: b016                 mov al, 0x16
  - 0x007208ff: 7e00                 jle 0x720901
- `0x408599`:
  - 0x00408599: 90                   nop
  - 0x0040859a: 90                   nop
  - 0x0040859b: 90                   nop
  - 0x0040859c: 90                   nop
  - 0x0040859d: 90                   nop
  - 0x0040859e: 90                   nop
  - 0x0040859f: 90                   nop
  - 0x004085a0: 57                   push edi
  - 0x004085a1: 8bf9                 mov edi, ecx
  - 0x004085a3: b908000000           mov ecx, 8

## 上层调用者与全文件槽写模式扫描

- E8 rel32 指向 0x720880–0x720910 区间的调用点数量：**0**

字节模式反控（伪地址 vs 真地址，局部 16 字节窗口计数）：
- `fake_0x7208f8_fild_db442414` addr `0x7208f8` pattern `db442414` count=**0**
- `fake_0x408599_mov8b7114` addr `0x408599` pattern `8b7114` count=**0**
- `real_0x7208e8_fild_db442414` addr `0x7208e8` pattern `db442414` count=**1**
- `real_0x408561_mov_8b7114` addr `0x408561` pattern `8b7114` count=**1**

- pattern `mov_[esp+0x2c],r32` 命中 **318**
  - `0x409bb0` `894c242c` sec=.text
  - `0x414527` `894c242c` sec=.text
  - `0x414554` `894c242c` sec=.text
  - `0x414ddf` `894c242c` sec=.text
  - `0x415192` `894c242c` sec=.text
  - `0x419a4c` `894c242c` sec=.text
  - `0x42305d` `894c242c` sec=.text
  - `0x423e08` `894c242c` sec=.text
  - `0x42501f` `894c242c` sec=.text
  - `0x425d55` `894c242c` sec=.text
  - `0x42b218` `894c242c` sec=.text
  - `0x42b3bb` `894c242c` sec=.text
  - `0x42b695` `894c242c` sec=.text
  - `0x42c71e` `894c242c` sec=.text
  - `0x42d2e0` `894c242c` sec=.text
  - `0x42d31f` `894c242c` sec=.text
  - `0x42d333` `894c242c` sec=.text
  - `0x42e3cf` `894c242c` sec=.text
  - `0x4307f2` `894c242c` sec=.text
  - `0x43080b` `894c242c` sec=.text
- pattern `mov_[esp+0x18],r32` 命中 **486**
  - `0x401c09` `89542418` sec=.text
  - `0x409df3` `89542418` sec=.text
  - `0x40a4b5` `89542418` sec=.text
  - `0x40ab1b` `89542418` sec=.text
  - `0x41210d` `89542418` sec=.text
  - `0x4163a4` `89542418` sec=.text
  - `0x41640c` `89542418` sec=.text
  - `0x416474` `89542418` sec=.text
  - `0x4164dc` `89542418` sec=.text
  - `0x4171f1` `89542418` sec=.text
  - `0x41af35` `89542418` sec=.text
  - `0x421509` `89542418` sec=.text
  - `0x42580f` `89542418` sec=.text
  - `0x425c4b` `89542418` sec=.text
  - `0x425d71` `89542418` sec=.text
  - `0x429858` `89542418` sec=.text
  - `0x429daa` `89542418` sec=.text
  - `0x42b8bd` `89542418` sec=.text
  - `0x42bb14` `89542418` sec=.text
  - `0x42ccfc` `89542418` sec=.text
- pattern `lea_ecx,[esp+0x18]` 命中 **1209**
  - `0x402a1f` `8d4c2418` sec=.text
  - `0x4098ff` `8d4c2418` sec=.text
  - `0x414648` `8d4c2418` sec=.text
  - `0x415844` `8d4c2418` sec=.text
  - `0x415b37` `8d4c2418` sec=.text
  - `0x41603c` `8d4c2418` sec=.text
  - `0x419b37` `8d4c2418` sec=.text
  - `0x419f51` `8d4c2418` sec=.text
  - `0x41bd04` `8d4c2418` sec=.text
  - `0x41d8c0` `8d4c2418` sec=.text
  - `0x41ff75` `8d4c2418` sec=.text
  - `0x42584e` `8d4c2418` sec=.text
  - `0x42606b` `8d4c2418` sec=.text
  - `0x43087d` `8d4c2418` sec=.text
  - `0x43347e` `8d4c2418` sec=.text
  - `0x435e70` `8d4c2418` sec=.text
  - `0x4387c3` `8d4c2418` sec=.text
  - `0x439a5a` `8d4c2418` sec=.text
  - `0x43bab9` `8d4c2418` sec=.text
  - `0x43cf84` `8d4c2418` sec=.text

## 裁决与来源链分析

**裁决：H2（上层结构装配）**。精确地说，`0x7208c8 ecx = &[esp+0x18]` 这一缓存结构的 `[ecx+0x14]` 即 `[esp+0x2c]`，函数 `0x720830` 内没有直接 `mov` 写该槽（见上「全部访问」只有 3 条 `lea`，无一条 mov 写）。该槽由被调函数 `0x408610`（`call 0x408610` @ `0x7208b8`）写入：

- `0x7208af` `8d542418` `lea edx,[esp+0x18]` —— 建立缓存结构基址
- `0x7208b3` `51` `push ecx`；`0x7208b8` `e8537dceff` `call 0x408610` —— 基址作为 `edx` 传入被调函数
- `0x40861f` `8bda` `mov ebx,edx` —— 被调函数保存基址到 ebx
- `0x408798` `894314`、`0x4087b6` `894314`、`0x4087c3` `894314` `mov dword ptr [ebx+0x14],eax` —— 三条写缓存槽

**来源是不是 WAVEFORMATEX 指针？** 不是指针本身，但确实来自 WAVEFORMATEX 结构字段的数值。
关键来源链：
- `0x408795` `8b4608` `mov eax,dword ptr [esi+8]` —— `esi` 指向 WAVEFORMATEX 结构，`+8` 对应 nSamplesPerSec 字段（4 字节整数，通常采样率 Hz）。
- `0x408798` `894314` `mov [ebx+0x14],eax` —— 该整数直接写入缓存槽。
- `0x40879b`–`0x4087b6`：`eax=[ebx+0x10]`(blockAlign/8) `* [esi+2]`(channels) `* [esi+4]`(sample rate bytes) 后，`0x4087b6 mov [ebx+0x14],eax` 覆盖为新的计算值。
- `0x4087b0`–`0x4087c3`：若 `wBitsPerSample` == 1 或 2（实际为压缩格式标志），`0x4087c0 sar eax,2` 后 `0x4087c3 mov [ebx+0x14],eax` 再覆盖。
因此缓存槽最终值不是 WAVEFORMATEX 指针，而是从 WAVEFORMATEX 字段派生的整数（经乘除调整）。

**`fstp [edx+0x284]` 的 edx 是否是 `0x408560` 调用输入参数的一部分？** 不是独立输入，也不是调用输入：
- 调用 `0x408560` 时，`ecx = &[esp+0x18]`（`0x7208c8`），`edx = [esp+0x10]`（`0x7208c4`）。
- `call 0x7c9380` @ `0x7208dc` 之后，`0x7208e1` `8b5500` `mov edx,[ebp]` 把 edx 重新加载为 `[ebp]` 指向的对象基址（`ebp = [edi+0x18]+esi` @ `0x7208c1`/`0x7208cc`）。
- `0x7208ec` `d99a84020000` `fstp dword ptr [edx+0x284]` 写的是这个重载后的 ebp 所指对象字段，既不是 `0x408560` 的 `ecx` 缓存结构，也不是其 `edx` 输入（后者已被覆盖）。

**已排除解释**：
- H1：函数 `0x720830` 自身没有对 `[esp+0x2c]` 的 `mov` 写（写命中仅 3 条 `lea`）。
- H3：存在明确静态写（三条 `mov [ebx+0x14],eax`），并非未初始化读。
- H4：关键写入与来源链已由地址+hex+反汇编闭合，证据足以裁决。

**仍缺证据**：
- `[ebp]` 对象的类型与 `[ebp]+0x284` 字段名，未在本次静态取证中解析。
- `esi` 指针的精确结构定义需要从 `0x408610` 的 `call [edx+0x18]`/`call [edx+0x24]` 回调目标做完整类型传播；本次仅按 x86 WAVEFORMATEX 标准布局解释 `+8/+2/+4` 偏移。

## 关键原始字节

- `0x7208a0`: `6a018d4c243ce86534d5ff8d4c24108d`
- `0x7208c4`: `8b5424108d4c241803eee88d7cceff6a`
- `0x7208ce`: `e88d7cceff6a0068e80300005250e89f`
- `0x7208dc`: `e89f8a0a008b550089442414db442414`
- `0x7208e1`: `8b550089442414db442414d99a840200`
- `0x7208e8`: `db442414d99a8402`
- `0x408560`: `568b711485f68bc27423576a009968e8`
