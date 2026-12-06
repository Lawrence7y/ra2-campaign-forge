# R401 Card A · 0x408610 上层调用链与 0x12 语义 · 实测证据

生成时间(unix): 1796527590.3322077 · 耗时 3.81s

## 0. 文件与 PE

- BIN: `/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe`
- SHA256: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- size: 4825360 bytes, ImageBase=0x400000, EntryPoint=0x7cd80f, Machine=0x14c, sections=5

| section | VA | RVA | VSize | RawSize | RawPtr | Exec | Chars |
|---|---|---|---|---|---|---|---|
| .text | 0x401000 | 0x1000 | 0x3df38d | 0x3e0000 | 0x1000 | True | 0x60000020 |
| .rdata | 0x7e1000 | 0x3e1000 | 0x30074 | 0x31000 | 0x3e1000 | False | 0x40000040 |
| .data | 0x812000 | 0x412000 | 0x367be4 | 0x6c000 | 0x412000 | False | 0xc0000040 |
| .rsrc | 0xb7a000 | 0x77a000 | 0x18128 | 0x19000 | 0x47e000 | False | 0x40000040 |
| .detour | 0xb93000 | 0x793000 | 0x2718 | 0x3000 | 0x497000 | False | 0xc0000040 |

## 1. R400 锚点校验 (VA/文件偏移映射)

| VA | 期望 | 实测 | match | file_off | section |
|---|---|---|---|---|---|
| 0x4086c8 | 3d12000000 | 83f8127321 | False | 0x86c8 | .text |
| 0x4086cb | 7321 | 7321 | True | 0x86cb | .text |
| 0x4086cd | 6a12 | 6a12 | True | 0x86cd | .text |
| 0x4086cf | e8 | e8 | True | 0x86cf | .text |
- 0x4086cf E8 目标: 0x7c9430

## 2. 全局 E8→0x408610 调用点

- 可执行段 E8 总数: 81715
- 命中 0x408610: 3 处
  - 0x401837 @ file_off=0x1837 (.text) bytes=e8d46d0000
  - 0x407c51 @ file_off=0x7c51 (.text) bytes=e8ba090000
  - 0x7208b8 @ file_off=0x3208b8 (.text) bytes=e8537dceff
- 负控目标 0xdeadbeef 命中: 0 (应为 0)

## 3. 关键地址符号查询 (symbols.json, 提取 1 对)

- 0x408610 -> None
- 0x7c9430 -> None
- 0x401837 -> None
- 0x407c51 -> None
- 0x7208b8 -> None

## 4. 0x408610 函数体 (detail 反汇编)

```asm
0x408610  sub      esp, 0x18
0x408613  mov      eax, dword ptr [esp + 0x1c]
0x408617  push     ebx
0x408618  push     ebp
0x408619  push     esi
0x40861a  push     edi
0x40861b  xor      esi, esi
0x40861d  xor      edi, edi
0x40861f  mov      ebx, edx
0x408621  test     eax, eax
0x408623  mov      ebp, ecx
0x408625  mov      dword ptr [esp + 0x10], edi
0x408629  je       0x40862d
0x40862b  mov      dword ptr [eax], edi
0x40862d  test     ebp, ebp
0x40862f  je       0x4087df
0x408635  mov      eax, dword ptr [ebp]
0x408638  push     0
0x40863a  push     0
0x40863c  mov      ecx, ebp
0x40863e  call     dword ptr [eax + 0x28]
0x408641  mov      edx, dword ptr [ebp]
0x408644  lea      eax, [esp + 0x1c]
0x408648  push     0xc
0x40864a  push     eax
0x40864b  mov      ecx, ebp
0x40864d  call     dword ptr [edx + 0x24]
0x408650  cmp      eax, 0xc
0x408653  jne      0x4087df
0x408659  cmp      dword ptr [esp + 0x1c], 0x46464952
0x408661  jne      0x4087df
0x408667  cmp      dword ptr [esp + 0x24], 0x45564157
0x40866f  jne      0x4087df
0x408675  mov      edx, dword ptr [ebp]
0x408678  mov      ecx, ebp
0x40867a  call     dword ptr [edx + 0x18]
0x40867d  test     al, al
0x40867f  je       0x4087df
0x408685  mov      eax, dword ptr [ebp]
0x408688  lea      ecx, [esp + 0x14]
0x40868c  push     8
0x40868e  push     ecx
0x40868f  mov      ecx, ebp
0x408691  call     dword ptr [eax + 0x24]
0x408694  cmp      eax, 8
0x408697  jne      0x4087d2
0x40869d  mov      eax, dword ptr [esp + 0x14]
0x4086a1  cmp      eax, 0x20746d66
0x4086a6  je       0x4086c4
0x4086a8  cmp      eax, 0x61746164
0x4086ad  je       0x40873f
0x4086b3  mov      eax, dword ptr [esp + 0x18]
0x4086b7  mov      edx, dword ptr [ebp]
0x4086ba  push     1
0x4086bc  push     eax
0x4086bd  mov      ecx, ebp
0x4086bf  call     dword ptr [edx + 0x28]
0x4086c2  jmp      0x40872a
0x4086c4  mov      eax, dword ptr [esp + 0x18]
0x4086c8  cmp      eax, 0x12
0x4086cb  jae      0x4086ee
0x4086cd  push     0x12
0x4086cf  call     0x7c9430
0x4086d4  mov      esi, eax
0x4086d6  add      esp, 4
0x4086d9  mov      edx, esi
0x4086db  xor      ecx, ecx
0x4086dd  mov      dword ptr [edx], ecx
0x4086df  mov      dword ptr [edx + 4], ecx
0x4086e2  mov      dword ptr [edx + 8], ecx
0x4086e5  mov      dword ptr [edx + 0xc], ecx
0x4086e8  mov      word ptr [edx + 0x10], cx
0x4086ec  jmp      0x408713
0x4086ee  push     eax
0x4086ef  call     0x7c9430
0x4086f4  mov      ecx, dword ptr [esp + 0x1c]
0x4086f8  mov      esi, eax
0x4086fa  mov      edx, ecx
0x4086fc  xor      eax, eax
0x4086fe  mov      edi, esi
0x408700  add      esp, 4
0x408703  shr      ecx, 2
0x408706  rep stosd dword ptr es:[edi], eax
0x408708  mov      ecx, edx
0x40870a  and      ecx, 3
0x40870d  rep stosb byte ptr es:[edi], al
0x40870f  mov      edi, dword ptr [esp + 0x10]
0x408713  mov      ecx, dword ptr [esp + 0x18]
0x408717  mov      eax, dword ptr [ebp]
0x40871a  push     ecx
0x40871b  push     esi
0x40871c  mov      ecx, ebp
0x40871e  call     dword ptr [eax + 0x24]
0x408721  mov      dx, word ptr [esp + 0x18]
0x408726  mov      word ptr [esi + 0x10], dx
0x40872a  mov      eax, dword ptr [ebp]
0x40872d  mov      ecx, ebp
0x40872f  call     dword ptr [eax + 0x18]
0x408732  test     al, al
0x408734  jne      0x408685
0x40873a  jmp      0x4087d2
0x40873f  mov      edx, dword ptr [esp + 0x2c]
0x408743  mov      ecx, dword ptr [esp + 0x18]
0x408747  test     esi, esi
0x408749  mov      dword ptr [edx], ecx
0x40874b  je       0x4087df
0x408751  mov      ax, word ptr [esi]
0x408754  cmp      ax, 0x11
0x408758  jne      0x408773
0x40875a  xor      eax, eax
0x40875c  mov      ax, word ptr [esi + 0xc]
0x408760  mov      dword ptr [ebx + 4], 1
0x408767  mov      dword ptr [ebx + 0x18], eax
0x40876a  mov      dword ptr [ebx + 0x10], 2
0x408771  jmp      0x40878c
0x408773  cmp      ax, 1
0x408777  jne      0x4087d2
0x408779  xor      ecx, ecx
0x40877b  mov      dword ptr [ebx + 4], 0
0x408782  mov      cx, word ptr [esi + 0xe]
0x408786  shr      ecx, 3
0x408789  mov      dword ptr [ebx + 0x10], ecx
0x40878c  xor      edx, edx
```
- 函数体内 E8 目标: {"0x7c9430": 2}

## 5. 三处调用者上下文


### 调用者 0x401837 (section=.text)
- call bytes: `e8d46d0000` @ file_off=0x1837
- 函数入口候选(向后 0x800, 近→远):
- 选定入口: None
- 最近前置符号: [4194509, "CD", 205]
- ±0x80 raw hex:
  `83e103f3a4bf905e810083c9fff2aef7d12bf98bf78bfa8bd183c9fff2ae8bca4fc1e902f3a58bca83e103f3a4e82e763c0083c40485c05f74108d4c2434518bc8e883b225008bf0eb0233f689b3100100008b166a008bceff521484c0747b8b066a018bceff501c85c0746e8d4c2414e8746d00008d4c24108d542414518bcee8d46d000085c07451b80200000089451c8b4c24243bc87507c7451c060000003944242075088b451c0c0189451c8b54241c5e8955188b44240c8b8b1001000089831c010000898b180100005db8010000005b81c42c010000c38b8b1001000085c974108b116a01ff12c78310010000000000008b44240c5e5d5b81c42c0100`
- 窗口 E8 目标计数: {"0x7c8e17": 1, "0x65ca80": 1, "0x4085a0": 1, "0x408610": 1}
- 0x12 相关指令:
    - 0x40188a  add      esp, 0x12c
- 从入口反汇编到 call+0x80:
```asm
```

### 调用者 0x407c51 (section=.text)
- call bytes: `e8ba090000` @ file_off=0x7c51
- 函数入口候选(向后 0x800, 近→远):
- 选定入口: None
- 最近前置符号: [4194509, "CD", 205]
- ±0x80 raw hex:
  `1c8b10558bc8ff521484c075108b4e7c3bcd74068b016a01ff10896e7c396e7c751d6a6ce81d123c0083c4043bc5740a578bc8e8e7bd0600eb0233c089467c8b4e7c3bcd0f84b90200008b1155ff521484c00f84fa0200008b4e7c6a018b01ff501c85c00f84e80200008b4e7c8dbe940000008d5e5c57c64104018b4e7c8bd3e8ba09000085c00f84760200008b178b4e7c89969c0000006a018b0155ff50288b4e348986980000003bcd7408e8ed110000896e348b4e383bcd7408e8de110000896e388b4e1c8b46188b7e3051508bcbe8990800008b4e148be86a006a028b91ac010000528b81a801000050e8fd113c008bcb5250e8740800008bcf8986a0`
- 窗口 E8 目标计数: {"0x7c8e17": 1, "0x4739f0": 1, "0x408610": 1, "0x408e70": 2, "0x408540": 2, "0x7c8ec0": 1}
- 0x12 相关指令:
- 从入口反汇编到 call+0x80:
```asm
```

### 调用者 0x7208b8 (section=.text)
- call bytes: `e8537dceff` @ file_off=0x3208b8
- 函数入口候选(向后 0x800, 近→远):
- 选定入口: None
- 最近前置符号: [4194509, "CD", 205]
- ±0x80 raw hex:
  `000068684784008d9424a80000008b0c3081c100010000516a006a0052e896970a0083c4148d8424a40000008d4c243850e88231d5ff8b6f186a008d4c243c03eee8d233d5ff8b4d0088818a0200008b57188b04328a888a02000084c9745b8d4c2418e8007dceff6a018d4c243ce86534d5ff8d4c24108d542418518d4c243ce8537dceff85c074318b6f188b5424108d4c241803eee88d7cceff6a0068e80300005250e89f8a0a008b550089442414db442414d99a840200008d8c2490000000c7442438b0167e00c784249c00000000000000e83fa5d1ff8d4c2438c744243868167e00e85e12d1ff8b4724433bd80f8c02ffffff5e5d5f5b81c494020000`
- 窗口 E8 目标计数: {"0x7c9ff0": 1, "0x4739f0": 1, "0x473c50": 1, "0x4085a0": 1, "0x473d10": 1, "0x408610": 1, "0x408560": 1, "0x7c9380": 1, "0x43ae50": 1, "0x431b80": 1}
- 0x12 相关指令:
- 从入口反汇编到 call+0x80:
```asm
```

## 6. 字节模式基线 (仅可执行段, 精确计数)

- cmp_eax_0x12 (3d12000000) : 0
- push_0x12 (6a12) : 71
- mov_ecx_0x12 (b912000000) : 9
- mov_eax_0x12 (b812000000) : 32
- xor_eax_eax (31c0) : 2
- rep_stosd (f3ab) : 945
- rep_stosb (f3aa) : 190

## 7. 调用点 ±0x80 lite 反汇编 (原始)


### 0x401837
```asm
0x4017b7  and      ecx, 3
0x4017ba  rep movsb byte ptr es:[edi], byte ptr [esi]
0x4017bc  mov      edi, 0x815e90
0x4017c1  or       ecx, 0xffffffff
0x4017c4  repne scasb al, byte ptr es:[edi]
0x4017c6  not      ecx
0x4017c8  sub      edi, ecx
0x4017ca  mov      esi, edi
0x4017cc  mov      edi, edx
0x4017ce  mov      edx, ecx
0x4017d0  or       ecx, 0xffffffff
0x4017d3  repne scasb al, byte ptr es:[edi]
0x4017d5  mov      ecx, edx
0x4017d7  dec      edi
0x4017d8  shr      ecx, 2
0x4017db  rep movsd dword ptr es:[edi], dword ptr [esi]
0x4017dd  mov      ecx, edx
0x4017df  and      ecx, 3
0x4017e2  rep movsb byte ptr es:[edi], byte ptr [esi]
0x4017e4  call     0x7c8e17
0x4017e9  add      esp, 4
0x4017ec  test     eax, eax
0x4017ee  pop      edi
0x4017ef  je       0x401801
0x4017f1  lea      ecx, [esp + 0x34]
0x4017f5  push     ecx
0x4017f6  mov      ecx, eax
0x4017f8  call     0x65ca80
0x4017fd  mov      esi, eax
0x4017ff  jmp      0x401803
0x401801  xor      esi, esi
0x401803  mov      dword ptr [ebx + 0x110], esi
0x401809  mov      edx, dword ptr [esi]
0x40180b  push     0
0x40180d  mov      ecx, esi
0x40180f  call     dword ptr [edx + 0x14]
0x401812  test     al, al
0x401814  je       0x401891
0x401816  mov      eax, dword ptr [esi]
0x401818  push     1
0x40181a  mov      ecx, esi
0x40181c  call     dword ptr [eax + 0x1c]
0x40181f  test     eax, eax
0x401821  je       0x401891
0x401823  lea      ecx, [esp + 0x14]
0x401827  call     0x4085a0
0x40182c  lea      ecx, [esp + 0x10]
0x401830  lea      edx, [esp + 0x14]
0x401834  push     ecx
0x401835  mov      ecx, esi
0x401837  call     0x408610
0x40183c  test     eax, eax
0x40183e  je       0x401891
0x401840  mov      eax, 2
0x401845  mov      dword ptr [ebp + 0x1c], eax
0x401848  mov      ecx, dword ptr [esp + 0x24]
0x40184c  cmp      ecx, eax
0x40184e  jne      0x401857
0x401850  mov      dword ptr [ebp + 0x1c], 6
0x401857  cmp      dword ptr [esp + 0x20], eax
0x40185b  jne      0x401865
0x40185d  mov      eax, dword ptr [ebp + 0x1c]
0x401860  or       al, 1
0x401862  mov      dword ptr [ebp + 0x1c], eax
0x401865  mov      edx, dword ptr [esp + 0x1c]
0x401869  pop      esi
0x40186a  mov      dword ptr [ebp + 0x18], edx
0x40186d  mov      eax, dword ptr [esp + 0xc]
0x401871  mov      ecx, dword ptr [ebx + 0x110]
0x401877  mov      dword ptr [ebx + 0x11c], eax
0x40187d  mov      dword ptr [ebx + 0x118], ecx
0x401883  pop      ebp
0x401884  mov      eax, 1
0x401889  pop      ebx
0x40188a  add      esp, 0x12c
0x401890  ret      
0x401891  mov      ecx, dword ptr [ebx + 0x110]
0x401897  test     ecx, ecx
0x401899  je       0x4018ab
0x40189b  mov      edx, dword ptr [ecx]
0x40189d  push     1
0x40189f  call     dword ptr [edx]
0x4018a1  mov      dword ptr [ebx + 0x110], 0
0x4018ab  mov      eax, dword ptr [esp + 0xc]
0x4018af  pop      esi
0x4018b0  pop      ebp
0x4018b1  pop      ebx
```

### 0x407c51
```asm
0x407bd1  sbb      al, 0x8b
0x407bd3  adc      byte ptr [ebp - 0x75], dl
0x407bd6  enter    0x52ff, 0x14
0x407bda  test     al, al
0x407bdc  jne      0x407bee
0x407bde  mov      ecx, dword ptr [esi + 0x7c]
0x407be1  cmp      ecx, ebp
0x407be3  je       0x407beb
0x407be5  mov      eax, dword ptr [ecx]
0x407be7  push     1
0x407be9  call     dword ptr [eax]
0x407beb  mov      dword ptr [esi + 0x7c], ebp
0x407bee  cmp      dword ptr [esi + 0x7c], ebp
0x407bf1  jne      0x407c10
0x407bf3  push     0x6c
0x407bf5  call     0x7c8e17
0x407bfa  add      esp, 4
0x407bfd  cmp      eax, ebp
0x407bff  je       0x407c0b
0x407c01  push     edi
0x407c02  mov      ecx, eax
0x407c04  call     0x4739f0
0x407c09  jmp      0x407c0d
0x407c0b  xor      eax, eax
0x407c0d  mov      dword ptr [esi + 0x7c], eax
0x407c10  mov      ecx, dword ptr [esi + 0x7c]
0x407c13  cmp      ecx, ebp
0x407c15  je       0x407ed4
0x407c1b  mov      edx, dword ptr [ecx]
0x407c1d  push     ebp
0x407c1e  call     dword ptr [edx + 0x14]
0x407c21  test     al, al
0x407c23  je       0x407f23
0x407c29  mov      ecx, dword ptr [esi + 0x7c]
0x407c2c  push     1
0x407c2e  mov      eax, dword ptr [ecx]
0x407c30  call     dword ptr [eax + 0x1c]
0x407c33  test     eax, eax
0x407c35  je       0x407f23
0x407c3b  mov      ecx, dword ptr [esi + 0x7c]
0x407c3e  lea      edi, [esi + 0x94]
0x407c44  lea      ebx, [esi + 0x5c]
0x407c47  push     edi
0x407c48  mov      byte ptr [ecx + 4], 1
0x407c4c  mov      ecx, dword ptr [esi + 0x7c]
0x407c4f  mov      edx, ebx
0x407c51  call     0x408610
0x407c56  test     eax, eax
0x407c58  je       0x407ed4
0x407c5e  mov      edx, dword ptr [edi]
0x407c60  mov      ecx, dword ptr [esi + 0x7c]
0x407c63  mov      dword ptr [esi + 0x9c], edx
0x407c69  push     1
0x407c6b  mov      eax, dword ptr [ecx]
0x407c6d  push     ebp
0x407c6e  call     dword ptr [eax + 0x28]
0x407c71  mov      ecx, dword ptr [esi + 0x34]
0x407c74  mov      dword ptr [esi + 0x98], eax
0x407c7a  cmp      ecx, ebp
0x407c7c  je       0x407c86
0x407c7e  call     0x408e70
0x407c83  mov      dword ptr [esi + 0x34], ebp
0x407c86  mov      ecx, dword ptr [esi + 0x38]
0x407c89  cmp      ecx, ebp
0x407c8b  je       0x407c95
0x407c8d  call     0x408e70
0x407c92  mov      dword ptr [esi + 0x38], ebp
0x407c95  mov      ecx, dword ptr [esi + 0x1c]
0x407c98  mov      eax, dword ptr [esi + 0x18]
0x407c9b  mov      edi, dword ptr [esi + 0x30]
0x407c9e  push     ecx
0x407c9f  push     eax
0x407ca0  mov      ecx, ebx
0x407ca2  call     0x408540
0x407ca7  mov      ecx, dword ptr [esi + 0x14]
0x407caa  mov      ebp, eax
0x407cac  push     0
0x407cae  push     2
0x407cb0  mov      edx, dword ptr [ecx + 0x1ac]
0x407cb6  push     edx
0x407cb7  mov      eax, dword ptr [ecx + 0x1a8]
0x407cbd  push     eax
0x407cbe  call     0x7c8ec0
0x407cc3  mov      ecx, ebx
0x407cc5  push     edx
0x407cc6  push     eax
0x407cc7  call     0x408540
0x407ccc  mov      ecx, edi
```

### 0x7208b8
```asm
0x720838  add      byte ptr [eax], al
0x72083a  push     0x844768
0x72083f  lea      edx, [esp + 0xa8]
0x720846  mov      ecx, dword ptr [eax + esi]
0x720849  add      ecx, 0x100
0x72084f  push     ecx
0x720850  push     0
0x720852  push     0
0x720854  push     edx
0x720855  call     0x7c9ff0
0x72085a  add      esp, 0x14
0x72085d  lea      eax, [esp + 0xa4]
0x720864  lea      ecx, [esp + 0x38]
0x720868  push     eax
0x720869  call     0x4739f0
0x72086e  mov      ebp, dword ptr [edi + 0x18]
0x720871  push     0
0x720873  lea      ecx, [esp + 0x3c]
0x720877  add      ebp, esi
0x720879  call     0x473c50
0x72087e  mov      ecx, dword ptr [ebp]
0x720881  mov      byte ptr [ecx + 0x28a], al
0x720887  mov      edx, dword ptr [edi + 0x18]
0x72088a  mov      eax, dword ptr [edx + esi]
0x72088d  mov      cl, byte ptr [eax + 0x28a]
0x720893  test     cl, cl
0x720895  je       0x7208f2
0x720897  lea      ecx, [esp + 0x18]
0x72089b  call     0x4085a0
0x7208a0  push     1
0x7208a2  lea      ecx, [esp + 0x3c]
0x7208a6  call     0x473d10
0x7208ab  lea      ecx, [esp + 0x10]
0x7208af  lea      edx, [esp + 0x18]
0x7208b3  push     ecx
0x7208b4  lea      ecx, [esp + 0x3c]
0x7208b8  call     0x408610
0x7208bd  test     eax, eax
0x7208bf  je       0x7208f2
0x7208c1  mov      ebp, dword ptr [edi + 0x18]
0x7208c4  mov      edx, dword ptr [esp + 0x10]
0x7208c8  lea      ecx, [esp + 0x18]
0x7208cc  add      ebp, esi
0x7208ce  call     0x408560
0x7208d3  push     0
0x7208d5  push     0x3e8
0x7208da  push     edx
0x7208db  push     eax
0x7208dc  call     0x7c9380
0x7208e1  mov      edx, dword ptr [ebp]
0x7208e4  mov      dword ptr [esp + 0x14], eax
0x7208e8  fild     dword ptr [esp + 0x14]
0x7208ec  fstp     dword ptr [edx + 0x284]
0x7208f2  lea      ecx, [esp + 0x90]
0x7208f9  mov      dword ptr [esp + 0x38], 0x7e16b0
0x720901  mov      dword ptr [esp + 0x9c], 0
0x72090c  call     0x43ae50
0x720911  lea      ecx, [esp + 0x38]
0x720915  mov      dword ptr [esp + 0x38], 0x7e1668
0x72091d  call     0x431b80
0x720922  mov      eax, dword ptr [edi + 0x24]
0x720925  inc      ebx
0x720926  cmp      ebx, eax
0x720928  jl       0x720830
0x72092e  pop      esi
0x72092f  pop      ebp
0x720930  pop      edi
0x720931  pop      ebx
0x720932  add      esp, 0x294
```


---

## 8. R401 裁决（可复算）

### 8.1 R400 锚点更正
- 卡面记录 `0x4086c8 cmp eax,0x12` 的字节为 `3d 12 00 00 00`。
- **实测** `0x4086c8: 83 f8 12` → `cmp eax, 0x12`（`83 /7 ib` 短形式），紧随 `0x4086cb: 73 21` → `jae 0x4086ee`。
- 指令语义一致；R400 的编码记录有误，本轮以实测 bytes 为准。

### 8.2 0x408610 = RIFF/WAVE chunk 解析器
- `0x408659` 校验 `0x46464952` = "RIFF"；`0x408667` 校验 `0x45564157` = "WAVE"。
- `0x408685` 循环读 8 字节 chunk header；`0x40869d` 比较 chunk ID：`0x20746d66`="fmt " → 0x4086c4，`0x61746164`="data" → 0x40873f。
- "fmt " 分支把 chunk size 读入 `eax` 并与 0x12 比较：
  - `size < 0x12`：`push 0x12` → `0x7c9430` 分配 18 字节 → 4×dword + 1×word 清零（`0x4086dd..0x4086e8`，合计 18 字节）。
  - `size >= 0x12`：`push eax` → 同分配器按实际 size 分配 → `shr ecx,2 / rep stosd / rep stosb` 清零 size 字节。
- `0x408721` 把 word `[esp+0x18]` 写入 `[esi+0x10]`（WAVEFORMATEX.nBlockAlign）。

### 8.3 0x12 的结论：H2（固定对象槽位/结构长度）
- 18 字节清零 = WAVEFORMATEX/PCMWAVEFORMAT 结构长度（9 个 WORD = 18 字节）。
- 字段访问实测：`[esi+0]`(wFormatTag)、`[esi+2]`(nChannels)、`[esi+4]`(nSamplesPerSec)、`[esi+8]`(nAvgBytesPerSec)、`[esi+0xc]`(cbSize)、`[esi+0xe]`、写入 `[esi+0x10]`(nBlockAlign)。
- `0x408754 cmp ax,0x11`（WAVE_FORMAT_ADPCM）时读 `[esi+0xc]` cbSize；`ax==1`（PCM）时读 `[esi+0xe]` 并 `shr 3`。
- 因此 0x12 是 **单个 WAVEFORMATEX 结构体的字节长度**（固定对象槽位/结构长度），不是元素计数上界。

### 8.4 三调用者的上层函数入口与 0x12 证据
| 调用点 | 直接上层函数入口 | 入口/出口栈匹配 | 函数体内 0x12 stride/count | 调用上下文 |
|---|---|---|---|---|
| 0x401837 | **0x4016f0** | `sub esp,0x12c` ↔ `add esp,0x12c` @0x40188a | imul/cmp/push/lea **全 0** | 前置 `0x4085a0` 读 chunk；调用后读 `[esp+0x20..0x24]` 写对象 `[ebp+0x18/0x1c]` |
| 0x407c51 | **0x407b61** | push ebp/esi/edi 标准 prologue | 全 0 | 前置 `lea edi,[esi+0x94]`、`lea ebx,[esi+0x5c]`；调用后 `[esi+0x9c]=[edi]`、`[esi+0x98]=ret` |
| 0x7208b8 | **0x7207f5** | `sub esp,0x294` ↔ `add esp,0x294` @0x720932 | 全 0 | 循环遍历 `[edi+0x18]` 数组，前置 `0x4739f0/0x473d10`；调用后 `0x408560` 写 `[edx+0x284]` |

- 三入口均由线性反汇编对齐（从入口单路 disasm 精确落到调用点）与 prologue 评分确定；0x4016f0/0x7207f5 另有 epilogue 栈深精确匹配。
- 三调用者**没有**以 0x12 为 stride/count 写字段，也没有基于 0x12 的数组索引；0x12 完全来自被调函数内部的 RIFF chunk 尺寸判断。

### 8.5 排除与缺口
- **排除 H1（元素计数上界）**：0x12 只作为 chunk size 阈值与固定结构长度使用；清零目标是单个堆缓冲，不是元素数组。
- **排除"调用者写字段"**：三函数体 0x12 模式命中为 0。
- **仍缺**：`symbols.json` 仅提取到 1 个符号对，0x7c9430 无符号名（按 cdecl 分配器处理，不影响裁决）；WAVE_FORMAT_ADPCM(0x11) cbSize 扩展语义未展开，可另派 R402。
