# R403 Card B · Facts & Verdict (static, reproducible)

- PE: `gamemd.exe` sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- .text VA `0x401000`..`0x7e038d` raw `0x1000`
- Method: Capstone 5.0.7 detail on 0x720838..0x72095c; lite streaming on .text for xrefs. No gamemd.exe execution.

## Key address+hex evidence

### Disassembly 0x720838..0x72095c
```text
0x720838: 00 00                        add byte ptr [eax], al
0x72083a: 68 68 47 84 00               push 0x844768
0x72083f: 8d 94 24 a8 00 00 00         lea edx, [esp + 0xa8]
0x720846: 8b 0c 30                     mov ecx, dword ptr [eax + esi]
0x720849: 81 c1 00 01 00 00            add ecx, 0x100
0x72084f: 51                           push ecx
0x720850: 6a 00                        push 0
0x720852: 6a 00                        push 0
0x720854: 52                           push edx
0x720855: e8 96 97 0a 00               call 0x7c9ff0
0x72085a: 83 c4 14                     add esp, 0x14
0x72085d: 8d 84 24 a4 00 00 00         lea eax, [esp + 0xa4]
0x720864: 8d 4c 24 38                  lea ecx, [esp + 0x38]
0x720868: 50                           push eax
0x720869: e8 82 31 d5 ff               call 0x4739f0
0x72086e: 8b 6f 18                     mov ebp, dword ptr [edi + 0x18]
0x720871: 6a 00                        push 0
0x720873: 8d 4c 24 3c                  lea ecx, [esp + 0x3c]
0x720877: 03 ee                        add ebp, esi
0x720879: e8 d2 33 d5 ff               call 0x473c50
0x72087e: 8b 4d 00                     mov ecx, dword ptr [ebp]
0x720881: 88 81 8a 02 00 00            mov byte ptr [ecx + 0x28a], al
0x720887: 8b 57 18                     mov edx, dword ptr [edi + 0x18]
0x72088a: 8b 04 32                     mov eax, dword ptr [edx + esi]
0x72088d: 8a 88 8a 02 00 00            mov cl, byte ptr [eax + 0x28a]
0x720893: 84 c9                        test cl, cl
0x720895: 74 5b                        je 0x7208f2
0x720897: 8d 4c 24 18                  lea ecx, [esp + 0x18]
0x72089b: e8 00 7d ce ff               call 0x4085a0
0x7208a0: 6a 01                        push 1
0x7208a2: 8d 4c 24 3c                  lea ecx, [esp + 0x3c]
0x7208a6: e8 65 34 d5 ff               call 0x473d10
0x7208ab: 8d 4c 24 10                  lea ecx, [esp + 0x10]
0x7208af: 8d 54 24 18                  lea edx, [esp + 0x18]
0x7208b3: 51                           push ecx
0x7208b4: 8d 4c 24 3c                  lea ecx, [esp + 0x3c]
0x7208b8: e8 53 7d ce ff               call 0x408610
0x7208bd: 85 c0                        test eax, eax
0x7208bf: 74 31                        je 0x7208f2
0x7208c1: 8b 6f 18                     mov ebp, dword ptr [edi + 0x18]
0x7208c4: 8b 54 24 10                  mov edx, dword ptr [esp + 0x10]
0x7208c8: 8d 4c 24 18                  lea ecx, [esp + 0x18]
0x7208cc: 03 ee                        add ebp, esi
0x7208ce: e8 8d 7c ce ff               call 0x408560
0x7208d3: 6a 00                        push 0
0x7208d5: 68 e8 03 00 00               push 0x3e8
0x7208da: 52                           push edx
0x7208db: 50                           push eax
0x7208dc: e8 9f 8a 0a 00               call 0x7c9380
0x7208e1: 8b 55 00                     mov edx, dword ptr [ebp]
0x7208e4: 89 44 24 14                  mov dword ptr [esp + 0x14], eax
0x7208e8: db 44 24 14                  fild dword ptr [esp + 0x14]
0x7208ec: d9 9a 84 02 00 00            fstp dword ptr [edx + 0x284]
0x7208f2: 8d 8c 24 90 00 00 00         lea ecx, [esp + 0x90]
0x7208f9: c7 44 24 38 b0 16 7e 00      mov dword ptr [esp + 0x38], 0x7e16b0
0x720901: c7 84 24 9c 00 00 00 00 00 00 00 mov dword ptr [esp + 0x9c], 0
0x72090c: e8 3f a5 d1 ff               call 0x43ae50
0x720911: 8d 4c 24 38                  lea ecx, [esp + 0x38]
0x720915: c7 44 24 38 68 16 7e 00      mov dword ptr [esp + 0x38], 0x7e1668
0x72091d: e8 5e 12 d1 ff               call 0x431b80
0x720922: 8b 47 24                     mov eax, dword ptr [edi + 0x24]
0x720925: 43                           inc ebx
0x720926: 3b d8                        cmp ebx, eax
0x720928: 0f 8c 02 ff ff ff            jl 0x720830
0x72092e: 5e                           pop esi
0x72092f: 5d                           pop ebp
0x720930: 5f                           pop edi
0x720931: 5b                           pop ebx
0x720932: 81 c4 94 02 00 00            add esp, 0x294
0x720938: c3                           ret
0x720939: 90                           nop
0x72093a: 90                           nop
0x72093b: 90                           nop
0x72093c: 90                           nop
0x72093d: 90                           nop
0x72093e: 90                           nop
0x72093f: 90                           nop
0x720940: 8b 44 24 04                  mov eax, dword ptr [esp + 4]
0x720944: 8b 51 24                     mov edx, dword ptr [ecx + 0x24]
0x720947: 3b c2                        cmp eax, edx
0x720949: 73 09                        jae 0x720954
0x72094b: 8b 49 18                     mov ecx, dword ptr [ecx + 0x18]
0x72094e: 8b 04 81                     mov eax, dword ptr [ecx + eax*4]
0x720951: c2 04 00                     ret 4
0x720954: b8 70 47 84 00               mov eax, 0x844770
0x720959: c2 04 00                     ret 4
```

### Hexdump 0x7208b8..0x7208e4 (call -> size -> release)
```text
007208b8: e8 53 7d ce ff 85 c0 74 31 8b 6f 18 8b 54 24 10
007208c8: 8d 4c 24 18 03 ee e8 8d 7c ce ff 6a 00 68 e8 03
007208d8: 00 00 52 50 e8 9f 8a 0a 00 8b 55 00
```

### Stack references after call
```text
  0x7208c4: 8b 54 24 10                  mov edx, dword ptr [esp + 0x10]
  0x7208c8: 8d 4c 24 18                  lea ecx, [esp + 0x18]
  0x7208e1: 8b 55 00                     mov edx, dword ptr [ebp]
  0x7208e4: 89 44 24 14                  mov dword ptr [esp + 0x14], eax
  0x7208e8: db 44 24 14                  fild dword ptr [esp + 0x14]
  0x7208f2: 8d 8c 24 90 00 00 00         lea ecx, [esp + 0x90]
  0x7208f9: c7 44 24 38 b0 16 7e 00      mov dword ptr [esp + 0x38], 0x7e16b0
  0x720901: c7 84 24 9c 00 00 00 00 00 00 00 mov dword ptr [esp + 0x9c], 0
  0x720911: 8d 4c 24 38                  lea ecx, [esp + 0x38]
  0x720915: c7 44 24 38 68 16 7e 00      mov dword ptr [esp + 0x38], 0x7e1668
  0x720940: 8b 44 24 04                  mov eax, dword ptr [esp + 4]
```

### Calls in window / imports
```text
  CALL 0x720855: e8 96 97 0a 00               call 0x7c9ff0
  CALL 0x720869: e8 82 31 d5 ff               call 0x4739f0
  CALL 0x720879: e8 d2 33 d5 ff               call 0x473c50
  CALL 0x72089b: e8 00 7d ce ff               call 0x4085a0
  CALL 0x7208a6: e8 65 34 d5 ff               call 0x473d10
  CALL 0x7208b8: e8 53 7d ce ff               call 0x408610
  CALL 0x7208ce: e8 8d 7c ce ff               call 0x408560
  CALL 0x7208dc: e8 9f 8a 0a 00               call 0x7c9380
  CALL 0x72090c: e8 3f a5 d1 ff               call 0x43ae50
  CALL 0x72091d: e8 5e 12 d1 ff               call 0x431b80
  IMPORT 0xbe127c KERNEL32.dll!HeapFree
```

### [reg+0x9c] and object field refs
```text
  OBJ 0x72087e: 8b 4d 00                     mov ecx, dword ptr [ebp]
  OBJ 0x7208e1: 8b 55 00                     mov edx, dword ptr [ebp]
```

### 0x408560 helper body (aligned detail disasm, first 0x40)
```text
0x408560: 56                           push esi
0x408561: 8b 71 14                     mov esi, dword ptr [ecx + 0x14]
0x408564: 85 f6                        test esi, esi
0x408566: 8b c2                        mov eax, edx
0x408568: 74 23                        je 0x40858d
0x40856a: 57                           push edi
0x40856b: 6a 00                        push 0
0x40856d: 99                           cdq
0x40856e: 68 e8 03 00 00               push 0x3e8
0x408573: 52                           push edx
0x408574: 50                           push eax
0x408575: e8 46 09 3c 00               call 0x7c8ec0
0x40857a: 8b c8                        mov ecx, eax
0x40857c: 8b c6                        mov eax, esi
0x40857e: 8b fa                        mov edi, edx
0x408580: 99                           cdq
0x408581: 52                           push edx
0x408582: 50                           push eax
0x408583: 57                           push edi
0x408584: 51                           push ecx
0x408585: e8 f6 0d 3c 00               call 0x7c9380
0x40858a: 5f                           pop edi
0x40858b: 5e                           pop esi
0x40858c: c3                           ret
0x40858d: 33 c0                        xor eax, eax
0x40858f: 33 d2                        xor edx, edx
0x408591: 5e                           pop esi
0x408592: c3                           ret
0x408593: 90                           nop
0x408594: 90                           nop
0x408595: 90                           nop
0x408596: 90                           nop
0x408597: 90                           nop
0x408598: 90                           nop
0x408599: 90                           nop
0x40859a: 90                           nop
0x40859b: 90                           nop
0x40859c: 90                           nop
0x40859d: 90                           nop
0x40859e: 90                           nop
0x40859f: 90                           nop
```

### 0x7c9380 head (64-bit DIV helper; aligned detail disasm, first 0x100)
```text
0x7c9380: 53                           push ebx
0x7c9381: 56                           push esi
0x7c9382: 8b 44 24 18                  mov eax, dword ptr [esp + 0x18]
0x7c9386: 0b c0                        or eax, eax
0x7c9388: 75 18                        jne 0x7c93a2
0x7c938a: 8b 4c 24 14                  mov ecx, dword ptr [esp + 0x14]
0x7c938e: 8b 44 24 10                  mov eax, dword ptr [esp + 0x10]
0x7c9392: 33 d2                        xor edx, edx
0x7c9394: f7 f1                        div ecx
0x7c9396: 8b d8                        mov ebx, eax
0x7c9398: 8b 44 24 0c                  mov eax, dword ptr [esp + 0xc]
0x7c939c: f7 f1                        div ecx
0x7c939e: 8b d3                        mov edx, ebx
0x7c93a0: eb 41                        jmp 0x7c93e3
0x7c93a2: 8b c8                        mov ecx, eax
0x7c93a4: 8b 5c 24 14                  mov ebx, dword ptr [esp + 0x14]
0x7c93a8: 8b 54 24 10                  mov edx, dword ptr [esp + 0x10]
0x7c93ac: 8b 44 24 0c                  mov eax, dword ptr [esp + 0xc]
0x7c93b0: d1 e9                        shr ecx, 1
0x7c93b2: d1 db                        rcr ebx, 1
0x7c93b4: d1 ea                        shr edx, 1
0x7c93b6: d1 d8                        rcr eax, 1
0x7c93b8: 0b c9                        or ecx, ecx
0x7c93ba: 75 f4                        jne 0x7c93b0
0x7c93bc: f7 f3                        div ebx
0x7c93be: 8b f0                        mov esi, eax
0x7c93c0: f7 64 24 18                  mul dword ptr [esp + 0x18]
0x7c93c4: 8b c8                        mov ecx, eax
0x7c93c6: 8b 44 24 14                  mov eax, dword ptr [esp + 0x14]
0x7c93ca: f7 e6                        mul esi
0x7c93cc: 03 d1                        add edx, ecx
0x7c93ce: 72 0e                        jb 0x7c93de
0x7c93d0: 3b 54 24 10                  cmp edx, dword ptr [esp + 0x10]
0x7c93d4: 77 08                        ja 0x7c93de
0x7c93d6: 72 07                        jb 0x7c93df
0x7c93d8: 3b 44 24 0c                  cmp eax, dword ptr [esp + 0xc]
0x7c93dc: 76 01                        jbe 0x7c93df
0x7c93de: 4e                           dec esi
0x7c93df: 33 d2                        xor edx, edx
0x7c93e1: 8b c6                        mov eax, esi
0x7c93e3: 5e                           pop esi
0x7c93e4: 5b                           pop ebx
0x7c93e5: c2 10 00                     ret 0x10
0x7c93e8: 56                           push esi
0x7c93e9: 8b 74 24 08                  mov esi, dword ptr [esp + 8]
0x7c93ed: 85 f6                        test esi, esi
0x7c93ef: 74 3d                        je 0x7c942e
0x7c93f1: 6a 09                        push 9
0x7c93f3: e8 fd 45 00 00               call 0x7cd9f5
0x7c93f8: 56                           push esi
0x7c93f9: e8 bf 63 00 00               call 0x7cf7bd
0x7c93fe: 59                           pop ecx
0x7c93ff: 85 c0                        test eax, eax
0x7c9401: 59                           pop ecx
0x7c9402: 74 13                        je 0x7c9417
0x7c9404: 56                           push esi
0x7c9405: 50                           push eax
0x7c9406: e8 dd 63 00 00               call 0x7cf7e8
0x7c940b: 6a 09                        push 9
0x7c940d: e8 44 46 00 00               call 0x7cda56
0x7c9412: 83 c4 0c                     add esp, 0xc
0x7c9415: 5e                           pop esi
0x7c9416: c3                           ret
0x7c9417: 6a 09                        push 9
0x7c9419: e8 38 46 00 00               call 0x7cda56
0x7c941e: 59                           pop ecx
0x7c941f: 56                           push esi
0x7c9420: 6a 00                        push 0
0x7c9422: ff 35 9c 8b b7 00            push dword ptr [0xb78b9c]
0x7c9428: ff 15 7c 12 7e 00            call dword ptr [0x7e127c]
0x7c942e: 5e                           pop esi
0x7c942f: c3                           ret
0x7c9430: ff 35 c4 82 b7 00            push dword ptr [0xb782c4]
0x7c9436: ff 74 24 08                  push dword ptr [esp + 8]
0x7c943a: e8 03 00 00 00               call 0x7c9442
0x7c943f: 59                           pop ecx
0x7c9440: 59                           pop ecx
0x7c9441: c3                           ret
0x7c9442: 83 7c 24 04 e0               cmp dword ptr [esp + 4], -0x20
0x7c9447: 77 22                        ja 0x7c946b
0x7c9449: ff 74 24 04                  push dword ptr [esp + 4]
0x7c944d: e8 1c 00 00 00               call 0x7c946e
0x7c9452: 85 c0                        test eax, eax
0x7c9454: 59                           pop ecx
0x7c9455: 75 16                        jne 0x7c946d
0x7c9457: 39 44 24 08                  cmp dword ptr [esp + 8], eax
0x7c945b: 74 10                        je 0x7c946d
0x7c945d: ff 74 24 04                  push dword ptr [esp + 4]
0x7c9461: e8 82 72 00 00               call 0x7d06e8
0x7c9466: 85 c0                        test eax, eax
0x7c9468: 59                           pop ecx
0x7c9469: 75 de                        jne 0x7c9449
0x7c946b: 33 c0                        xor eax, eax
0x7c946d: c3                           ret
0x7c946e: 56                           push esi
0x7c946f: 8b 74 24 08                  mov esi, dword ptr [esp + 8]
0x7c9473: 3b 35 84 c5 87 00            cmp esi, dword ptr [0x87c584]
0x7c9479: 57                           push edi
0x7c947a: 77 21                        ja 0x7c949d
0x7c947c: 6a 09                        push 9
```

### xrefs to 0x408560 / 0x7c9380 (.text streaming)
```text
  target 0x408560: count=1
    0x7208ce: e8 8d 7c ce ff               call 0x408560
  target 0x7c9380: count=4
    0x408585: e8 f6 0d 3c 00               call 0x7c9380
    0x7208dc: e8 9f 8a 0a 00               call 0x7c9380
    0x7d277a: e8 01 6c ff ff               call 0x7c9380
    0x7d47ce: e8 ad 4b ff ff               call 0x7c9380
```

### Counts (positive/negative control)
```json
{
  "output_slot_refs_after_call": 11,
  "direct_free_iat_calls_in_window": 0,
  "offset_9c_reads": 0,
  "direct_calls_0x408560_in_window": 1,
  "direct_calls_0x7c9380_in_window": 1,
  "imports_named_free": 1,
  "xrefs_0x408560": 1,
  "xrefs_0x7c9380": 4
}
```

## Verdict

**H3**

- 0x7208dc call target 0x7c9380 is a 64-bit division helper (`div ecx` 0x7c9394; `shr`/`rcr` loop; `ret 0x10` 0x7c93e5), NOT free/HeapFree. Imported free is KERNEL32!HeapFree @ 0xbe127c; no free-IAT call in 0x720838..0x72095c.
- 0x7208b8's returned WAVEFORMATEX* is only null-tested at 0x7208bd; no store or free of that pointer appears in the window. BYTE* output slot [esp+0x10] is read at 0x7208c4 into edx and pushed at 0x7208da as numerator to 0x7c9380, not to a free.
- 0x408560 IS on path (0x7208ce, e8 8d 7c ce ff); its body computes [ecx+0x14] via 0x7c8ec0 (64-bit multiply) + 0x7c9380 (divide). The card's stated '0x7c9380 release chain' does not exist on this path.
- No [esi+0x9c] read exists; the only post-call object field access is 0x7208e1 `mov edx,[ebp]` then 0x7208ec `fstp dword ptr [edx+0x284]` — a result store, not a release.
### Most critical 5 address+hex items

- `0x7208b8: e8 53 7d ce ff  call 0x408610` — R402 call site (returns WAVEFORMATEX* in eax)
- `0x7208bd: 85 c0  test eax, eax` — returned pointer only null-tested, no store/free in window
- `0x7208c4: 8b 54 24 10  mov edx, dword ptr [esp + 0x10]` — BYTE* output slot dereferenced
- `0x7208ce: e8 8d 7c ce ff  call 0x408560` — size math on path; body calls 0x7c8ec0 (mul) + 0x7c9380 (div)
- `0x7208dc: e8 9f 8a 0a 00  call 0x7c9380` — target body: `0x7c9394 f7 f1 div ecx` / `0x7c93e5 c2 10 00 ret 0x10` ⇒ arithmetic helper, not free

### Excluded / still missing

- H3 basis: H1 requires a free of the `[esi+0x9c]` 18-byte structure; no such field read or any free instruction exists in 0x720838..0x72095c. H2 requires the free of the output-slot BYTE* with no WAVEFORMATEX* free; the only call consuming that pointer is 0x7c9380, whose body is arithmetic (`div`, `shr`/`rcr`, `ret 0x10`), so neither H1 nor H2 is established.
- Direct `free`/`HeapFree` IAT call in window: none (count=0); only imported free is KERNEL32!HeapFree @ 0xbe127c. The card's '0x7c9380 release chain' is a misidentification: 0x7c9380 is a CRT 64-bit division helper used for float/size math.
- R402's statement that 0x7208dc frees the result buffer is contradicted by 0x7c9380's body (arithmetic helper). 0x408610 DOES free its own 18-byte temp internally at 0x4087d7 `call 0x7c93e8`, so that allocation is not leaking; what happens to the returned WAVEFORMATEX* after this function is outside this window.
- Conclusion is static-only; no gamemd.exe execution, no Ghidra decompilation.
