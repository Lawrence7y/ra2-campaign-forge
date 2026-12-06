=== S447-R447-B EVIDENCE: 0x7CD9F5 vs 0x7CDA56 pair relation (static t628 only) ===
  VA 0x7CD9F5: section=.text, raw=0x3CD9F5, VA-0x400000=0x3CD9F5
  VA 0x7CDA56: section=.text, raw=0x3CDA56, VA-0x400000=0x3CDA56
  VA 0x7C93E8: section=.text, raw=0x3C93E8, VA-0x400000=0x3C93E8
  VA 0x7C9430: section=.text, raw=0x3C9430, VA-0x400000=0x3C9430
  sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 (MATCH=True)

## 1. 两个候选函数的完整函数体逐条解码（detail=True，首 ret 截断）

### 函数 A 0x7CD9F5：入口 55 8b ec 8b 45 08 56 83 3c 85 a8 c2 87 00 00 8d；首 ret @0x7CDA55 c3；体长 97 字节 / 37 条；ret 后下一字节 55

| VA | bytes | mnemonic | operands | flags |
|---|---|---|---|---|
| 0x7CD9F5 | 55 | push | ebp |  |
| 0x7CD9F6 | 8b ec | mov | ebp, esp |  |
| 0x7CD9F8 | 8b 45 08 | mov | eax, dword ptr [ebp + 8] |  |
| 0x7CD9FB | 56 | push | esi |  |
| 0x7CD9FC | 83 3c 85 a8 c2 87 00 00 | cmp | dword ptr [eax*4 + 0x87c2a8], 0 |  |
| 0x7CDA04 | 8d 34 85 a8 c2 87 00 | lea | esi, [eax*4 + 0x87c2a8] |  |
| 0x7CDA0B | 75 3e | jne | 0x7cda4b |  |
| 0x7CDA0D | 57 | push | edi |  |
| 0x7CDA0E | 6a 18 | push | 0x18 |  |
| 0x7CDA10 | e8 1b ba ff ff | call | 0x7c9430 | E8->0x7C9430 |
| 0x7CDA15 | 8b f8 | mov | edi, eax |  |
| 0x7CDA17 | 59 | pop | ecx |  |
| 0x7CDA18 | 85 ff | test | edi, edi |  |
| 0x7CDA1A | 75 08 | jne | 0x7cda24 |  |
| 0x7CDA1C | 6a 11 | push | 0x11 |  |
| 0x7CDA1E | e8 f4 fe ff ff | call | 0x7cd917 | E8->0x7CD917 |
| 0x7CDA23 | 59 | pop | ecx |  |
| 0x7CDA24 | 6a 11 | push | 0x11 |  |
| 0x7CDA26 | e8 ca ff ff ff | call | 0x7cd9f5 | E8->0x7CD9F5 |
| 0x7CDA2B | 83 3e 00 | cmp | dword ptr [esi], 0 |  |
| 0x7CDA2E | 59 | pop | ecx |  |
| 0x7CDA2F | 57 | push | edi |  |
| 0x7CDA30 | 75 0a | jne | 0x7cda3c |  |
| 0x7CDA32 | ff 15 f4 11 7e 00 | call | dword ptr [0x7e11f4] | INDIRECT |
| 0x7CDA38 | 89 3e | mov | dword ptr [esi], edi |  |
| 0x7CDA3A | eb 06 | jmp | 0x7cda42 |  |
| 0x7CDA3C | e8 a7 b9 ff ff | call | 0x7c93e8 | E8->0x7C93E8 |
| 0x7CDA41 | 59 | pop | ecx |  |
| 0x7CDA42 | 6a 11 | push | 0x11 |  |
| 0x7CDA44 | e8 0d 00 00 00 | call | 0x7cda56 | E8->0x7CDA56 |
| 0x7CDA49 | 59 | pop | ecx |  |
| 0x7CDA4A | 5f | pop | edi |  |
| 0x7CDA4B | ff 36 | push | dword ptr [esi] |  |
| 0x7CDA4D | ff 15 e8 11 7e 00 | call | dword ptr [0x7e11e8] | INDIRECT |
| 0x7CDA53 | 5e | pop | esi |  |
| 0x7CDA54 | 5d | pop | ebp |  |
| 0x7CDA55 | c3 | ret |  |  |

### 函数 B 0x7CDA56：入口 55 8b ec 8b 45 08 ff 34 85 a8 c2 87 00 ff 15 ec；首 ret @0x7CDA6A c3；体长 21 字节 / 7 条；ret 后下一字节 ff 74 24 04

| VA | bytes | mnemonic | operands | flags |
|---|---|---|---|---|
| 0x7CDA56 | 55 | push | ebp |  |
| 0x7CDA57 | 8b ec | mov | ebp, esp |  |
| 0x7CDA59 | 8b 45 08 | mov | eax, dword ptr [ebp + 8] |  |
| 0x7CDA5C | ff 34 85 a8 c2 87 00 | push | dword ptr [eax*4 + 0x87c2a8] |  |
| 0x7CDA63 | ff 15 ec 11 7e 00 | call | dword ptr [0x7e11ec] | INDIRECT |
| 0x7CDA69 | 5d | pop | ebp |  |
| 0x7CDA6A | c3 | ret |  |  |

## 2. 全文件 E8 rel32 扫描（仅字节算术，无整段 detail）
  E8 指向 0x7CD9F5 的直接调用点: 55 处；前 30 个: 0x7C8A99, 0x7C8D90, 0x7C93F3, 0x7C947E, 0x7C9812, 0x7CB033, 0x7CB267, 0x7CB416, 0x7CB435, 0x7CBB90, 0x7CBC14, 0x7CBEC3, 0x7CC2D3, 0x7CC46E, 0x7CCA63, 0x7CD465, 0x7CD4E4, 0x7CD710, 0x7CDA26, 0x7CDB37, 0x7D06C1, 0x7D0F82, 0x7D1080, 0x7D16C0, 0x7D2DAF, 0x7D33A5, 0x7D3407, 0x7D348D, 0x7D38AD, 0x7D39C5
  E8 指向 0x7CDA56 的直接调用点: 71 处；前 30 个: 0x7C8AAF, 0x7C8DE1, 0x7C940D, 0x7C9419, 0x7C948D, 0x7C982F, 0x7CB050, 0x7CB2ED, 0x7CB468, 0x7CB487, 0x7CBBD1, 0x7CBC26, 0x7CBECC, 0x7CC2F6, 0x7CC491, 0x7CCB08, 0x7CD4D2, 0x7CD5A7, 0x7CD770, 0x7CDA44, 0x7CDC93, 0x7CDD43, 0x7D06D7, 0x7D1026, 0x7D1030, 0x7D109D, 0x7D10A7, 0x7D16D8, 0x7D16F8, 0x7D2E62
  E8 指向 0x7C93E8 的直接调用点: 172 处；前 30 个: 0x4087D7, 0x409D04, 0x409D51, 0x40A2E9, 0x40A305, 0x433951, 0x433B6E, 0x434A51, 0x473DE0, 0x47AAD6, 0x47AD28, 0x47ADD6, 0x525822, 0x525BC4, 0x525D93, 0x52602B, 0x5261DF, 0x52621E, 0x52638A, 0x5263AE, 0x5263C1, 0x52893D, 0x528951, 0x52AAFE, 0x52AB0C, 0x52AB25, 0x52AB47, 0x52AB8E, 0x52ABE1, 0x52AD5E
  E8 指向 0x7C9430 的直接调用点: 54 处；前 30 个: 0x4086CF, 0x4086EF, 0x409D13, 0x409D60, 0x433AE7, 0x434713, 0x4C17F8, 0x759590, 0x75A308, 0x777E55, 0x7BE5EB, 0x7C97A1, 0x7CC700, 0x7CC795, 0x7CC8B6, 0x7CD4B3, 0x7CDA10, 0x7CDD9A, 0x7CDE8A, 0x7D0F55, 0x7D2BCF, 0x7D2E0B, 0x7D3172, 0x7D3206, 0x7D3EFF, 0x7D464A, 0x7D4898, 0x7D4E98, 0x7D52DD, 0x7D5419
  E8 指向 0x7CF7BD 的直接调用点: 3 处；前 30 个: 0x7C93F9, 0x7D0F88, 0x7D108A
  E8 指向 0x7CF7E8 的直接调用点: 3 处；前 30 个: 0x7C9406, 0x7D0FD8, 0x7D101C
  全文件 E8 字节出现次数（含非代码巧合）= 82661
  正控：0x7CF7E8 的 E8 xref = 3，R446 记录 3，判 PASS
  正控：0x7CF7BD 的 E8 xref = 3，R446 三条实参链均经 0x7CF7BD，判 PASS

  各函数体内的 E8 调用:
    0x7CD9F5: 0x7C9430, 0x7CD917, 0x7CD9F5, 0x7C93E8, 0x7CDA56
    0x7CDA56: 无

## 3. 绝对地址 dword 字面全文件计数与读写方向标注
  字面 0x00B78B90 (bytes 90 8b b7 00): 全文件计数 21
  字面 0x00B78B88 (bytes 88 8b b7 00): 全文件计数 8
  字面 0x00B78B8C (bytes 8c 8b b7 00): 全文件计数 4
  字面 0x0089E414 (bytes 14 e4 89 00): 全文件计数 8
  字面 0x00B78B8E (bytes 8e 8b b7 00): 全文件计数 0
  反控：虚构槽 0xB78B8E 字面计数 0，判 PASS

  指令级出现点（字面命中点附近 +-0x40 字节的小窗口逐条解码）:
   --- 槽 0x00B78B90 ---
     0x7CF79C | 83 25 90 8b b7 00 00 | and dword ptr [0xb78b90], 0 | READ_WRITE
     0x7CFA14 | a1 90 8b b7 00 | mov eax, dword ptr [0xb78b90] | READ
     0x7CFA47 | a1 90 8b b7 00 | mov eax, dword ptr [0xb78b90] | READ
     0x7CFA56 | a1 90 8b b7 00 | mov eax, dword ptr [0xb78b90] | READ
     0x7CFA6C | a1 90 8b b7 00 | mov eax, dword ptr [0xb78b90] | READ
     0x7CFA77 | a1 90 8b b7 00 | mov eax, dword ptr [0xb78b90] | READ
     0x7CFA89 | a1 90 8b b7 00 | mov eax, dword ptr [0xb78b90] | READ
     0x7CFA9C | a1 90 8b b7 00 | mov eax, dword ptr [0xb78b90] | READ
     0x7CFAC5 | a1 90 8b b7 00 | mov eax, dword ptr [0xb78b90] | READ
     0x7CFAE7 | 3b 05 90 8b b7 00 | cmp eax, dword ptr [0xb78b90] | READ
     0x7CFB03 | a3 90 8b b7 00 | mov dword ptr [0xb78b90], eax | WRITE
     0x7CFDF5 | 3b 1d 90 8b b7 00 | cmp ebx, dword ptr [0xb78b90] | READ
     0x7CFE08 | 83 25 90 8b b7 00 00 | and dword ptr [0xb78b90], 0 | READ_WRITE
     0x7D02EE | a1 90 8b b7 00 | mov eax, dword ptr [0xb78b90] | READ
     0x7D02FD | a1 90 8b b7 00 | mov eax, dword ptr [0xb78b90] | READ
     0x7D0313 | a1 90 8b b7 00 | mov eax, dword ptr [0xb78b90] | READ
     0x7D031E | a1 90 8b b7 00 | mov eax, dword ptr [0xb78b90] | READ
     0x7D0330 | a1 90 8b b7 00 | mov eax, dword ptr [0xb78b90] | READ
     0x7D0368 | a1 90 8b b7 00 | mov eax, dword ptr [0xb78b90] | READ
     0x7D0387 | 83 25 90 8b b7 00 00 | and dword ptr [0xb78b90], 0 | READ_WRITE
   --- 槽 0x00B78B88 ---
     0x7CFA41 | 8b 0d 88 8b b7 00 | mov ecx, dword ptr [0xb78b88] | READ
     0x7CFA5B | 8b 0d 88 8b b7 00 | mov ecx, dword ptr [0xb78b88] | READ
     0x7CFB08 | 89 35 88 8b b7 00 | mov dword ptr [0xb78b88], esi | WRITE
     0x7CFE00 | 3b 0d 88 8b b7 00 | cmp ecx, dword ptr [0xb78b88] | READ
     0x7D02CB | 8b 0d 88 8b b7 00 | mov ecx, dword ptr [0xb78b88] | READ
     0x7D02E8 | 8b 0d 88 8b b7 00 | mov ecx, dword ptr [0xb78b88] | READ
     0x7D0302 | 8b 0d 88 8b b7 00 | mov ecx, dword ptr [0xb78b88] | READ
   --- 槽 0x00B78B8C ---
     0x7CF7AC | a3 8c 8b b7 00 | mov dword ptr [0xb78b8c], eax | WRITE
     0x7CFAF8 | 89 0d 8c 8b b7 00 | mov dword ptr [0xb78b8c], ecx | WRITE
     0x7CFB63 | a1 8c 8b b7 00 | mov eax, dword ptr [0xb78b8c] | READ
     0x7CFC08 | 89 1d 8c 8b b7 00 | mov dword ptr [0xb78b8c], ebx | WRITE
   --- 槽 0x0089E414 ---
     0x4790A2 | 8b 0d 14 e4 89 00 | mov ecx, dword ptr [0x89e414] | READ
     0x47AC3F | 8b 0d 14 e4 89 00 | mov ecx, dword ptr [0x89e414] | READ
     0x47AC62 | 8a 0d 14 e4 89 00 | mov cl, byte ptr [0x89e414] | READ
     0x47ADA0 | a1 14 e4 89 00 | mov eax, dword ptr [0x89e414] | READ
     0x47ADA5 | 89 0d 14 e4 89 00 | mov dword ptr [0x89e414], ecx | WRITE
     0x4A829B | 8b 35 14 e4 89 00 | mov esi, dword ptr [0x89e414] | READ
     0x534FC6 | 8b 0d 14 e4 89 00 | mov ecx, dword ptr [0x89e414] | READ

## 4. 0x7C93E8 体内四个 E8 调用点前 0x30 字节逐条解码与实参 push 序列
  0x7C93E8 首 ret = 0x7C9416；体内 E8 调用数 = 4

  ### CALL @0x7C93F3 e8 fd 45 00 00 -> 0x7CD9F5 (前 0x30 字节)

  | VA | bytes | mnemonic | operands |
  |---|---|---|---|
  | 0x7C93E8 | 56 | push | esi |
  | 0x7C93E9 | 8b 74 24 08 | mov | esi, dword ptr [esp + 8] |
  | 0x7C93ED | 85 f6 | test | esi, esi |
  | 0x7C93EF | 74 3d | je | 0x7c942e |
  | 0x7C93F1 | 6a 09 | push | 9 <== PUSH before call |
  | 0x7C93F3 | e8 fd 45 00 00 | call | 0x7cd9f5 |
  | 0x7C93F8 | 56 | push | esi |
  | 0x7C93F9 | e8 bf 63 00 00 | call | 0x7cf7bd |
  | 0x7C93FE | 59 | pop | ecx |
  | 0x7C93FF | 85 c0 | test | eax, eax |
  | 0x7C9401 | 59 | pop | ecx |
  | 0x7C9402 | 74 13 | je | 0x7c9417 |
  call 前 push 序列: push@0x7C93F1(6a 09)

  ### CALL @0x7C93F9 e8 bf 63 00 00 -> 0x7CF7BD (前 0x30 字节)

  | VA | bytes | mnemonic | operands |
  |---|---|---|---|
  | 0x7C93E8 | 56 | push | esi |
  | 0x7C93E9 | 8b 74 24 08 | mov | esi, dword ptr [esp + 8] |
  | 0x7C93ED | 85 f6 | test | esi, esi |
  | 0x7C93EF | 74 3d | je | 0x7c942e |
  | 0x7C93F1 | 6a 09 | push | 9 <== PUSH before call |
  | 0x7C93F3 | e8 fd 45 00 00 | call | 0x7cd9f5 |
  | 0x7C93F8 | 56 | push | esi <== PUSH before call |
  | 0x7C93F9 | e8 bf 63 00 00 | call | 0x7cf7bd |
  | 0x7C93FE | 59 | pop | ecx |
  | 0x7C93FF | 85 c0 | test | eax, eax |
  | 0x7C9401 | 59 | pop | ecx |
  | 0x7C9402 | 74 13 | je | 0x7c9417 |
  | 0x7C9404 | 56 | push | esi |
  | 0x7C9405 | 50 | push | eax |
  | 0x7C9406 | e8 dd 63 00 00 | call | 0x7cf7e8 |
  call 前 push 序列: push@0x7C93F1(6a 09), push@0x7C93F8(56)

  ### CALL @0x7C9406 e8 dd 63 00 00 -> 0x7CF7E8 (前 0x30 字节)

  | VA | bytes | mnemonic | operands |
  |---|---|---|---|
  | 0x7C93E8 | 56 | push | esi |
  | 0x7C93E9 | 8b 74 24 08 | mov | esi, dword ptr [esp + 8] |
  | 0x7C93ED | 85 f6 | test | esi, esi |
  | 0x7C93EF | 74 3d | je | 0x7c942e |
  | 0x7C93F1 | 6a 09 | push | 9 <== PUSH before call |
  | 0x7C93F3 | e8 fd 45 00 00 | call | 0x7cd9f5 |
  | 0x7C93F8 | 56 | push | esi <== PUSH before call |
  | 0x7C93F9 | e8 bf 63 00 00 | call | 0x7cf7bd |
  | 0x7C93FE | 59 | pop | ecx |
  | 0x7C93FF | 85 c0 | test | eax, eax |
  | 0x7C9401 | 59 | pop | ecx |
  | 0x7C9402 | 74 13 | je | 0x7c9417 |
  | 0x7C9404 | 56 | push | esi <== PUSH before call |
  | 0x7C9405 | 50 | push | eax <== PUSH before call |
  | 0x7C9406 | e8 dd 63 00 00 | call | 0x7cf7e8 |
  | 0x7C940B | 6a 09 | push | 9 |
  | 0x7C940D | e8 44 46 00 00 | call | 0x7cda56 |
  | 0x7C9412 | 83 c4 0c | add | esp, 0xc |
  | 0x7C9415 | 5e | pop | esi |
  | 0x7C9416 | c3 | ret |  |
  call 前 push 序列: push@0x7C93F1(6a 09), push@0x7C93F8(56), push@0x7C9404(56), push@0x7C9405(50)

  ### CALL @0x7C940D e8 44 46 00 00 -> 0x7CDA56 (前 0x30 字节)

  | VA | bytes | mnemonic | operands |
  |---|---|---|---|
  | 0x7C93E8 | 56 | push | esi |
  | 0x7C93E9 | 8b 74 24 08 | mov | esi, dword ptr [esp + 8] |
  | 0x7C93ED | 85 f6 | test | esi, esi |
  | 0x7C93EF | 74 3d | je | 0x7c942e |
  | 0x7C93F1 | 6a 09 | push | 9 <== PUSH before call |
  | 0x7C93F3 | e8 fd 45 00 00 | call | 0x7cd9f5 |
  | 0x7C93F8 | 56 | push | esi <== PUSH before call |
  | 0x7C93F9 | e8 bf 63 00 00 | call | 0x7cf7bd |
  | 0x7C93FE | 59 | pop | ecx |
  | 0x7C93FF | 85 c0 | test | eax, eax |
  | 0x7C9401 | 59 | pop | ecx |
  | 0x7C9402 | 74 13 | je | 0x7c9417 |
  | 0x7C9404 | 56 | push | esi <== PUSH before call |
  | 0x7C9405 | 50 | push | eax <== PUSH before call |
  | 0x7C9406 | e8 dd 63 00 00 | call | 0x7cf7e8 |
  | 0x7C940B | 6a 09 | push | 9 <== PUSH before call |
  | 0x7C940D | e8 44 46 00 00 | call | 0x7cda56 |
  | 0x7C9412 | 83 c4 0c | add | esp, 0xc |
  | 0x7C9415 | 5e | pop | esi |
  | 0x7C9416 | c3 | ret |  |
  | 0x7C9417 | 6a 09 | push | 9 |
  | 0x7C9419 | e8 38 46 00 00 | call | 0x7cda56 |
  call 前 push 序列: push@0x7C93F1(6a 09), push@0x7C93F8(56), push@0x7C9404(56), push@0x7C9405(50), push@0x7C940B(6a 09)
  0x7C93E8 是否直接调用 0x7CD9F5 / 0x7CDA56: True / True

## 5. 正控与反控
  正控 real 0x7CD9F5 前 4 字节 = 55 8b ec 8b
  反控 虚构 0x7CDA57 首条解码 = 8b ec (mov ebp, esp)，与真实入口解码不同 -> PASS
  正控 0x7CD9F5 体长 97 字节、首 ret 0x7CDA55 c3 -> PASS

## 6. 裁定依据（仅字节级事实，不凭函数名或位置）
  0x7CD9F5 体内 E8 目标: 0x7C9430, 0x7CD917, 0x7CD9F5, 0x7C93E8, 0x7CDA56
  0x7CDA56 体内 E8 目标: 无
  0x7CD9F5 对被监视全局槽的写: 无
  0x7CDA56 对被监视全局槽的读: 无
  - producer has an E8 allocator call: YES
  - producer writes EAX to a global slot: NO
  - consumer reads that same global slot: NO
  - consumer has clear/release sequence before first ret: NO

  **VERDICT_KEY = H2**
  说明：本裁定仅依据上述字节/操作数/xref；不推断运行期对象身份、符号名或类名。

## 7. 控制点汇总
  总控制点 7，PASS 7，FAIL 0
  ACTUAL_ROUNDS: <TO_BE_FILLED_BY_LEAD>
  OVERTIME: <TO_BE_FILLED_BY_LEAD>
