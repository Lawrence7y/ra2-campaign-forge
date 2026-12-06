# S433-R433-A EVIDENCE — 0x89E410 push/head 与 pop/head 静态配对

## 运行参数
- EXE: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
- sha256(实测): 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- EXE size: 4825360; VA→raw = VA-0x400000
- 轮次: 实际轮次=__ACTUAL_TURNS__ ; OVERTIME=__OVERTIME__ (供主会话回填)

## 正反控（同一次运行）
- 正控: 0x89E410 disp32 `10e48900` 原始命中 = 15；解码为直接引用指令 = 15
  - 0047AAC1 8b3510e48900         mov     esi, dword ptr [0x89e410]
  - 0047AAEE c70510e4890000000000 mov     dword ptr [0x89e410], 0
  - 0047AC8B 8b0d10e48900         mov     ecx, dword ptr [0x89e410]
  - 0047AC98 893510e48900         mov     dword ptr [0x89e410], esi
  - 0047ACE9 8b0d10e48900         mov     ecx, dword ptr [0x89e410]
  - 0047ACF6 893510e48900         mov     dword ptr [0x89e410], esi
  - 0047AD6C 8b0d10e48900         mov     ecx, dword ptr [0x89e410]
  - 0047AD79 893510e48900         mov     dword ptr [0x89e410], esi
  - 0047ADC1 8b3510e48900         mov     esi, dword ptr [0x89e410]
  - 0047ADED 893d10e48900         mov     dword ptr [0x89e410], edi
  - 0047ADF6 c70510e4890000000000 mov     dword ptr [0x89e410], 0
  - 0047AE31 a110e48900           mov     eax, dword ptr [0x89e410]
  - 0047AE4F 8b2d10e48900         mov     ebp, dword ptr [0x89e410]
  - 0047B020 8b1d10e48900         mov     ebx, dword ptr [0x89e410]
  - 0052C3A8 a110e48900           mov     eax, dword ptr [0x89e410]
- 反控: 虚构地址 0x89E411 disp32 `11e48900` 原始命中 = 0；解码直接引用 = 0

## 六个写站点（R431 锚定）逐站点前后 0xC0 字节反汇编
### 站点 0047AAEE  (窗口 0047AA2E..0047ABAE)
- 精确解码: c70510e4890000000000 | mov dword ptr [0x89e410], 0
  0047AA2E  90                   nop     
  0047AA2F  90                   nop     
  0047AA30  56                   push    esi
  0047AA31  8bf1                 mov     esi, ecx
  0047AA33  e8e870fbff           call    0x431b20
  0047AA38  c6465400             mov     byte ptr [esi + 0x54], 0
  0047AA3C  c70668167e00         mov     dword ptr [esi], 0x7e1668
  0047AA42  8bc6                 mov     eax, esi
  0047AA44  5e                   pop     esi
  0047AA45  c3                   ret     
  0047AA46  90                   nop     
  0047AA47  90                   nop     
  0047AA48  90                   nop     
  0047AA49  90                   nop     
  0047AA4A  90                   nop     
  0047AA4B  90                   nop     
  0047AA4C  90                   nop     
  0047AA4D  90                   nop     
  0047AA4E  90                   nop     
  0047AA4F  90                   nop     
  0047AA50  81ec48010000         sub     esp, 0x148
  0047AA56  a1f0c88100           mov     eax, dword ptr [0x81c8f0]
  0047AA5B  668b15f4c88100       mov     dx, word ptr [0x81c8f4]
  0047AA62  80c141               add     cl, 0x41
  0047AA65  89442400             mov     dword ptr [esp], eax
  0047AA69  a0f6c88100           mov     al, byte ptr [0x81c8f6]
  0047AA6E  884c2400             mov     byte ptr [esp], cl
  0047AA72  6689542404           mov     word ptr [esp + 4], dx
  0047AA77  8d4c2408             lea     ecx, [esp + 8]
  0047AA7B  8d542400             lea     edx, [esp]
  0047AA7F  51                   push    ecx
  0047AA80  52                   push    edx
  0047AA81  8844240e             mov     byte ptr [esp + 0xe], al
  0047AA85  ff1508127e00         call    dword ptr [0x7e1208]
  0047AA8B  83f8ff               cmp     eax, -1
  0047AA8E  7509                 jne     0x47aa99
  0047AA90  33c0                 xor     eax, eax
  0047AA92  81c448010000         add     esp, 0x148
  0047AA98  c3                   ret     
  0047AA99  50                   push    eax
  0047AA9A  ff1500137e00         call    dword ptr [0x7e1300]
  0047AAA0  b801000000           mov     eax, 1
  0047AAA5  81c448010000         add     esp, 0x148
  0047AAAB  c3                   ret     
  0047AAAC  90                   nop     
  0047AAAD  90                   nop     
  0047AAAE  90                   nop     
  0047AAAF  90                   nop     
  0047AAB0  8b442404             mov     eax, dword ptr [esp + 4]
  0047AAB4  50                   push    eax
  0047AAB5  e8b674fbff           call    0x431f70
  0047AABA  c20400               ret     4
  0047AABD  90                   nop     
  0047AABE  90                   nop     
  0047AABF  90                   nop     
  0047AAC0  56                   push    esi
  0047AAC1  8b3510e48900         mov     esi, dword ptr [0x89e410]
  0047AAC7  85f6                 test    esi, esi
  0047AAC9  7423                 je      0x47aaee
  0047AACB  57                   push    edi
  0047AACC  8b4604               mov     eax, dword ptr [esi + 4]
  0047AACF  8b3e                 mov     edi, dword ptr [esi]
  0047AAD1  85c0                 test    eax, eax
  0047AAD3  7409                 je      0x47aade
  0047AAD5  50                   push    eax
  0047AAD6  e80de93400           call    0x7c93e8
  0047AADB  83c404               add     esp, 4
  0047AADE  56                   push    esi
  0047AADF  e859e03400           call    0x7c8b3d
  0047AAE4  83c404               add     esp, 4
  0047AAE7  8bf7                 mov     esi, edi
  0047AAE9  85ff                 test    edi, edi
  0047AAEB  75df                 jne     0x47aacc
  0047AAED  5f                   pop     edi
  0047AAEE  c70510e4890000000000 mov     dword ptr [0x89e410], 0
  0047AAF8  b91ce48900           mov     ecx, 0x89e41c
  0047AAFD  5e                   pop     esi
  0047AAFE  e90d000000           jmp     0x47ab10
  0047AB03  90                   nop     
  0047AB04  90                   nop     
  0047AB05  90                   nop     
  0047AB06  90                   nop     
  0047AB07  90                   nop     
  0047AB08  90                   nop     
  0047AB09  90                   nop     
  0047AB0A  90                   nop     
  0047AB0B  90                   nop     
  0047AB0C  90                   nop     
  0047AB0D  90                   nop     
  0047AB0E  90                   nop     
  0047AB0F  90                   nop     
  0047AB10  81ec08010000         sub     esp, 0x108
  0047AB16  53                   push    ebx
  0047AB17  32db                 xor     bl, bl
  0047AB19  85c9                 test    ecx, ecx
  0047AB1B  750a                 jne     0x47ab27
  0047AB1D  33c0                 xor     eax, eax
  0047AB1F  5b                   pop     ebx
  0047AB20  81c408010000         add     esp, 0x108
  0047AB26  c3                   ret     
  0047AB27  55                   push    ebp
  0047AB28  56                   push    esi
  0047AB29  57                   push    edi
  0047AB2A  51                   push    ecx
  0047AB2B  e8d8a83500           call    0x7d5408
  0047AB30  8be8                 mov     ebp, eax
  0047AB32  83c404               add     esp, 4
  0047AB35  81fd1ce48900         cmp     ebp, 0x89e41c
  0047AB3B  7455                 je      0x47ab92
  0047AB3D  bffcc88100           mov     edi, 0x81c8fc
  0047AB42  83c9ff               or      ecx, 0xffffffff
  0047AB45  33c0                 xor     eax, eax
  0047AB47  f2ae                 repne scasb al, byte ptr es:[edi]
  0047AB49  f7d1                 not     ecx
  0047AB4B  2bf9                 sub     edi, ecx
  0047AB4D  8bf7                 mov     esi, edi
  0047AB4F  8bd1                 mov     edx, ecx
  0047AB51  bf1ce48900           mov     edi, 0x89e41c
  0047AB56  83c9ff               or      ecx, 0xffffffff
  0047AB59  f2ae                 repne scasb al, byte ptr es:[edi]
  0047AB5B  8bca                 mov     ecx, edx
  0047AB5D  4f                   dec     edi
  0047AB5E  c1e902               shr     ecx, 2
  0047AB61  f3a5                 rep movsd dword ptr es:[edi], dword ptr [esi]
  0047AB63  8bca                 mov     ecx, edx
  0047AB65  83e103               and     ecx, 3
  0047AB68  f3a4                 rep movsb byte ptr es:[edi], byte ptr [esi]
  0047AB6A  8bfd                 mov     edi, ebp
  0047AB6C  83c9ff               or      ecx, 0xffffffff
  0047AB6F  f2ae                 repne scasb al, byte ptr es:[edi]
  0047AB71  f7d1                 not     ecx
  0047AB73  2bf9                 sub     edi, ecx
  0047AB75  8bf7                 mov     esi, edi
  0047AB77  8bd1                 mov     edx, ecx
  0047AB79  bf1ce48900           mov     edi, 0x89e41c
  0047AB7E  83c9ff               or      ecx, 0xffffffff
  0047AB81  f2ae                 repne scasb al, byte ptr es:[edi]
  0047AB83  8bca                 mov     ecx, edx
  0047AB85  4f                   dec     edi
  0047AB86  c1e902               shr     ecx, 2
  0047AB89  f3a5                 rep movsd dword ptr es:[edi], dword ptr [esi]
  0047AB8B  8bca                 mov     ecx, edx
  0047AB8D  83e103               and     ecx, 3
  0047AB90  f3a4                 rep movsb byte ptr es:[edi], byte ptr [esi]
  0047AB92  68fcc88100           push    0x81c8fc
  0047AB97  55                   push    ebp
  0047AB98  e825f13400           call    0x7c9cc2
  0047AB9D  8bd0                 mov     edx, eax
  0047AB9F  83c408               add     esp, 8
  0047ABA2  85d2                 test    edx, edx
  0047ABA4  0f847d010000         je      0x47ad27
  0047ABAA  8bfa                 mov     edi, edx
  0047ABAC  83c9ff               or      ecx, 0xffffffff
  0047ABAF  33c0                 xor     eax, eax
  0047ABB1  f2ae                 repne scasb al, byte ptr es:[edi]
  0047ABB3  f7d1                 not     ecx
  0047ABB5  49                   dec     ecx
  0047ABB6  0f8452010000         je      0x47ad0e
  0047ABBC  8bfa                 mov     edi, edx

### 站点 0047AC98  (窗口 0047ABD8..0047AD58)
- 精确解码: 893510e48900 | mov dword ptr [0x89e410], esi
  0047ABD8  8bc8                 mov     ecx, eax
  0047ABDA  33c0                 xor     eax, eax
  0047ABDC  83e103               and     ecx, 3
  0047ABDF  f3a4                 rep movsb byte ptr es:[edi], byte ptr [esi]
  0047ABE1  8d7c2414             lea     edi, [esp + 0x14]
  0047ABE5  83c9ff               or      ecx, 0xffffffff
  0047ABE8  f2ae                 repne scasb al, byte ptr es:[edi]
  0047ABEA  f7d1                 not     ecx
  0047ABEC  49                   dec     ecx
  0047ABED  8a4c0c13             mov     cl, byte ptr [esp + ecx + 0x13]
  0047ABF1  80f93a               cmp     cl, 0x3a
  0047ABF4  7431                 je      0x47ac27
  0047ABF6  80f95c               cmp     cl, 0x5c
  0047ABF9  742c                 je      0x47ac27
  0047ABFB  bf745e8100           mov     edi, 0x815e74
  0047AC00  83c9ff               or      ecx, 0xffffffff
  0047AC03  f2ae                 repne scasb al, byte ptr es:[edi]
  0047AC05  f7d1                 not     ecx
  0047AC07  2bf9                 sub     edi, ecx
  0047AC09  8d542414             lea     edx, [esp + 0x14]
  0047AC0D  8bf7                 mov     esi, edi
  0047AC0F  8bfa                 mov     edi, edx
  0047AC11  8bd1                 mov     edx, ecx
  0047AC13  83c9ff               or      ecx, 0xffffffff
  0047AC16  f2ae                 repne scasb al, byte ptr es:[edi]
  0047AC18  8bca                 mov     ecx, edx
  0047AC1A  4f                   dec     edi
  0047AC1B  c1e902               shr     ecx, 2
  0047AC1E  f3a5                 rep movsd dword ptr es:[edi], dword ptr [esi]
  0047AC20  8bca                 mov     ecx, edx
  0047AC22  83e103               and     ecx, 3
  0047AC25  f3a4                 rep movsb byte ptr es:[edi], byte ptr [esi]
  0047AC27  6a02                 push    2
  0047AC29  8d442418             lea     eax, [esp + 0x18]
  0047AC2D  68f8c88100           push    0x81c8f8
  0047AC32  50                   push    eax
  0047AC33  e8d8f93400           call    0x7ca610
  0047AC38  83c40c               add     esp, 0xc
  0047AC3B  85c0                 test    eax, eax
  0047AC3D  7571                 jne     0x47acb0
  0047AC3F  8b0d14e48900         mov     ecx, dword ptr [0x89e414]
  0047AC45  85c9                 test    ecx, ecx
  0047AC47  0f84c1000000         je      0x47ad0e
  0047AC4D  ba78000000           mov     edx, 0x78
  0047AC52  b301                 mov     bl, 1
  0047AC54  e877d40200           call    0x4a80d0
  0047AC59  83f8ff               cmp     eax, -1
  0047AC5C  0f8eac000000         jle     0x47ad0e
  0047AC62  8a0d14e48900         mov     cl, byte ptr [0x89e414]
  0047AC68  6a08                 push    8
  0047AC6A  80c141               add     cl, 0x41
  0047AC6D  884c2418             mov     byte ptr [esp + 0x18], cl
  0047AC71  e8a1e13400           call    0x7c8e17
  0047AC76  8d542418             lea     edx, [esp + 0x18]
  0047AC7A  8bf0                 mov     esi, eax
  0047AC7C  52                   push    edx
  0047AC7D  e886a73500           call    0x7d5408
  0047AC82  894604               mov     dword ptr [esi + 4], eax
  0047AC85  c70600000000         mov     dword ptr [esi], 0
  0047AC8B  8b0d10e48900         mov     ecx, dword ptr [0x89e410]
  0047AC91  83c408               add     esp, 8
  0047AC94  85c9                 test    ecx, ecx
  0047AC96  7508                 jne     0x47aca0
  0047AC98  893510e48900         mov     dword ptr [0x89e410], esi
  0047AC9E  eb6e                 jmp     0x47ad0e
  0047ACA0  8b01                 mov     eax, dword ptr [ecx]
  0047ACA2  85c0                 test    eax, eax
  0047ACA4  7466                 je      0x47ad0c
  0047ACA6  8bc8                 mov     ecx, eax
  0047ACA8  8b01                 mov     eax, dword ptr [ecx]
  0047ACAA  85c0                 test    eax, eax
  0047ACAC  75f8                 jne     0x47aca6
  0047ACAE  eb5c                 jmp     0x47ad0c
  0047ACB0  0fbe4c2414           movsx   ecx, byte ptr [esp + 0x14]
  0047ACB5  83e941               sub     ecx, 0x41
  0047ACB8  85c9                 test    ecx, ecx
  0047ACBA  7e52                 jle     0x47ad0e
  0047ACBC  ba78000000           mov     edx, 0x78
  0047ACC1  e80ad40200           call    0x4a80d0
  0047ACC6  83f802               cmp     eax, 2
  0047ACC9  7543                 jne     0x47ad0e
  0047ACCB  6a08                 push    8
  0047ACCD  b301                 mov     bl, 1
  0047ACCF  e843e13400           call    0x7c8e17
  0047ACD4  8bf0                 mov     esi, eax
  0047ACD6  8d442418             lea     eax, [esp + 0x18]
  0047ACDA  50                   push    eax
  0047ACDB  e828a73500           call    0x7d5408
  0047ACE0  894604               mov     dword ptr [esi + 4], eax
  0047ACE3  c70600000000         mov     dword ptr [esi], 0
  0047ACE9  8b0d10e48900         mov     ecx, dword ptr [0x89e410]
  0047ACEF  83c408               add     esp, 8
  0047ACF2  85c9                 test    ecx, ecx
  0047ACF4  7508                 jne     0x47acfe
  0047ACF6  893510e48900         mov     dword ptr [0x89e410], esi
  0047ACFC  eb10                 jmp     0x47ad0e
  0047ACFE  8b01                 mov     eax, dword ptr [ecx]
  0047AD00  85c0                 test    eax, eax
  0047AD02  7408                 je      0x47ad0c
  0047AD04  8bc8                 mov     ecx, eax
  0047AD06  8b01                 mov     eax, dword ptr [ecx]
  0047AD08  85c0                 test    eax, eax
  0047AD0A  75f8                 jne     0x47ad04
  0047AD0C  8931                 mov     dword ptr [ecx], esi
  0047AD0E  68fcc88100           push    0x81c8fc
  0047AD13  6a00                 push    0
  0047AD15  e8a8ef3400           call    0x7c9cc2
  0047AD1A  8bd0                 mov     edx, eax
  0047AD1C  83c408               add     esp, 8
  0047AD1F  85d2                 test    edx, edx
  0047AD21  0f8583feffff         jne     0x47abaa
  0047AD27  55                   push    ebp
  0047AD28  e8bbe63400           call    0x7c93e8
  0047AD2D  83c404               add     esp, 4
  0047AD30  33c0                 xor     eax, eax
  0047AD32  84db                 test    bl, bl
  0047AD34  5f                   pop     edi
  0047AD35  5e                   pop     esi
  0047AD36  5d                   pop     ebp
  0047AD37  5b                   pop     ebx
  0047AD38  0f94c0               sete    al
  0047AD3B  81c408010000         add     esp, 0x108
  0047AD41  c3                   ret     
  0047AD42  90                   nop     
  0047AD43  90                   nop     
  0047AD44  90                   nop     
  0047AD45  90                   nop     
  0047AD46  90                   nop     
  0047AD47  90                   nop     
  0047AD48  90                   nop     
  0047AD49  90                   nop     
  0047AD4A  90                   nop     
  0047AD4B  90                   nop     
  0047AD4C  90                   nop     
  0047AD4D  90                   nop     
  0047AD4E  90                   nop     
  0047AD4F  90                   nop     
  0047AD50  56                   push    esi
  0047AD51  57                   push    edi
  0047AD52  8bf9                 mov     edi, ecx
  0047AD54  6a08                 push    8
  0047AD56  e8bce03400           call    0x7c8e17
  0047AD5B  57                   push    edi
  0047AD5C  8bf0                 mov     esi, eax
  0047AD5E  e8a5a63500           call    0x7d5408
  0047AD63  894604               mov     dword ptr [esi + 4], eax

### 站点 0047ACF6  (窗口 0047AC36..0047ADB6)
- 精确解码: 893510e48900 | mov dword ptr [0x89e410], esi
  0047AC36  3400                 xor     al, 0
  0047AC38  83c40c               add     esp, 0xc
  0047AC3B  85c0                 test    eax, eax
  0047AC3D  7571                 jne     0x47acb0
  0047AC3F  8b0d14e48900         mov     ecx, dword ptr [0x89e414]
  0047AC45  85c9                 test    ecx, ecx
  0047AC47  0f84c1000000         je      0x47ad0e
  0047AC4D  ba78000000           mov     edx, 0x78
  0047AC52  b301                 mov     bl, 1
  0047AC54  e877d40200           call    0x4a80d0
  0047AC59  83f8ff               cmp     eax, -1
  0047AC5C  0f8eac000000         jle     0x47ad0e
  0047AC62  8a0d14e48900         mov     cl, byte ptr [0x89e414]
  0047AC68  6a08                 push    8
  0047AC6A  80c141               add     cl, 0x41
  0047AC6D  884c2418             mov     byte ptr [esp + 0x18], cl
  0047AC71  e8a1e13400           call    0x7c8e17
  0047AC76  8d542418             lea     edx, [esp + 0x18]
  0047AC7A  8bf0                 mov     esi, eax
  0047AC7C  52                   push    edx
  0047AC7D  e886a73500           call    0x7d5408
  0047AC82  894604               mov     dword ptr [esi + 4], eax
  0047AC85  c70600000000         mov     dword ptr [esi], 0
  0047AC8B  8b0d10e48900         mov     ecx, dword ptr [0x89e410]
  0047AC91  83c408               add     esp, 8
  0047AC94  85c9                 test    ecx, ecx
  0047AC96  7508                 jne     0x47aca0
  0047AC98  893510e48900         mov     dword ptr [0x89e410], esi
  0047AC9E  eb6e                 jmp     0x47ad0e
  0047ACA0  8b01                 mov     eax, dword ptr [ecx]
  0047ACA2  85c0                 test    eax, eax
  0047ACA4  7466                 je      0x47ad0c
  0047ACA6  8bc8                 mov     ecx, eax
  0047ACA8  8b01                 mov     eax, dword ptr [ecx]
  0047ACAA  85c0                 test    eax, eax
  0047ACAC  75f8                 jne     0x47aca6
  0047ACAE  eb5c                 jmp     0x47ad0c
  0047ACB0  0fbe4c2414           movsx   ecx, byte ptr [esp + 0x14]
  0047ACB5  83e941               sub     ecx, 0x41
  0047ACB8  85c9                 test    ecx, ecx
  0047ACBA  7e52                 jle     0x47ad0e
  0047ACBC  ba78000000           mov     edx, 0x78
  0047ACC1  e80ad40200           call    0x4a80d0
  0047ACC6  83f802               cmp     eax, 2
  0047ACC9  7543                 jne     0x47ad0e
  0047ACCB  6a08                 push    8
  0047ACCD  b301                 mov     bl, 1
  0047ACCF  e843e13400           call    0x7c8e17
  0047ACD4  8bf0                 mov     esi, eax
  0047ACD6  8d442418             lea     eax, [esp + 0x18]
  0047ACDA  50                   push    eax
  0047ACDB  e828a73500           call    0x7d5408
  0047ACE0  894604               mov     dword ptr [esi + 4], eax
  0047ACE3  c70600000000         mov     dword ptr [esi], 0
  0047ACE9  8b0d10e48900         mov     ecx, dword ptr [0x89e410]
  0047ACEF  83c408               add     esp, 8
  0047ACF2  85c9                 test    ecx, ecx
  0047ACF4  7508                 jne     0x47acfe
  0047ACF6  893510e48900         mov     dword ptr [0x89e410], esi
  0047ACFC  eb10                 jmp     0x47ad0e
  0047ACFE  8b01                 mov     eax, dword ptr [ecx]
  0047AD00  85c0                 test    eax, eax
  0047AD02  7408                 je      0x47ad0c
  0047AD04  8bc8                 mov     ecx, eax
  0047AD06  8b01                 mov     eax, dword ptr [ecx]
  0047AD08  85c0                 test    eax, eax
  0047AD0A  75f8                 jne     0x47ad04
  0047AD0C  8931                 mov     dword ptr [ecx], esi
  0047AD0E  68fcc88100           push    0x81c8fc
  0047AD13  6a00                 push    0
  0047AD15  e8a8ef3400           call    0x7c9cc2
  0047AD1A  8bd0                 mov     edx, eax
  0047AD1C  83c408               add     esp, 8
  0047AD1F  85d2                 test    edx, edx
  0047AD21  0f8583feffff         jne     0x47abaa
  0047AD27  55                   push    ebp
  0047AD28  e8bbe63400           call    0x7c93e8
  0047AD2D  83c404               add     esp, 4
  0047AD30  33c0                 xor     eax, eax
  0047AD32  84db                 test    bl, bl
  0047AD34  5f                   pop     edi
  0047AD35  5e                   pop     esi
  0047AD36  5d                   pop     ebp
  0047AD37  5b                   pop     ebx
  0047AD38  0f94c0               sete    al
  0047AD3B  81c408010000         add     esp, 0x108
  0047AD41  c3                   ret     
  0047AD42  90                   nop     
  0047AD43  90                   nop     
  0047AD44  90                   nop     
  0047AD45  90                   nop     
  0047AD46  90                   nop     
  0047AD47  90                   nop     
  0047AD48  90                   nop     
  0047AD49  90                   nop     
  0047AD4A  90                   nop     
  0047AD4B  90                   nop     
  0047AD4C  90                   nop     
  0047AD4D  90                   nop     
  0047AD4E  90                   nop     
  0047AD4F  90                   nop     
  0047AD50  56                   push    esi
  0047AD51  57                   push    edi
  0047AD52  8bf9                 mov     edi, ecx
  0047AD54  6a08                 push    8
  0047AD56  e8bce03400           call    0x7c8e17
  0047AD5B  57                   push    edi
  0047AD5C  8bf0                 mov     esi, eax
  0047AD5E  e8a5a63500           call    0x7d5408
  0047AD63  894604               mov     dword ptr [esi + 4], eax
  0047AD66  c70600000000         mov     dword ptr [esi], 0
  0047AD6C  8b0d10e48900         mov     ecx, dword ptr [0x89e410]
  0047AD72  83c408               add     esp, 8
  0047AD75  85c9                 test    ecx, ecx
  0047AD77  7509                 jne     0x47ad82
  0047AD79  893510e48900         mov     dword ptr [0x89e410], esi
  0047AD7F  5f                   pop     edi
  0047AD80  5e                   pop     esi
  0047AD81  c3                   ret     
  0047AD82  8b01                 mov     eax, dword ptr [ecx]
  0047AD84  85c0                 test    eax, eax
  0047AD86  7408                 je      0x47ad90
  0047AD88  8bc8                 mov     ecx, eax
  0047AD8A  8b01                 mov     eax, dword ptr [ecx]
  0047AD8C  85c0                 test    eax, eax
  0047AD8E  75f8                 jne     0x47ad88
  0047AD90  8931                 mov     dword ptr [ecx], esi
  0047AD92  5f                   pop     edi
  0047AD93  5e                   pop     esi
  0047AD94  c3                   ret     
  0047AD95  90                   nop     
  0047AD96  90                   nop     
  0047AD97  90                   nop     
  0047AD98  90                   nop     
  0047AD99  90                   nop     
  0047AD9A  90                   nop     
  0047AD9B  90                   nop     
  0047AD9C  90                   nop     
  0047AD9D  90                   nop     
  0047AD9E  90                   nop     
  0047AD9F  90                   nop     
  0047ADA0  a114e48900           mov     eax, dword ptr [0x89e414]
  0047ADA5  890d14e48900         mov     dword ptr [0x89e414], ecx
  0047ADAB  a318e48900           mov     dword ptr [0x89e418], eax
  0047ADB0  c3                   ret     
  0047ADB1  90                   nop     
  0047ADB2  90                   nop     
  0047ADB3  90                   nop     
  0047ADB4  90                   nop     
  0047ADB5  90                   nop     
  0047ADB6  90                   nop     
  0047ADB7  90                   nop     
  0047ADB8  90                   nop     
  0047ADB9  90                   nop     
  0047ADBA  90                   nop     
  0047ADBB  90                   nop     
  0047ADBC  90                   nop     
  0047ADBD  90                   nop     
  0047ADBE  90                   nop     
  0047ADBF  90                   nop     
  0047ADC0  56                   push    esi

### 站点 0047AD79  (窗口 0047ACB9..0047AE39)
- 精确解码: 893510e48900 | mov dword ptr [0x89e410], esi
  0047ACB9  c9                   leave   
  0047ACBA  7e52                 jle     0x47ad0e
  0047ACBC  ba78000000           mov     edx, 0x78
  0047ACC1  e80ad40200           call    0x4a80d0
  0047ACC6  83f802               cmp     eax, 2
  0047ACC9  7543                 jne     0x47ad0e
  0047ACCB  6a08                 push    8
  0047ACCD  b301                 mov     bl, 1
  0047ACCF  e843e13400           call    0x7c8e17
  0047ACD4  8bf0                 mov     esi, eax
  0047ACD6  8d442418             lea     eax, [esp + 0x18]
  0047ACDA  50                   push    eax
  0047ACDB  e828a73500           call    0x7d5408
  0047ACE0  894604               mov     dword ptr [esi + 4], eax
  0047ACE3  c70600000000         mov     dword ptr [esi], 0
  0047ACE9  8b0d10e48900         mov     ecx, dword ptr [0x89e410]
  0047ACEF  83c408               add     esp, 8
  0047ACF2  85c9                 test    ecx, ecx
  0047ACF4  7508                 jne     0x47acfe
  0047ACF6  893510e48900         mov     dword ptr [0x89e410], esi
  0047ACFC  eb10                 jmp     0x47ad0e
  0047ACFE  8b01                 mov     eax, dword ptr [ecx]
  0047AD00  85c0                 test    eax, eax
  0047AD02  7408                 je      0x47ad0c
  0047AD04  8bc8                 mov     ecx, eax
  0047AD06  8b01                 mov     eax, dword ptr [ecx]
  0047AD08  85c0                 test    eax, eax
  0047AD0A  75f8                 jne     0x47ad04
  0047AD0C  8931                 mov     dword ptr [ecx], esi
  0047AD0E  68fcc88100           push    0x81c8fc
  0047AD13  6a00                 push    0
  0047AD15  e8a8ef3400           call    0x7c9cc2
  0047AD1A  8bd0                 mov     edx, eax
  0047AD1C  83c408               add     esp, 8
  0047AD1F  85d2                 test    edx, edx
  0047AD21  0f8583feffff         jne     0x47abaa
  0047AD27  55                   push    ebp
  0047AD28  e8bbe63400           call    0x7c93e8
  0047AD2D  83c404               add     esp, 4
  0047AD30  33c0                 xor     eax, eax
  0047AD32  84db                 test    bl, bl
  0047AD34  5f                   pop     edi
  0047AD35  5e                   pop     esi
  0047AD36  5d                   pop     ebp
  0047AD37  5b                   pop     ebx
  0047AD38  0f94c0               sete    al
  0047AD3B  81c408010000         add     esp, 0x108
  0047AD41  c3                   ret     
  0047AD42  90                   nop     
  0047AD43  90                   nop     
  0047AD44  90                   nop     
  0047AD45  90                   nop     
  0047AD46  90                   nop     
  0047AD47  90                   nop     
  0047AD48  90                   nop     
  0047AD49  90                   nop     
  0047AD4A  90                   nop     
  0047AD4B  90                   nop     
  0047AD4C  90                   nop     
  0047AD4D  90                   nop     
  0047AD4E  90                   nop     
  0047AD4F  90                   nop     
  0047AD50  56                   push    esi
  0047AD51  57                   push    edi
  0047AD52  8bf9                 mov     edi, ecx
  0047AD54  6a08                 push    8
  0047AD56  e8bce03400           call    0x7c8e17
  0047AD5B  57                   push    edi
  0047AD5C  8bf0                 mov     esi, eax
  0047AD5E  e8a5a63500           call    0x7d5408
  0047AD63  894604               mov     dword ptr [esi + 4], eax
  0047AD66  c70600000000         mov     dword ptr [esi], 0
  0047AD6C  8b0d10e48900         mov     ecx, dword ptr [0x89e410]
  0047AD72  83c408               add     esp, 8
  0047AD75  85c9                 test    ecx, ecx
  0047AD77  7509                 jne     0x47ad82
  0047AD79  893510e48900         mov     dword ptr [0x89e410], esi
  0047AD7F  5f                   pop     edi
  0047AD80  5e                   pop     esi
  0047AD81  c3                   ret     
  0047AD82  8b01                 mov     eax, dword ptr [ecx]
  0047AD84  85c0                 test    eax, eax
  0047AD86  7408                 je      0x47ad90
  0047AD88  8bc8                 mov     ecx, eax
  0047AD8A  8b01                 mov     eax, dword ptr [ecx]
  0047AD8C  85c0                 test    eax, eax
  0047AD8E  75f8                 jne     0x47ad88
  0047AD90  8931                 mov     dword ptr [ecx], esi
  0047AD92  5f                   pop     edi
  0047AD93  5e                   pop     esi
  0047AD94  c3                   ret     
  0047AD95  90                   nop     
  0047AD96  90                   nop     
  0047AD97  90                   nop     
  0047AD98  90                   nop     
  0047AD99  90                   nop     
  0047AD9A  90                   nop     
  0047AD9B  90                   nop     
  0047AD9C  90                   nop     
  0047AD9D  90                   nop     
  0047AD9E  90                   nop     
  0047AD9F  90                   nop     
  0047ADA0  a114e48900           mov     eax, dword ptr [0x89e414]
  0047ADA5  890d14e48900         mov     dword ptr [0x89e414], ecx
  0047ADAB  a318e48900           mov     dword ptr [0x89e418], eax
  0047ADB0  c3                   ret     
  0047ADB1  90                   nop     
  0047ADB2  90                   nop     
  0047ADB3  90                   nop     
  0047ADB4  90                   nop     
  0047ADB5  90                   nop     
  0047ADB6  90                   nop     
  0047ADB7  90                   nop     
  0047ADB8  90                   nop     
  0047ADB9  90                   nop     
  0047ADBA  90                   nop     
  0047ADBB  90                   nop     
  0047ADBC  90                   nop     
  0047ADBD  90                   nop     
  0047ADBE  90                   nop     
  0047ADBF  90                   nop     
  0047ADC0  56                   push    esi
  0047ADC1  8b3510e48900         mov     esi, dword ptr [0x89e410]
  0047ADC7  85f6                 test    esi, esi
  0047ADC9  742b                 je      0x47adf6
  0047ADCB  57                   push    edi
  0047ADCC  8b4604               mov     eax, dword ptr [esi + 4]
  0047ADCF  8b3e                 mov     edi, dword ptr [esi]
  0047ADD1  85c0                 test    eax, eax
  0047ADD3  7409                 je      0x47adde
  0047ADD5  50                   push    eax
  0047ADD6  e80de63400           call    0x7c93e8
  0047ADDB  83c404               add     esp, 4
  0047ADDE  56                   push    esi
  0047ADDF  e859dd3400           call    0x7c8b3d
  0047ADE4  83c404               add     esp, 4
  0047ADE7  8bf7                 mov     esi, edi
  0047ADE9  85ff                 test    edi, edi
  0047ADEB  75df                 jne     0x47adcc
  0047ADED  893d10e48900         mov     dword ptr [0x89e410], edi
  0047ADF3  5f                   pop     edi
  0047ADF4  5e                   pop     esi
  0047ADF5  c3                   ret     
  0047ADF6  c70510e4890000000000 mov     dword ptr [0x89e410], 0
  0047AE00  5e                   pop     esi
  0047AE01  c3                   ret     
  0047AE02  90                   nop     
  0047AE03  90                   nop     
  0047AE04  90                   nop     
  0047AE05  90                   nop     
  0047AE06  90                   nop     
  0047AE07  90                   nop     
  0047AE08  90                   nop     
  0047AE09  90                   nop     
  0047AE0A  90                   nop     
  0047AE0B  90                   nop     
  0047AE0C  90                   nop     
  0047AE0D  90                   nop     
  0047AE0E  90                   nop     
  0047AE0F  90                   nop     
  0047AE10  8b442404             mov     eax, dword ptr [esp + 4]
  0047AE14  81ec04010000         sub     esp, 0x104
  0047AE1A  53                   push    ebx
  0047AE1B  55                   push    ebp
  0047AE1C  56                   push    esi
  0047AE1D  57                   push    edi
  0047AE1E  8bd9                 mov     ebx, ecx
  0047AE20  50                   push    eax
  0047AE21  e85a70fbff           call    0x431e80
  0047AE26  8a4354               mov     al, byte ptr [ebx + 0x54]
  0047AE29  84c0                 test    al, al
  0047AE2B  0f85bf000000         jne     0x47aef0
  0047AE31  a110e48900           mov     eax, dword ptr [0x89e410]
  0047AE36  85c0                 test    eax, eax
  0047AE38  0f84b2000000         je      0x47aef0
  0047AE3E  6a00                 push    0
  0047AE40  8bcb                 mov     ecx, ebx
  0047AE42  e8c970fbff           call    0x431f10
  0047AE47  84c0                 test    al, al

### 站点 0047ADED  (窗口 0047AD2D..0047AEAD)
- 精确解码: 893d10e48900 | mov dword ptr [0x89e410], edi
  0047AD2D  83c404               add     esp, 4
  0047AD30  33c0                 xor     eax, eax
  0047AD32  84db                 test    bl, bl
  0047AD34  5f                   pop     edi
  0047AD35  5e                   pop     esi
  0047AD36  5d                   pop     ebp
  0047AD37  5b                   pop     ebx
  0047AD38  0f94c0               sete    al
  0047AD3B  81c408010000         add     esp, 0x108
  0047AD41  c3                   ret     
  0047AD42  90                   nop     
  0047AD43  90                   nop     
  0047AD44  90                   nop     
  0047AD45  90                   nop     
  0047AD46  90                   nop     
  0047AD47  90                   nop     
  0047AD48  90                   nop     
  0047AD49  90                   nop     
  0047AD4A  90                   nop     
  0047AD4B  90                   nop     
  0047AD4C  90                   nop     
  0047AD4D  90                   nop     
  0047AD4E  90                   nop     
  0047AD4F  90                   nop     
  0047AD50  56                   push    esi
  0047AD51  57                   push    edi
  0047AD52  8bf9                 mov     edi, ecx
  0047AD54  6a08                 push    8
  0047AD56  e8bce03400           call    0x7c8e17
  0047AD5B  57                   push    edi
  0047AD5C  8bf0                 mov     esi, eax
  0047AD5E  e8a5a63500           call    0x7d5408
  0047AD63  894604               mov     dword ptr [esi + 4], eax
  0047AD66  c70600000000         mov     dword ptr [esi], 0
  0047AD6C  8b0d10e48900         mov     ecx, dword ptr [0x89e410]
  0047AD72  83c408               add     esp, 8
  0047AD75  85c9                 test    ecx, ecx
  0047AD77  7509                 jne     0x47ad82
  0047AD79  893510e48900         mov     dword ptr [0x89e410], esi
  0047AD7F  5f                   pop     edi
  0047AD80  5e                   pop     esi
  0047AD81  c3                   ret     
  0047AD82  8b01                 mov     eax, dword ptr [ecx]
  0047AD84  85c0                 test    eax, eax
  0047AD86  7408                 je      0x47ad90
  0047AD88  8bc8                 mov     ecx, eax
  0047AD8A  8b01                 mov     eax, dword ptr [ecx]
  0047AD8C  85c0                 test    eax, eax
  0047AD8E  75f8                 jne     0x47ad88
  0047AD90  8931                 mov     dword ptr [ecx], esi
  0047AD92  5f                   pop     edi
  0047AD93  5e                   pop     esi
  0047AD94  c3                   ret     
  0047AD95  90                   nop     
  0047AD96  90                   nop     
  0047AD97  90                   nop     
  0047AD98  90                   nop     
  0047AD99  90                   nop     
  0047AD9A  90                   nop     
  0047AD9B  90                   nop     
  0047AD9C  90                   nop     
  0047AD9D  90                   nop     
  0047AD9E  90                   nop     
  0047AD9F  90                   nop     
  0047ADA0  a114e48900           mov     eax, dword ptr [0x89e414]
  0047ADA5  890d14e48900         mov     dword ptr [0x89e414], ecx
  0047ADAB  a318e48900           mov     dword ptr [0x89e418], eax
  0047ADB0  c3                   ret     
  0047ADB1  90                   nop     
  0047ADB2  90                   nop     
  0047ADB3  90                   nop     
  0047ADB4  90                   nop     
  0047ADB5  90                   nop     
  0047ADB6  90                   nop     
  0047ADB7  90                   nop     
  0047ADB8  90                   nop     
  0047ADB9  90                   nop     
  0047ADBA  90                   nop     
  0047ADBB  90                   nop     
  0047ADBC  90                   nop     
  0047ADBD  90                   nop     
  0047ADBE  90                   nop     
  0047ADBF  90                   nop     
  0047ADC0  56                   push    esi
  0047ADC1  8b3510e48900         mov     esi, dword ptr [0x89e410]
  0047ADC7  85f6                 test    esi, esi
  0047ADC9  742b                 je      0x47adf6
  0047ADCB  57                   push    edi
  0047ADCC  8b4604               mov     eax, dword ptr [esi + 4]
  0047ADCF  8b3e                 mov     edi, dword ptr [esi]
  0047ADD1  85c0                 test    eax, eax
  0047ADD3  7409                 je      0x47adde
  0047ADD5  50                   push    eax
  0047ADD6  e80de63400           call    0x7c93e8
  0047ADDB  83c404               add     esp, 4
  0047ADDE  56                   push    esi
  0047ADDF  e859dd3400           call    0x7c8b3d
  0047ADE4  83c404               add     esp, 4
  0047ADE7  8bf7                 mov     esi, edi
  0047ADE9  85ff                 test    edi, edi
  0047ADEB  75df                 jne     0x47adcc
  0047ADED  893d10e48900         mov     dword ptr [0x89e410], edi
  0047ADF3  5f                   pop     edi
  0047ADF4  5e                   pop     esi
  0047ADF5  c3                   ret     
  0047ADF6  c70510e4890000000000 mov     dword ptr [0x89e410], 0
  0047AE00  5e                   pop     esi
  0047AE01  c3                   ret     
  0047AE02  90                   nop     
  0047AE03  90                   nop     
  0047AE04  90                   nop     
  0047AE05  90                   nop     
  0047AE06  90                   nop     
  0047AE07  90                   nop     
  0047AE08  90                   nop     
  0047AE09  90                   nop     
  0047AE0A  90                   nop     
  0047AE0B  90                   nop     
  0047AE0C  90                   nop     
  0047AE0D  90                   nop     
  0047AE0E  90                   nop     
  0047AE0F  90                   nop     
  0047AE10  8b442404             mov     eax, dword ptr [esp + 4]
  0047AE14  81ec04010000         sub     esp, 0x104
  0047AE1A  53                   push    ebx
  0047AE1B  55                   push    ebp
  0047AE1C  56                   push    esi
  0047AE1D  57                   push    edi
  0047AE1E  8bd9                 mov     ebx, ecx
  0047AE20  50                   push    eax
  0047AE21  e85a70fbff           call    0x431e80
  0047AE26  8a4354               mov     al, byte ptr [ebx + 0x54]
  0047AE29  84c0                 test    al, al
  0047AE2B  0f85bf000000         jne     0x47aef0
  0047AE31  a110e48900           mov     eax, dword ptr [0x89e410]
  0047AE36  85c0                 test    eax, eax
  0047AE38  0f84b2000000         je      0x47aef0
  0047AE3E  6a00                 push    0
  0047AE40  8bcb                 mov     ecx, ebx
  0047AE42  e8c970fbff           call    0x431f10
  0047AE47  84c0                 test    al, al
  0047AE49  0f85a1000000         jne     0x47aef0
  0047AE4F  8b2d10e48900         mov     ebp, dword ptr [0x89e410]
  0047AE55  85ed                 test    ebp, ebp
  0047AE57  7474                 je      0x47aecd
  0047AE59  8b7d04               mov     edi, dword ptr [ebp + 4]
  0047AE5C  83c9ff               or      ecx, 0xffffffff
  0047AE5F  33c0                 xor     eax, eax
  0047AE61  8d542410             lea     edx, [esp + 0x10]
  0047AE65  f2ae                 repne scasb al, byte ptr es:[edi]
  0047AE67  f7d1                 not     ecx
  0047AE69  2bf9                 sub     edi, ecx
  0047AE6B  8bc1                 mov     eax, ecx
  0047AE6D  8bf7                 mov     esi, edi
  0047AE6F  8bfa                 mov     edi, edx
  0047AE71  8d542410             lea     edx, [esp + 0x10]
  0047AE75  c1e902               shr     ecx, 2
  0047AE78  f3a5                 rep movsd dword ptr es:[edi], dword ptr [esi]
  0047AE7A  8bc8                 mov     ecx, eax
  0047AE7C  33c0                 xor     eax, eax
  0047AE7E  83e103               and     ecx, 3
  0047AE81  f3a4                 rep movsb byte ptr es:[edi], byte ptr [esi]
  0047AE83  8bbc2418010000       mov     edi, dword ptr [esp + 0x118]
  0047AE8A  83c9ff               or      ecx, 0xffffffff
  0047AE8D  f2ae                 repne scasb al, byte ptr es:[edi]
  0047AE8F  f7d1                 not     ecx
  0047AE91  2bf9                 sub     edi, ecx
  0047AE93  8bf7                 mov     esi, edi
  0047AE95  8bfa                 mov     edi, edx
  0047AE97  8bd1                 mov     edx, ecx
  0047AE99  83c9ff               or      ecx, 0xffffffff
  0047AE9C  f2ae                 repne scasb al, byte ptr es:[edi]
  0047AE9E  8bca                 mov     ecx, edx
  0047AEA0  4f                   dec     edi
  0047AEA1  c1e902               shr     ecx, 2
  0047AEA4  f3a5                 rep movsd dword ptr es:[edi], dword ptr [esi]
  0047AEA6  8bca                 mov     ecx, edx
  0047AEA8  8d442410             lea     eax, [esp + 0x10]
  0047AEAC  83e103               and     ecx, 3
  0047AEAF  50                   push    eax
  0047AEB0  f3a4                 rep movsb byte ptr es:[edi], byte ptr [esi]
  0047AEB2  8bcb                 mov     ecx, ebx
  0047AEB4  e8c76ffbff           call    0x431e80
  0047AEB9  6a00                 push    0
  0047AEBB  8bcb                 mov     ecx, ebx

### 站点 0047ADF6  (窗口 0047AD36..0047AEB6)
- 精确解码: c70510e4890000000000 | mov dword ptr [0x89e410], 0
  0047AD36  5d                   pop     ebp
  0047AD37  5b                   pop     ebx
  0047AD38  0f94c0               sete    al
  0047AD3B  81c408010000         add     esp, 0x108
  0047AD41  c3                   ret     
  0047AD42  90                   nop     
  0047AD43  90                   nop     
  0047AD44  90                   nop     
  0047AD45  90                   nop     
  0047AD46  90                   nop     
  0047AD47  90                   nop     
  0047AD48  90                   nop     
  0047AD49  90                   nop     
  0047AD4A  90                   nop     
  0047AD4B  90                   nop     
  0047AD4C  90                   nop     
  0047AD4D  90                   nop     
  0047AD4E  90                   nop     
  0047AD4F  90                   nop     
  0047AD50  56                   push    esi
  0047AD51  57                   push    edi
  0047AD52  8bf9                 mov     edi, ecx
  0047AD54  6a08                 push    8
  0047AD56  e8bce03400           call    0x7c8e17
  0047AD5B  57                   push    edi
  0047AD5C  8bf0                 mov     esi, eax
  0047AD5E  e8a5a63500           call    0x7d5408
  0047AD63  894604               mov     dword ptr [esi + 4], eax
  0047AD66  c70600000000         mov     dword ptr [esi], 0
  0047AD6C  8b0d10e48900         mov     ecx, dword ptr [0x89e410]
  0047AD72  83c408               add     esp, 8
  0047AD75  85c9                 test    ecx, ecx
  0047AD77  7509                 jne     0x47ad82
  0047AD79  893510e48900         mov     dword ptr [0x89e410], esi
  0047AD7F  5f                   pop     edi
  0047AD80  5e                   pop     esi
  0047AD81  c3                   ret     
  0047AD82  8b01                 mov     eax, dword ptr [ecx]
  0047AD84  85c0                 test    eax, eax
  0047AD86  7408                 je      0x47ad90
  0047AD88  8bc8                 mov     ecx, eax
  0047AD8A  8b01                 mov     eax, dword ptr [ecx]
  0047AD8C  85c0                 test    eax, eax
  0047AD8E  75f8                 jne     0x47ad88
  0047AD90  8931                 mov     dword ptr [ecx], esi
  0047AD92  5f                   pop     edi
  0047AD93  5e                   pop     esi
  0047AD94  c3                   ret     
  0047AD95  90                   nop     
  0047AD96  90                   nop     
  0047AD97  90                   nop     
  0047AD98  90                   nop     
  0047AD99  90                   nop     
  0047AD9A  90                   nop     
  0047AD9B  90                   nop     
  0047AD9C  90                   nop     
  0047AD9D  90                   nop     
  0047AD9E  90                   nop     
  0047AD9F  90                   nop     
  0047ADA0  a114e48900           mov     eax, dword ptr [0x89e414]
  0047ADA5  890d14e48900         mov     dword ptr [0x89e414], ecx
  0047ADAB  a318e48900           mov     dword ptr [0x89e418], eax
  0047ADB0  c3                   ret     
  0047ADB1  90                   nop     
  0047ADB2  90                   nop     
  0047ADB3  90                   nop     
  0047ADB4  90                   nop     
  0047ADB5  90                   nop     
  0047ADB6  90                   nop     
  0047ADB7  90                   nop     
  0047ADB8  90                   nop     
  0047ADB9  90                   nop     
  0047ADBA  90                   nop     
  0047ADBB  90                   nop     
  0047ADBC  90                   nop     
  0047ADBD  90                   nop     
  0047ADBE  90                   nop     
  0047ADBF  90                   nop     
  0047ADC0  56                   push    esi
  0047ADC1  8b3510e48900         mov     esi, dword ptr [0x89e410]
  0047ADC7  85f6                 test    esi, esi
  0047ADC9  742b                 je      0x47adf6
  0047ADCB  57                   push    edi
  0047ADCC  8b4604               mov     eax, dword ptr [esi + 4]
  0047ADCF  8b3e                 mov     edi, dword ptr [esi]
  0047ADD1  85c0                 test    eax, eax
  0047ADD3  7409                 je      0x47adde
  0047ADD5  50                   push    eax
  0047ADD6  e80de63400           call    0x7c93e8
  0047ADDB  83c404               add     esp, 4
  0047ADDE  56                   push    esi
  0047ADDF  e859dd3400           call    0x7c8b3d
  0047ADE4  83c404               add     esp, 4
  0047ADE7  8bf7                 mov     esi, edi
  0047ADE9  85ff                 test    edi, edi
  0047ADEB  75df                 jne     0x47adcc
  0047ADED  893d10e48900         mov     dword ptr [0x89e410], edi
  0047ADF3  5f                   pop     edi
  0047ADF4  5e                   pop     esi
  0047ADF5  c3                   ret     
  0047ADF6  c70510e4890000000000 mov     dword ptr [0x89e410], 0
  0047AE00  5e                   pop     esi
  0047AE01  c3                   ret     
  0047AE02  90                   nop     
  0047AE03  90                   nop     
  0047AE04  90                   nop     
  0047AE05  90                   nop     
  0047AE06  90                   nop     
  0047AE07  90                   nop     
  0047AE08  90                   nop     
  0047AE09  90                   nop     
  0047AE0A  90                   nop     
  0047AE0B  90                   nop     
  0047AE0C  90                   nop     
  0047AE0D  90                   nop     
  0047AE0E  90                   nop     
  0047AE0F  90                   nop     
  0047AE10  8b442404             mov     eax, dword ptr [esp + 4]
  0047AE14  81ec04010000         sub     esp, 0x104
  0047AE1A  53                   push    ebx
  0047AE1B  55                   push    ebp
  0047AE1C  56                   push    esi
  0047AE1D  57                   push    edi
  0047AE1E  8bd9                 mov     ebx, ecx
  0047AE20  50                   push    eax
  0047AE21  e85a70fbff           call    0x431e80
  0047AE26  8a4354               mov     al, byte ptr [ebx + 0x54]
  0047AE29  84c0                 test    al, al
  0047AE2B  0f85bf000000         jne     0x47aef0
  0047AE31  a110e48900           mov     eax, dword ptr [0x89e410]
  0047AE36  85c0                 test    eax, eax
  0047AE38  0f84b2000000         je      0x47aef0
  0047AE3E  6a00                 push    0
  0047AE40  8bcb                 mov     ecx, ebx
  0047AE42  e8c970fbff           call    0x431f10
  0047AE47  84c0                 test    al, al
  0047AE49  0f85a1000000         jne     0x47aef0
  0047AE4F  8b2d10e48900         mov     ebp, dword ptr [0x89e410]
  0047AE55  85ed                 test    ebp, ebp
  0047AE57  7474                 je      0x47aecd
  0047AE59  8b7d04               mov     edi, dword ptr [ebp + 4]
  0047AE5C  83c9ff               or      ecx, 0xffffffff
  0047AE5F  33c0                 xor     eax, eax
  0047AE61  8d542410             lea     edx, [esp + 0x10]
  0047AE65  f2ae                 repne scasb al, byte ptr es:[edi]
  0047AE67  f7d1                 not     ecx
  0047AE69  2bf9                 sub     edi, ecx
  0047AE6B  8bc1                 mov     eax, ecx
  0047AE6D  8bf7                 mov     esi, edi
  0047AE6F  8bfa                 mov     edi, edx
  0047AE71  8d542410             lea     edx, [esp + 0x10]
  0047AE75  c1e902               shr     ecx, 2
  0047AE78  f3a5                 rep movsd dword ptr es:[edi], dword ptr [esi]
  0047AE7A  8bc8                 mov     ecx, eax
  0047AE7C  33c0                 xor     eax, eax
  0047AE7E  83e103               and     ecx, 3
  0047AE81  f3a4                 rep movsb byte ptr es:[edi], byte ptr [esi]
  0047AE83  8bbc2418010000       mov     edi, dword ptr [esp + 0x118]
  0047AE8A  83c9ff               or      ecx, 0xffffffff
  0047AE8D  f2ae                 repne scasb al, byte ptr es:[edi]
  0047AE8F  f7d1                 not     ecx
  0047AE91  2bf9                 sub     edi, ecx
  0047AE93  8bf7                 mov     esi, edi
  0047AE95  8bfa                 mov     edi, edx
  0047AE97  8bd1                 mov     edx, ecx
  0047AE99  83c9ff               or      ecx, 0xffffffff
  0047AE9C  f2ae                 repne scasb al, byte ptr es:[edi]
  0047AE9E  8bca                 mov     ecx, edx
  0047AEA0  4f                   dec     edi
  0047AEA1  c1e902               shr     ecx, 2
  0047AEA4  f3a5                 rep movsd dword ptr es:[edi], dword ptr [esi]
  0047AEA6  8bca                 mov     ecx, edx
  0047AEA8  8d442410             lea     eax, [esp + 0x10]
  0047AEAC  83e103               and     ecx, 3
  0047AEAF  50                   push    eax
  0047AEB0  f3a4                 rep movsb byte ptr es:[edi], byte ptr [esi]
  0047AEB2  8bcb                 mov     ecx, ebx
  0047AEB4  e8c76ffbff           call    0x431e80
  0047AEB9  6a00                 push    0
  0047AEBB  8bcb                 mov     ecx, ebx
  0047AEBD  e84e70fbff           call    0x431f10
  0047AEC2  84c0                 test    al, al
  0047AEC4  7516                 jne     0x47aedc

## 0x47AAEE / 0x47ADF6 所在函数边界估计与至最近 ret 字节
- 0047AAEE: 前向最近 ret = 0047AABA (c20400) 距离 0x34（属前序例程 0047AAB0..0047AABD，非本函数）
  - 真正函数入口连续前缀 = 0047AAC0 `push esi`，0047AAC1 `mov esi,[0x89e410]`；0047AAEE 之前无 ret
  - 后向最近 ret = 0047AB26 (c3) 距离 0x38，但该 ret 属下一函数 0047AB10 的 `test ecx,ecx` 分支
  - 实测函数体边界 = [0047AAC0, 0047AB10)；0047AAEE 到本函数实际 ret（jmp 0047AB10 尾跳转）距离 0x22
  - 0047AAEE 所在分支：0047AAC1 `mov esi,[head]` → test/je 空表跳 0047AAEE；非空路径沿 0047AACC `mov eax,[esi+4]` / 0047AACF `mov edi,[esi]` 释放节点后回边，edi 归零落到 0047AAEE 写零；0047AAF8 `mov ecx,0x89e41c` → jmp 0047AB10
- 0047ADF6: 前向最近 ret = 0047ADF5 (c3) 距离 0x1（此为同函数非空路径的出口；写零在其后的空表分支）
  - 真正函数入口连续前缀 = 0047ADC0 `push esi`，0047ADC1 `mov esi,[0x89e410]`
  - 后向最近 ret = 0047AE01 (c3) 距离 0xb，属本函数空表分支出口
  - 实测函数体边界 = [0047ADC0, 0047AE02)；0047ADF6 到最近 ret(0047AE01) 距离 0xb
  - 0047ADF6 所在分支：0047ADC1 `mov esi,[head]` → test/je 空表跳 0047ADF6；非空路径沿 0047ADCC `mov eax,[esi+4]` / 0047ADCF `mov edi,[esi]` 释放节点后回边，edi 归零落到 0047ADED `mov [head],edi` → pop esi/edi → ret；0047ADF6 是同函数另一出口的 `mov [head],0`
  - 两函数结构逐字节同构（同样的 add esp,4 / test edi,edi / jne 释放回边），仅在 0047AAEE 分支尾多 `mov ecx,0x89e41c` 并 jmp 到下一函数；0047ADF6 分支直接 pop/ret

## 链指针读出/写入点与字段偏移列表（全 .text 对 0x89E410 的直接引用）
- 0047AAC1 READ  8b3510e48900         mov esi, dword ptr [0x89e410]
- 0047AAEE WRITE c70510e4890000000000 mov dword ptr [0x89e410], 0
- 0047AC8B READ  8b0d10e48900         mov ecx, dword ptr [0x89e410]
- 0047AC98 WRITE 893510e48900         mov dword ptr [0x89e410], esi
- 0047ACE9 READ  8b0d10e48900         mov ecx, dword ptr [0x89e410]
- 0047ACF6 WRITE 893510e48900         mov dword ptr [0x89e410], esi
- 0047AD6C READ  8b0d10e48900         mov ecx, dword ptr [0x89e410]
- 0047AD79 WRITE 893510e48900         mov dword ptr [0x89e410], esi
- 0047ADC1 READ  8b3510e48900         mov esi, dword ptr [0x89e410]
- 0047ADED WRITE 893d10e48900         mov dword ptr [0x89e410], edi
- 0047ADF6 WRITE c70510e4890000000000 mov dword ptr [0x89e410], 0
- 0047AE31 READ  a110e48900           mov eax, dword ptr [0x89e410]
- 0047AE4F READ  8b2d10e48900         mov ebp, dword ptr [0x89e410]
- 0047B020 READ  8b1d10e48900         mov ebx, dword ptr [0x89e410]
- 0052C3A8 READ  a110e48900           mov eax, dword ptr [0x89e410]

## 写站点邻域字段偏移（每个站点 ±0x20 内 [reg+off] 形态）
- 0047AAEE:
- 0047AC98:
  - 0047AC85 mov     dword ptr [esi], 0
  - 0047ACA0 mov     eax, dword ptr [ecx]
  - 0047ACA8 mov     eax, dword ptr [ecx]
  - 0047ACB0 movsx   ecx, byte ptr [esp + 0x14]
- 0047ACF6:
  - 0047ACD6 lea     eax, [esp + 0x18]
  - 0047ACE3 mov     dword ptr [esi], 0
  - 0047ACFE mov     eax, dword ptr [ecx]
  - 0047AD06 mov     eax, dword ptr [ecx]
  - 0047AD0C mov     dword ptr [ecx], esi
- 0047AD79:
  - 0047AD66 mov     dword ptr [esi], 0
  - 0047AD82 mov     eax, dword ptr [ecx]
  - 0047AD8A mov     eax, dword ptr [ecx]
  - 0047AD90 mov     dword ptr [ecx], esi
- 0047ADED:
- 0047ADF6:

## E8 直调交叉引用计数（六个 ±0xC0 窗口）
- 0047AAEE: E8 直调 6 处0047AA33->0x431b20, 0047AAB5->0x431f70, 0047AAD6->0x7c93e8, 0047AADF->0x7c8b3d, 0047AB2B->0x7d5408, 0047AB98->0x7c9cc2
  - 其中指向 0x431B80: 0
- 0047AC98: E8 直调 11 处0047AC33->0x7ca610, 0047AC54->0x4a80d0, 0047AC71->0x7c8e17, 0047AC7D->0x7d5408, 0047ACC1->0x4a80d0, 0047ACCF->0x7c8e17, 0047ACDB->0x7d5408, 0047AD15->0x7c9cc2, 0047AD28->0x7c93e8, 0047AD56->0x7c8e17, 0047AD5E->0x7d5408
  - 其中指向 0x431B80: 0
- 0047ACF6: E8 直调 10 处0047AC54->0x4a80d0, 0047AC71->0x7c8e17, 0047AC7D->0x7d5408, 0047ACC1->0x4a80d0, 0047ACCF->0x7c8e17, 0047ACDB->0x7d5408, 0047AD15->0x7c9cc2, 0047AD28->0x7c93e8, 0047AD56->0x7c8e17, 0047AD5E->0x7d5408
  - 其中指向 0x431B80: 0
- 0047AD79: E8 直调 11 处0047ACC1->0x4a80d0, 0047ACCF->0x7c8e17, 0047ACDB->0x7d5408, 0047AD15->0x7c9cc2, 0047AD28->0x7c93e8, 0047AD56->0x7c8e17, 0047AD5E->0x7d5408, 0047ADD6->0x7c93e8, 0047ADDF->0x7c8b3d, 0047AE21->0x431e80, 0047AE42->0x431f10
  - 其中指向 0x431B80: 0
- 0047ADED: E8 直调 7 处0047AD56->0x7c8e17, 0047AD5E->0x7d5408, 0047ADD6->0x7c93e8, 0047ADDF->0x7c8b3d, 0047AE21->0x431e80, 0047AE42->0x431f10, 0047AEB4->0x431e80
  - 其中指向 0x431B80: 0
- 0047ADF6: E8 直调 8 处0047AD56->0x7c8e17, 0047AD5E->0x7d5408, 0047ADD6->0x7c93e8, 0047ADDF->0x7c8b3d, 0047AE21->0x431e80, 0047AE42->0x431f10, 0047AEB4->0x431e80, 0047AEBD->0x431f10
  - 其中指向 0x431B80: 0
- 合计 E8 直调 = 53; 指向 0x431B80 = 0

## 结论（仅静态字节事实，不做运行期推断）

### 实测判据汇总
- 0x47AAEE 写零解码: c70510e4890000000000 | mov dword ptr [0x89e410], 0
- 0x47ADF6 写零解码: c70510e4890000000000 | mov dword ptr [0x89e410], 0
- 编码与字段偏移完全一致（C7 05 + disp32 0x89E410 + imm32 0），同为对全局槽 0x89E410 写 0。
- 两写零点相距 0x308；分属两个不同的函数体：[0047AAC0,0047AB10) 与 [0047ADC0,0047AE02)，各自有独立 ret（0047AAEE 所在函数经 0047AAFE jmp 0047AB10 尾跳；0047ADF6 所在函数在 0047AE01 ret）。→ 不是"同一函数相邻 push/pop 分支"。
- 两个函数逐字节同构：均以 0047AAC1/0047ADC1 `mov esi,[0x89e410]` 读头 → test/je 空表直达写零 → 非空路径走 0047AACC/AACF（或 ADCC/ADCF）`mov eax,[esi+4]` / `mov edi,[esi]` → call 0x7c93e8 释放串 → call 0x7c8b3d 释放节点 → edi 归零回边 → 落到 head:=0。即两条写零路径都是"遍历并释放全链表后置 head=0"的清表操作，而非互逆的 push/head 与 pop/head。
- 全 15 处引用中不存在 `mov [0x89e410],eax`：写来源只有 esi(3)/edi(1)/imm0(2)；读目的为 esi/ecx/eax/ebp/ebx。真正的链入写是 0047AC98 / 0047ACF6 / 0047AD79 的 `mov [head],esi`，链出写是 0047ADED 的 `mov [head],edi`（edi=[esi]，即 next）；写零点±0x20 内无 [reg+off] 字段访问（字段 [esi]/[esi+4] 在写零前 0x22 处）。→ 未出现 H1 要求的 mov [head],eax / mov eax,[head] 互逆字节模式。
- 六个窗口内 E8 直调 0x431B80 计数 = 0；出现的是 0x7c8e17（0047AC71/ACCF/AD56，即 R431 已定型的 push-1 分配 thunk）、0x7c8b3d、0x7c93e8、0x431e80、0x431f10、0x431f20/0x431f70 等。

### 假设裁定
- H1（配对成立）：**否证**。两写零不在同一函数相邻 push/pop 分支；无 mov [head],eax 与 mov eax,[head] 互逆链操作；两者均为同构的清表置零，而非一入一出。
- H2（非配对）：**就"两写零是 push/head 与 pop/head 配对"这一命题成立**。两处在不同 control flow（两个不同函数、不同 ret 出口），写零偏移虽一致但都只是 head:=NULL 的清表尾声；不能把这两条写零升格为成对的 push/pop head 操作。
- H3（静态不可判）：**对"0x89E410 是否就是 0x431b80 调用族共用链表头"保留**。本轮六个窗口无 0x431B80 直调证据，跨函数共享与运行期对象类型无法由字节确定。

### 对开局问题的直接回答
1. 0x89E410 在 CD 路径处理函数中确为一条对象链表的头：0047AAC1/0047ADC1 读头入 esi，[esi] 作为 next 链遍历（edi=[esi]），[esi+4] 为随节点释放的串指针，节点经 0x7c8b3d 释放；链入/链出写分别为 0047AC98/ACF6/AD79（head<-esi）与 0047ADED（head<-edi=next）。此结论限于本轮窗口内的静态字节，不外推到 0x431b80 调用族。
2. 0x47AAEE 写 0 与 0x47ADF6 写 0 **不是** push/head 与 pop/head 成对操作：它们是两个同构清表函数各自的 head:=0 清表尾声；成对的入表/出表写实际是 0047AC98/ACF6/AD79 与 0047ADED。故按卡片判据取 H2（对配对命题）+ H3（对 0x431b80 共用性保留）。

## 仍缺证据
- 0x89E410 的初始化点及是否被多链表共用未在本轮范围（禁止扩大切片）。
- 运行期对象类型与 next/prev 字段语义不可由静态字节确定。
- 0x431B80 调用族与 0x89E410 链头的直接数据通路未在本轮窗口内出现 E8 直调证据（见上计数）。
