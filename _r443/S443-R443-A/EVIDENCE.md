# S443-R443-A EVIDENCE (raw one-shot output)

```text
=== S443-R443-A ONE-SHOT STATIC EVIDENCE (v2) ===
EXE: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe ; size=4825360
SHA256 measured : 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
SHA256 expected : 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
SHA256 MATCH    : True

--- A. R442 anchors byte-level ---
0x7D02BE expect=a1908bb700 measured=a1908bb700 MATCH=True
0x7D02CB expect=8b0d888bb700 measured=8b0d888bb700 MATCH=True
0x7D02D9 expect=03480c measured=03480c MATCH=True
0x7D02FA expect=095008 measured=095008 MATCH=True
0x7D030B expect=83a488c400000000 measured=83a488c400000000 MATCH=True

--- B. Boundary bytes ---
card-VA-16     @0x7D02A0: 008d4ee0ba00000080d3ea09108b4510
card-VA+0      @0x7D02B0: 8903894418fc6a01585f5e5bc9c3a190
true-entry-16  @0x7D02AE: 45108903894418fc6a01585f5e5bc9c3
true-entry+0   @0x7D02BE: a1908bb70085c00f84c30000008b0d88
ret-8          @0x7D0386: 008325908bb70000
ret            @0x7D038E: c3558bec81ec3c01
ret+8          @0x7D0396: 0000a1948bb70053
ret+16         @0x7D039E: 56578d0480c1e002

--- C. Capstone detail=True bounded 0x100 @ 0x7D02B0 ---
instruction count=73
VA       bytes            mnemonic  op_str                                 R/W
0x7D02B0 8903               mov       dword ptr [ebx], eax               R:               W:
0x7D02B2 894418fc           mov       dword ptr [eax + ebx - 4], eax     R:               W:
0x7D02B6 6a01               push      1                                  R:esp            W:esp
0x7D02B8 58                 pop       eax                                R:esp            W:esp
0x7D02B9 5f                 pop       edi                                R:esp            W:esp
0x7D02BA 5e                 pop       esi                                R:esp            W:esp
0x7D02BB 5b                 pop       ebx                                R:esp            W:esp
0x7D02BC c9                 leave                                        R:ebp,esp        W:ebp,esp
0x7D02BD c3                 ret                                          R:esp            W:esp
0x7D02BE a1908bb700         mov       eax, dword ptr [0xb78b90]          R:               W:
0x7D02C3 85c0               test      eax, eax                           R:               W:eflags
0x7D02C5 0f84c3000000       je        0x7d038e                           R:eflags         W:
0x7D02CB 8b0d888bb700       mov       ecx, dword ptr [0xb78b88]          R:               W:
0x7D02D1 6800400000         push      0x4000                             R:esp            W:esp
0x7D02D6 c1e10f             shl       ecx, 0xf                           R:               W:eflags
0x7D02D9 03480c             add       ecx, dword ptr [eax + 0xc]         R:               W:eflags
0x7D02DC 6800800000         push      0x8000                             R:esp            W:esp
0x7D02E1 51                 push      ecx                                R:esp            W:esp
0x7D02E2 ff1590127e00       call      dword ptr [0x7e1290]               R:esp            W:esp
0x7D02E8 8b0d888bb700       mov       ecx, dword ptr [0xb78b88]          R:               W:
0x7D02EE a1908bb700         mov       eax, dword ptr [0xb78b90]          R:               W:
0x7D02F3 ba00000080         mov       edx, 0x80000000                    R:               W:
0x7D02F8 d3ea               shr       edx, cl                            R:cl             W:eflags
0x7D02FA 095008             or        dword ptr [eax + 8], edx           R:               W:eflags
0x7D02FD a1908bb700         mov       eax, dword ptr [0xb78b90]          R:               W:
0x7D0302 8b0d888bb700       mov       ecx, dword ptr [0xb78b88]          R:               W:
0x7D0308 8b4010             mov       eax, dword ptr [eax + 0x10]        R:               W:
0x7D030B 83a488c400000000   and       dword ptr [eax + ecx*4 + 0xc4], 0  R:               W:eflags
0x7D0313 a1908bb700         mov       eax, dword ptr [0xb78b90]          R:               W:
0x7D0318 8b4010             mov       eax, dword ptr [eax + 0x10]        R:               W:
0x7D031B fe4843             dec       byte ptr [eax + 0x43]              R:               W:eflags
0x7D031E a1908bb700         mov       eax, dword ptr [0xb78b90]          R:               W:
0x7D0323 8b4810             mov       ecx, dword ptr [eax + 0x10]        R:               W:
0x7D0326 80794300           cmp       byte ptr [ecx + 0x43], 0           R:               W:eflags
0x7D032A 7509               jne       0x7d0335                           R:eflags         W:
0x7D032C 836004fe           and       dword ptr [eax + 4], 0xfffffffe    R:               W:eflags
0x7D0330 a1908bb700         mov       eax, dword ptr [0xb78b90]          R:               W:
0x7D0335 837808ff           cmp       dword ptr [eax + 8], -1            R:               W:eflags
0x7D0339 754c               jne       0x7d0387                           R:eflags         W:
0x7D033B 833d948bb70001     cmp       dword ptr [0xb78b94], 1            R:               W:eflags
0x7D0342 7e43               jle       0x7d0387                           R:eflags         W:
0x7D0344 ff7010             push      dword ptr [eax + 0x10]             R:esp            W:esp
0x7D0347 6a00               push      0                                  R:esp            W:esp
0x7D0349 ff359c8bb700       push      dword ptr [0xb78b9c]               R:esp            W:esp
0x7D034F ff157c127e00       call      dword ptr [0x7e127c]               R:esp            W:esp
0x7D0355 a1948bb700         mov       eax, dword ptr [0xb78b94]          R:               W:
0x7D035A 8b15988bb700       mov       edx, dword ptr [0xb78b98]          R:               W:
0x7D0360 8d0480             lea       eax, [eax + eax*4]                 R:               W:
0x7D0363 c1e002             shl       eax, 2                             R:               W:eflags
0x7D0366 8bc8               mov       ecx, eax                           R:               W:
0x7D0368 a1908bb700         mov       eax, dword ptr [0xb78b90]          R:               W:
0x7D036D 2bc8               sub       ecx, eax                           R:               W:eflags
0x7D036F 8d4c11ec           lea       ecx, [ecx + edx - 0x14]            R:               W:
0x7D0373 51                 push      ecx                                R:esp            W:esp
0x7D0374 8d4814             lea       ecx, [eax + 0x14]                  R:               W:
0x7D0377 51                 push      ecx                                R:esp            W:esp
0x7D0378 50                 push      eax                                R:esp            W:esp
0x7D0379 e8129dffff         call      0x7ca090                           R:esp,eip        W:esp
0x7D037E 83c40c             add       esp, 0xc                           R:               W:eflags
0x7D0381 ff0d948bb700       dec       dword ptr [0xb78b94]               R:               W:eflags
0x7D0387 8325908bb70000     and       dword ptr [0xb78b90], 0            R:               W:eflags
0x7D038E c3                 ret                                          R:esp            W:esp
0x7D038F 55                 push      ebp                                R:esp            W:esp
0x7D0390 8bec               mov       ebp, esp                           R:               W:
0x7D0392 81ec3c010000       sub       esp, 0x13c                         R:               W:eflags
0x7D0398 a1948bb700         mov       eax, dword ptr [0xb78b94]          R:               W:
0x7D039D 53                 push      ebx                                R:esp            W:esp
0x7D039E 56                 push      esi                                R:esp            W:esp
0x7D039F 57                 push      edi                                R:esp            W:esp
0x7D03A0 8d0480             lea       eax, [eax + eax*4]                 R:               W:
0x7D03A3 c1e002             shl       eax, 2                             R:               W:eflags
0x7D03A6 50                 push      eax                                R:esp            W:esp
0x7D03A7 ff35988bb700       push      dword ptr [0xb78b98]               R:esp            W:esp

--- D. Per-instruction operands 0x7D02B0..0x7D02D9 ---
0x7D02B0 8903               mov      dword ptr [ebx], eax           | T3:disp=0x0 ; T1:eax
0x7D02B2 894418fc           mov      dword ptr [eax + ebx - 4], eax | T3:disp=-0x4 ; T1:eax
0x7D02B6 6a01               push     1                              | T2:0x1
0x7D02B8 58                 pop      eax                            | T1:eax
0x7D02B9 5f                 pop      edi                            | T1:edi
0x7D02BA 5e                 pop      esi                            | T1:esi
0x7D02BB 5b                 pop      ebx                            | T1:ebx
0x7D02BC c9                 leave                                   | 
0x7D02BD c3                 ret                                     | 
0x7D02BE a1908bb700         mov      eax, dword ptr [0xb78b90]      | T1:eax ; T3:disp=0xb78b90
0x7D02C3 85c0               test     eax, eax                       | T1:eax ; T1:eax
0x7D02C5 0f84c3000000       je       0x7d038e                       | T2:0x7d038e
0x7D02CB 8b0d888bb700       mov      ecx, dword ptr [0xb78b88]      | T1:ecx ; T3:disp=0xb78b88
0x7D02D1 6800400000         push     0x4000                         | T2:0x4000
0x7D02D6 c1e10f             shl      ecx, 0xf                       | T1:ecx ; T2:0xf
0x7D02D9 03480c             add      ecx, dword ptr [eax + 0xc]     | T1:ecx ; T3:disp=0xc

--- E. EAX/ECX definition tracking (writes marked *) ---
0x7D02B0  EAX  ECX   mov      dword ptr [ebx], eax             8903
0x7D02B2  EAX  ECX   mov      dword ptr [eax + ebx - 4], eax   894418fc
0x7D02B6  EAX  ECX   push     1                                6a01
0x7D02B8  EAX  ECX   pop      eax                              58
0x7D02B9  EAX  ECX   pop      edi                              5f
0x7D02BA  EAX  ECX   pop      esi                              5e
0x7D02BB  EAX  ECX   pop      ebx                              5b
0x7D02BC  EAX  ECX   leave                                     c9
0x7D02BD  EAX  ECX   ret                                       c3
0x7D02BE  EAX  ECX   mov      eax, dword ptr [0xb78b90]        a1908bb700
0x7D02C3  EAX  ECX   test     eax, eax                         85c0
0x7D02C5  EAX  ECX   je       0x7d038e                         0f84c3000000
0x7D02CB  EAX  ECX   mov      ecx, dword ptr [0xb78b88]        8b0d888bb700
0x7D02D1  EAX  ECX   push     0x4000                           6800400000
0x7D02D6  EAX  ECX   shl      ecx, 0xf                         c1e10f
0x7D02D9  EAX  ECX   add      ecx, dword ptr [eax + 0xc]       03480c
0x7D02DC  EAX  ECX   push     0x8000                           6800800000
0x7D02E1  EAX  ECX   push     ecx                              51
0x7D02E2  EAX  ECX   call     dword ptr [0x7e1290]             ff1590127e00
0x7D02E8  EAX  ECX   mov      ecx, dword ptr [0xb78b88]        8b0d888bb700
0x7D02EE  EAX  ECX   mov      eax, dword ptr [0xb78b90]        a1908bb700
0x7D02F3  EAX  ECX   mov      edx, 0x80000000                  ba00000080
0x7D02F8  EAX  ECX   shr      edx, cl                          d3ea
0x7D02FA  EAX  ECX   or       dword ptr [eax + 8], edx         095008
0x7D02FD  EAX  ECX   mov      eax, dword ptr [0xb78b90]        a1908bb700
0x7D0302  EAX  ECX   mov      ecx, dword ptr [0xb78b88]        8b0d888bb700
0x7D0308  EAX  ECX   mov      eax, dword ptr [eax + 0x10]      8b4010
0x7D030B  EAX  ECX   and      dword ptr [eax + ecx*4 + 0xc4], 0 83a488c400000000
0x7D0313  EAX  ECX   mov      eax, dword ptr [0xb78b90]        a1908bb700
0x7D0318  EAX  ECX   mov      eax, dword ptr [eax + 0x10]      8b4010
0x7D031B  EAX  ECX   dec      byte ptr [eax + 0x43]            fe4843
0x7D031E  EAX  ECX   mov      eax, dword ptr [0xb78b90]        a1908bb700
0x7D0323  EAX  ECX   mov      ecx, dword ptr [eax + 0x10]      8b4810
0x7D0326  EAX  ECX   cmp      byte ptr [ecx + 0x43], 0         80794300
0x7D032A  EAX  ECX   jne      0x7d0335                         7509
0x7D032C  EAX  ECX   and      dword ptr [eax + 4], 0xfffffffe  836004fe
0x7D0330  EAX  ECX   mov      eax, dword ptr [0xb78b90]        a1908bb700
0x7D0335  EAX  ECX   cmp      dword ptr [eax + 8], -1          837808ff
0x7D0339  EAX  ECX   jne      0x7d0387                         754c
0x7D033B  EAX  ECX   cmp      dword ptr [0xb78b94], 1          833d948bb70001
0x7D0342  EAX  ECX   jle      0x7d0387                         7e43
0x7D0344  EAX  ECX   push     dword ptr [eax + 0x10]           ff7010
0x7D0347  EAX  ECX   push     0                                6a00
0x7D0349  EAX  ECX   push     dword ptr [0xb78b9c]             ff359c8bb700
0x7D034F  EAX  ECX   call     dword ptr [0x7e127c]             ff157c127e00
0x7D0355  EAX  ECX   mov      eax, dword ptr [0xb78b94]        a1948bb700
0x7D035A  EAX  ECX   mov      edx, dword ptr [0xb78b98]        8b15988bb700
0x7D0360  EAX  ECX   lea      eax, [eax + eax*4]               8d0480
0x7D0363  EAX  ECX   shl      eax, 2                           c1e002
0x7D0366  EAX  ECX   mov      ecx, eax                         8bc8
0x7D0368  EAX  ECX   mov      eax, dword ptr [0xb78b90]        a1908bb700
0x7D036D  EAX  ECX   sub      ecx, eax                         2bc8
0x7D036F  EAX  ECX   lea      ecx, [ecx + edx - 0x14]          8d4c11ec
0x7D0373  EAX  ECX   push     ecx                              51
0x7D0374  EAX  ECX   lea      ecx, [eax + 0x14]                8d4814
0x7D0377  EAX  ECX   push     ecx                              51
0x7D0378  EAX  ECX   push     eax                              50
0x7D0379  EAX  ECX   call     0x7ca090                         e8129dffff
0x7D037E  EAX  ECX   add      esp, 0xc                         83c40c
0x7D0381  EAX  ECX   dec      dword ptr [0xb78b94]             ff0d948bb700
0x7D0387  EAX  ECX   and      dword ptr [0xb78b90], 0          8325908bb70000
0x7D038E  EAX  ECX   ret                                       c3
ret instructions in window: 0x7D02BD(c3), 0x7D038E(c3)
first 12 instructions (boundary check):
  0x7D02B0 8903 dword ptr [ebx], eax
  0x7D02B2 894418fc dword ptr [eax + ebx - 4], eax
  0x7D02B6 6a01 1
  0x7D02B8 58 eax
  0x7D02B9 5f edi
  0x7D02BA 5e esi
  0x7D02BB 5b ebx
  0x7D02BC c9 
  0x7D02BD c3 
  0x7D02BE a1908bb700 eax, dword ptr [0xb78b90]
  0x7D02C3 85c0 eax, eax
  0x7D02C5 0f84c3000000 0x7d038e
post-ret-0x7D038E instructions: 0x7D038F 55 ebp, 0x7D0390 8bec ebp, esp, 0x7D0392 81ec3c010000 esp, 0x13c, 0x7D0398 a1948bb700 eax, dword ptr [0xb78b94], 0x7D039D 53 ebx, 0x7D039E 56 esi, 0x7D039F 57 edi, 0x7D03A0 8d0480 eax, [eax + eax*4], 0x7D03A3 c1e002 eax, 2, 0x7D03A6 50 eax, 0x7D03A7 ff35988bb700 dword ptr [0xb78b98]

--- F. 0xB78B8C four references (literal at given VA; instruction start recovered) ---
ref 0x7CF7AD: insn_start=0x7cf7ac before4=006a01a3 lit4=8c8bb700 after4=c705848b mode=DIRECT_WRITE decode=mov dword ptr [0xb78b8c], eax
ref 0x7CFAFA: insn_start=0x7cfaf8 before4=b700890d lit4=8c8bb700 after4=eb038b45 mode=DIRECT_WRITE decode=mov dword ptr [0xb78b8c], ecx
ref 0x7CFB64: insn_start=0x7cfb63 before4=8945f8a1 lit4=8c8bb700 after4=8bd83bdf mode=DIRECT_READ decode=mov eax, dword ptr [0xb78b8c]
ref 0x7CFC0A: insn_start=0x7cfc08 before4=0000891d lit4=8c8bb700 after4=8b43108b mode=DIRECT_WRITE decode=mov dword ptr [0xb78b8c], ebx

--- G. Bounded 0x80 detail windows around each 8C literal ---
window 0x7CF76D..0x7CF7EC (40 insns):
    0x7CF76D f8                   clc      
    0x7CF76E 0300                 add      eax, dword ptr [eax]
    0x7CF770 007603               add      byte ptr [esi + 3], dh
    0x7CF773 33c0                 xor      eax, eax
    0x7CF775 c3                   ret      
    0x7CF776 6a01                 push     1
    0x7CF778 a384c58700           mov      dword ptr [0x87c584], eax
    0x7CF77D 58                   pop      eax
    0x7CF77E c3                   ret      
    0x7CF77F 6840010000           push     0x140
    0x7CF784 6a00                 push     0
    0x7CF786 ff359c8bb700         push     dword ptr [0xb78b9c]
    0x7CF78C ff1578127e00         call     dword ptr [0x7e1278]
    0x7CF792 85c0                 test     eax, eax
    0x7CF794 a3988bb700           mov      dword ptr [0xb78b98], eax
    0x7CF799 7501                 jne      0x7cf79c
    0x7CF79B c3                   ret      
    0x7CF79C 8325908bb70000       and      dword ptr [0xb78b90], 0
    0x7CF7A3 8325948bb70000       and      dword ptr [0xb78b94], 0
    0x7CF7AA 6a01                 push     1
 << 0x7CF7AC a38c8bb700           mov      dword ptr [0xb78b8c], eax
    0x7CF7B1 c705848bb70010000000 mov      dword ptr [0xb78b84], 0x10
    0x7CF7BB 58                   pop      eax
    0x7CF7BC c3                   ret      
    0x7CF7BD a1948bb700           mov      eax, dword ptr [0xb78b94]
    0x7CF7C2 8d0c80               lea      ecx, [eax + eax*4]
    0x7CF7C5 a1988bb700           mov      eax, dword ptr [0xb78b98]
    0x7CF7CA 8d0c88               lea      ecx, [eax + ecx*4]
    0x7CF7CD 3bc1                 cmp      eax, ecx
    0x7CF7CF 7314                 jae      0x7cf7e5
    0x7CF7D1 8b542404             mov      edx, dword ptr [esp + 4]
    0x7CF7D5 2b500c               sub      edx, dword ptr [eax + 0xc]
    0x7CF7D8 81fa00001000         cmp      edx, 0x100000
    0x7CF7DE 7207                 jb       0x7cf7e7
    0x7CF7E0 83c014               add      eax, 0x14
    0x7CF7E3 ebe8                 jmp      0x7cf7cd
    0x7CF7E5 33c0                 xor      eax, eax
    0x7CF7E7 c3                   ret      
    0x7CF7E8 55                   push     ebp
    0x7CF7E9 8bec                 mov      ebp, esp
window 0x7CFABA..0x7CFB39 (42 insns):
    0x7CFABA 8bb7008d0480         mov      esi, dword ptr [edi - 0x7ffb7300]
    0x7CFAC0 c1e002               shl      eax, 2
    0x7CFAC3 8bc8                 mov      ecx, eax
    0x7CFAC5 a1908bb700           mov      eax, dword ptr [0xb78b90]
    0x7CFACA 2bc8                 sub      ecx, eax
    0x7CFACC 8d4c11ec             lea      ecx, [ecx + edx - 0x14]
    0x7CFAD0 51                   push     ecx
    0x7CFAD1 8d4814               lea      ecx, [eax + 0x14]
    0x7CFAD4 51                   push     ecx
    0x7CFAD5 50                   push     eax
    0x7CFAD6 e8b5a5ffff           call     0x7ca090
    0x7CFADB 8b4508               mov      eax, dword ptr [ebp + 8]
    0x7CFADE 83c40c               add      esp, 0xc
    0x7CFAE1 ff0d948bb700         dec      dword ptr [0xb78b94]
    0x7CFAE7 3b05908bb700         cmp      eax, dword ptr [0xb78b90]
    0x7CFAED 7603                 jbe      0x7cfaf2
    0x7CFAEF 83e814               sub      eax, 0x14
    0x7CFAF2 8b0d988bb700         mov      ecx, dword ptr [0xb78b98]
 << 0x7CFAF8 890d8c8bb700         mov      dword ptr [0xb78b8c], ecx
    0x7CFAFE eb03                 jmp      0x7cfb03
    0x7CFB00 8b4508               mov      eax, dword ptr [ebp + 8]
    0x7CFB03 a3908bb700           mov      dword ptr [0xb78b90], eax
    0x7CFB08 8935888bb700         mov      dword ptr [0xb78b88], esi
    0x7CFB0E 5f                   pop      edi
    0x7CFB0F 5e                   pop      esi
    0x7CFB10 5b                   pop      ebx
    0x7CFB11 c9                   leave    
    0x7CFB12 c3                   ret      
    0x7CFB13 55                   push     ebp
    0x7CFB14 8bec                 mov      ebp, esp
    0x7CFB16 83ec14               sub      esp, 0x14
    0x7CFB19 a1948bb700           mov      eax, dword ptr [0xb78b94]
    0x7CFB1E 8b15988bb700         mov      edx, dword ptr [0xb78b98]
    0x7CFB24 53                   push     ebx
    0x7CFB25 56                   push     esi
    0x7CFB26 8d0480               lea      eax, [eax + eax*4]
    0x7CFB29 57                   push     edi
    0x7CFB2A 8d3c82               lea      edi, [edx + eax*4]
    0x7CFB2D 8b4508               mov      eax, dword ptr [ebp + 8]
    0x7CFB30 897dfc               mov      dword ptr [ebp - 4], edi
    0x7CFB33 8d4817               lea      ecx, [eax + 0x17]
    0x7CFB36 83e1f0               and      ecx, 0xfffffff0
window 0x7CFB24..0x7CFBA3 (51 insns):
    0x7CFB24 53                   push     ebx
    0x7CFB25 56                   push     esi
    0x7CFB26 8d0480               lea      eax, [eax + eax*4]
    0x7CFB29 57                   push     edi
    0x7CFB2A 8d3c82               lea      edi, [edx + eax*4]
    0x7CFB2D 8b4508               mov      eax, dword ptr [ebp + 8]
    0x7CFB30 897dfc               mov      dword ptr [ebp - 4], edi
    0x7CFB33 8d4817               lea      ecx, [eax + 0x17]
    0x7CFB36 83e1f0               and      ecx, 0xfffffff0
    0x7CFB39 894df0               mov      dword ptr [ebp - 0x10], ecx
    0x7CFB3C c1f904               sar      ecx, 4
    0x7CFB3F 49                   dec      ecx
    0x7CFB40 83f920               cmp      ecx, 0x20
    0x7CFB43 7d0e                 jge      0x7cfb53
    0x7CFB45 83ceff               or       esi, 0xffffffff
    0x7CFB48 d3ee                 shr      esi, cl
    0x7CFB4A 834df8ff             or       dword ptr [ebp - 8], 0xffffffff
    0x7CFB4E 8975f4               mov      dword ptr [ebp - 0xc], esi
    0x7CFB51 eb10                 jmp      0x7cfb63
    0x7CFB53 83c1e0               add      ecx, -0x20
    0x7CFB56 83c8ff               or       eax, 0xffffffff
    0x7CFB59 33f6                 xor      esi, esi
    0x7CFB5B d3e8                 shr      eax, cl
    0x7CFB5D 8975f4               mov      dword ptr [ebp - 0xc], esi
    0x7CFB60 8945f8               mov      dword ptr [ebp - 8], eax
 << 0x7CFB63 a18c8bb700           mov      eax, dword ptr [0xb78b8c]
    0x7CFB68 8bd8                 mov      ebx, eax
    0x7CFB6A 3bdf                 cmp      ebx, edi
    0x7CFB6C 895d08               mov      dword ptr [ebp + 8], ebx
    0x7CFB6F 7319                 jae      0x7cfb8a
    0x7CFB71 8b4b04               mov      ecx, dword ptr [ebx + 4]
    0x7CFB74 8b3b                 mov      edi, dword ptr [ebx]
    0x7CFB76 234df8               and      ecx, dword ptr [ebp - 8]
    0x7CFB79 23fe                 and      edi, esi
    0x7CFB7B 0bcf                 or       ecx, edi
    0x7CFB7D 750b                 jne      0x7cfb8a
    0x7CFB7F 83c314               add      ebx, 0x14
    0x7CFB82 3b5dfc               cmp      ebx, dword ptr [ebp - 4]
    0x7CFB85 895d08               mov      dword ptr [ebp + 8], ebx
    0x7CFB88 72e7                 jb       0x7cfb71
    0x7CFB8A 3b5dfc               cmp      ebx, dword ptr [ebp - 4]
    0x7CFB8D 7579                 jne      0x7cfc08
    0x7CFB8F 8bda                 mov      ebx, edx
    0x7CFB91 3bd8                 cmp      ebx, eax
    0x7CFB93 895d08               mov      dword ptr [ebp + 8], ebx
    0x7CFB96 7315                 jae      0x7cfbad
    0x7CFB98 8b4b04               mov      ecx, dword ptr [ebx + 4]
    0x7CFB9B 8b3b                 mov      edi, dword ptr [ebx]
    0x7CFB9D 234df8               and      ecx, dword ptr [ebp - 8]
    0x7CFBA0 23fe                 and      edi, esi
    0x7CFBA2 0bcf                 or       ecx, edi
window 0x7CFBCA..0x7CFC49 (42 insns):
    0x7CFBCA d8895d08730d         fmul     dword ptr [ecx + 0xd73085d]
    0x7CFBD0 837b0800             cmp      dword ptr [ebx + 8], 0
    0x7CFBD4 7505                 jne      0x7cfbdb
    0x7CFBD6 83c314               add      ebx, 0x14
    0x7CFBD9 ebee                 jmp      0x7cfbc9
    0x7CFBDB 3bd8                 cmp      ebx, eax
    0x7CFBDD 750e                 jne      0x7cfbed
    0x7CFBDF e838020000           call     0x7cfe1c
    0x7CFBE4 8bd8                 mov      ebx, eax
    0x7CFBE6 85db                 test     ebx, ebx
    0x7CFBE8 895d08               mov      dword ptr [ebp + 8], ebx
    0x7CFBEB 7414                 je       0x7cfc01
    0x7CFBED 53                   push     ebx
    0x7CFBEE e8da020000           call     0x7cfecd
    0x7CFBF3 59                   pop      ecx
    0x7CFBF4 8b4b10               mov      ecx, dword ptr [ebx + 0x10]
    0x7CFBF7 8901                 mov      dword ptr [ecx], eax
    0x7CFBF9 8b4310               mov      eax, dword ptr [ebx + 0x10]
    0x7CFBFC 8338ff               cmp      dword ptr [eax], -1
    0x7CFBFF 7507                 jne      0x7cfc08
    0x7CFC01 33c0                 xor      eax, eax
    0x7CFC03 e90f020000           jmp      0x7cfe17
 << 0x7CFC08 891d8c8bb700         mov      dword ptr [0xb78b8c], ebx
    0x7CFC0E 8b4310               mov      eax, dword ptr [ebx + 0x10]
    0x7CFC11 8b10                 mov      edx, dword ptr [eax]
    0x7CFC13 83faff               cmp      edx, -1
    0x7CFC16 8955fc               mov      dword ptr [ebp - 4], edx
    0x7CFC19 7414                 je       0x7cfc2f
    0x7CFC1B 8b8c90c4000000       mov      ecx, dword ptr [eax + edx*4 + 0xc4]
    0x7CFC22 8b7c9044             mov      edi, dword ptr [eax + edx*4 + 0x44]
    0x7CFC26 234df8               and      ecx, dword ptr [ebp - 8]
    0x7CFC29 23fe                 and      edi, esi
    0x7CFC2B 0bcf                 or       ecx, edi
    0x7CFC2D 7537                 jne      0x7cfc66
    0x7CFC2F 8b90c4000000         mov      edx, dword ptr [eax + 0xc4]
    0x7CFC35 8b7044               mov      esi, dword ptr [eax + 0x44]
    0x7CFC38 2355f8               and      edx, dword ptr [ebp - 8]
    0x7CFC3B 2375f4               and      esi, dword ptr [ebp - 0xc]
    0x7CFC3E 8365fc00             and      dword ptr [ebp - 4], 0
    0x7CFC42 8d4844               lea      ecx, [eax + 0x44]
    0x7CFC45 0bd6                 or       edx, esi
    0x7CFC47 8b75f4               mov      esi, dword ptr [ebp - 0xc]

--- H. Function-boundary scan (detail=False, bounded 0xCF000..0xCFD00) ---
scan insn count=1161
prologues (`push ebp` followed by `mov ebp,esp`) and rets:
  ret @0x7CF008 -> next=0x7CF009
  ret @0x7CF017 -> next=0x7CF018
  ret @0x7CF037 -> next=0x7CF038
  ret @0x7CF082 -> next=0x7CF083
  ret @0x7CF0A0 -> next=0x7CF0A1
  ret @0x7CF0AD -> next=0x7CF0AE
  ret @0x7CF0F0 -> next=0x7CF0F1
  ret @0x7CF116 -> next=0x7CF117
  ret @0x7CF156 -> next=0x7CF157
  ret @0x7CF25C -> next=0x7CF25D
  ret @0x7CF26A -> next=0x7CF26B
  ret @0x7CF271 -> next=0x7CF272
  ret @0x7CF28E -> next=0x7CF28F
  ret @0x7CF29C -> next=0x7CF29D
  ret @0x7CF2C6 -> next=0x7CF2C7
  ret @0x7CF305 -> next=0x7CF306
  ret @0x7CF322 -> next=0x7CF323
  ret @0x7CF329 -> next=0x7CF32A
  prologue @0x7CF330
  prologue @0x7CF347
  ret @0x7CF382 -> next=0x7CF383
  ret @0x7CF3A4 -> next=0x7CF3A5
  ret @0x7CF3BB -> next=0x7CF3BC
  ret @0x7CF3C8 -> next=0x7CF3C9
  ret @0x7CF3D4 -> next=0x7CF3D5
  ret @0x7CF3E6 -> next=0x7CF3E7
  ret @0x7CF417 -> next=0x7CF418
  ret @0x7CF428 -> next=0x7CF429
  ret @0x7CF42D -> next=0x7CF42E
  ret @0x7CF43A -> next=0x7CF43B
  ret @0x7CF45F -> next=0x7CF460
  ret @0x7CF464 -> next=0x7CF465
  ret @0x7CF4BD -> next=0x7CF4BE
  ret @0x7CF4C4 -> next=0x7CF4C5
  ret @0x7CF4C9 -> next=0x7CF4CA
  prologue @0x7CF51C
  ret @0x7CF64B -> next=0x7CF64C
  prologue @0x7CF64C
  ret @0x7CF6AC -> next=0x7CF6AD
  ret @0x7CF6B0 -> next=0x7CF6B1
  ret @0x7CF6E8 -> next=0x7CF6E9
  ret @0x7CF6EC -> next=0x7CF6ED
  ret @0x7CF761 -> next=0x7CF762
  ret @0x7CF767 -> next=0x7CF768
  ret @0x7CF775 -> next=0x7CF776
  ret @0x7CF77E -> next=0x7CF77F
  ret @0x7CF79B -> next=0x7CF79C
  ret @0x7CF7BC -> next=0x7CF7BD
  ret @0x7CF7E7 -> next=0x7CF7E8
  prologue @0x7CF7E8
  ret @0x7CFB12 -> next=0x7CFB13
  prologue @0x7CFB13
90/88/8C global-slot accesses inside scan:
  0x7CF79C 8325908bb70000       and dword ptr [0xb78b90], 0
  0x7CF7AC a38c8bb700           mov dword ptr [0xb78b8c], eax
  0x7CFA14 a1908bb700           mov eax, dword ptr [0xb78b90]
  0x7CFA21 8b0d888bb700         mov ecx, dword ptr [0xb78b88]
  0x7CFA41 8b0d888bb700         mov ecx, dword ptr [0xb78b88]
  0x7CFA47 a1908bb700           mov eax, dword ptr [0xb78b90]
  0x7CFA56 a1908bb700           mov eax, dword ptr [0xb78b90]
  0x7CFA5B 8b0d888bb700         mov ecx, dword ptr [0xb78b88]
  0x7CFA6C a1908bb700           mov eax, dword ptr [0xb78b90]
  0x7CFA77 a1908bb700           mov eax, dword ptr [0xb78b90]
  0x7CFA89 a1908bb700           mov eax, dword ptr [0xb78b90]
  0x7CFA9C a1908bb700           mov eax, dword ptr [0xb78b90]
  0x7CFAC5 a1908bb700           mov eax, dword ptr [0xb78b90]
  0x7CFAE7 3b05908bb700         cmp eax, dword ptr [0xb78b90]
  0x7CFAF8 890d8c8bb700         mov dword ptr [0xb78b8c], ecx
  0x7CFB03 a3908bb700           mov dword ptr [0xb78b90], eax
  0x7CFB08 8935888bb700         mov dword ptr [0xb78b88], esi
  0x7CFB63 a18c8bb700           mov eax, dword ptr [0xb78b8c]
  0x7CFC08 891d8c8bb700         mov dword ptr [0xb78b8c], ebx

--- I. Controls ---
positive 0x7D02BE a1908bb700: a1908bb700 (HIT)
positive 0x7D02CB 8b0d888bb700: 8b0d888bb700 (HIT)
negative literal 0xB78B8E scan 0x7CF000..0x7D0400: 0 hits []

--- J. Static verdict ---
true slot-reading function entry: 0x7D02BE (`mov eax,[0xb78b90]`); preceded by ret 0x7D02BD
0x7D02B0..0x7D02BD: tail of previous function (mov eax,[ebp+0x10] at 0x7D02AD; leave;ret at 0x7D02BC/BD)
EAX writes before 0x7D02BE inside 0x7D02B0..0x7D02BD: []
prologue push ebp/mov ebp,esp at true entry: NO
mov reg,[esp+4]/[esp+8] or ecx-this at true entry: NO
EAX def at true entry: 0x7D02BE mov eax,[0xb78b90] = dword VALUE from global slot, used as base [eax+0xc]/[eax+8]/[eax+0x10]
ECX def: 0x7D02CB mov ecx,[0xb78b88]; 0x7D02D6 shl ecx,0xf; 0x7D02D9 add ecx,[eax+0xc]
0x7D030B base EAX = 0x7D0308 mov eax,[eax+0x10] (2nd-level deref of +0x10), ECX = 0x7D0302 mov ecx,[0xb78b88]
VERDICT object source: H1 (global-slot-derived base) — no stack param / ecx-this; caveat: pointer value is the stored dword, not a statically known object identity/type.
VERDICT 0xB78B8C: H2 independent slot with respect to the 0x7D02BE chain — all 4 refs at 0x7CF7xx-0x7CFCxx, different function; no shared EAX/ECX arithmetic chain with 90/88 at 0x7D02BE.
NOTE: 0x7CFAF8 (8C write) shares a bounded function with 90/88 writes (0x7CFB03/0x7CFB08) but via distinct operands; see H for exact sites.
```
