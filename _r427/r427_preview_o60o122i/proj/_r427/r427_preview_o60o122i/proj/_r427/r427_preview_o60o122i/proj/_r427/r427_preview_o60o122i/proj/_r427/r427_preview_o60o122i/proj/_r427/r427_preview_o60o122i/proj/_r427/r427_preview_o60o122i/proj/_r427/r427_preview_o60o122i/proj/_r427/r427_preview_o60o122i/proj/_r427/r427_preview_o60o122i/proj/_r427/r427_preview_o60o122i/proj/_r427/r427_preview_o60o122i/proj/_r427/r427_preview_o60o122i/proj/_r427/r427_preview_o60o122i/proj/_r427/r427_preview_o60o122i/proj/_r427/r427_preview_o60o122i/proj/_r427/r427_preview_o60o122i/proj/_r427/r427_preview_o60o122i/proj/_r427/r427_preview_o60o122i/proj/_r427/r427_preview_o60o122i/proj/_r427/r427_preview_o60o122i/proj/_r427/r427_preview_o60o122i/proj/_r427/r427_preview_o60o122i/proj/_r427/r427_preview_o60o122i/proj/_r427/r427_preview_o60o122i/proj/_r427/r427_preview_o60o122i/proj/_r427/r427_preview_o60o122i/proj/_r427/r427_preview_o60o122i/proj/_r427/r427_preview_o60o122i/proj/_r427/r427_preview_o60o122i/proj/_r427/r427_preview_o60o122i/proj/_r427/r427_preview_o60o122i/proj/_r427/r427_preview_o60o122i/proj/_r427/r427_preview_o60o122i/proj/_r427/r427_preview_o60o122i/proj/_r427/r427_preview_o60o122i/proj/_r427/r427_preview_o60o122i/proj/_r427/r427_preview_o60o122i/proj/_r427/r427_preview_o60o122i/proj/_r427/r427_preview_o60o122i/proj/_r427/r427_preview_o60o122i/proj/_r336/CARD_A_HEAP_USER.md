R336 CARD A STATIC EVIDENCE
scope: t628 local static only; gamemd.exe NOT launched; whole .text disasm_lite in 0x10000-byte chunks with skip-on-invalid; detail disasm only at hit points; no gate/FACT_INDEX edit
pe_sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
text_sha256: c0368a179f6e1a0f85bf94ebeb3a3e62efc8b1a2000abe164e5e1c61714eb738  text_va: 0x401000  raw_off: 0x1000  raw_size: 0x3e0000  virtual_size: 0x3df38d
lite_rows: 1394161  skip_events: 139  raw_disp32_hits_0xb78b98: 13  raw_disp32_hits_0xb78b9c: 17
decoded_operand_refs_0xb78b98: 13  decoded_operand_refs_0xb78b9c: 17

=== 0. POSITIVE AND NEGATIVE CONTROLS ===
POSITIVE IAT@0x7e1278 raw8=700c4100640c4100 import=('KERNEL32.dll', 'HeapAlloc', 409)
POSITIVE call HeapAlloc@0x7cf78c: 0x7cf78c call dword ptr [0x7e1278] raw=ff1578127e00
NEGATIVE card-suggested VA 0x401000: operand_refs=22 (call targets, NOT a valid unused control); raw_disp32=0
NEGATIVE TRUE random VA 0x7ffffff0: operand_refs=0 raw_disp32=0 decoded_rows=0 (expected 0)
NEGATIVE fake IAT 0x7e1296/0x7e1286 decoded_refs=0 raw_disp32=0 (expected 0)

=== 1. WRAPPER STRICT BODY 0x7cf77f .. 0x7cf78f ===
  0x7cf77f 6840010000               push     0x140
  0x7cf784 6a00                     push     0
  0x7cf786 ff359c8bb700             push     dword ptr [0xb78b9c]
  0x7cf78c ff1578127e00             call     dword ptr [0x7e1278]
  0x7cf792 85c0                     test     eax, eax
  0x7cf794 a3988bb700               mov      dword ptr [0xb78b98], eax
  0x7cf799 7501                     jne      0x7cf79c
  0x7cf79b c3                       ret      

=== 1b. ALL CALL SITES TO WRAPPER 0x7cf77f ===
raw E8 rel32 census count: 1
--- call site 0x7cf6d1 raw=e8a9000000 ---
   0x7cf6af c9                       leave                                            
   0x7cf6b0 c3                       ret                                              
   0x7cf6b1 33c0                     xor      eax, eax                                
   0x7cf6b3 6a00                     push     0                                       
   0x7cf6b5 39442408                 cmp      dword ptr [esp + 8], eax                
   0x7cf6b9 6800100000               push     0x1000                                  
   0x7cf6be 0f94c0                   sete     al                                      
   0x7cf6c1 50                       push     eax                                     
   0x7cf6c2 ff1598127e00             call     dword ptr [0x7e1298]                    
   0x7cf6c8 85c0                     test     eax, eax                                
   0x7cf6ca a39c8bb700               mov      dword ptr [0xb78b9c], eax               
   0x7cf6cf 7415                     je       0x7cf6e6                                
   0x7cf6d1 e8a9000000               call     0x7cf77f                                 <<<
   0x7cf6d6 85c0                     test     eax, eax                                
   0x7cf6d8 750f                     jne      0x7cf6e9                                
   0x7cf6da ff359c8bb700             push     dword ptr [0xb78b9c]                    
   0x7cf6e0 ff1590117e00             call     dword ptr [0x7e1190]                    
   0x7cf6e6 33c0                     xor      eax, eax                                
   0x7cf6e8 c3                       ret                                              
   0x7cf6e9 6a01                     push     1                                       
   0x7cf6eb 58                       pop      eax                                     
   0x7cf6ec c3                       ret                                              
   0x7cf6ed 53                       push     ebx                                     
   0x7cf6ee 33db                     xor      ebx, ebx                                
   0x7cf6f0 391d948bb700             cmp      dword ptr [0xb78b94], ebx               
   detail:
      0x7cf6af  c9                       leave                                         
      0x7cf6b0  c3                       ret                                           
      0x7cf6b1  33c0                     xor      eax, eax                             REG:eax;REG:eax
      0x7cf6b3  6a00                     push     0                                    IMM:0x0
      0x7cf6b5  39442408                 cmp      dword ptr [esp + 8], eax             MEM:[esp+-*1+0x8];REG:eax
      0x7cf6b9  6800100000               push     0x1000                               IMM:0x1000
      0x7cf6be  0f94c0                   sete     al                                   REG:al
      0x7cf6c1  50                       push     eax                                  REG:eax
      0x7cf6c2  ff1598127e00             call     dword ptr [0x7e1298]                 MEM:[-+-*1+0x7e1298]
      0x7cf6c8  85c0                     test     eax, eax                             REG:eax;REG:eax
      0x7cf6ca  a39c8bb700               mov      dword ptr [0xb78b9c], eax            MEM:[-+-*1+0xb78b9c];REG:eax
      0x7cf6cf  7415                     je       0x7cf6e6                             IMM:0x7cf6e6
      0x7cf6d1  e8a9000000               call     0x7cf77f                             IMM:0x7cf77f *
      0x7cf6d6  85c0                     test     eax, eax                             REG:eax;REG:eax
      0x7cf6d8  750f                     jne      0x7cf6e9                             IMM:0x7cf6e9
      0x7cf6da  ff359c8bb700             push     dword ptr [0xb78b9c]                 MEM:[-+-*1+0xb78b9c]
      0x7cf6e0  ff1590117e00             call     dword ptr [0x7e1190]                 MEM:[-+-*1+0x7e1190]
      0x7cf6e6  33c0                     xor      eax, eax                             REG:eax;REG:eax
      0x7cf6e8  c3                       ret                                           
      0x7cf6e9  6a01                     push     1                                    IMM:0x1
      0x7cf6eb  58                       pop      eax                                  REG:eax
      0x7cf6ec  c3                       ret                                           
      0x7cf6ed  53                       push     ebx                                  REG:ebx
      0x7cf6ee  33db                     xor      ebx, ebx                             REG:ebx;REG:ebx
      0x7cf6f0  391d948bb700             cmp      dword ptr [0xb78b94], ebx            MEM:[-+-*1+0xb78b94];REG:ebx
decoded operand-token calls to wrapper: 1

=== 2. EAX / RETURN-VALUE TRANSFERS IN CALLER WINDOWS ===
--- caller 0x7cf6d1 ---
   0x7cf6b5 39442408                 cmp      dword ptr [esp + 8], eax       EAX pointer use
   0x7cf6c1 50                       push     eax                            EAX pushed
   0x7cf6c8 85c0                     test     eax, eax                       EAX tested
   0x7cf6ca a39c8bb700               mov      dword ptr [0xb78b9c], eax      EAX -> dword ptr [0xb78b9c]
   0x7cf6d6 85c0                     test     eax, eax                       EAX tested
   0x7cf6ff a1988bb700               mov      eax, dword ptr [0xb78b98]      EAX <-  dword ptr [0xb78b98]
   0x7cf70c 8d700c                   lea      esi, [eax + 0xc]               EAX pointer use
NOTE: the wrapper itself (0x7cf794) contains mov dword ptr [0xb78b98], eax immediately after HeapAlloc; the caller 0x7cf6ca stores HeapCreate EAX into 0xb78b9c before the wrapper call.

=== 3. ALL DECODED REFS TO 0xb78b98 / 0xb78b9c ===
--- 0xb78b98 decoded refs: 13 ---
   HIT 0x7cf6ff a1988bb700               mov      eax, dword ptr [0xb78b98]  function=[0x7cf6ed..0x7cf761] rows=38
      0x7cf6eb  58                       pop      eax                                  REG:eax
      0x7cf6ec  c3                       ret                                           
      0x7cf6ed  53                       push     ebx                                  REG:ebx
      0x7cf6ee  33db                     xor      ebx, ebx                             REG:ebx;REG:ebx
      0x7cf6f0  391d948bb700             cmp      dword ptr [0xb78b94], ebx            MEM:[-+-*1+0xb78b94];REG:ebx
      0x7cf6f6  55                       push     ebp                                  REG:ebp
      0x7cf6f7  8b2d7c127e00             mov      ebp, dword ptr [0x7e127c]            REG:ebp;MEM:[-+-*1+0x7e127c]
      0x7cf6fd  7e44                     jle      0x7cf743                             IMM:0x7cf743
      0x7cf6ff  a1988bb700               mov      eax, dword ptr [0xb78b98]            REG:eax;MEM:[-+-*1+0xb78b98] *
      0x7cf704  56                       push     esi                                  REG:esi
      0x7cf705  57                       push     edi                                  REG:edi
      0x7cf706  8b3d90127e00             mov      edi, dword ptr [0x7e1290]            REG:edi;MEM:[-+-*1+0x7e1290]
      0x7cf70c  8d700c                   lea      esi, [eax + 0xc]                     REG:esi;MEM:[eax+-*1+0xc]
      0x7cf70f  6800400000               push     0x4000                               IMM:0x4000
      0x7cf714  6800001000               push     0x100000                             IMM:0x100000
      0x7cf719  ff36                     push     dword ptr [esi]                      MEM:[esi+-*1+0x0]
      0x7cf71b  ffd7                     call     edi                                  REG:edi
   HIT 0x7cf743 ff35988bb700             push     dword ptr [0xb78b98]  function=[0x7cf6ed..0x7cf761] rows=38
      0x7cf72d  ff359c8bb700             push     dword ptr [0xb78b9c]                 MEM:[-+-*1+0xb78b9c]
      0x7cf733  ffd5                     call     ebp                                  REG:ebp
      0x7cf735  83c614                   add      esi, 0x14                            REG:esi;IMM:0x14
      0x7cf738  43                       inc      ebx                                  REG:ebx
      0x7cf739  3b1d948bb700             cmp      ebx, dword ptr [0xb78b94]            REG:ebx;MEM:[-+-*1+0xb78b94]
      0x7cf73f  7cce                     jl       0x7cf70f                             IMM:0x7cf70f
      0x7cf741  5f                       pop      edi                                  REG:edi
      0x7cf742  5e                       pop      esi                                  REG:esi
      0x7cf743  ff35988bb700             push     dword ptr [0xb78b98]                 MEM:[-+-*1+0xb78b98] *
      0x7cf749  6a00                     push     0                                    IMM:0x0
      0x7cf74b  ff359c8bb700             push     dword ptr [0xb78b9c]                 MEM:[-+-*1+0xb78b9c]
      0x7cf751  ffd5                     call     ebp                                  REG:ebp
      0x7cf753  ff359c8bb700             push     dword ptr [0xb78b9c]                 MEM:[-+-*1+0xb78b9c]
      0x7cf759  ff1590117e00             call     dword ptr [0x7e1190]                 MEM:[-+-*1+0x7e1190]
      0x7cf75f  5d                       pop      ebp                                  REG:ebp
      0x7cf760  5b                       pop      ebx                                  REG:ebx
      0x7cf761  c3                       ret                                           
   HIT 0x7cf794 a3988bb700               mov      dword ptr [0xb78b98], eax  function=[0x7cf77f..0x7cf79b] rows=8
      0x7cf778  a384c58700               mov      dword ptr [0x87c584], eax            MEM:[-+-*1+0x87c584];REG:eax
      0x7cf77d  58                       pop      eax                                  REG:eax
      0x7cf77e  c3                       ret                                           
      0x7cf77f  6840010000               push     0x140                                IMM:0x140
      0x7cf784  6a00                     push     0                                    IMM:0x0
      0x7cf786  ff359c8bb700             push     dword ptr [0xb78b9c]                 MEM:[-+-*1+0xb78b9c]
      0x7cf78c  ff1578127e00             call     dword ptr [0x7e1278]                 MEM:[-+-*1+0x7e1278]
      0x7cf792  85c0                     test     eax, eax                             REG:eax;REG:eax
      0x7cf794  a3988bb700               mov      dword ptr [0xb78b98], eax            MEM:[-+-*1+0xb78b98];REG:eax *
      0x7cf799  7501                     jne      0x7cf79c                             IMM:0x7cf79c
      0x7cf79b  c3                       ret                                           
      0x7cf79c  8325908bb70000           and      dword ptr [0xb78b90], 0              MEM:[-+-*1+0xb78b90];IMM:0x0
      0x7cf7a3  8325948bb70000           and      dword ptr [0xb78b94], 0              MEM:[-+-*1+0xb78b94];IMM:0x0
      0x7cf7aa  6a01                     push     1                                    IMM:0x1
      0x7cf7ac  a38c8bb700               mov      dword ptr [0xb78b8c], eax            MEM:[-+-*1+0xb78b8c];REG:eax
      0x7cf7b1  c705848bb70010000000     mov      dword ptr [0xb78b84], 0x10           MEM:[-+-*1+0xb78b84];IMM:0x10
      0x7cf7bb  58                       pop      eax                                  REG:eax
   HIT 0x7cf7c5 a1988bb700               mov      eax, dword ptr [0xb78b98]  function=[0x7cf7bd..0x7cf7e7] rows=14
      0x7cf7a3  8325948bb70000           and      dword ptr [0xb78b94], 0              MEM:[-+-*1+0xb78b94];IMM:0x0
      0x7cf7aa  6a01                     push     1                                    IMM:0x1
      0x7cf7ac  a38c8bb700               mov      dword ptr [0xb78b8c], eax            MEM:[-+-*1+0xb78b8c];REG:eax
      0x7cf7b1  c705848bb70010000000     mov      dword ptr [0xb78b84], 0x10           MEM:[-+-*1+0xb78b84];IMM:0x10
      0x7cf7bb  58                       pop      eax                                  REG:eax
      0x7cf7bc  c3                       ret                                           
      0x7cf7bd  a1948bb700               mov      eax, dword ptr [0xb78b94]            REG:eax;MEM:[-+-*1+0xb78b94]
      0x7cf7c2  8d0c80                   lea      ecx, [eax + eax*4]                   REG:ecx;MEM:[eax+eax*4+0x0]
      0x7cf7c5  a1988bb700               mov      eax, dword ptr [0xb78b98]            REG:eax;MEM:[-+-*1+0xb78b98] *
      0x7cf7ca  8d0c88                   lea      ecx, [eax + ecx*4]                   REG:ecx;MEM:[eax+ecx*4+0x0]
      0x7cf7cd  3bc1                     cmp      eax, ecx                             REG:eax;REG:ecx
      0x7cf7cf  7314                     jae      0x7cf7e5                             IMM:0x7cf7e5
      0x7cf7d1  8b542404                 mov      edx, dword ptr [esp + 4]             REG:edx;MEM:[esp+-*1+0x4]
      0x7cf7d5  2b500c                   sub      edx, dword ptr [eax + 0xc]           REG:edx;MEM:[eax+-*1+0xc]
      0x7cf7d8  81fa00001000             cmp      edx, 0x100000                        REG:edx;IMM:0x100000
      0x7cf7de  7207                     jb       0x7cf7e7                             IMM:0x7cf7e7
      0x7cf7e0  83c014                   add      eax, 0x14                            REG:eax;IMM:0x14
   HIT 0x7cfab7 8b15988bb700             mov      edx, dword ptr [0xb78b98]  function=[0x7cf7e8..0x7cfb12] rows=264
      0x7cfa97  ff700c                   push     dword ptr [eax + 0xc]                MEM:[eax+-*1+0xc]
      0x7cfa9a  ffd7                     call     edi                                  REG:edi
      0x7cfa9c  a1908bb700               mov      eax, dword ptr [0xb78b90]            REG:eax;MEM:[-+-*1+0xb78b90]
      0x7cfaa1  ff7010                   push     dword ptr [eax + 0x10]               MEM:[eax+-*1+0x10]
      0x7cfaa4  6a00                     push     0                                    IMM:0x0
      0x7cfaa6  ff359c8bb700             push     dword ptr [0xb78b9c]                 MEM:[-+-*1+0xb78b9c]
      0x7cfaac  ff157c127e00             call     dword ptr [0x7e127c]                 MEM:[-+-*1+0x7e127c]
      0x7cfab2  a1948bb700               mov      eax, dword ptr [0xb78b94]            REG:eax;MEM:[-+-*1+0xb78b94]
      0x7cfab7  8b15988bb700             mov      edx, dword ptr [0xb78b98]            REG:edx;MEM:[-+-*1+0xb78b98] *
      0x7cfabd  8d0480                   lea      eax, [eax + eax*4]                   REG:eax;MEM:[eax+eax*4+0x0]
      0x7cfac0  c1e002                   shl      eax, 2                               REG:eax;IMM:0x2
      0x7cfac3  8bc8                     mov      ecx, eax                             REG:ecx;REG:eax
      0x7cfac5  a1908bb700               mov      eax, dword ptr [0xb78b90]            REG:eax;MEM:[-+-*1+0xb78b90]
      0x7cfaca  2bc8                     sub      ecx, eax                             REG:ecx;REG:eax
      0x7cfacc  8d4c11ec                 lea      ecx, [ecx + edx - 0x14]              REG:ecx;MEM:[ecx+edx*1+0xffffffec]
      0x7cfad0  51                       push     ecx                                  REG:ecx
      0x7cfad1  8d4814                   lea      ecx, [eax + 0x14]                    REG:ecx;MEM:[eax+-*1+0x14]
   HIT 0x7cfaf2 8b0d988bb700             mov      ecx, dword ptr [0xb78b98]  function=[0x7cf7e8..0x7cfb12] rows=264
      0x7cfad5  50                       push     eax                                  REG:eax
      0x7cfad6  e8b5a5ffff               call     0x7ca090                             IMM:0x7ca090
      0x7cfadb  8b4508                   mov      eax, dword ptr [ebp + 8]             REG:eax;MEM:[ebp+-*1+0x8]
      0x7cfade  83c40c                   add      esp, 0xc                             REG:esp;IMM:0xc
      0x7cfae1  ff0d948bb700             dec      dword ptr [0xb78b94]                 MEM:[-+-*1+0xb78b94]
      0x7cfae7  3b05908bb700             cmp      eax, dword ptr [0xb78b90]            REG:eax;MEM:[-+-*1+0xb78b90]
      0x7cfaed  7603                     jbe      0x7cfaf2                             IMM:0x7cfaf2
      0x7cfaef  83e814                   sub      eax, 0x14                            REG:eax;IMM:0x14
      0x7cfaf2  8b0d988bb700             mov      ecx, dword ptr [0xb78b98]            REG:ecx;MEM:[-+-*1+0xb78b98] *
      0x7cfaf8  890d8c8bb700             mov      dword ptr [0xb78b8c], ecx            MEM:[-+-*1+0xb78b8c];REG:ecx
      0x7cfafe  eb03                     jmp      0x7cfb03                             IMM:0x7cfb03
      0x7cfb00  8b4508                   mov      eax, dword ptr [ebp + 8]             REG:eax;MEM:[ebp+-*1+0x8]
      0x7cfb03  a3908bb700               mov      dword ptr [0xb78b90], eax            MEM:[-+-*1+0xb78b90];REG:eax
      0x7cfb08  8935888bb700             mov      dword ptr [0xb78b88], esi            MEM:[-+-*1+0xb78b88];REG:esi
      0x7cfb0e  5f                       pop      edi                                  REG:edi
      0x7cfb0f  5e                       pop      esi                                  REG:esi
      0x7cfb10  5b                       pop      ebx                                  REG:ebx
   HIT 0x7cfb1e 8b15988bb700             mov      edx, dword ptr [0xb78b98]  function=[0x7cfb13..0x7cfe1b] rows=275
      0x7cfb0f  5e                       pop      esi                                  REG:esi
      0x7cfb10  5b                       pop      ebx                                  REG:ebx
      0x7cfb11  c9                       leave                                         
      0x7cfb12  c3                       ret                                           
      0x7cfb13  55                       push     ebp                                  REG:ebp
      0x7cfb14  8bec                     mov      ebp, esp                             REG:ebp;REG:esp
      0x7cfb16  83ec14                   sub      esp, 0x14                            REG:esp;IMM:0x14
      0x7cfb19  a1948bb700               mov      eax, dword ptr [0xb78b94]            REG:eax;MEM:[-+-*1+0xb78b94]
      0x7cfb1e  8b15988bb700             mov      edx, dword ptr [0xb78b98]            REG:edx;MEM:[-+-*1+0xb78b98] *
      0x7cfb24  53                       push     ebx                                  REG:ebx
      0x7cfb25  56                       push     esi                                  REG:esi
      0x7cfb26  8d0480                   lea      eax, [eax + eax*4]                   REG:eax;MEM:[eax+eax*4+0x0]
      0x7cfb29  57                       push     edi                                  REG:edi
      0x7cfb2a  8d3c82                   lea      edi, [edx + eax*4]                   REG:edi;MEM:[edx+eax*4+0x0]
      0x7cfb2d  8b4508                   mov      eax, dword ptr [ebp + 8]             REG:eax;MEM:[ebp+-*1+0x8]
      0x7cfb30  897dfc                   mov      dword ptr [ebp - 4], edi             MEM:[ebp+-*1+0xfffffffc];REG:edi
      0x7cfb33  8d4817                   lea      ecx, [eax + 0x17]                    REG:ecx;MEM:[eax+-*1+0x17]
   HIT 0x7cfe37 ff35988bb700             push     dword ptr [0xb78b98]  function=[0x7cfe1c..0x7cfecc] rows=53
      0x7cfe27  56                       push     esi                                  REG:esi
      0x7cfe28  57                       push     edi                                  REG:edi
      0x7cfe29  33ff                     xor      edi, edi                             REG:edi;REG:edi
      0x7cfe2b  3bc1                     cmp      eax, ecx                             REG:eax;REG:ecx
      0x7cfe2d  7530                     jne      0x7cfe5f                             IMM:0x7cfe5f
      0x7cfe2f  8d448950                 lea      eax, [ecx + ecx*4 + 0x50]            REG:eax;MEM:[ecx+ecx*4+0x50]
      0x7cfe33  c1e002                   shl      eax, 2                               REG:eax;IMM:0x2
      0x7cfe36  50                       push     eax                                  REG:eax
      0x7cfe37  ff35988bb700             push     dword ptr [0xb78b98]                 MEM:[-+-*1+0xb78b98] *
      0x7cfe3d  57                       push     edi                                  REG:edi
      0x7cfe3e  ff359c8bb700             push     dword ptr [0xb78b9c]                 MEM:[-+-*1+0xb78b9c]
      0x7cfe44  ff15a4127e00             call     dword ptr [0x7e12a4]                 MEM:[-+-*1+0x7e12a4]
      0x7cfe4a  3bc7                     cmp      eax, edi                             REG:eax;REG:edi
      0x7cfe4c  7461                     je       0x7cfeaf                             IMM:0x7cfeaf
      0x7cfe4e  8305848bb70010           add      dword ptr [0xb78b84], 0x10           MEM:[-+-*1+0xb78b84];IMM:0x10
      0x7cfe55  a3988bb700               mov      dword ptr [0xb78b98], eax            MEM:[-+-*1+0xb78b98];REG:eax
      0x7cfe5a  a1948bb700               mov      eax, dword ptr [0xb78b94]            REG:eax;MEM:[-+-*1+0xb78b94]
   HIT 0x7cfe55 a3988bb700               mov      dword ptr [0xb78b98], eax  function=[0x7cfe1c..0x7cfecc] rows=53
      0x7cfe36  50                       push     eax                                  REG:eax
      0x7cfe37  ff35988bb700             push     dword ptr [0xb78b98]                 MEM:[-+-*1+0xb78b98]
      0x7cfe3d  57                       push     edi                                  REG:edi
      0x7cfe3e  ff359c8bb700             push     dword ptr [0xb78b9c]                 MEM:[-+-*1+0xb78b9c]
      0x7cfe44  ff15a4127e00             call     dword ptr [0x7e12a4]                 MEM:[-+-*1+0x7e12a4]
      0x7cfe4a  3bc7                     cmp      eax, edi                             REG:eax;REG:edi
      0x7cfe4c  7461                     je       0x7cfeaf                             IMM:0x7cfeaf
      0x7cfe4e  8305848bb70010           add      dword ptr [0xb78b84], 0x10           MEM:[-+-*1+0xb78b84];IMM:0x10
      0x7cfe55  a3988bb700               mov      dword ptr [0xb78b98], eax            MEM:[-+-*1+0xb78b98];REG:eax *
      0x7cfe5a  a1948bb700               mov      eax, dword ptr [0xb78b94]            REG:eax;MEM:[-+-*1+0xb78b94]
      0x7cfe5f  8b0d988bb700             mov      ecx, dword ptr [0xb78b98]            REG:ecx;MEM:[-+-*1+0xb78b98]
      0x7cfe65  68c4410000               push     0x41c4                               IMM:0x41c4
      0x7cfe6a  6a08                     push     8                                    IMM:0x8
      0x7cfe6c  8d0480                   lea      eax, [eax + eax*4]                   REG:eax;MEM:[eax+eax*4+0x0]
      0x7cfe6f  ff359c8bb700             push     dword ptr [0xb78b9c]                 MEM:[-+-*1+0xb78b9c]
      0x7cfe75  8d3481                   lea      esi, [ecx + eax*4]                   REG:esi;MEM:[ecx+eax*4+0x0]
      0x7cfe78  ff1578127e00             call     dword ptr [0x7e1278]                 MEM:[-+-*1+0x7e1278]
   HIT 0x7cfe5f 8b0d988bb700             mov      ecx, dword ptr [0xb78b98]  function=[0x7cfe1c..0x7cfecc] rows=53
      0x7cfe3d  57                       push     edi                                  REG:edi
      0x7cfe3e  ff359c8bb700             push     dword ptr [0xb78b9c]                 MEM:[-+-*1+0xb78b9c]
      0x7cfe44  ff15a4127e00             call     dword ptr [0x7e12a4]                 MEM:[-+-*1+0x7e12a4]
      0x7cfe4a  3bc7                     cmp      eax, edi                             REG:eax;REG:edi
      0x7cfe4c  7461                     je       0x7cfeaf                             IMM:0x7cfeaf
      0x7cfe4e  8305848bb70010           add      dword ptr [0xb78b84], 0x10           MEM:[-+-*1+0xb78b84];IMM:0x10
      0x7cfe55  a3988bb700               mov      dword ptr [0xb78b98], eax            MEM:[-+-*1+0xb78b98];REG:eax
      0x7cfe5a  a1948bb700               mov      eax, dword ptr [0xb78b94]            REG:eax;MEM:[-+-*1+0xb78b94]
      0x7cfe5f  8b0d988bb700             mov      ecx, dword ptr [0xb78b98]            REG:ecx;MEM:[-+-*1+0xb78b98] *
      0x7cfe65  68c4410000               push     0x41c4                               IMM:0x41c4
      0x7cfe6a  6a08                     push     8                                    IMM:0x8
      0x7cfe6c  8d0480                   lea      eax, [eax + eax*4]                   REG:eax;MEM:[eax+eax*4+0x0]
      0x7cfe6f  ff359c8bb700             push     dword ptr [0xb78b9c]                 MEM:[-+-*1+0xb78b9c]
      0x7cfe75  8d3481                   lea      esi, [ecx + eax*4]                   REG:esi;MEM:[ecx+eax*4+0x0]
      0x7cfe78  ff1578127e00             call     dword ptr [0x7e1278]                 MEM:[-+-*1+0x7e1278]
      0x7cfe7e  3bc7                     cmp      eax, edi                             REG:eax;REG:edi
      0x7cfe80  894610                   mov      dword ptr [esi + 0x10], eax          MEM:[esi+-*1+0x10];REG:eax
   HIT 0x7d035a 8b15988bb700             mov      edx, dword ptr [0xb78b98]  function=[0x7d02be..0x7d038e] rows=53
      0x7d0339  754c                     jne      0x7d0387                             IMM:0x7d0387
      0x7d033b  833d948bb70001           cmp      dword ptr [0xb78b94], 1              MEM:[-+-*1+0xb78b94];IMM:0x1
      0x7d0342  7e43                     jle      0x7d0387                             IMM:0x7d0387
      0x7d0344  ff7010                   push     dword ptr [eax + 0x10]               MEM:[eax+-*1+0x10]
      0x7d0347  6a00                     push     0                                    IMM:0x0
      0x7d0349  ff359c8bb700             push     dword ptr [0xb78b9c]                 MEM:[-+-*1+0xb78b9c]
      0x7d034f  ff157c127e00             call     dword ptr [0x7e127c]                 MEM:[-+-*1+0x7e127c]
      0x7d0355  a1948bb700               mov      eax, dword ptr [0xb78b94]            REG:eax;MEM:[-+-*1+0xb78b94]
      0x7d035a  8b15988bb700             mov      edx, dword ptr [0xb78b98]            REG:edx;MEM:[-+-*1+0xb78b98] *
      0x7d0360  8d0480                   lea      eax, [eax + eax*4]                   REG:eax;MEM:[eax+eax*4+0x0]
      0x7d0363  c1e002                   shl      eax, 2                               REG:eax;IMM:0x2
      0x7d0366  8bc8                     mov      ecx, eax                             REG:ecx;REG:eax
      0x7d0368  a1908bb700               mov      eax, dword ptr [0xb78b90]            REG:eax;MEM:[-+-*1+0xb78b90]
      0x7d036d  2bc8                     sub      ecx, eax                             REG:ecx;REG:eax
      0x7d036f  8d4c11ec                 lea      ecx, [ecx + edx - 0x14]              REG:ecx;MEM:[ecx+edx*1+0xffffffec]
      0x7d0373  51                       push     ecx                                  REG:ecx
      0x7d0374  8d4814                   lea      ecx, [eax + 0x14]                    REG:ecx;MEM:[eax+-*1+0x14]
   HIT 0x7d03a7 ff35988bb700             push     dword ptr [0xb78b98]  function=[0x7d038f..0x7d0680] rows=220
      0x7d0392  81ec3c010000             sub      esp, 0x13c                           REG:esp;IMM:0x13c
      0x7d0398  a1948bb700               mov      eax, dword ptr [0xb78b94]            REG:eax;MEM:[-+-*1+0xb78b94]
      0x7d039d  53                       push     ebx                                  REG:ebx
      0x7d039e  56                       push     esi                                  REG:esi
      0x7d039f  57                       push     edi                                  REG:edi
      0x7d03a0  8d0480                   lea      eax, [eax + eax*4]                   REG:eax;MEM:[eax+eax*4+0x0]
      0x7d03a3  c1e002                   shl      eax, 2                               REG:eax;IMM:0x2
      0x7d03a6  50                       push     eax                                  REG:eax
      0x7d03a7  ff35988bb700             push     dword ptr [0xb78b98]                 MEM:[-+-*1+0xb78b98] *
      0x7d03ad  ff159c127e00             call     dword ptr [0x7e129c]                 MEM:[-+-*1+0x7e129c]
      0x7d03b3  85c0                     test     eax, eax                             REG:eax;REG:eax
      0x7d03b5  7408                     je       0x7d03bf                             IMM:0x7d03bf
      0x7d03b7  83c8ff                   or       eax, 0xffffffff                      REG:eax;IMM:0xffffffff
      0x7d03ba  e9bd020000               jmp      0x7d067c                             IMM:0x7d067c
      0x7d03bf  8b1d988bb700             mov      ebx, dword ptr [0xb78b98]            REG:ebx;MEM:[-+-*1+0xb78b98]
      0x7d03c5  33ff                     xor      edi, edi                             REG:edi;REG:edi
      0x7d03c7  393d948bb700             cmp      dword ptr [0xb78b94], edi            MEM:[-+-*1+0xb78b94];REG:edi
   HIT 0x7d03bf 8b1d988bb700             mov      ebx, dword ptr [0xb78b98]  function=[0x7d038f..0x7d0680] rows=220
      0x7d03a3  c1e002                   shl      eax, 2                               REG:eax;IMM:0x2
      0x7d03a6  50                       push     eax                                  REG:eax
      0x7d03a7  ff35988bb700             push     dword ptr [0xb78b98]                 MEM:[-+-*1+0xb78b98]
      0x7d03ad  ff159c127e00             call     dword ptr [0x7e129c]                 MEM:[-+-*1+0x7e129c]
      0x7d03b3  85c0                     test     eax, eax                             REG:eax;REG:eax
      0x7d03b5  7408                     je       0x7d03bf                             IMM:0x7d03bf
      0x7d03b7  83c8ff                   or       eax, 0xffffffff                      REG:eax;IMM:0xffffffff
      0x7d03ba  e9bd020000               jmp      0x7d067c                             IMM:0x7d067c
      0x7d03bf  8b1d988bb700             mov      ebx, dword ptr [0xb78b98]            REG:ebx;MEM:[-+-*1+0xb78b98] *
      0x7d03c5  33ff                     xor      edi, edi                             REG:edi;REG:edi
      0x7d03c7  393d948bb700             cmp      dword ptr [0xb78b94], edi            MEM:[-+-*1+0xb78b94];REG:edi
      0x7d03cd  895dc8                   mov      dword ptr [ebp - 0x38], ebx          MEM:[ebp+-*1+0xffffffc8];REG:ebx
      0x7d03d0  897de0                   mov      dword ptr [ebp - 0x20], edi          MEM:[ebp+-*1+0xffffffe0];REG:edi
      0x7d03d3  0f8ea1020000             jle      0x7d067a                             IMM:0x7d067a
      0x7d03d9  eb02                     jmp      0x7d03dd                             IMM:0x7d03dd
      0x7d03db  33ff                     xor      edi, edi                             REG:edi;REG:edi
      0x7d03dd  8b7310                   mov      esi, dword ptr [ebx + 0x10]          REG:esi;MEM:[ebx+-*1+0x10]

--- 0xb78b9c decoded refs: 17 ---
   HIT 0x7c9422 ff359c8bb700             push     dword ptr [0xb78b9c]  function=[0x7c9417..0x7c942f] rows=9
      0x7c9412  83c40c                   add      esp, 0xc                             REG:esp;IMM:0xc
      0x7c9415  5e                       pop      esi                                  REG:esi
      0x7c9416  c3                       ret                                           
      0x7c9417  6a09                     push     9                                    IMM:0x9
      0x7c9419  e838460000               call     0x7cda56                             IMM:0x7cda56
      0x7c941e  59                       pop      ecx                                  REG:ecx
      0x7c941f  56                       push     esi                                  REG:esi
      0x7c9420  6a00                     push     0                                    IMM:0x0
      0x7c9422  ff359c8bb700             push     dword ptr [0xb78b9c]                 MEM:[-+-*1+0xb78b9c] *
      0x7c9428  ff157c127e00             call     dword ptr [0x7e127c]                 MEM:[-+-*1+0x7e127c]
      0x7c942e  5e                       pop      esi                                  REG:esi
      0x7c942f  c3                       ret                                           
      0x7c9430  ff35c482b700             push     dword ptr [0xb782c4]                 MEM:[-+-*1+0xb782c4]
      0x7c9436  ff742408                 push     dword ptr [esp + 8]                  MEM:[esp+-*1+0x8]
      0x7c943a  e803000000               call     0x7c9442                             IMM:0x7c9442
      0x7c943f  59                       pop      ecx                                  REG:ecx
      0x7c9440  59                       pop      ecx                                  REG:ecx
   HIT 0x7c94ad ff359c8bb700             push     dword ptr [0xb78b9c]  function=[0x7c946e..0x7c94bb] rows=30
      0x7c949d  85f6                     test     esi, esi                             REG:esi;REG:esi
      0x7c949f  7503                     jne      0x7c94a4                             IMM:0x7c94a4
      0x7c94a1  6a01                     push     1                                    IMM:0x1
      0x7c94a3  5e                       pop      esi                                  REG:esi
      0x7c94a4  83c60f                   add      esi, 0xf                             REG:esi;IMM:0xf
      0x7c94a7  83e6f0                   and      esi, 0xfffffff0                      REG:esi;IMM:0xfffffff0
      0x7c94aa  56                       push     esi                                  REG:esi
      0x7c94ab  6a00                     push     0                                    IMM:0x0
      0x7c94ad  ff359c8bb700             push     dword ptr [0xb78b9c]                 MEM:[-+-*1+0xb78b9c] *
      0x7c94b3  ff1578127e00             call     dword ptr [0x7e1278]                 MEM:[-+-*1+0x7e1278]
      0x7c94b9  5f                       pop      edi                                  REG:edi
      0x7c94ba  5e                       pop      esi                                  REG:esi
      0x7c94bb  c3                       ret                                           
      0x7c94bc  55                       push     ebp                                  REG:ebp
      0x7c94bd  8bec                     mov      ebp, esp                             REG:ebp;REG:esp
      0x7c94bf  56                       push     esi                                  REG:esi
      0x7c94c0  ff7514                   push     dword ptr [ebp + 0x14]               MEM:[ebp+-*1+0x14]
   HIT 0x7cf6ca a39c8bb700               mov      dword ptr [0xb78b9c], eax  function=[0x7cf6b1..0x7cf6e8] rows=17
      0x7cf6b1  33c0                     xor      eax, eax                             REG:eax;REG:eax
      0x7cf6b3  6a00                     push     0                                    IMM:0x0
      0x7cf6b5  39442408                 cmp      dword ptr [esp + 8], eax             MEM:[esp+-*1+0x8];REG:eax
      0x7cf6b9  6800100000               push     0x1000                               IMM:0x1000
      0x7cf6be  0f94c0                   sete     al                                   REG:al
      0x7cf6c1  50                       push     eax                                  REG:eax
      0x7cf6c2  ff1598127e00             call     dword ptr [0x7e1298]                 MEM:[-+-*1+0x7e1298]
      0x7cf6c8  85c0                     test     eax, eax                             REG:eax;REG:eax
      0x7cf6ca  a39c8bb700               mov      dword ptr [0xb78b9c], eax            MEM:[-+-*1+0xb78b9c];REG:eax *
      0x7cf6cf  7415                     je       0x7cf6e6                             IMM:0x7cf6e6
      0x7cf6d1  e8a9000000               call     0x7cf77f                             IMM:0x7cf77f
      0x7cf6d6  85c0                     test     eax, eax                             REG:eax;REG:eax
      0x7cf6d8  750f                     jne      0x7cf6e9                             IMM:0x7cf6e9
      0x7cf6da  ff359c8bb700             push     dword ptr [0xb78b9c]                 MEM:[-+-*1+0xb78b9c]
      0x7cf6e0  ff1590117e00             call     dword ptr [0x7e1190]                 MEM:[-+-*1+0x7e1190]
      0x7cf6e6  33c0                     xor      eax, eax                             REG:eax;REG:eax
      0x7cf6e8  c3                       ret                                           
   HIT 0x7cf6da ff359c8bb700             push     dword ptr [0xb78b9c]  function=[0x7cf6b1..0x7cf6e8] rows=17
      0x7cf6c1  50                       push     eax                                  REG:eax
      0x7cf6c2  ff1598127e00             call     dword ptr [0x7e1298]                 MEM:[-+-*1+0x7e1298]
      0x7cf6c8  85c0                     test     eax, eax                             REG:eax;REG:eax
      0x7cf6ca  a39c8bb700               mov      dword ptr [0xb78b9c], eax            MEM:[-+-*1+0xb78b9c];REG:eax
      0x7cf6cf  7415                     je       0x7cf6e6                             IMM:0x7cf6e6
      0x7cf6d1  e8a9000000               call     0x7cf77f                             IMM:0x7cf77f
      0x7cf6d6  85c0                     test     eax, eax                             REG:eax;REG:eax
      0x7cf6d8  750f                     jne      0x7cf6e9                             IMM:0x7cf6e9
      0x7cf6da  ff359c8bb700             push     dword ptr [0xb78b9c]                 MEM:[-+-*1+0xb78b9c] *
      0x7cf6e0  ff1590117e00             call     dword ptr [0x7e1190]                 MEM:[-+-*1+0x7e1190]
      0x7cf6e6  33c0                     xor      eax, eax                             REG:eax;REG:eax
      0x7cf6e8  c3                       ret                                           
      0x7cf6e9  6a01                     push     1                                    IMM:0x1
      0x7cf6eb  58                       pop      eax                                  REG:eax
      0x7cf6ec  c3                       ret                                           
      0x7cf6ed  53                       push     ebx                                  REG:ebx
      0x7cf6ee  33db                     xor      ebx, ebx                             REG:ebx;REG:ebx
   HIT 0x7cf72d ff359c8bb700             push     dword ptr [0xb78b9c]  function=[0x7cf6ed..0x7cf761] rows=38
      0x7cf719  ff36                     push     dword ptr [esi]                      MEM:[esi+-*1+0x0]
      0x7cf71b  ffd7                     call     edi                                  REG:edi
      0x7cf71d  6800800000               push     0x8000                               IMM:0x8000
      0x7cf722  6a00                     push     0                                    IMM:0x0
      0x7cf724  ff36                     push     dword ptr [esi]                      MEM:[esi+-*1+0x0]
      0x7cf726  ffd7                     call     edi                                  REG:edi
      0x7cf728  ff7604                   push     dword ptr [esi + 4]                  MEM:[esi+-*1+0x4]
      0x7cf72b  6a00                     push     0                                    IMM:0x0
      0x7cf72d  ff359c8bb700             push     dword ptr [0xb78b9c]                 MEM:[-+-*1+0xb78b9c] *
      0x7cf733  ffd5                     call     ebp                                  REG:ebp
      0x7cf735  83c614                   add      esi, 0x14                            REG:esi;IMM:0x14
      0x7cf738  43                       inc      ebx                                  REG:ebx
      0x7cf739  3b1d948bb700             cmp      ebx, dword ptr [0xb78b94]            REG:ebx;MEM:[-+-*1+0xb78b94]
      0x7cf73f  7cce                     jl       0x7cf70f                             IMM:0x7cf70f
      0x7cf741  5f                       pop      edi                                  REG:edi
      0x7cf742  5e                       pop      esi                                  REG:esi
      0x7cf743  ff35988bb700             push     dword ptr [0xb78b98]                 MEM:[-+-*1+0xb78b98]
   HIT 0x7cf74b ff359c8bb700             push     dword ptr [0xb78b9c]  function=[0x7cf6ed..0x7cf761] rows=38
      0x7cf735  83c614                   add      esi, 0x14                            REG:esi;IMM:0x14
      0x7cf738  43                       inc      ebx                                  REG:ebx
      0x7cf739  3b1d948bb700             cmp      ebx, dword ptr [0xb78b94]            REG:ebx;MEM:[-+-*1+0xb78b94]
      0x7cf73f  7cce                     jl       0x7cf70f                             IMM:0x7cf70f
      0x7cf741  5f                       pop      edi                                  REG:edi
      0x7cf742  5e                       pop      esi                                  REG:esi
      0x7cf743  ff35988bb700             push     dword ptr [0xb78b98]                 MEM:[-+-*1+0xb78b98]
      0x7cf749  6a00                     push     0                                    IMM:0x0
      0x7cf74b  ff359c8bb700             push     dword ptr [0xb78b9c]                 MEM:[-+-*1+0xb78b9c] *
      0x7cf751  ffd5                     call     ebp                                  REG:ebp
      0x7cf753  ff359c8bb700             push     dword ptr [0xb78b9c]                 MEM:[-+-*1+0xb78b9c]
      0x7cf759  ff1590117e00             call     dword ptr [0x7e1190]                 MEM:[-+-*1+0x7e1190]
      0x7cf75f  5d                       pop      ebp                                  REG:ebp
      0x7cf760  5b                       pop      ebx                                  REG:ebx
      0x7cf761  c3                       ret                                           
      0x7cf762  a184c58700               mov      eax, dword ptr [0x87c584]            REG:eax;MEM:[-+-*1+0x87c584]
      0x7cf767  c3                       ret                                           
   HIT 0x7cf753 ff359c8bb700             push     dword ptr [0xb78b9c]  function=[0x7cf6ed..0x7cf761] rows=38
      0x7cf739  3b1d948bb700             cmp      ebx, dword ptr [0xb78b94]            REG:ebx;MEM:[-+-*1+0xb78b94]
      0x7cf73f  7cce                     jl       0x7cf70f                             IMM:0x7cf70f
      0x7cf741  5f                       pop      edi                                  REG:edi
      0x7cf742  5e                       pop      esi                                  REG:esi
      0x7cf743  ff35988bb700             push     dword ptr [0xb78b98]                 MEM:[-+-*1+0xb78b98]
      0x7cf749  6a00                     push     0                                    IMM:0x0
      0x7cf74b  ff359c8bb700             push     dword ptr [0xb78b9c]                 MEM:[-+-*1+0xb78b9c]
      0x7cf751  ffd5                     call     ebp                                  REG:ebp
      0x7cf753  ff359c8bb700             push     dword ptr [0xb78b9c]                 MEM:[-+-*1+0xb78b9c] *
      0x7cf759  ff1590117e00             call     dword ptr [0x7e1190]                 MEM:[-+-*1+0x7e1190]
      0x7cf75f  5d                       pop      ebp                                  REG:ebp
      0x7cf760  5b                       pop      ebx                                  REG:ebx
      0x7cf761  c3                       ret                                           
      0x7cf762  a184c58700               mov      eax, dword ptr [0x87c584]            REG:eax;MEM:[-+-*1+0x87c584]
      0x7cf767  c3                       ret                                           
      0x7cf768  8b442404                 mov      eax, dword ptr [esp + 4]             REG:eax;MEM:[esp+-*1+0x4]
      0x7cf76c  3df8030000               cmp      eax, 0x3f8                           REG:eax;IMM:0x3f8
   HIT 0x7cf786 ff359c8bb700             push     dword ptr [0xb78b9c]  function=[0x7cf77f..0x7cf79b] rows=8
      0x7cf773  33c0                     xor      eax, eax                             REG:eax;REG:eax
      0x7cf775  c3                       ret                                           
      0x7cf776  6a01                     push     1                                    IMM:0x1
      0x7cf778  a384c58700               mov      dword ptr [0x87c584], eax            MEM:[-+-*1+0x87c584];REG:eax
      0x7cf77d  58                       pop      eax                                  REG:eax
      0x7cf77e  c3                       ret                                           
      0x7cf77f  6840010000               push     0x140                                IMM:0x140
      0x7cf784  6a00                     push     0                                    IMM:0x0
      0x7cf786  ff359c8bb700             push     dword ptr [0xb78b9c]                 MEM:[-+-*1+0xb78b9c] *
      0x7cf78c  ff1578127e00             call     dword ptr [0x7e1278]                 MEM:[-+-*1+0x7e1278]
      0x7cf792  85c0                     test     eax, eax                             REG:eax;REG:eax
      0x7cf794  a3988bb700               mov      dword ptr [0xb78b98], eax            MEM:[-+-*1+0xb78b98];REG:eax
      0x7cf799  7501                     jne      0x7cf79c                             IMM:0x7cf79c
      0x7cf79b  c3                       ret                                           
      0x7cf79c  8325908bb70000           and      dword ptr [0xb78b90], 0              MEM:[-+-*1+0xb78b90];IMM:0x0
      0x7cf7a3  8325948bb70000           and      dword ptr [0xb78b94], 0              MEM:[-+-*1+0xb78b94];IMM:0x0
      0x7cf7aa  6a01                     push     1                                    IMM:0x1
   HIT 0x7cfaa6 ff359c8bb700             push     dword ptr [0xb78b9c]  function=[0x7cf7e8..0x7cfb12] rows=264
      0x7cfa92  756c                     jne      0x7cfb00                             IMM:0x7cfb00
      0x7cfa94  53                       push     ebx                                  REG:ebx
      0x7cfa95  6a00                     push     0                                    IMM:0x0
      0x7cfa97  ff700c                   push     dword ptr [eax + 0xc]                MEM:[eax+-*1+0xc]
      0x7cfa9a  ffd7                     call     edi                                  REG:edi
      0x7cfa9c  a1908bb700               mov      eax, dword ptr [0xb78b90]            REG:eax;MEM:[-+-*1+0xb78b90]
      0x7cfaa1  ff7010                   push     dword ptr [eax + 0x10]               MEM:[eax+-*1+0x10]
      0x7cfaa4  6a00                     push     0                                    IMM:0x0
      0x7cfaa6  ff359c8bb700             push     dword ptr [0xb78b9c]                 MEM:[-+-*1+0xb78b9c] *
      0x7cfaac  ff157c127e00             call     dword ptr [0x7e127c]                 MEM:[-+-*1+0x7e127c]
      0x7cfab2  a1948bb700               mov      eax, dword ptr [0xb78b94]            REG:eax;MEM:[-+-*1+0xb78b94]
      0x7cfab7  8b15988bb700             mov      edx, dword ptr [0xb78b98]            REG:edx;MEM:[-+-*1+0xb78b98]
      0x7cfabd  8d0480                   lea      eax, [eax + eax*4]                   REG:eax;MEM:[eax+eax*4+0x0]
      0x7cfac0  c1e002                   shl      eax, 2                               REG:eax;IMM:0x2
      0x7cfac3  8bc8                     mov      ecx, eax                             REG:ecx;REG:eax
      0x7cfac5  a1908bb700               mov      eax, dword ptr [0xb78b90]            REG:eax;MEM:[-+-*1+0xb78b90]
      0x7cfaca  2bc8                     sub      ecx, eax                             REG:ecx;REG:eax
   HIT 0x7cfe3e ff359c8bb700             push     dword ptr [0xb78b9c]  function=[0x7cfe1c..0x7cfecc] rows=53
      0x7cfe29  33ff                     xor      edi, edi                             REG:edi;REG:edi
      0x7cfe2b  3bc1                     cmp      eax, ecx                             REG:eax;REG:ecx
      0x7cfe2d  7530                     jne      0x7cfe5f                             IMM:0x7cfe5f
      0x7cfe2f  8d448950                 lea      eax, [ecx + ecx*4 + 0x50]            REG:eax;MEM:[ecx+ecx*4+0x50]
      0x7cfe33  c1e002                   shl      eax, 2                               REG:eax;IMM:0x2
      0x7cfe36  50                       push     eax                                  REG:eax
      0x7cfe37  ff35988bb700             push     dword ptr [0xb78b98]                 MEM:[-+-*1+0xb78b98]
      0x7cfe3d  57                       push     edi                                  REG:edi
      0x7cfe3e  ff359c8bb700             push     dword ptr [0xb78b9c]                 MEM:[-+-*1+0xb78b9c] *
      0x7cfe44  ff15a4127e00             call     dword ptr [0x7e12a4]                 MEM:[-+-*1+0x7e12a4]
      0x7cfe4a  3bc7                     cmp      eax, edi                             REG:eax;REG:edi
      0x7cfe4c  7461                     je       0x7cfeaf                             IMM:0x7cfeaf
      0x7cfe4e  8305848bb70010           add      dword ptr [0xb78b84], 0x10           MEM:[-+-*1+0xb78b84];IMM:0x10
      0x7cfe55  a3988bb700               mov      dword ptr [0xb78b98], eax            MEM:[-+-*1+0xb78b98];REG:eax
      0x7cfe5a  a1948bb700               mov      eax, dword ptr [0xb78b94]            REG:eax;MEM:[-+-*1+0xb78b94]
      0x7cfe5f  8b0d988bb700             mov      ecx, dword ptr [0xb78b98]            REG:ecx;MEM:[-+-*1+0xb78b98]
      0x7cfe65  68c4410000               push     0x41c4                               IMM:0x41c4
   HIT 0x7cfe6f ff359c8bb700             push     dword ptr [0xb78b9c]  function=[0x7cfe1c..0x7cfecc] rows=53
      0x7cfe4c  7461                     je       0x7cfeaf                             IMM:0x7cfeaf
      0x7cfe4e  8305848bb70010           add      dword ptr [0xb78b84], 0x10           MEM:[-+-*1+0xb78b84];IMM:0x10
      0x7cfe55  a3988bb700               mov      dword ptr [0xb78b98], eax            MEM:[-+-*1+0xb78b98];REG:eax
      0x7cfe5a  a1948bb700               mov      eax, dword ptr [0xb78b94]            REG:eax;MEM:[-+-*1+0xb78b94]
      0x7cfe5f  8b0d988bb700             mov      ecx, dword ptr [0xb78b98]            REG:ecx;MEM:[-+-*1+0xb78b98]
      0x7cfe65  68c4410000               push     0x41c4                               IMM:0x41c4
      0x7cfe6a  6a08                     push     8                                    IMM:0x8
      0x7cfe6c  8d0480                   lea      eax, [eax + eax*4]                   REG:eax;MEM:[eax+eax*4+0x0]
      0x7cfe6f  ff359c8bb700             push     dword ptr [0xb78b9c]                 MEM:[-+-*1+0xb78b9c] *
      0x7cfe75  8d3481                   lea      esi, [ecx + eax*4]                   REG:esi;MEM:[ecx+eax*4+0x0]
      0x7cfe78  ff1578127e00             call     dword ptr [0x7e1278]                 MEM:[-+-*1+0x7e1278]
      0x7cfe7e  3bc7                     cmp      eax, edi                             REG:eax;REG:edi
      0x7cfe80  894610                   mov      dword ptr [esi + 0x10], eax          MEM:[esi+-*1+0x10];REG:eax
      0x7cfe83  742a                     je       0x7cfeaf                             IMM:0x7cfeaf
      0x7cfe85  6a04                     push     4                                    IMM:0x4
      0x7cfe87  6800200000               push     0x2000                               IMM:0x2000
      0x7cfe8c  6800001000               push     0x100000                             IMM:0x100000
   HIT 0x7cfea3 ff359c8bb700             push     dword ptr [0xb78b9c]  function=[0x7cfe1c..0x7cfecc] rows=53
      0x7cfe8c  6800001000               push     0x100000                             IMM:0x100000
      0x7cfe91  57                       push     edi                                  REG:edi
      0x7cfe92  ff1594127e00             call     dword ptr [0x7e1294]                 MEM:[-+-*1+0x7e1294]
      0x7cfe98  3bc7                     cmp      eax, edi                             REG:eax;REG:edi
      0x7cfe9a  89460c                   mov      dword ptr [esi + 0xc], eax           MEM:[esi+-*1+0xc];REG:eax
      0x7cfe9d  7514                     jne      0x7cfeb3                             IMM:0x7cfeb3
      0x7cfe9f  ff7610                   push     dword ptr [esi + 0x10]               MEM:[esi+-*1+0x10]
      0x7cfea2  57                       push     edi                                  REG:edi
      0x7cfea3  ff359c8bb700             push     dword ptr [0xb78b9c]                 MEM:[-+-*1+0xb78b9c] *
      0x7cfea9  ff157c127e00             call     dword ptr [0x7e127c]                 MEM:[-+-*1+0x7e127c]
      0x7cfeaf  33c0                     xor      eax, eax                             REG:eax;REG:eax
      0x7cfeb1  eb17                     jmp      0x7cfeca                             IMM:0x7cfeca
      0x7cfeb3  834e08ff                 or       dword ptr [esi + 8], 0xffffffff      MEM:[esi+-*1+0x8];IMM:0xffffffff
      0x7cfeb7  893e                     mov      dword ptr [esi], edi                 MEM:[esi+-*1+0x0];REG:edi
      0x7cfeb9  897e04                   mov      dword ptr [esi + 4], edi             MEM:[esi+-*1+0x4];REG:edi
      0x7cfebc  ff05948bb700             inc      dword ptr [0xb78b94]                 MEM:[-+-*1+0xb78b94]
      0x7cfec2  8b4610                   mov      eax, dword ptr [esi + 0x10]          REG:eax;MEM:[esi+-*1+0x10]
   HIT 0x7d0349 ff359c8bb700             push     dword ptr [0xb78b9c]  function=[0x7d02be..0x7d038e] rows=53
      0x7d032c  836004fe                 and      dword ptr [eax + 4], 0xfffffffe      MEM:[eax+-*1+0x4];IMM:0xfffffffe
      0x7d0330  a1908bb700               mov      eax, dword ptr [0xb78b90]            REG:eax;MEM:[-+-*1+0xb78b90]
      0x7d0335  837808ff                 cmp      dword ptr [eax + 8], -1              MEM:[eax+-*1+0x8];IMM:0x-1
      0x7d0339  754c                     jne      0x7d0387                             IMM:0x7d0387
      0x7d033b  833d948bb70001           cmp      dword ptr [0xb78b94], 1              MEM:[-+-*1+0xb78b94];IMM:0x1
      0x7d0342  7e43                     jle      0x7d0387                             IMM:0x7d0387
      0x7d0344  ff7010                   push     dword ptr [eax + 0x10]               MEM:[eax+-*1+0x10]
      0x7d0347  6a00                     push     0                                    IMM:0x0
      0x7d0349  ff359c8bb700             push     dword ptr [0xb78b9c]                 MEM:[-+-*1+0xb78b9c] *
      0x7d034f  ff157c127e00             call     dword ptr [0x7e127c]                 MEM:[-+-*1+0x7e127c]
      0x7d0355  a1948bb700               mov      eax, dword ptr [0xb78b94]            REG:eax;MEM:[-+-*1+0xb78b94]
      0x7d035a  8b15988bb700             mov      edx, dword ptr [0xb78b98]            REG:edx;MEM:[-+-*1+0xb78b98]
      0x7d0360  8d0480                   lea      eax, [eax + eax*4]                   REG:eax;MEM:[eax+eax*4+0x0]
      0x7d0363  c1e002                   shl      eax, 2                               REG:eax;IMM:0x2
      0x7d0366  8bc8                     mov      ecx, eax                             REG:ecx;REG:eax
      0x7d0368  a1908bb700               mov      eax, dword ptr [0xb78b90]            REG:eax;MEM:[-+-*1+0xb78b90]
      0x7d036d  2bc8                     sub      ecx, eax                             REG:ecx;REG:eax
   HIT 0x7d0ff4 ff359c8bb700             push     dword ptr [0xb78b9c]  function=[0x7d0f45..0x7d107c] rows=125
      0x7d0fe4  85f6                     test     esi, esi                             REG:esi;REG:esi
      0x7d0fe6  7503                     jne      0x7d0feb                             IMM:0x7d0feb
      0x7d0fe8  6a01                     push     1                                    IMM:0x1
      0x7d0fea  5e                       pop      esi                                  REG:esi
      0x7d0feb  83c60f                   add      esi, 0xf                             REG:esi;IMM:0xf
      0x7d0fee  83e6f0                   and      esi, 0xfffffff0                      REG:esi;IMM:0xfffffff0
      0x7d0ff1  56                       push     esi                                  REG:esi
      0x7d0ff2  6a00                     push     0                                    IMM:0x0
      0x7d0ff4  ff359c8bb700             push     dword ptr [0xb78b9c]                 MEM:[-+-*1+0xb78b9c] *
      0x7d0ffa  ff1578127e00             call     dword ptr [0x7e1278]                 MEM:[-+-*1+0x7e1278]
      0x7d1000  8bf8                     mov      edi, eax                             REG:edi;REG:eax
      0x7d1002  85ff                     test     edi, edi                             REG:edi;REG:edi
      0x7d1004  741e                     je       0x7d1024                             IMM:0x7d1024
      0x7d1006  8b43fc                   mov      eax, dword ptr [ebx - 4]             REG:eax;MEM:[ebx+-*1+0xfffffffc]
      0x7d1009  48                       dec      eax                                  REG:eax
      0x7d100a  3bc6                     cmp      eax, esi                             REG:eax;REG:esi
      0x7d100c  7202                     jb       0x7d1010                             IMM:0x7d1010
   HIT 0x7d1047 ff359c8bb700             push     dword ptr [0xb78b9c]  function=[0x7d0f45..0x7d107c] rows=125
      0x7d1038  7503                     jne      0x7d103d                             IMM:0x7d103d
      0x7d103a  6a01                     push     1                                    IMM:0x1
      0x7d103c  5e                       pop      esi                                  REG:esi
      0x7d103d  83c60f                   add      esi, 0xf                             REG:esi;IMM:0xf
      0x7d1040  83e6f0                   and      esi, 0xfffffff0                      REG:esi;IMM:0xfffffff0
      0x7d1043  56                       push     esi                                  REG:esi
      0x7d1044  53                       push     ebx                                  REG:ebx
      0x7d1045  6a00                     push     0                                    IMM:0x0
      0x7d1047  ff359c8bb700             push     dword ptr [0xb78b9c]                 MEM:[-+-*1+0xb78b9c] *
      0x7d104d  ff15a4127e00             call     dword ptr [0x7e12a4]                 MEM:[-+-*1+0x7e12a4]
      0x7d1053  8bf8                     mov      edi, eax                             REG:edi;REG:eax
      0x7d1055  85ff                     test     edi, edi                             REG:edi;REG:edi
      0x7d1057  751d                     jne      0x7d1076                             IMM:0x7d1076
      0x7d1059  833dc482b70000           cmp      dword ptr [0xb782c4], 0              MEM:[-+-*1+0xb782c4];IMM:0x0
      0x7d1060  7414                     je       0x7d1076                             IMM:0x7d1076
      0x7d1062  56                       push     esi                                  REG:esi
      0x7d1063  e880f6ffff               call     0x7d06e8                             IMM:0x7d06e8
   HIT 0x7d10b0 ff359c8bb700             push     dword ptr [0xb78b9c]  function=[0x7d107d..0x7d10c1] rows=27
      0x7d109d  e8b4c9ffff               call     0x7cda56                             IMM:0x7cda56
      0x7d10a2  59                       pop      ecx                                  REG:ecx
      0x7d10a3  eb19                     jmp      0x7d10be                             IMM:0x7d10be
      0x7d10a5  6a09                     push     9                                    IMM:0x9
      0x7d10a7  e8aac9ffff               call     0x7cda56                             IMM:0x7cda56
      0x7d10ac  59                       pop      ecx                                  REG:ecx
      0x7d10ad  56                       push     esi                                  REG:esi
      0x7d10ae  6a00                     push     0                                    IMM:0x0
      0x7d10b0  ff359c8bb700             push     dword ptr [0xb78b9c]                 MEM:[-+-*1+0xb78b9c] *
      0x7d10b6  ff15a0127e00             call     dword ptr [0x7e12a0]                 MEM:[-+-*1+0x7e12a0]
      0x7d10bc  8bf0                     mov      esi, eax                             REG:esi;REG:eax
      0x7d10be  8bc6                     mov      eax, esi                             REG:eax;REG:esi
      0x7d10c0  5e                       pop      esi                                  REG:esi
      0x7d10c1  c3                       ret                                           
      0x7d10c2  55                       push     ebp                                  REG:ebp
      0x7d10c3  8bec                     mov      ebp, esp                             REG:ebp;REG:esp
      0x7d10c5  6aff                     push     -1                                   IMM:0x-1
   HIT 0x7d33c3 ff359c8bb700             push     dword ptr [0xb78b9c]  function=[0x7d3374..0x7d33fc] rows=54
      0x7d33b0  6a09                     push     9                                    IMM:0x9
      0x7d33b2  8bf8                     mov      edi, eax                             REG:edi;REG:eax
      0x7d33b4  e89da6ffff               call     0x7cda56                             IMM:0x7cda56
      0x7d33b9  83c40c                   add      esp, 0xc                             REG:esp;IMM:0xc
      0x7d33bc  85ff                     test     edi, edi                             REG:edi;REG:edi
      0x7d33be  752b                     jne      0x7d33eb                             IMM:0x7d33eb
      0x7d33c0  56                       push     esi                                  REG:esi
      0x7d33c1  6a08                     push     8                                    IMM:0x8
      0x7d33c3  ff359c8bb700             push     dword ptr [0xb78b9c]                 MEM:[-+-*1+0xb78b9c] *
      0x7d33c9  ff1578127e00             call     dword ptr [0x7e1278]                 MEM:[-+-*1+0x7e1278]
      0x7d33cf  8bf8                     mov      edi, eax                             REG:edi;REG:eax
      0x7d33d1  85ff                     test     edi, edi                             REG:edi;REG:edi
      0x7d33d3  7522                     jne      0x7d33f7                             IMM:0x7d33f7
      0x7d33d5  833dc482b70000           cmp      dword ptr [0xb782c4], 0              MEM:[-+-*1+0xb782c4];IMM:0x0
      0x7d33dc  7419                     je       0x7d33f7                             IMM:0x7d33f7
      0x7d33de  56                       push     esi                                  REG:esi
      0x7d33df  e804d3ffff               call     0x7d06e8                             IMM:0x7d06e8

=== 3b. RAW DISP32 CENSUS (alignment-free, includes data false positives) ===
   RAW 0x7c9424 target=0xb78b9c
   RAW 0x7c94af target=0xb78b9c
   RAW 0x7cf6cb target=0xb78b9c
   RAW 0x7cf6dc target=0xb78b9c
   RAW 0x7cf700 target=0xb78b98
   RAW 0x7cf72f target=0xb78b9c
   RAW 0x7cf745 target=0xb78b98
   RAW 0x7cf74d target=0xb78b9c
   RAW 0x7cf755 target=0xb78b9c
   RAW 0x7cf788 target=0xb78b9c
   RAW 0x7cf795 target=0xb78b98
   RAW 0x7cf7c6 target=0xb78b98
   RAW 0x7cfaa8 target=0xb78b9c
   RAW 0x7cfab9 target=0xb78b98
   RAW 0x7cfaf4 target=0xb78b98
   RAW 0x7cfb20 target=0xb78b98
   RAW 0x7cfe39 target=0xb78b98
   RAW 0x7cfe40 target=0xb78b9c
   RAW 0x7cfe56 target=0xb78b98
   RAW 0x7cfe61 target=0xb78b98
   RAW 0x7cfe71 target=0xb78b9c
   RAW 0x7cfea5 target=0xb78b9c
   RAW 0x7d034b target=0xb78b9c
   RAW 0x7d035c target=0xb78b98
   RAW 0x7d03a9 target=0xb78b98
   RAW 0x7d03c1 target=0xb78b98
   RAW 0x7d0ff6 target=0xb78b9c
   RAW 0x7d1049 target=0xb78b9c
   RAW 0x7d10b2 target=0xb78b9c
   RAW 0x7d33c5 target=0xb78b9c

=== 4. PE IMPORT + IAT CORROBORATION ===
dlls=16 slots=372
0x7e1278 raw8=700c4100640c4100 import=('KERNEL32.dll', 'HeapAlloc', 409)
0x7e1298 raw8=e20c41001c0d4100 import=('KERNEL32.dll', 'HeapCreate', 411)
0x7e1190 raw8=5cff40006aff4000 import=('KERNEL32.dll', 'HeapDestroy', 413)
0x7e127c raw8=640c4100b20c4100 import=('KERNEL32.dll', 'HeapFree', 415)
0x7e1290 raw8=f00c4100fe0c4100 import=('KERNEL32.dll', 'VirtualFree', 703)
0x7e12a4 raw8=0e0d4100480d4100 import=('KERNEL32.dll', 'HeapReAlloc', 418)
0x7e12a0 raw8=2c0d41000e0d4100 import=('KERNEL32.dll', 'HeapSize', 419)

=== 5. FIELD-OFFSET [reg+disp] CONSUMER ANALYSIS ===
--- consumer 0x7cf6ff function=[0x7cf6ed..0x7cf761] rows=38 ---
   0x7cf6e8  c3                       ret                                           
   0x7cf6e9  6a01                     push     1                                    IMM:0x1
   0x7cf6eb  58                       pop      eax                                  REG:eax
   0x7cf6ec  c3                       ret                                           
   0x7cf6ed  53                       push     ebx                                  REG:ebx
   0x7cf6ee  33db                     xor      ebx, ebx                             REG:ebx;REG:ebx
   0x7cf6f0  391d948bb700             cmp      dword ptr [0xb78b94], ebx            MEM:[-+-*1+0xb78b94];REG:ebx
   0x7cf6f6  55                       push     ebp                                  REG:ebp
   0x7cf6f7  8b2d7c127e00             mov      ebp, dword ptr [0x7e127c]            REG:ebp;MEM:[-+-*1+0x7e127c]
   0x7cf6fd  7e44                     jle      0x7cf743                             IMM:0x7cf743
   0x7cf6ff  a1988bb700               mov      eax, dword ptr [0xb78b98]            REG:eax;MEM:[-+-*1+0xb78b98] *
   0x7cf704  56                       push     esi                                  REG:esi
   0x7cf705  57                       push     edi                                  REG:edi
   0x7cf706  8b3d90127e00             mov      edi, dword ptr [0x7e1290]            REG:edi;MEM:[-+-*1+0x7e1290]
   0x7cf70c  8d700c                   lea      esi, [eax + 0xc]                     REG:esi;MEM:[eax+-*1+0xc]
   0x7cf70f  6800400000               push     0x4000                               IMM:0x4000
   0x7cf714  6800001000               push     0x100000                             IMM:0x100000
   0x7cf719  ff36                     push     dword ptr [esi]                      MEM:[esi+-*1+0x0]
   0x7cf71b  ffd7                     call     edi                                  REG:edi
   0x7cf71d  6800800000               push     0x8000                               IMM:0x8000
   0x7cf722  6a00                     push     0                                    IMM:0x0
--- consumer 0x7cf70c function=[0x7cf6ed..0x7cf761] rows=38 ---
   0x7cf6ed  53                       push     ebx                                  REG:ebx
   0x7cf6ee  33db                     xor      ebx, ebx                             REG:ebx;REG:ebx
   0x7cf6f0  391d948bb700             cmp      dword ptr [0xb78b94], ebx            MEM:[-+-*1+0xb78b94];REG:ebx
   0x7cf6f6  55                       push     ebp                                  REG:ebp
   0x7cf6f7  8b2d7c127e00             mov      ebp, dword ptr [0x7e127c]            REG:ebp;MEM:[-+-*1+0x7e127c]
   0x7cf6fd  7e44                     jle      0x7cf743                             IMM:0x7cf743
   0x7cf6ff  a1988bb700               mov      eax, dword ptr [0xb78b98]            REG:eax;MEM:[-+-*1+0xb78b98]
   0x7cf704  56                       push     esi                                  REG:esi
   0x7cf705  57                       push     edi                                  REG:edi
   0x7cf706  8b3d90127e00             mov      edi, dword ptr [0x7e1290]            REG:edi;MEM:[-+-*1+0x7e1290]
   0x7cf70c  8d700c                   lea      esi, [eax + 0xc]                     REG:esi;MEM:[eax+-*1+0xc] *
   0x7cf70f  6800400000               push     0x4000                               IMM:0x4000
   0x7cf714  6800001000               push     0x100000                             IMM:0x100000
   0x7cf719  ff36                     push     dword ptr [esi]                      MEM:[esi+-*1+0x0]
   0x7cf71b  ffd7                     call     edi                                  REG:edi
   0x7cf71d  6800800000               push     0x8000                               IMM:0x8000
   0x7cf722  6a00                     push     0                                    IMM:0x0
   0x7cf724  ff36                     push     dword ptr [esi]                      MEM:[esi+-*1+0x0]
   0x7cf726  ffd7                     call     edi                                  REG:edi
   0x7cf728  ff7604                   push     dword ptr [esi + 4]                  MEM:[esi+-*1+0x4]
   0x7cf72b  6a00                     push     0                                    IMM:0x0
--- consumer 0x7cf728 function=[0x7cf6ed..0x7cf761] rows=38 ---
   0x7cf706  8b3d90127e00             mov      edi, dword ptr [0x7e1290]            REG:edi;MEM:[-+-*1+0x7e1290]
   0x7cf70c  8d700c                   lea      esi, [eax + 0xc]                     REG:esi;MEM:[eax+-*1+0xc]
   0x7cf70f  6800400000               push     0x4000                               IMM:0x4000
   0x7cf714  6800001000               push     0x100000                             IMM:0x100000
   0x7cf719  ff36                     push     dword ptr [esi]                      MEM:[esi+-*1+0x0]
   0x7cf71b  ffd7                     call     edi                                  REG:edi
   0x7cf71d  6800800000               push     0x8000                               IMM:0x8000
   0x7cf722  6a00                     push     0                                    IMM:0x0
   0x7cf724  ff36                     push     dword ptr [esi]                      MEM:[esi+-*1+0x0]
   0x7cf726  ffd7                     call     edi                                  REG:edi
   0x7cf728  ff7604                   push     dword ptr [esi + 4]                  MEM:[esi+-*1+0x4] *
   0x7cf72b  6a00                     push     0                                    IMM:0x0
   0x7cf72d  ff359c8bb700             push     dword ptr [0xb78b9c]                 MEM:[-+-*1+0xb78b9c]
   0x7cf733  ffd5                     call     ebp                                  REG:ebp
   0x7cf735  83c614                   add      esi, 0x14                            REG:esi;IMM:0x14
   0x7cf738  43                       inc      ebx                                  REG:ebx
   0x7cf739  3b1d948bb700             cmp      ebx, dword ptr [0xb78b94]            REG:ebx;MEM:[-+-*1+0xb78b94]
   0x7cf73f  7cce                     jl       0x7cf70f                             IMM:0x7cf70f
   0x7cf741  5f                       pop      edi                                  REG:edi
   0x7cf742  5e                       pop      esi                                  REG:esi
   0x7cf743  ff35988bb700             push     dword ptr [0xb78b98]                 MEM:[-+-*1+0xb78b98]
--- consumer 0x7cf735 function=[0x7cf6ed..0x7cf761] rows=38 ---
   0x7cf719  ff36                     push     dword ptr [esi]                      MEM:[esi+-*1+0x0]
   0x7cf71b  ffd7                     call     edi                                  REG:edi
   0x7cf71d  6800800000               push     0x8000                               IMM:0x8000
   0x7cf722  6a00                     push     0                                    IMM:0x0
   0x7cf724  ff36                     push     dword ptr [esi]                      MEM:[esi+-*1+0x0]
   0x7cf726  ffd7                     call     edi                                  REG:edi
   0x7cf728  ff7604                   push     dword ptr [esi + 4]                  MEM:[esi+-*1+0x4]
   0x7cf72b  6a00                     push     0                                    IMM:0x0
   0x7cf72d  ff359c8bb700             push     dword ptr [0xb78b9c]                 MEM:[-+-*1+0xb78b9c]
   0x7cf733  ffd5                     call     ebp                                  REG:ebp
   0x7cf735  83c614                   add      esi, 0x14                            REG:esi;IMM:0x14 *
   0x7cf738  43                       inc      ebx                                  REG:ebx
   0x7cf739  3b1d948bb700             cmp      ebx, dword ptr [0xb78b94]            REG:ebx;MEM:[-+-*1+0xb78b94]
   0x7cf73f  7cce                     jl       0x7cf70f                             IMM:0x7cf70f
   0x7cf741  5f                       pop      edi                                  REG:edi
   0x7cf742  5e                       pop      esi                                  REG:esi
   0x7cf743  ff35988bb700             push     dword ptr [0xb78b98]                 MEM:[-+-*1+0xb78b98]
   0x7cf749  6a00                     push     0                                    IMM:0x0
   0x7cf74b  ff359c8bb700             push     dword ptr [0xb78b9c]                 MEM:[-+-*1+0xb78b9c]
   0x7cf751  ffd5                     call     ebp                                  REG:ebp
   0x7cf753  ff359c8bb700             push     dword ptr [0xb78b9c]                 MEM:[-+-*1+0xb78b9c]
--- consumer 0x7cfab9 function=[0x7cf7e8..0x7cfb12] rows=264 ---
   0x7cfa94  53                       push     ebx                                  REG:ebx
   0x7cfa95  6a00                     push     0                                    IMM:0x0
   0x7cfa97  ff700c                   push     dword ptr [eax + 0xc]                MEM:[eax+-*1+0xc]
   0x7cfa9a  ffd7                     call     edi                                  REG:edi
   0x7cfa9c  a1908bb700               mov      eax, dword ptr [0xb78b90]            REG:eax;MEM:[-+-*1+0xb78b90]
   0x7cfaa1  ff7010                   push     dword ptr [eax + 0x10]               MEM:[eax+-*1+0x10]
   0x7cfaa4  6a00                     push     0                                    IMM:0x0
   0x7cfaa6  ff359c8bb700             push     dword ptr [0xb78b9c]                 MEM:[-+-*1+0xb78b9c]
   0x7cfaac  ff157c127e00             call     dword ptr [0x7e127c]                 MEM:[-+-*1+0x7e127c]
   0x7cfab2  a1948bb700               mov      eax, dword ptr [0xb78b94]            REG:eax;MEM:[-+-*1+0xb78b94]
   0x7cfab7  8b15988bb700             mov      edx, dword ptr [0xb78b98]            REG:edx;MEM:[-+-*1+0xb78b98]
   0x7cfabd  8d0480                   lea      eax, [eax + eax*4]                   REG:eax;MEM:[eax+eax*4+0x0]
   0x7cfac0  c1e002                   shl      eax, 2                               REG:eax;IMM:0x2
   0x7cfac3  8bc8                     mov      ecx, eax                             REG:ecx;REG:eax
   0x7cfac5  a1908bb700               mov      eax, dword ptr [0xb78b90]            REG:eax;MEM:[-+-*1+0xb78b90]
   0x7cfaca  2bc8                     sub      ecx, eax                             REG:ecx;REG:eax
   0x7cfacc  8d4c11ec                 lea      ecx, [ecx + edx - 0x14]              REG:ecx;MEM:[ecx+edx*1+0xffffffec]
   0x7cfad0  51                       push     ecx                                  REG:ecx
   0x7cfad1  8d4814                   lea      ecx, [eax + 0x14]                    REG:ecx;MEM:[eax+-*1+0x14]
   0x7cfad4  51                       push     ecx                                  REG:ecx
   0x7cfad5  50                       push     eax                                  REG:eax
--- consumer 0x7cfaf4 function=[0x7cf7e8..0x7cfb12] rows=264 ---
   0x7cfad1  8d4814                   lea      ecx, [eax + 0x14]                    REG:ecx;MEM:[eax+-*1+0x14]
   0x7cfad4  51                       push     ecx                                  REG:ecx
   0x7cfad5  50                       push     eax                                  REG:eax
   0x7cfad6  e8b5a5ffff               call     0x7ca090                             IMM:0x7ca090
   0x7cfadb  8b4508                   mov      eax, dword ptr [ebp + 8]             REG:eax;MEM:[ebp+-*1+0x8]
   0x7cfade  83c40c                   add      esp, 0xc                             REG:esp;IMM:0xc
   0x7cfae1  ff0d948bb700             dec      dword ptr [0xb78b94]                 MEM:[-+-*1+0xb78b94]
   0x7cfae7  3b05908bb700             cmp      eax, dword ptr [0xb78b90]            REG:eax;MEM:[-+-*1+0xb78b90]
   0x7cfaed  7603                     jbe      0x7cfaf2                             IMM:0x7cfaf2
   0x7cfaef  83e814                   sub      eax, 0x14                            REG:eax;IMM:0x14
   0x7cfaf2  8b0d988bb700             mov      ecx, dword ptr [0xb78b98]            REG:ecx;MEM:[-+-*1+0xb78b98]
   0x7cfaf8  890d8c8bb700             mov      dword ptr [0xb78b8c], ecx            MEM:[-+-*1+0xb78b8c];REG:ecx
   0x7cfafe  eb03                     jmp      0x7cfb03                             IMM:0x7cfb03
   0x7cfb00  8b4508                   mov      eax, dword ptr [ebp + 8]             REG:eax;MEM:[ebp+-*1+0x8]
   0x7cfb03  a3908bb700               mov      dword ptr [0xb78b90], eax            MEM:[-+-*1+0xb78b90];REG:eax
   0x7cfb08  8935888bb700             mov      dword ptr [0xb78b88], esi            MEM:[-+-*1+0xb78b88];REG:esi
   0x7cfb0e  5f                       pop      edi                                  REG:edi
   0x7cfb0f  5e                       pop      esi                                  REG:esi
   0x7cfb10  5b                       pop      ebx                                  REG:ebx
   0x7cfb11  c9                       leave                                         
   0x7cfb12  c3                       ret                                           
--- consumer 0x7cfe56 function=[0x7cfe1c..0x7cfecc] rows=53 ---
   0x7cfe2f  8d448950                 lea      eax, [ecx + ecx*4 + 0x50]            REG:eax;MEM:[ecx+ecx*4+0x50]
   0x7cfe33  c1e002                   shl      eax, 2                               REG:eax;IMM:0x2
   0x7cfe36  50                       push     eax                                  REG:eax
   0x7cfe37  ff35988bb700             push     dword ptr [0xb78b98]                 MEM:[-+-*1+0xb78b98]
   0x7cfe3d  57                       push     edi                                  REG:edi
   0x7cfe3e  ff359c8bb700             push     dword ptr [0xb78b9c]                 MEM:[-+-*1+0xb78b9c]
   0x7cfe44  ff15a4127e00             call     dword ptr [0x7e12a4]                 MEM:[-+-*1+0x7e12a4]
   0x7cfe4a  3bc7                     cmp      eax, edi                             REG:eax;REG:edi
   0x7cfe4c  7461                     je       0x7cfeaf                             IMM:0x7cfeaf
   0x7cfe4e  8305848bb70010           add      dword ptr [0xb78b84], 0x10           MEM:[-+-*1+0xb78b84];IMM:0x10
   0x7cfe55  a3988bb700               mov      dword ptr [0xb78b98], eax            MEM:[-+-*1+0xb78b98];REG:eax
   0x7cfe5a  a1948bb700               mov      eax, dword ptr [0xb78b94]            REG:eax;MEM:[-+-*1+0xb78b94]
   0x7cfe5f  8b0d988bb700             mov      ecx, dword ptr [0xb78b98]            REG:ecx;MEM:[-+-*1+0xb78b98]
   0x7cfe65  68c4410000               push     0x41c4                               IMM:0x41c4
   0x7cfe6a  6a08                     push     8                                    IMM:0x8
   0x7cfe6c  8d0480                   lea      eax, [eax + eax*4]                   REG:eax;MEM:[eax+eax*4+0x0]
   0x7cfe6f  ff359c8bb700             push     dword ptr [0xb78b9c]                 MEM:[-+-*1+0xb78b9c]
   0x7cfe75  8d3481                   lea      esi, [ecx + eax*4]                   REG:esi;MEM:[ecx+eax*4+0x0]
   0x7cfe78  ff1578127e00             call     dword ptr [0x7e1278]                 MEM:[-+-*1+0x7e1278]
   0x7cfe7e  3bc7                     cmp      eax, edi                             REG:eax;REG:edi
   0x7cfe80  894610                   mov      dword ptr [esi + 0x10], eax          MEM:[esi+-*1+0x10];REG:eax
--- consumer 0x7cfe61 function=[0x7cfe1c..0x7cfecc] rows=53 ---
   0x7cfe36  50                       push     eax                                  REG:eax
   0x7cfe37  ff35988bb700             push     dword ptr [0xb78b98]                 MEM:[-+-*1+0xb78b98]
   0x7cfe3d  57                       push     edi                                  REG:edi
   0x7cfe3e  ff359c8bb700             push     dword ptr [0xb78b9c]                 MEM:[-+-*1+0xb78b9c]
   0x7cfe44  ff15a4127e00             call     dword ptr [0x7e12a4]                 MEM:[-+-*1+0x7e12a4]
   0x7cfe4a  3bc7                     cmp      eax, edi                             REG:eax;REG:edi
   0x7cfe4c  7461                     je       0x7cfeaf                             IMM:0x7cfeaf
   0x7cfe4e  8305848bb70010           add      dword ptr [0xb78b84], 0x10           MEM:[-+-*1+0xb78b84];IMM:0x10
   0x7cfe55  a3988bb700               mov      dword ptr [0xb78b98], eax            MEM:[-+-*1+0xb78b98];REG:eax
   0x7cfe5a  a1948bb700               mov      eax, dword ptr [0xb78b94]            REG:eax;MEM:[-+-*1+0xb78b94]
   0x7cfe5f  8b0d988bb700             mov      ecx, dword ptr [0xb78b98]            REG:ecx;MEM:[-+-*1+0xb78b98]
   0x7cfe65  68c4410000               push     0x41c4                               IMM:0x41c4
   0x7cfe6a  6a08                     push     8                                    IMM:0x8
   0x7cfe6c  8d0480                   lea      eax, [eax + eax*4]                   REG:eax;MEM:[eax+eax*4+0x0]
   0x7cfe6f  ff359c8bb700             push     dword ptr [0xb78b9c]                 MEM:[-+-*1+0xb78b9c]
   0x7cfe75  8d3481                   lea      esi, [ecx + eax*4]                   REG:esi;MEM:[ecx+eax*4+0x0]
   0x7cfe78  ff1578127e00             call     dword ptr [0x7e1278]                 MEM:[-+-*1+0x7e1278]
   0x7cfe7e  3bc7                     cmp      eax, edi                             REG:eax;REG:edi
   0x7cfe80  894610                   mov      dword ptr [esi + 0x10], eax          MEM:[esi+-*1+0x10];REG:eax
   0x7cfe83  742a                     je       0x7cfeaf                             IMM:0x7cfeaf
   0x7cfe85  6a04                     push     4                                    IMM:0x4

=== 6. FUNCTION BOUNDARY TABLE FOR ALL CALL SITES / HITS ===
center=0x7c9422 start=0x7c9417 ret_end=0x7c942f rows=9
center=0x7c94ad start=0x7c946e ret_end=0x7c94bb rows=30
center=0x7cf6ca start=0x7cf6b1 ret_end=0x7cf6e8 rows=17
center=0x7cf6d1 start=0x7cf6b1 ret_end=0x7cf6e8 rows=17
center=0x7cf6da start=0x7cf6b1 ret_end=0x7cf6e8 rows=17
center=0x7cf6ff start=0x7cf6ed ret_end=0x7cf761 rows=38
center=0x7cf72d start=0x7cf6ed ret_end=0x7cf761 rows=38
center=0x7cf743 start=0x7cf6ed ret_end=0x7cf761 rows=38
center=0x7cf74b start=0x7cf6ed ret_end=0x7cf761 rows=38
center=0x7cf753 start=0x7cf6ed ret_end=0x7cf761 rows=38
center=0x7cf786 start=0x7cf77f ret_end=0x7cf79b rows=8
center=0x7cf794 start=0x7cf77f ret_end=0x7cf79b rows=8
center=0x7cf7c5 start=0x7cf7bd ret_end=0x7cf7e7 rows=14
center=0x7cfaa6 start=0x7cf7e8 ret_end=0x7cfb12 rows=264
center=0x7cfab7 start=0x7cf7e8 ret_end=0x7cfb12 rows=264
center=0x7cfaf2 start=0x7cf7e8 ret_end=0x7cfb12 rows=264
center=0x7cfb1e start=0x7cfb13 ret_end=0x7cfe1b rows=275
center=0x7cfe37 start=0x7cfe1c ret_end=0x7cfecc rows=53
center=0x7cfe3e start=0x7cfe1c ret_end=0x7cfecc rows=53
center=0x7cfe55 start=0x7cfe1c ret_end=0x7cfecc rows=53
center=0x7cfe5f start=0x7cfe1c ret_end=0x7cfecc rows=53
center=0x7cfe6f start=0x7cfe1c ret_end=0x7cfecc rows=53
center=0x7cfea3 start=0x7cfe1c ret_end=0x7cfecc rows=53
center=0x7d0349 start=0x7d02be ret_end=0x7d038e rows=53
center=0x7d035a start=0x7d02be ret_end=0x7d038e rows=53
center=0x7d03a7 start=0x7d038f ret_end=0x7d0680 rows=220
center=0x7d03bf start=0x7d038f ret_end=0x7d0680 rows=220
center=0x7d0ff4 start=0x7d0f45 ret_end=0x7d107c rows=125
center=0x7d1047 start=0x7d0f45 ret_end=0x7d107c rows=125
center=0x7d10b0 start=0x7d107d ret_end=0x7d10c1 rows=27
center=0x7d33c3 start=0x7d3374 ret_end=0x7d33fc rows=54

=== 7. FINAL CONCLUSIONS ===
C1. The wrapper 0x7cf77f itself stores the HeapAlloc return value: 0x7cf78c call [0x7e1278], 0x7cf792 test eax,eax, 0x7cf794 mov dword ptr [0xb78b98], eax. Therefore 0xb78b98 IS the result slot of this allocation. This is a direct EAX-to-global store inside the wrapper, not a caller-side transfer.
C2. 0xb78b9c is a DIFFERENT global: the heap handle from HeapCreate at 0x7cf6c2 stored by 0x7cf6ca mov [0xb78b9c],eax, then pushed as hHeap argument at 0x7cf786 inside the wrapper. It is not the HeapAlloc result; it is the heap handle input.
C3. The unique wrapper caller is 0x7cf6d1 inside function 0x7cf6b1..0x7cf6e8. After the wrapper call it only tests EAX (0x7cf6d6) for success/failure and on failure pushes [0xb78b9c] for HeapDestroy. It does NOT copy the returned EAX into 0xb78b9c or a field; the result was already globally stored by the wrapper itself.
C4. Consumers of 0xb78b98 are other functions: 0x7cf6ff mov eax,[0xb78b98] then 0x7cf70c lea esi,[eax+0xc] followed by 0x7cf719/0x7cf724 push [esi] and 0x7cf735 add esi,0x14 (stride 0x14). This shows the allocated 0x140-byte block is treated as an array of 0x14-byte records with field offset +0xc used as a pointer argument. 0x7cf743 push [0xb78b98] then 0x7cf74b push [0xb78b9c] then 0x7cf751 call ebp (HeapFree) frees the block with the heap handle.
C5. Distinguishing observation: the candidate explanation that the caller saves the EAX return into 0xb78b9c is NEGATED (C2/C3). The correct observation supporting the global-result slot is the wrapper-internal store at 0x7cf794. Field-offset reads from the allocated block exist at +0xc with stride 0x14 in function 0x7cf6ed..0x7cf761.
C6. Still not excluded: this static pass cannot prove runtime aliasing between 0xb78b98 and other globals, cannot establish that every write to 0xb78b98 originates from 0x7cf794 (other writes exist at 0x7cfe56 and 0x7cfaf4 contexts), and cannot prove the 0x14-byte record type or the semantic meaning of field +0xc without RTTI/type info. Dynamic heap tracing on win-main would be required to confirm actual allocation lifetimes.

=== 8. RECOMPUTABLE COMMAND SUMMARY ===
single command: python3 /home/t628/projects/ra2-campaign-forge/_r336/collect_card_a.py
inputs: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
libraries: pefile 2024.8.26, capstone 5.0.7, Python 3 stdlib
methods: pefile import table; capstone disasm_lite over .text in 64KB chunks with skip-on-invalid; raw E8 rel32 census; raw disp32 census; capstone detail only at hit windows
corpus_sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
text_sha256: c0368a179f6e1a0f85bf94ebeb3a3e62efc8b1a2000abe164e5e1c61714eb738
hit_counts: call_sites_to_wrapper=1 decoded_refs_0xb78b98=13 decoded_refs_0xb78b9c=17 raw_disp32_0xb78b98=13 raw_disp32_0xb78b9c=17
conclusion: 0xb78b98 is the HeapAlloc result slot written inside the wrapper at 0x7cf794; 0xb78b9c is the HeapCreate heap-handle slot; field offset +0xc with stride 0x14 observed in function 0x7cf6ed..0x7cf761
unresolved: runtime aliasing, complete write-origin set, and semantic type of the 0x14-byte record remain unproven without dynamic tracing
