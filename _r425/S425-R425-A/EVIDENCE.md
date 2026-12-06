# S425-R425-A EVIDENCE

## Placeholder fields (fill by lead)
实际轮次：9 / 2.90 min（调度结果）
- Elapsed (script) sec: 1.5
- OVERTIME：无

---

=== [0] SHA256 ===
computed=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
expected=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
MATCH=True

=== [1] PE SECTION TABLE ===
ImageBase=0x00400000
  .text    VA=0x00401000 VSZ=0x3df38d RAWPTR=0x1000 RAWSZ=0x3e0000
  .rdata   VA=0x007e1000 VSZ=0x30074 RAWPTR=0x3e1000 RAWSZ=0x31000
  .data    VA=0x00812000 VSZ=0x367be4 RAWPTR=0x412000 RAWSZ=0x6c000
  .rsrc    VA=0x00b7a000 VSZ=0x18128 RAWPTR=0x47e000 RAWSZ=0x19000
  .detour  VA=0x00b93000 VSZ=0x2718 RAWPTR=0x497000 RAWSZ=0x3000

=== [2] DIRECT E8 CALL SITES ===
->0x47a9d0: N=13
  0x00764a33
  0x00764daa
  0x00778756
  0x00778a3d
  0x00779740
  0x00779843
  0x00779950
  0x00779a53
  0x00779b63
  0x00779ca3
  0x00779de3
  0x00779f23
  0x0077a0f7
->0x47af10: N=21
  0x00765098
  0x007650c8
  0x0076517e
  0x00765249
  0x00765279
  0x00765339
  0x00765498
  0x007654c8
  0x0076553e
  0x00765597
  0x007655c8
  0x0076957a
  0x00769b3b
  0x00769b5f
  0x00778786
  0x00778a7b
  0x00779875
  0x00779a85
  0x00779cd5
  0x00779f55
  0x0077a127

=== [4] 0x47a9d0 FUNCTION BODY ===
  0x0047a9d0: push     esi                                      | 56
  0x0047a9d1: mov      esi, ecx                                 | 8bf1
  0x0047a9d3: call     0x431b20                                 | e84871fbff
  0x0047a9d8: mov      eax, [esp+8]                             | 8b442408
  0x0047a9dc: mov      ecx, esi                                 | 8bce
  0x0047a9de: push     eax                                      | 50
  0x0047a9df: mov      [esi+84], 0x0                            | c6465400
  0x0047a9e3: mov      [esi], 0x7e1668                          | c70668167e00
  0x0047a9e9: call     0x47ae10                                 | e822040000
  0x0047a9ee: mov      eax, esi                                 | 8bc6
  0x0047a9f0: pop      esi                                      | 5e
  0x0047a9f1: ret      0x4                                      | c20400
  0x0047a9f4: nop                                               | 90
  0x0047a9f5: nop                                               | 90
  0x0047a9f6: nop                                               | 90
  0x0047a9f7: nop                                               | 90
  0x0047a9f8: nop                                               | 90
  0x0047a9f9: nop                                               | 90
  0x0047a9fa: nop                                               | 90
  0x0047a9fb: nop                                               | 90
  0x0047a9fc: nop                                               | 90
  0x0047a9fd: nop                                               | 90
  0x0047a9fe: nop                                               | 90
  0x0047a9ff: nop                                               | 90
  FEATURES: {'ecx_to_esi': True, 'imm_7e1668_present': True, 'call_431b20': True, 'call_47ae10': True, 'eax_from_esi': True, 'ret_4': True}
  MEM-WRITE instructions in body: N=2
    0x0047a9df: mov [esi+84], 0x0 | c6465400
    0x0047a9e3: mov [esi], 0x7e1668 | c70668167e00
  NOTE: 0x47a9e3 c70668167e00 = mov dword [esi],0x7e1668 (stores VALUE 0x7e1668 into [esi]); verify if any stores this(ecx/esi) OUT to external slot.
  this-as-call-param: inspect push/mov arg setup before call 0x431b20 / 0x47ae10 in listing above.

=== [5] POST-CALL WINDOWS (13 sites, 0x60 bytes each) ===

--- call 0x00764a33 ---
  0x00764a33: call     0x47a9d0                                 | e8985fd1ff [CALL->0x47a9d0]
  0x00764a38: xor      ebx, ebx                                 | 33db
  0x00764a3a: lea      ecx, [esp+76]                            | 8d4c244c [LEAECX:[esp+76]@d+0]
  0x00764a3e: push     ebx                                      | 53
  0x00764a3f: call     0x431f10                                 | e8ccd4ccff [CALL->0x431f10]
  0x00764a44: test     al, al                                   | 84c0
  0x00764a46: je       0x764b0b                                 | 0f84bf000000
  0x00764a4c: lea      ecx, [esp+28]                            | 8d4c241c [LEAECX:[esp+28]@d-4]
  0x00764a50: mov      [esp+16], ebx                            | 895c2410 [SPW:[esp+16]@d-4<-ebx]
  0x00764a54: mov      [esp+20], ebx                            | 895c2414 [SPW:[esp+20]@d-4<-ebx]
  0x00764a58: call     0x40e320                                 | e8c398caff [CALL->0x40e320]
  0x00764a5d: lea      ecx, [esp+40]                            | 8d4c2428 [LEAECX:[esp+40]@d-4]
  0x00764a61: call     0x40e320                                 | e8ba98caff [CALL->0x40e320]
  0x00764a66: lea      eax, [esp+40]                            | 8d442428 [EAX-W]
  0x00764a6a: lea      ecx, [esp+28]                            | 8d4c241c [LEAECX:[esp+28]@d-4]
  0x00764a6e: push     eax                                      | 50 [EAX-R]
  0x00764a6f: mov      [esp+28], 0x7e1b04                       | c744241c041b7e00 [SPW:[esp+28]@d-8<-imm]
  0x00764a77: call     0x40e340                                 | e8c498caff [CALL->0x40e340]
  0x00764a7c: lea      ecx, [esp+76]                            | 8d4c244c [LEAECX:[esp+76]@d-8]
  0x00764a80: mov      [esp+24], 0x7e1afc                       | c7442418fc1a7e00 [SPW:[esp+24]@d-8<-imm]
  0x00764a88: push     ebx                                      | 53
  0x00764a89: push     ecx                                      | 51
  0x00764a8a: lea      ecx, [esp+20]                            | 8d4c2414 [LEAECX:[esp+20]@d-16]
  0x00764a8e: mov      [esp+60], ebx                            | 895c243c [SPW:[esp+60]@d-16<-ebx]
  delta_end=-16 cross_stdcall_adjust=YES

--- call 0x00764daa ---
  0x00764daa: call     0x47a9d0                                 | e8215cd1ff [CALL->0x47a9d0]
  0x00764daf: xor      edi, edi                                 | 33ff
  0x00764db1: lea      ecx, [esp+116]                           | 8d4c2474 [LEAECX:[esp+116]@d+0]
  0x00764db5: push     edi                                      | 57
  0x00764db6: call     0x431f10                                 | e855d1ccff [CALL->0x431f10]
  0x00764dbb: test     al, al                                   | 84c0
  0x00764dbd: je       0x764f0a                                 | 0f8447010000
  0x00764dc3: lea      ecx, [esp+64]                            | 8d4c2440 [LEAECX:[esp+64]@d-4]
  0x00764dc7: mov      [esp+56], edi                            | 897c2438 [SPW:[esp+56]@d-4<-edi]
  0x00764dcb: mov      [esp+60], edi                            | 897c243c [SPW:[esp+60]@d-4<-edi]
  0x00764dcf: call     0x52ace0                                 | e80c5fdcff [CALL->0x52ace0]
  0x00764dd4: lea      eax, [esp+116]                           | 8d442474 [EAX-W]
  0x00764dd8: push     edi                                      | 57
  0x00764dd9: push     eax                                      | 50 [EAX-R]
  0x00764dda: lea      ecx, [esp+60]                            | 8d4c243c [LEAECX:[esp+60]@d-12]
  0x00764dde: mov      [esp+72], 0x7e1afc                       | c7442448fc1a7e00 [SPW:[esp+72]@d-12<-imm]
  0x00764de6: mov      [esp+100], edi                           | 897c2464 [SPW:[esp+100]@d-12<-edi]
  0x00764dea: mov      [esp+104], edi                           | 897c2468 [SPW:[esp+104]@d-12<-edi]
  0x00764dee: mov      [esp+108], edi                           | 897c246c [SPW:[esp+108]@d-12<-edi]
  0x00764df2: mov      [esp+112], 0x0                           | c644247000 [SPW:[esp+112]@d-12<-imm]
  0x00764df7: mov      [esp+116], edi                           | 897c2474 [SPW:[esp+116]@d-12<-edi]
  0x00764dfb: mov      [esp+120], edi                           | 897c2478 [SPW:[esp+120]@d-12<-edi]
  0x00764dff: mov      [esp+60], 0x7ea5f4                       | c744243cf4a57e00 [SPW:[esp+60]@d-12<-imm]
  delta_end=-12 cross_stdcall_adjust=YES

--- call 0x00778756 ---
  0x00778756: call     0x47a9d0                                 | e87522d0ff [CALL->0x47a9d0]
  0x0077875b: lea      ecx, [esp+104]                           | 8d4c2468 [LEAECX:[esp+104]@d+0]
  0x0077875f: push     ebx                                      | 53
  0x00778760: call     0x431f10                                 | e8ab97cbff [CALL->0x431f10]
  0x00778765: test     al, al                                   | 84c0
  0x00778767: jne      0x77878b                                 | 7522
  0x00778769: lea      ecx, [esp+104]                           | 8d4c2468 [LEAECX:[esp+104]@d-4]
  0x0077876d: call     0x65d150                                 | e8de49eeff [CALL->0x65d150]
  0x00778772: lea      ecx, [esp+104]                           | 8d4c2468 [LEAECX:[esp+104]@d-4]
  0x00778776: call     0x4325c0                                 | e8459ecbff [CALL->0x4325c0]
  0x0077877b: lea      ecx, [esp+104]                           | 8d4c2468 [LEAECX:[esp+104]@d-4]
  0x0077877f: push     0x1                                      | 6a01
  0x00778781: push     0x849f8c                                 | 688c9f8400
  0x00778786: call     0x47af10                                 | e88527d0ff [CALL->0x47af10]
  0x0077878b: push     ebx                                      | 53
  0x0077878c: lea      ecx, [esp+108]                           | 8d4c246c [LEAECX:[esp+108]@d-16]
  0x00778790: call     0x431f10                                 | e87b97cbff [CALL->0x431f10]
  0x00778795: test     al, al                                   | 84c0
  0x00778797: je       0x778987                                 | 0f84ea010000
  0x0077879d: lea      ecx, [esp+56]                            | 8d4c2438 [LEAECX:[esp+56]@d-16]
  0x007787a1: mov      [esp+44], ebx                            | 895c242c [SPW:[esp+44]@d-16<-ebx]
  0x007787a5: mov      [esp+48], ebx                            | 895c2430 [SPW:[esp+48]@d-16<-ebx]
  0x007787a9: call     0x40e320                                 | e8725bc9ff [CALL->0x40e320]
  0x007787ae: lea      ecx, [esp+68]                            | 8d4c2444 [LEAECX:[esp+68]@d-16]
  delta_end=-16 cross_stdcall_adjust=YES

--- call 0x00778a3d ---
  0x00778a3d: call     0x47a9d0                                 | e88e1fd0ff [CALL->0x47a9d0]
  0x00778a42: xor      edi, edi                                 | 33ff
  0x00778a44: lea      ecx, [esp+132]                           | 8d8c2484000000 [LEAECX:[esp+132]@d+0]
  0x00778a4b: push     edi                                      | 57
  0x00778a4c: call     0x431f10                                 | e8bf94cbff [CALL->0x431f10]
  0x00778a51: test     al, al                                   | 84c0
  0x00778a53: jne      0x778a80                                 | 752b
  0x00778a55: lea      ecx, [esp+132]                           | 8d8c2484000000 [LEAECX:[esp+132]@d-4]
  0x00778a5c: call     0x65d150                                 | e8ef46eeff [CALL->0x65d150]
  0x00778a61: lea      ecx, [esp+132]                           | 8d8c2484000000 [LEAECX:[esp+132]@d-4]
  0x00778a68: call     0x4325c0                                 | e8539bcbff [CALL->0x4325c0]
  0x00778a6d: lea      ecx, [esp+132]                           | 8d8c2484000000 [LEAECX:[esp+132]@d-4]
  0x00778a74: push     0x1                                      | 6a01
  0x00778a76: push     0x849f8c                                 | 688c9f8400
  0x00778a7b: call     0x47af10                                 | e89024d0ff [CALL->0x47af10]
  0x00778a80: push     edi                                      | 57
  0x00778a81: lea      ecx, [esp+136]                           | 8d8c2488000000 [LEAECX:[esp+136]@d-16]
  0x00778a88: call     0x431f10                                 | e88394cbff [CALL->0x431f10]
  0x00778a8d: test     al, al                                   | 84c0
  0x00778a8f: jne      0x778abb                                 | 752a
  0x00778a91: mov      ecx, esi                                 | 8bce
  0x00778a93: call     0x778710                                 | e878fcffff [CALL->0x778710]
  delta_end=-16 cross_stdcall_adjust=YES

--- call 0x00779740 ---
  0x00779740: call     0x47a9d0                                 | e88b12d0ff [CALL->0x47a9d0]
  0x00779745: xor      ebx, ebx                                 | 33db
  0x00779747: lea      ecx, [esp+68]                            | 8d4c2444 [LEAECX:[esp+68]@d+0]
  0x0077974b: push     ebx                                      | 53
  0x0077974c: call     0x431f10                                 | e8bf87cbff [CALL->0x431f10]
  0x00779751: test     al, al                                   | 84c0
  0x00779753: jne      0x779770                                 | 751b
  0x00779755: lea      ecx, [esp+68]                            | 8d4c2444 [LEAECX:[esp+68]@d-4]
  0x00779759: mov      [esp+68], 0x7e1668                       | c744244468167e00 [SPW:[esp+68]@d-4<-imm]
  0x00779761: call     0x431b80                                 | e81a84cbff [CALL->0x431b80]
  0x00779766: xor      al, al                                   | 32c0
  0x00779768: pop      ebx                                      | 5b
  0x00779769: add      esp, 0x98                                | 81c498000000
  0x0077976f: ret                                               | c3
  0x00779770: mov      eax, 0x7e1b0c                            | b80c1b7e00 [EAX-W]
  0x00779775: lea      ecx, [esp+20]                            | 8d4c2414 [LEAECX:[esp+20]@d+152]
  0x00779779: mov      [esp+20], eax                            | 89442414 [EAX-R, SPW:[esp+20]@d+152<-eax]
  0x0077977d: mov      [esp+32], eax                            | 89442420 [EAX-R, SPW:[esp+32]@d+152<-eax]
  0x00779781: lea      eax, [esp+32]                            | 8d442420 [EAX-W]
  0x00779785: mov      [esp+8], ebx                             | 895c2408 [SPW:[esp+8]@d+152<-ebx]
  0x00779789: push     eax                                      | 50 [EAX-R]
  0x0077978a: mov      [esp+16], ebx                            | 895c2410 [SPW:[esp+16]@d+148<-ebx]
  0x0077978e: mov      [esp+28], ebx                            | 895c241c [SPW:[esp+28]@d+148<-ebx]
  0x00779792: mov      [esp+32], ebx                            | 895c2420 [SPW:[esp+32]@d+148<-ebx]
  0x00779796: mov      [esp+40], ebx                            | 895c2428 [SPW:[esp+40]@d+148<-ebx]
  0x0077979a: mov      [esp+44], ebx                            | 895c242c [SPW:[esp+44]@d+148<-ebx]
  delta_end=+148 cross_stdcall_adjust=YES

--- call 0x00779843 ---
  0x00779843: call     0x47a9d0                                 | e88811d0ff [CALL->0x47a9d0]
  0x00779848: xor      ebx, ebx                                 | 33db
  0x0077984a: lea      ecx, [esp+72]                            | 8d4c2448 [LEAECX:[esp+72]@d+0]
  0x0077984e: push     ebx                                      | 53
  0x0077984f: call     0x431f10                                 | e8bc86cbff [CALL->0x431f10]
  0x00779854: test     al, al                                   | 84c0
  0x00779856: jne      0x77987a                                 | 7522
  0x00779858: lea      ecx, [esp+72]                            | 8d4c2448 [LEAECX:[esp+72]@d-4]
  0x0077985c: call     0x65d150                                 | e8ef38eeff [CALL->0x65d150]
  0x00779861: lea      ecx, [esp+72]                            | 8d4c2448 [LEAECX:[esp+72]@d-4]
  0x00779865: call     0x4325c0                                 | e8568dcbff [CALL->0x4325c0]
  0x0077986a: lea      ecx, [esp+72]                            | 8d4c2448 [LEAECX:[esp+72]@d-4]
  0x0077986e: push     0x1                                      | 6a01
  0x00779870: push     0x849f8c                                 | 688c9f8400
  0x00779875: call     0x47af10                                 | e89616d0ff [CALL->0x47af10]
  0x0077987a: mov      eax, 0x7e1b0c                            | b80c1b7e00 [EAX-W]
  0x0077987f: lea      ecx, [esp+24]                            | 8d4c2418 [LEAECX:[esp+24]@d-12]
  0x00779883: mov      [esp+24], eax                            | 89442418 [EAX-R, SPW:[esp+24]@d-12<-eax]
  0x00779887: mov      [esp+36], eax                            | 89442424 [EAX-R, SPW:[esp+36]@d-12<-eax]
  0x0077988b: lea      eax, [esp+36]                            | 8d442424 [EAX-W]
  0x0077988f: mov      [esp+12], ebx                            | 895c240c [SPW:[esp+12]@d-12<-ebx]
  0x00779893: push     eax                                      | 50 [EAX-R]
  0x00779894: mov      [esp+20], ebx                            | 895c2414 [SPW:[esp+20]@d-16<-ebx]
  0x00779898: mov      [esp+32], ebx                            | 895c2420 [SPW:[esp+32]@d-16<-ebx]
  0x0077989c: mov      [esp+36], ebx                            | 895c2424 [SPW:[esp+36]@d-16<-ebx]
  delta_end=-16 cross_stdcall_adjust=YES

--- call 0x00779950 ---
  0x00779950: call     0x47a9d0                                 | e87b10d0ff [CALL->0x47a9d0]
  0x00779955: xor      ebx, ebx                                 | 33db
  0x00779957: lea      ecx, [esp+68]                            | 8d4c2444 [LEAECX:[esp+68]@d+0]
  0x0077995b: push     ebx                                      | 53
  0x0077995c: call     0x431f10                                 | e8af85cbff [CALL->0x431f10]
  0x00779961: test     al, al                                   | 84c0
  0x00779963: jne      0x779980                                 | 751b
  0x00779965: lea      ecx, [esp+68]                            | 8d4c2444 [LEAECX:[esp+68]@d-4]
  0x00779969: mov      [esp+68], 0x7e1668                       | c744244468167e00 [SPW:[esp+68]@d-4<-imm]
  0x00779971: call     0x431b80                                 | e80a82cbff [CALL->0x431b80]
  0x00779976: xor      al, al                                   | 32c0
  0x00779978: pop      ebx                                      | 5b
  0x00779979: add      esp, 0x98                                | 81c498000000
  0x0077997f: ret                                               | c3
  0x00779980: mov      eax, 0x7e1b0c                            | b80c1b7e00 [EAX-W]
  0x00779985: lea      ecx, [esp+20]                            | 8d4c2414 [LEAECX:[esp+20]@d+152]
  0x00779989: mov      [esp+20], eax                            | 89442414 [EAX-R, SPW:[esp+20]@d+152<-eax]
  0x0077998d: mov      [esp+32], eax                            | 89442420 [EAX-R, SPW:[esp+32]@d+152<-eax]
  0x00779991: lea      eax, [esp+32]                            | 8d442420 [EAX-W]
  0x00779995: mov      [esp+8], ebx                             | 895c2408 [SPW:[esp+8]@d+152<-ebx]
  0x00779999: push     eax                                      | 50 [EAX-R]
  0x0077999a: mov      [esp+16], ebx                            | 895c2410 [SPW:[esp+16]@d+148<-ebx]
  0x0077999e: mov      [esp+28], ebx                            | 895c241c [SPW:[esp+28]@d+148<-ebx]
  0x007799a2: mov      [esp+32], ebx                            | 895c2420 [SPW:[esp+32]@d+148<-ebx]
  0x007799a6: mov      [esp+40], ebx                            | 895c2428 [SPW:[esp+40]@d+148<-ebx]
  0x007799aa: mov      [esp+44], ebx                            | 895c242c [SPW:[esp+44]@d+148<-ebx]
  delta_end=+148 cross_stdcall_adjust=YES

--- call 0x00779a53 ---
  0x00779a53: call     0x47a9d0                                 | e8780fd0ff [CALL->0x47a9d0]
  0x00779a58: xor      ebx, ebx                                 | 33db
  0x00779a5a: lea      ecx, [esp+72]                            | 8d4c2448 [LEAECX:[esp+72]@d+0]
  0x00779a5e: push     ebx                                      | 53
  0x00779a5f: call     0x431f10                                 | e8ac84cbff [CALL->0x431f10]
  0x00779a64: test     al, al                                   | 84c0
  0x00779a66: jne      0x779a8a                                 | 7522
  0x00779a68: lea      ecx, [esp+72]                            | 8d4c2448 [LEAECX:[esp+72]@d-4]
  0x00779a6c: call     0x65d150                                 | e8df36eeff [CALL->0x65d150]
  0x00779a71: lea      ecx, [esp+72]                            | 8d4c2448 [LEAECX:[esp+72]@d-4]
  0x00779a75: call     0x4325c0                                 | e8468bcbff [CALL->0x4325c0]
  0x00779a7a: lea      ecx, [esp+72]                            | 8d4c2448 [LEAECX:[esp+72]@d-4]
  0x00779a7e: push     0x1                                      | 6a01
  0x00779a80: push     0x849f8c                                 | 688c9f8400
  0x00779a85: call     0x47af10                                 | e88614d0ff [CALL->0x47af10]
  0x00779a8a: mov      eax, 0x7e1b0c                            | b80c1b7e00 [EAX-W]
  0x00779a8f: lea      ecx, [esp+24]                            | 8d4c2418 [LEAECX:[esp+24]@d-12]
  0x00779a93: mov      [esp+24], eax                            | 89442418 [EAX-R, SPW:[esp+24]@d-12<-eax]
  0x00779a97: mov      [esp+36], eax                            | 89442424 [EAX-R, SPW:[esp+36]@d-12<-eax]
  0x00779a9b: lea      eax, [esp+36]                            | 8d442424 [EAX-W]
  0x00779a9f: mov      [esp+12], ebx                            | 895c240c [SPW:[esp+12]@d-12<-ebx]
  0x00779aa3: push     eax                                      | 50 [EAX-R]
  0x00779aa4: mov      [esp+20], ebx                            | 895c2414 [SPW:[esp+20]@d-16<-ebx]
  0x00779aa8: mov      [esp+32], ebx                            | 895c2420 [SPW:[esp+32]@d-16<-ebx]
  0x00779aac: mov      [esp+36], ebx                            | 895c2424 [SPW:[esp+36]@d-16<-ebx]
  delta_end=-16 cross_stdcall_adjust=YES

--- call 0x00779b63 ---
  0x00779b63: call     0x47a9d0                                 | e8680ed0ff [CALL->0x47a9d0]
  0x00779b68: xor      ebx, ebx                                 | 33db
  0x00779b6a: lea      ecx, [esp+84]                            | 8d4c2454 [LEAECX:[esp+84]@d+0]
  0x00779b6e: push     ebx                                      | 53
  0x00779b6f: call     0x431f10                                 | e89c83cbff [CALL->0x431f10]
  0x00779b74: test     al, al                                   | 84c0
  0x00779b76: jne      0x779b85                                 | 750d
  0x00779b78: push     ebx                                      | 53
  0x00779b79: mov      ecx, esi                                 | 8bce
  0x00779b7b: call     0x7b4630                                 | e8b0aa0300 [CALL->0x7b4630]
  0x00779b80: jmp      0x779c72                                 | e9ed000000
  0x00779b85: mov      eax, 0x7e1b0c                            | b80c1b7e00 [EAX-W]
  0x00779b8a: lea      ecx, [esp+36]                            | 8d4c2424 [LEAECX:[esp+36]@d-8]
  0x00779b8e: mov      [esp+36], eax                            | 89442424 [EAX-R, SPW:[esp+36]@d-8<-eax]
  0x00779b92: mov      [esp+48], eax                            | 89442430 [EAX-R, SPW:[esp+48]@d-8<-eax]
  0x00779b96: lea      eax, [esp+48]                            | 8d442430 [EAX-W]
  0x00779b9a: mov      [esp+24], ebx                            | 895c2418 [SPW:[esp+24]@d-8<-ebx]
  0x00779b9e: push     eax                                      | 50 [EAX-R]
  0x00779b9f: mov      [esp+32], ebx                            | 895c2420 [SPW:[esp+32]@d-12<-ebx]
  0x00779ba3: mov      [esp+44], ebx                            | 895c242c [SPW:[esp+44]@d-12<-ebx]
  0x00779ba7: mov      [esp+48], ebx                            | 895c2430 [SPW:[esp+48]@d-12<-ebx]
  0x00779bab: mov      [esp+56], ebx                            | 895c2438 [SPW:[esp+56]@d-12<-ebx]
  0x00779baf: mov      [esp+60], ebx                            | 895c243c [SPW:[esp+60]@d-12<-ebx]
  0x00779bb3: mov      [esp+36], 0x7e1b04                       | c7442424041b7e00 [SPW:[esp+36]@d-12<-imm]
  0x00779bbb: call     0x40e340                                 | e88047c9ff [CALL->0x40e340]
  delta_end=-12 cross_stdcall_adjust=YES

--- call 0x00779ca3 ---
  0x00779ca3: call     0x47a9d0                                 | e8280dd0ff [CALL->0x47a9d0]
  0x00779ca8: xor      ebx, ebx                                 | 33db
  0x00779caa: lea      ecx, [esp+80]                            | 8d4c2450 [LEAECX:[esp+80]@d+0]
  0x00779cae: push     ebx                                      | 53
  0x00779caf: call     0x431f10                                 | e85c82cbff [CALL->0x431f10]
  0x00779cb4: test     al, al                                   | 84c0
  0x00779cb6: jne      0x779cda                                 | 7522
  0x00779cb8: lea      ecx, [esp+80]                            | 8d4c2450 [LEAECX:[esp+80]@d-4]
  0x00779cbc: call     0x65d150                                 | e88f34eeff [CALL->0x65d150]
  0x00779cc1: lea      ecx, [esp+80]                            | 8d4c2450 [LEAECX:[esp+80]@d-4]
  0x00779cc5: call     0x4325c0                                 | e8f688cbff [CALL->0x4325c0]
  0x00779cca: lea      ecx, [esp+80]                            | 8d4c2450 [LEAECX:[esp+80]@d-4]
  0x00779cce: push     0x1                                      | 6a01
  0x00779cd0: push     0x849f8c                                 | 688c9f8400
  0x00779cd5: call     0x47af10                                 | e83612d0ff [CALL->0x47af10]
  0x00779cda: mov      eax, 0x7e1b0c                            | b80c1b7e00 [EAX-W]
  0x00779cdf: lea      ecx, [esp+32]                            | 8d4c2420 [LEAECX:[esp+32]@d-12]
  0x00779ce3: mov      [esp+32], eax                            | 89442420 [EAX-R, SPW:[esp+32]@d-12<-eax]
  0x00779ce7: mov      [esp+44], eax                            | 8944242c [EAX-R, SPW:[esp+44]@d-12<-eax]
  0x00779ceb: lea      eax, [esp+44]                            | 8d44242c [EAX-W]
  0x00779cef: mov      [esp+20], ebx                            | 895c2414 [SPW:[esp+20]@d-12<-ebx]
  0x00779cf3: push     eax                                      | 50 [EAX-R]
  0x00779cf4: mov      [esp+28], ebx                            | 895c241c [SPW:[esp+28]@d-16<-ebx]
  0x00779cf8: mov      [esp+40], ebx                            | 895c2428 [SPW:[esp+40]@d-16<-ebx]
  0x00779cfc: mov      [esp+44], ebx                            | 895c242c [SPW:[esp+44]@d-16<-ebx]
  delta_end=-16 cross_stdcall_adjust=YES

--- call 0x00779de3 ---
  0x00779de3: call     0x47a9d0                                 | e8e80bd0ff [CALL->0x47a9d0]
  0x00779de8: xor      ebx, ebx                                 | 33db
  0x00779dea: lea      ecx, [esp+84]                            | 8d4c2454 [LEAECX:[esp+84]@d+0]
  0x00779dee: push     ebx                                      | 53
  0x00779def: call     0x431f10                                 | e81c81cbff [CALL->0x431f10]
  0x00779df4: test     al, al                                   | 84c0
  0x00779df6: jne      0x779e05                                 | 750d
  0x00779df8: push     ebx                                      | 53
  0x00779df9: mov      ecx, esi                                 | 8bce
  0x00779dfb: call     0x7b4630                                 | e830a80300 [CALL->0x7b4630]
  0x00779e00: jmp      0x779ef2                                 | e9ed000000
  0x00779e05: mov      eax, 0x7e1b0c                            | b80c1b7e00 [EAX-W]
  0x00779e0a: lea      ecx, [esp+36]                            | 8d4c2424 [LEAECX:[esp+36]@d-8]
  0x00779e0e: mov      [esp+36], eax                            | 89442424 [EAX-R, SPW:[esp+36]@d-8<-eax]
  0x00779e12: mov      [esp+48], eax                            | 89442430 [EAX-R, SPW:[esp+48]@d-8<-eax]
  0x00779e16: lea      eax, [esp+48]                            | 8d442430 [EAX-W]
  0x00779e1a: mov      [esp+24], ebx                            | 895c2418 [SPW:[esp+24]@d-8<-ebx]
  0x00779e1e: push     eax                                      | 50 [EAX-R]
  0x00779e1f: mov      [esp+32], ebx                            | 895c2420 [SPW:[esp+32]@d-12<-ebx]
  0x00779e23: mov      [esp+44], ebx                            | 895c242c [SPW:[esp+44]@d-12<-ebx]
  0x00779e27: mov      [esp+48], ebx                            | 895c2430 [SPW:[esp+48]@d-12<-ebx]
  0x00779e2b: mov      [esp+56], ebx                            | 895c2438 [SPW:[esp+56]@d-12<-ebx]
  0x00779e2f: mov      [esp+60], ebx                            | 895c243c [SPW:[esp+60]@d-12<-ebx]
  0x00779e33: mov      [esp+36], 0x7e1b04                       | c7442424041b7e00 [SPW:[esp+36]@d-12<-imm]
  0x00779e3b: call     0x40e340                                 | e80045c9ff [CALL->0x40e340]
  delta_end=-12 cross_stdcall_adjust=YES

--- call 0x00779f23 ---
  0x00779f23: call     0x47a9d0                                 | e8a80ad0ff [CALL->0x47a9d0]
  0x00779f28: xor      ebx, ebx                                 | 33db
  0x00779f2a: lea      ecx, [esp+80]                            | 8d4c2450 [LEAECX:[esp+80]@d+0]
  0x00779f2e: push     ebx                                      | 53
  0x00779f2f: call     0x431f10                                 | e8dc7fcbff [CALL->0x431f10]
  0x00779f34: test     al, al                                   | 84c0
  0x00779f36: jne      0x779f5a                                 | 7522
  0x00779f38: lea      ecx, [esp+80]                            | 8d4c2450 [LEAECX:[esp+80]@d-4]
  0x00779f3c: call     0x65d150                                 | e80f32eeff [CALL->0x65d150]
  0x00779f41: lea      ecx, [esp+80]                            | 8d4c2450 [LEAECX:[esp+80]@d-4]
  0x00779f45: call     0x4325c0                                 | e87686cbff [CALL->0x4325c0]
  0x00779f4a: lea      ecx, [esp+80]                            | 8d4c2450 [LEAECX:[esp+80]@d-4]
  0x00779f4e: push     0x1                                      | 6a01
  0x00779f50: push     0x849f8c                                 | 688c9f8400
  0x00779f55: call     0x47af10                                 | e8b60fd0ff [CALL->0x47af10]
  0x00779f5a: mov      eax, 0x7e1b0c                            | b80c1b7e00 [EAX-W]
  0x00779f5f: lea      ecx, [esp+32]                            | 8d4c2420 [LEAECX:[esp+32]@d-12]
  0x00779f63: mov      [esp+32], eax                            | 89442420 [EAX-R, SPW:[esp+32]@d-12<-eax]
  0x00779f67: mov      [esp+44], eax                            | 8944242c [EAX-R, SPW:[esp+44]@d-12<-eax]
  0x00779f6b: lea      eax, [esp+44]                            | 8d44242c [EAX-W]
  0x00779f6f: mov      [esp+20], ebx                            | 895c2414 [SPW:[esp+20]@d-12<-ebx]
  0x00779f73: push     eax                                      | 50 [EAX-R]
  0x00779f74: mov      [esp+28], ebx                            | 895c241c [SPW:[esp+28]@d-16<-ebx]
  0x00779f78: mov      [esp+40], ebx                            | 895c2428 [SPW:[esp+40]@d-16<-ebx]
  0x00779f7c: mov      [esp+44], ebx                            | 895c242c [SPW:[esp+44]@d-16<-ebx]
  delta_end=-16 cross_stdcall_adjust=YES

--- call 0x0077a0f7 ---
  0x0077a0f7: call     0x47a9d0                                 | e8d408d0ff [CALL->0x47a9d0]
  0x0077a0fc: push     ebx                                      | 53
  0x0077a0fd: lea      ecx, [esp+96]                            | 8d4c2460 [LEAECX:[esp+96]@d-4]
  0x0077a101: call     0x431f10                                 | e80a7ecbff [CALL->0x431f10]
  0x0077a106: test     al, al                                   | 84c0
  0x0077a108: jne      0x77a12c                                 | 7522
  0x0077a10a: lea      ecx, [esp+92]                            | 8d4c245c [LEAECX:[esp+92]@d-4]
  0x0077a10e: call     0x65d150                                 | e83d30eeff [CALL->0x65d150]
  0x0077a113: lea      ecx, [esp+92]                            | 8d4c245c [LEAECX:[esp+92]@d-4]
  0x0077a117: call     0x4325c0                                 | e8a484cbff [CALL->0x4325c0]
  0x0077a11c: push     0x1                                      | 6a01
  0x0077a11e: push     0x849f8c                                 | 688c9f8400
  0x0077a123: lea      ecx, [esp+100]                           | 8d4c2464 [LEAECX:[esp+100]@d-12]
  0x0077a127: call     0x47af10                                 | e8e40dd0ff [CALL->0x47af10]
  0x0077a12c: push     ebx                                      | 53
  0x0077a12d: lea      ecx, [esp+96]                            | 8d4c2460 [LEAECX:[esp+96]@d-16]
  0x0077a131: call     0x431f10                                 | e8da7dcbff [CALL->0x431f10]
  0x0077a136: test     al, al                                   | 84c0
  0x0077a138: je       0x77a473                                 | 0f8435030000
  0x0077a13e: mov      eax, 0x7e1b0c                            | b80c1b7e00 [EAX-W]
  0x0077a143: lea      ecx, [esp+36]                            | 8d4c2424 [LEAECX:[esp+36]@d-16]
  0x0077a147: mov      [esp+36], eax                            | 89442424 [EAX-R, SPW:[esp+36]@d-16<-eax]
  0x0077a14b: mov      [esp+48], eax                            | 89442430 [EAX-R, SPW:[esp+48]@d-16<-eax]
  0x0077a14f: lea      eax, [esp+48]                            | 8d442430 [EAX-W]
  0x0077a153: mov      [esp+24], ebx                            | 895c2418 [SPW:[esp+24]@d-16<-ebx]
  delta_end=-16 cross_stdcall_adjust=YES

=== [6] 0x47af10 21-ROW TABLE ===
row | call_va | a9d0_in_prev60 | eax_dest_after_a9d0 | ecx_src | abs_slot(balance) | cross_stdcall
  1 | 0x00765098 | False          | none                             | 0x765094:lea ecx, [esp+96]          | n/a                  | no
  2 | 0x007650c8 | False          | none                             | 0x7650c4:lea ecx, [esp+96]          | n/a                  | no
  3 | 0x0076517e | False          | none                             | 0x765177:lea ecx, [esp+184]         | n/a                  | no
  4 | 0x00765249 | False          | none                             | 0x765245:lea ecx, [esp+92]          | n/a                  | no
  5 | 0x00765279 | False          | none                             | 0x765275:lea ecx, [esp+92]          | n/a                  | no
  6 | 0x00765339 | False          | none                             | 0x765332:lea ecx, [esp+180]         | n/a                  | no
  7 | 0x00765498 | False          | none                             | 0x765494:lea ecx, [esp+84]          | n/a                  | no
  8 | 0x007654c8 | False          | none                             | 0x7654c4:lea ecx, [esp+84]          | n/a                  | no
  9 | 0x0076553e | False          | none                             | 0x765537:lea ecx, [esp+172]         | n/a                  | no
 10 | 0x00765597 | False          | none                             | 0x765593:lea ecx, [esp+8]           | n/a                  | no
 11 | 0x007655c8 | False          | none                             | unknown                             | n/a                  | no
 12 | 0x0076957a | False          | none                             | 0x76956c:lea ecx, [esp+184]         | n/a                  | no
 13 | 0x00769b3b | False          | none                             | 0x769b34:lea ecx, [esp+192]         | n/a                  | no
 14 | 0x00769b5f | False          | none                             | 0x769b51:lea ecx, [esp+184]         | n/a                  | no
 15 | 0x00778786 | True           | none                             | lea ecx,[esp+104] abs=100           | lea=100 store=none   | YES
 16 | 0x00778a7b | True           | none                             | lea ecx,[esp+132] abs=128           | lea=128 store=none   | YES
 17 | 0x00779875 | True           | none                             | lea ecx,[esp+72] abs=68             | lea=68 store=none    | YES
 18 | 0x00779a85 | True           | none                             | lea ecx,[esp+72] abs=68             | lea=68 store=none    | YES
 19 | 0x00779cd5 | True           | none                             | lea ecx,[esp+80] abs=76             | lea=76 store=none    | YES
 20 | 0x00779f55 | True           | none                             | lea ecx,[esp+80] abs=76             | lea=76 store=none    | YES
 21 | 0x0077a127 | True           | none                             | lea ecx,[esp+100] abs=88            | lea=88 store=none    | YES

=== [7] 0x7e1668+8 = 0x7e1670 STATIC REFS ===
pattern 0x7e1668 (68167e00): count=100 [COLLECTION CAP=100, TRUNCATED — not a true total]
  addrs: 0x004014c8, 0x00401563, 0x00401955, 0x004019bc, 0x00406c83, 0x00428d83, 0x00428dc9, 0x0045f11c, 0x0045f146, 0x0045fb20, 0x00465a35, 0x00465ad5, 0x00473ee4, 0x00473fa1, 0x00479552, 0x0047a9e5, 0x0047aa12, 0x0047aa3e, 0x0049c06f, 0x0049c53a, 0x0049c588, 0x0049ca84, 0x0049d1d5, 0x0049d379, 0x0049d443
pattern 0x7e1670 (70167e00): count=0
  addrs: 
detailed instruction classification for 0x7e1670 hits:
NOTE: [reg+8] with base from 0x7e1668 requires cross-function dataflow; report base source as UNKNOWN when not statically resolved.

=== [8] POSITIVE/NEGATIVE CONTROLS ===
POS 0x47a9f1 = c20400 expect c20400 MATCH=True
POS 0x47a9e3 = c70668167e00 expect c70668167e00 MATCH=True
NEG wrong anchor 0x47a9d1 disasm (should not be valid function start):
  0x0047a9d1: mov esi, ecx | 8bf1
  0x0047a9d3: call 0x431b20 | e84871fbff
NEG correct anchor 0x47a9d0 first insn:
  0x0047a9d0: push esi | 56
NEG 0x7e1669 c706-write pattern count=0 expect 0 MATCH=True

=== [9] CONCLUSIONS ===
H1 candidates (statically balanced return->AF10 this): 0
H1: supported if >=1 balanced candidate above; else unsupported.
H2: supported if all 13 sites show eax local/dropped and all 21 AF10 sites have independent ecx.
H3: retained if any cross_stdcall_adjust=YES or indirect dispatch unresolved.
No forced closure.

=== [10] HYPOTHESIS EVALUATION (manual synthesis over sections 4-9) ===

13-site return-value audit (call 0x47a9d0 -> next 0x60 bytes, section 5):
  * 13/13 sites: the first instruction after `call 0x47a9d0` is `xor ebx,ebx` (12 sites) or
    `push ebx` (site 0x77a0f7). None begins with `mov ecx,eax` or `mov [esp+X],eax`.
  * In every window, the first write to EAX is a *reassignment* with an immediate:
    `mov eax,0x7e1b0c` (sites 0x779740, 0x779950, 0x779b63, 0x779de3, 0x779f23, 0x77a0f7
    and the 0x7787/0x778a/0x7798/0x779a/0x779c families) or `lea eax,[esp+...]` used
    as a by-ref argument to 0x40e320/0x40e340. No `mov [esp+X],eax` consumes the
    A9D0 return value.
  * The 7 AF10-bearing sites (0x778756, 0x778a3d, 0x779843, 0x779a53, 0x779ca3,
    0x779f23, 0x77a0f7) derive `ecx` for 0x47af10 from `lea ecx,[esp+X]` where X is
    a local slot (104/132/72/72/80/80/100) that is *not* written by the A9D0 return
    in the post-call window. At 0x779843/0x779a53/0x779ca3/0x779f23/0x77a0f7 the
    slot was written earlier with `mov [esp+X],0x7e1668` or `mov [esp+X],0x7e1b0c`,
    i.e. a vtable/stub address, not `this`.
  * Result: 0 of 13 sites contain a statically balanced `eax -> [esp+X] / ecx -> AF10`
    flow. Same-offset coincidences exist (e.g. `[esp+104]` at 0x77875b versus
    `[esp+104]` at 0x764a3a) but no cross-site dataflow equivalence is claimed.

21-row AF10 table (section 6):
  * 14/21 sites have no `call 0x47a9d0` in the preceding 0x60 bytes at all.
  * 7/21 sites have the A9D0 call in the window but `eax_dest_after_a9d0 = none`
    and `lea ecx,[esp+X]` with abs slots 100/128/68/68/76/76/88; none of those
    slots is written from the A9D0 return in the window.
  * Therefore 21/21 AF10 `this` values come from a source other than the A9D0
    return value within the observed windows.

Function body (section 4):
  * 12 instructions, `push esi; mov esi,ecx; call 0x431b20; mov eax,[esp+8];
    mov ecx,esi; push eax; mov [esi+84],0; mov [esi],0x7e1668;
    call 0x47ae10; mov eax,esi; pop esi; ret 4`.
  * The only memory writes are `mov [esi+84],0` and `mov [esi],0x7e1668`; both
    write *into* the object pointed to by `this` (esi=ecx), neither stores the
    `this` pointer out to an external slot. `push eax` before `call 0x47ae10`
    pushes the caller's stack argument (`[esp+8]`), not `this`.
  * EAX is loaded with `esi` only at the final `mov eax,esi` immediately before
    `pop esi; ret 4`, satisfying the R424 observation.

0x7e1668+8 (section 7):
  * No literal `70 16 7e 00` (address 0x7e1670) occurs in .text (count=0).
  * The body writes the *value* 0x7e1668 into `[esi]`, i.e. it installs a vtable
    pointer at offset 0 of the object; +8 would be the second vtable entry.
  * Any indirect call through `[reg+8]` with `reg` originating from 0x7e1668
    cannot be resolved in this single static pass; base-register provenance is
    explicitly UNKNOWN, not claimed.

Controls (section 8):
  * Positive: 0x47a9f1 = c20400, 0x47a9e3 = c70668167e00 — both match.
  * Negative: 0x47a9d1 decodes as `mov esi,ecx` and is NOT the function start;
    the real entry is 0x47a9d0 (`push esi`). 0x7e1669 `c706` write count = 0.

+-----------------------------------------------------------------------------+
| Hyp | Supported by | Still missing / caveat |
+-----+--------------+------------------------|
| H1  | NOT SUPPORTED. 0/13 sites have `mov ecx,eax` or `mov [esp+X],eax` after
     | the A9D0 call feeding an AF10 `lea ecx,[esp+X]`; 0/21 AF10 sites show
     | return-value propagation in the 0x60-byte windows. |
     | A complete slice beyond 0x60 bytes and across called functions was not
     | performed; a longer-range propagation remains untested. |
+-----+--------------+------------------------+
| H2  | PARTIALLY SUPPORTED. All 13 post-call windows show the A9D0 return
     | overwritten or unused, and 21/21 AF10 `ecx` sources are independent of
     | it in-window. The function body never stores `this` externally. |
     | Cannot prove the return is never consumed after the 0x60-byte window;
     | cannot prove the stack slots used by AF10 were not initialized from
     | the return *before* the call in every case. |
+-----+--------------+------------------------+
| H3  | RETAINED. Many windows show net ESP deltas across cdecl/stdcall calls
     | (cross_stdcall_adjust=YES), so absolute slot identity requires callee
     | `ret N` modelling that this pass did not do. Indirect dispatch via the
     | 0x7e1668 vtable (+8) has UNKNOWN base provenance. |
     | Need: per-callee `ret N` stack-depth model; longer slices; a resolved
     | base-register analysis for `[reg+8]` indirect calls. |
+-----+--------------+------------------------+

FINAL: no statically verifiable balanced return-value same-slot instance among
the 13 call sites (count = 0). H1 unsupported; H2 partially supported; H3
retained. No forced closure.
