R297AA Card A - comparator caller provenance
Static evidence only. Binary: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
Corpus: /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv
Corpus rows: 1392706  malformed rows skipped: 0  duplicate addresses: 0
PE ImageBase: 0x400000
PE sections (name, VA start, VA span, raw ptr, raw size):
  .text      00401000 span=003e0000 raw=00001000 rawsize=003e0000
  .rdata     007e1000 span=00031000 raw=003e1000 rawsize=00031000
  .data      00812000 span=00367be4 raw=00412000 rawsize=0006c000
  .rsrc      00b7a000 span=00019000 raw=0047e000 rawsize=00019000
  .detour    00b93000 span=00003000 raw=00497000 rawsize=00003000
Capstone mode: detail=False, tiny per-site windows only; no whole-.text detail disassembly.

EXACT E8 SOURCES TO COMPARATOR 0x7d0f45
  total decoded E8 call rows in corpus: 68245
  E8 call rows with operand != 0x7d0f45: 68242
  exact sources count: 3  (required exactly 3)
  PASS_THREE: True
  source addresses match {7c9745,7daaba,7daae2}: True
  site 007c9745 bytes=e8fb770000 decoded=call 0x7d0f45 computed_target=0x7d0f45 raw5=e8fb770000
  site 007daaba bytes=e88664ffff decoded=call 0x7d0f45 computed_target=0x7d0f45 raw5=e88664ffff
  site 007daae2 bytes=e85e64ffff decoded=call 0x7d0f45 computed_target=0x7d0f45 raw5=e85e64ffff

CONTROLS
  POSITIVE_CONTROL 0x7cfbdf: row=007cfbdf  e838020000           call 0x7cfe1c
    bytes=e838020000 raw5=e838020000 computed_target=0x7cfe1c expected=0x7cfe1c
    capstone_detail_false=call 0x7cfe1c
    PASS: True
  NEGATIVE_CONTROL_1 0x7daab5:
    decoded_row_at_address=False
    raw_byte_hex=02  is_E8_opcode=False
    containing_row=007daab3  c1e002               shl eax, 2
    capstone_detail_false_on_single_byte=[]
    PASS_NOT_E8: True
  NEGATIVE_CONTROL_2 0x7d0f45 (comparator entry, no E8 target): row=007d0f45  55                   push ebp
    first_byte_hex=55 raw_first_byte=55 is_E8=False
    PASS_NOT_E8: True

=== SITE 007c9745 ===
  CALL_ROW: 007c9745  e8fb770000           call 0x7d0f45
  CALL_BYTES: e8fb770000  RAW5: e8fb770000  COMPUTED_TARGET: 0x7d0f45
  CAPSTONE_DETAIL_FALSE_AT_CALL: [('call', '0x7d0f45')]
  BODY: start=007c96f8 end_ret=007c9789 ret_row=007c9789  c3                   ret instr_count=45 byte_span=91
  BODY_INSTRUCTIONS:
    007c96f8  834e0c20             or dword ptr [esi + 0xc], 0x20
    007c96fc  8b45fc               mov eax, dword ptr [ebp - 4]
    007c96ff  eb02                 jmp 0x7c9703
    007c9701  8bc7                 mov eax, edi
    007c9703  2bc3                 sub eax, ebx
    007c9705  33d2                 xor edx, edx
    007c9707  f7750c               div dword ptr [ebp + 0xc]
    007c970a  ebe7                 jmp 0x7c96f3
    007c970c  56                   push esi
    007c970d  e8af270000           call 0x7cbec1
    007c9712  ff35c08bb700         push dword ptr [0xb78bc0]
    007c9718  e860790000           call 0x7d107d
    007c971d  8b15c08bb700         mov edx, dword ptr [0xb78bc0]
    007c9723  59                   pop ecx
    007c9724  8b0dbc8bb700         mov ecx, dword ptr [0xb78bbc]
    007c972a  8bf1                 mov esi, ecx
    007c972c  2bf2                 sub esi, edx
    007c972e  83c604               add esi, 4
    007c9731  3bc6                 cmp eax, esi
    007c9733  733d                 jae 0x7c9772
    007c9735  52                   push edx
    007c9736  e842790000           call 0x7d107d
    007c973b  83c010               add eax, 0x10
    007c973e  50                   push eax
    007c973f  ff35c08bb700         push dword ptr [0xb78bc0]
    007c9745  e8fb770000           call 0x7d0f45
    007c974a  83c40c               add esp, 0xc
    007c974d  85c0                 test eax, eax
    007c974f  7504                 jne 0x7c9755
    007c9751  33f6                 xor esi, esi
    007c9753  eb2c                 jmp 0x7c9781
    007c9755  8b0dbc8bb700         mov ecx, dword ptr [0xb78bbc]
    007c975b  2b0dc08bb700         sub ecx, dword ptr [0xb78bc0]
    007c9761  a3c08bb700           mov dword ptr [0xb78bc0], eax
    007c9766  c1f902               sar ecx, 2
    007c9769  8d0c88               lea ecx, [eax + ecx*4]
    007c976c  890dbc8bb700         mov dword ptr [0xb78bbc], ecx
    007c9772  8b442408             mov eax, dword ptr [esp + 8]
    007c9776  8901                 mov dword ptr [ecx], eax
    007c9778  8305bc8bb70004       add dword ptr [0xb78bbc], 4
    007c977f  8bf0                 mov esi, eax
    007c9781  e844270000           call 0x7cbeca
    007c9786  8bc6                 mov eax, esi
    007c9788  5e                   pop esi
    007c9789  c3                   ret
  NEAREST_PRECEDING_CONDITIONAL_BRANCH: 007c9733  733d                 jae 0x7c9772
  WINDOW_24_BEFORE_CALL: rows 1358705..1358728 (call row 1358729)
    007c96fc  8b45fc               mov eax, dword ptr [ebp - 4]
    007c96ff  eb02                 jmp 0x7c9703
    007c9701  8bc7                 mov eax, edi
    007c9703  2bc3                 sub eax, ebx
    007c9705  33d2                 xor edx, edx
    007c9707  f7750c               div dword ptr [ebp + 0xc]
    007c970a  ebe7                 jmp 0x7c96f3
    007c970c  56                   push esi
    007c970d  e8af270000           call 0x7cbec1
    007c9712  ff35c08bb700         push dword ptr [0xb78bc0]
    007c9718  e860790000           call 0x7d107d
    007c971d  8b15c08bb700         mov edx, dword ptr [0xb78bc0]
    007c9723  59                   pop ecx
    007c9724  8b0dbc8bb700         mov ecx, dword ptr [0xb78bbc]
    007c972a  8bf1                 mov esi, ecx
    007c972c  2bf2                 sub esi, edx
    007c972e  83c604               add esi, 4
    007c9731  3bc6                 cmp eax, esi
    007c9733  733d                 jae 0x7c9772
    007c9735  52                   push edx
    007c9736  e842790000           call 0x7d107d
    007c973b  83c010               add eax, 0x10
    007c973e  50                   push eax
    007c973f  ff35c08bb700         push dword ptr [0xb78bc0]
  REGISTERS_USED_IN_WINDOW: eax ebp ebx ecx edi edx esi
  WRITES_TO_THOSE_REGISTERS_IN_BODY_BEFORE_CALL:
    eax: write_count=5 nearest=007c973b  83c010               add eax, 0x10
      W 007c96fc  8b45fc               mov eax, dword ptr [ebp - 4]
      W 007c9701  8bc7                 mov eax, edi
      W 007c9703  2bc3                 sub eax, ebx
      W 007c9707  f7750c               div dword ptr [ebp + 0xc]
      W 007c973b  83c010               add eax, 0x10
    ebp: write_count=0 NO_BODY_WRITE (incoming value)
    ebx: write_count=0 NO_BODY_WRITE (incoming value)
    ecx: write_count=2 nearest=007c9724  8b0dbc8bb700         mov ecx, dword ptr [0xb78bbc]
      W 007c9723  59                   pop ecx
      W 007c9724  8b0dbc8bb700         mov ecx, dword ptr [0xb78bbc]
    edi: write_count=0 NO_BODY_WRITE (incoming value)
    edx: write_count=3 nearest=007c971d  8b15c08bb700         mov edx, dword ptr [0xb78bc0]
      W 007c9705  33d2                 xor edx, edx
      W 007c9707  f7750c               div dword ptr [ebp + 0xc]
      W 007c971d  8b15c08bb700         mov edx, dword ptr [0xb78bc0]
    esi: write_count=3 nearest=007c972e  83c604               add esi, 4
      W 007c972a  8bf1                 mov esi, ecx
      W 007c972c  2bf2                 sub esi, edx
      W 007c972e  83c604               add esi, 4
  PUSH_OR_IMMEDIATE_OPERANDS_IN_WINDOW:
    I 007c96fc  8b45fc               mov eax, dword ptr [ebp - 4]
    I 007c96ff  eb02                 jmp 0x7c9703
    I 007c9707  f7750c               div dword ptr [ebp + 0xc]
    I 007c970a  ebe7                 jmp 0x7c96f3
    I 007c970c  56                   push esi
    I 007c970d  e8af270000           call 0x7cbec1
    I 007c9712  ff35c08bb700         push dword ptr [0xb78bc0]
    I 007c9718  e860790000           call 0x7d107d
    I 007c971d  8b15c08bb700         mov edx, dword ptr [0xb78bc0]
    I 007c9724  8b0dbc8bb700         mov ecx, dword ptr [0xb78bbc]
    I 007c972e  83c604               add esi, 4
    I 007c9733  733d                 jae 0x7c9772
    I 007c9735  52                   push edx
    I 007c9736  e842790000           call 0x7d107d
    I 007c973b  83c010               add eax, 0x10
    I 007c973e  50                   push eax
    I 007c973f  ff35c08bb700         push dword ptr [0xb78bc0]
  push_or_immediate_row_count: 17
  ARGUMENT_TEMPLATE_SIGNATURE:
    T00 mov eax, dword ptr [ebp - 4]
    T01 jmp 0x7c9703
    T02 div dword ptr [ebp + 0xc]
    T03 jmp 0x7c96f3
    T04 push esi
    T05 call 0x7cbec1
    T06 push dword ptr [0xb78bc0]
    T07 call 0x7d107d
    T08 mov edx, dword ptr [0xb78bc0]
    T09 mov ecx, dword ptr [0xb78bbc]
    T10 add esi, 4
    T11 jae 0x7c9772
    T12 push edx
    T13 call 0x7d107d
    T14 add eax, 0x10
    T15 push eax
    T16 push dword ptr [0xb78bc0]
  SIGNATURE_ROW_COUNT: 17
  SIGNATURE_SHA256: cd8f104d3ff438c5c6cd15ddbb37a1b97ad37f2f847041c9023671b0a2f2cf74
  CONTIGUOUS_ARGUMENT_PUSH_RUN_BEFORE_CALL:
    P 007c973e  50                   push eax
    P 007c973f  ff35c08bb700         push dword ptr [0xb78bc0]
  ARGUMENT_SOURCE_TRACE:
    operand=eax from 007c973e  50                   push eax
      eax nearest_definer=007c973b  83c010               add eax, 0x10
        definer_uses=eax
        D 007c9703  2bc3                 sub eax, ebx
        D 007c9707  f7750c               div dword ptr [ebp + 0xc]
        D 007c973b  83c010               add eax, 0x10
    operand=dword ptr [0xb78bc0] from 007c973f  ff35c08bb700         push dword ptr [0xb78bc0]

=== SITE 007daaba ===
  CALL_ROW: 007daaba  e88664ffff           call 0x7d0f45
  CALL_BYTES: e88664ffff  RAW5: e88664ffff  COMPUTED_TARGET: 0x7d0f45
  CAPSTONE_DETAIL_FALSE_AT_CALL: [('call', '0x7d0f45')]
  BODY: start=007daa39 end_ret=007dab9e ret_row=007dab9e  c3                   ret instr_count=140 byte_span=165
  BODY_INSTRUCTIONS:
    007daa39  3bdf                 cmp ebx, edi
    007daa3b  0f850c010000         jne 0x7dab4d
    007daa41  6a04                 push 4
    007daa43  e8e8e9feff           call 0x7c9430
    007daa48  3bc7                 cmp eax, edi
    007daa4a  59                   pop ecx
    007daa4b  a3e481b700           mov dword ptr [0xb781e4], eax
    007daa50  74df                 je 0x7daa31
    007daa52  8938                 mov dword ptr [eax], edi
    007daa54  393dec81b700         cmp dword ptr [0xb781ec], edi
    007daa5a  7513                 jne 0x7daa6f
    007daa5c  6a04                 push 4
    007daa5e  e8cde9feff           call 0x7c9430
    007daa63  3bc7                 cmp eax, edi
    007daa65  59                   pop ecx
    007daa66  a3ec81b700           mov dword ptr [0xb781ec], eax
    007daa6b  74c4                 je 0x7daa31
    007daa6d  8938                 mov dword ptr [eax], edi
    007daa6f  2b7508               sub esi, dword ptr [ebp + 8]
    007daa72  8b3de481b700         mov edi, dword ptr [0xb781e4]
    007daa78  897dfc               mov dword ptr [ebp - 4], edi
    007daa7b  56                   push esi
    007daa7c  ff7508               push dword ptr [ebp + 8]
    007daa7f  e8d0000000           call 0x7dab54
    007daa84  8bf0                 mov esi, eax
    007daa86  59                   pop ecx
    007daa87  85f6                 test esi, esi
    007daa89  59                   pop ecx
    007daa8a  7c43                 jl 0x7daacf
    007daa8c  833f00               cmp dword ptr [edi], 0
    007daa8f  743e                 je 0x7daacf
    007daa91  85db                 test ebx, ebx
    007daa93  7432                 je 0x7daac7
    007daa95  ff34b7               push dword ptr [edi + esi*4]
    007daa98  8d3cb7               lea edi, [edi + esi*4]
    007daa9b  e848e9feff           call 0x7c93e8
    007daaa0  59                   pop ecx
    007daaa1  833f00               cmp dword ptr [edi], 0
    007daaa4  740b                 je 0x7daab1
    007daaa6  8b4704               mov eax, dword ptr [edi + 4]
    007daaa9  46                   inc esi
    007daaaa  8907                 mov dword ptr [edi], eax
    007daaac  83c704               add edi, 4
    007daaaf  ebf0                 jmp 0x7daaa1
    007daab1  8bc6                 mov eax, esi
    007daab3  c1e002               shl eax, 2
    007daab6  50                   push eax
    007daab7  ff75fc               push dword ptr [ebp - 4]
    007daaba  e88664ffff           call 0x7d0f45
    007daabf  59                   pop ecx
    007daac0  85c0                 test eax, eax
    007daac2  59                   pop ecx
    007daac3  743c                 je 0x7dab01
    007daac5  eb35                 jmp 0x7daafc
    007daac7  8b4508               mov eax, dword ptr [ebp + 8]
    007daaca  8904b7               mov dword ptr [edi + esi*4], eax
    007daacd  eb32                 jmp 0x7dab01
    007daacf  85db                 test ebx, ebx
    007daad1  757a                 jne 0x7dab4d
    007daad3  85f6                 test esi, esi
    007daad5  7d02                 jge 0x7daad9
    007daad7  f7de                 neg esi
    007daad9  8d04b508000000       lea eax, [esi*4 + 8]
    007daae0  50                   push eax
    007daae1  57                   push edi
    007daae2  e85e64ffff           call 0x7d0f45
    007daae7  59                   pop ecx
    007daae8  85c0                 test eax, eax
    007daaea  59                   pop ecx
    007daaeb  0f8440ffffff         je 0x7daa31
    007daaf1  8b4d08               mov ecx, dword ptr [ebp + 8]
    007daaf4  890cb0               mov dword ptr [eax + esi*4], ecx
    007daaf7  8364b00400           and dword ptr [eax + esi*4 + 4], 0
    007daafc  a3e481b700           mov dword ptr [0xb781e4], eax
    007dab01  837d0c00             cmp dword ptr [ebp + 0xc], 0
    007dab05  7446                 je 0x7dab4d
    007dab07  ff7508               push dword ptr [ebp + 8]
    007dab0a  e8916affff           call 0x7d15a0
    007dab0f  40                   inc eax
    007dab10  40                   inc eax
    007dab11  50                   push eax
    007dab12  e819e9feff           call 0x7c9430
    007dab17  8bf0                 mov esi, eax
    007dab19  59                   pop ecx
    007dab1a  85f6                 test esi, esi
    007dab1c  59                   pop ecx
    007dab1d  742e                 je 0x7dab4d
    007dab1f  ff7508               push dword ptr [ebp + 8]
    007dab22  56                   push esi
    007dab23  e8c8a0ffff           call 0x7d4bf0
    007dab28  8bc6                 mov eax, esi
    007dab2a  59                   pop ecx
    007dab2b  2b4508               sub eax, dword ptr [ebp + 8]
    007dab2e  59                   pop ecx
    007dab2f  0345f8               add eax, dword ptr [ebp - 8]
    007dab32  802000               and byte ptr [eax], 0
    007dab35  40                   inc eax
    007dab36  f7db                 neg ebx
    007dab38  1bdb                 sbb ebx, ebx
    007dab3a  f7d3                 not ebx
    007dab3c  23d8                 and ebx, eax
    007dab3e  53                   push ebx
    007dab3f  56                   push esi
    007dab40  ff152c137e00         call dword ptr [0x7e132c]
    007dab46  56                   push esi
    007dab47  e89ce8feff           call 0x7c93e8
    007dab4c  59                   pop ecx
    007dab4d  33c0                 xor eax, eax
    007dab4f  e9e0feffff           jmp 0x7daa34
    007dab54  56                   push esi
    007dab55  8b35e481b700         mov esi, dword ptr [0xb781e4]
    007dab5b  57                   push edi
    007dab5c  8b06                 mov eax, dword ptr [esi]
    007dab5e  85c0                 test eax, eax
    007dab60  742d                 je 0x7dab8f
    007dab62  8b7c2410             mov edi, dword ptr [esp + 0x10]
    007dab66  57                   push edi
    007dab67  50                   push eax
    007dab68  ff742414             push dword ptr [esp + 0x14]
    007dab6c  e86e9affff           call 0x7d45df
    007dab71  83c40c               add esp, 0xc
    007dab74  85c0                 test eax, eax
    007dab76  750d                 jne 0x7dab85
    007dab78  8b06                 mov eax, dword ptr [esi]
    007dab7a  8a0438               mov al, byte ptr [eax + edi]
    007dab7d  3c3d                 cmp al, 0x3d
    007dab7f  741e                 je 0x7dab9f
    007dab81  84c0                 test al, al
    007dab83  741a                 je 0x7dab9f
    007dab85  8b4604               mov eax, dword ptr [esi + 4]
    007dab88  83c604               add esi, 4
    007dab8b  85c0                 test eax, eax
    007dab8d  75d7                 jne 0x7dab66
    007dab8f  8bc6                 mov eax, esi
    007dab91  2b05e481b700         sub eax, dword ptr [0xb781e4]
    007dab97  c1f802               sar eax, 2
    007dab9a  f7d8                 neg eax
    007dab9c  5f                   pop edi
    007dab9d  5e                   pop esi
    007dab9e  c3                   ret
  NEAREST_PRECEDING_CONDITIONAL_BRANCH: 007daaa4  740b                 je 0x7daab1
  WINDOW_24_BEFORE_CALL: rows 1384400..1384423 (call row 1384424)
    007daa84  8bf0                 mov esi, eax
    007daa86  59                   pop ecx
    007daa87  85f6                 test esi, esi
    007daa89  59                   pop ecx
    007daa8a  7c43                 jl 0x7daacf
    007daa8c  833f00               cmp dword ptr [edi], 0
    007daa8f  743e                 je 0x7daacf
    007daa91  85db                 test ebx, ebx
    007daa93  7432                 je 0x7daac7
    007daa95  ff34b7               push dword ptr [edi + esi*4]
    007daa98  8d3cb7               lea edi, [edi + esi*4]
    007daa9b  e848e9feff           call 0x7c93e8
    007daaa0  59                   pop ecx
    007daaa1  833f00               cmp dword ptr [edi], 0
    007daaa4  740b                 je 0x7daab1
    007daaa6  8b4704               mov eax, dword ptr [edi + 4]
    007daaa9  46                   inc esi
    007daaaa  8907                 mov dword ptr [edi], eax
    007daaac  83c704               add edi, 4
    007daaaf  ebf0                 jmp 0x7daaa1
    007daab1  8bc6                 mov eax, esi
    007daab3  c1e002               shl eax, 2
    007daab6  50                   push eax
    007daab7  ff75fc               push dword ptr [ebp - 4]
  REGISTERS_USED_IN_WINDOW: eax ebp ebx ecx edi esi
  WRITES_TO_THOSE_REGISTERS_IN_BODY_BEFORE_CALL:
    eax: write_count=3 nearest=007daab3  c1e002               shl eax, 2
      W 007daaa6  8b4704               mov eax, dword ptr [edi + 4]
      W 007daab1  8bc6                 mov eax, esi
      W 007daab3  c1e002               shl eax, 2
    ebp: write_count=0 NO_BODY_WRITE (incoming value)
    ebx: write_count=0 NO_BODY_WRITE (incoming value)
    ecx: write_count=5 nearest=007daaa0  59                   pop ecx
      W 007daa4a  59                   pop ecx
      W 007daa65  59                   pop ecx
      W 007daa86  59                   pop ecx
      W 007daa89  59                   pop ecx
      W 007daaa0  59                   pop ecx
    edi: write_count=3 nearest=007daaac  83c704               add edi, 4
      W 007daa72  8b3de481b700         mov edi, dword ptr [0xb781e4]
      W 007daa98  8d3cb7               lea edi, [edi + esi*4]
      W 007daaac  83c704               add edi, 4
    esi: write_count=3 nearest=007daaa9  46                   inc esi
      W 007daa6f  2b7508               sub esi, dword ptr [ebp + 8]
      W 007daa84  8bf0                 mov esi, eax
      W 007daaa9  46                   inc esi
  PUSH_OR_IMMEDIATE_OPERANDS_IN_WINDOW:
    I 007daa8a  7c43                 jl 0x7daacf
    I 007daa8c  833f00               cmp dword ptr [edi], 0
    I 007daa8f  743e                 je 0x7daacf
    I 007daa93  7432                 je 0x7daac7
    I 007daa95  ff34b7               push dword ptr [edi + esi*4]
    I 007daa98  8d3cb7               lea edi, [edi + esi*4]
    I 007daa9b  e848e9feff           call 0x7c93e8
    I 007daaa1  833f00               cmp dword ptr [edi], 0
    I 007daaa4  740b                 je 0x7daab1
    I 007daaa6  8b4704               mov eax, dword ptr [edi + 4]
    I 007daaac  83c704               add edi, 4
    I 007daaaf  ebf0                 jmp 0x7daaa1
    I 007daab3  c1e002               shl eax, 2
    I 007daab6  50                   push eax
    I 007daab7  ff75fc               push dword ptr [ebp - 4]
  push_or_immediate_row_count: 15
  ARGUMENT_TEMPLATE_SIGNATURE:
    T00 jl 0x7daacf
    T01 cmp dword ptr [edi], 0
    T02 je 0x7daacf
    T03 je 0x7daac7
    T04 push dword ptr [edi + esi*4]
    T05 lea edi, [edi + esi*4]
    T06 call 0x7c93e8
    T07 cmp dword ptr [edi], 0
    T08 je 0x7daab1
    T09 mov eax, dword ptr [edi + 4]
    T10 add edi, 4
    T11 jmp 0x7daaa1
    T12 shl eax, 2
    T13 push eax
    T14 push dword ptr [ebp - 4]
  SIGNATURE_ROW_COUNT: 15
  SIGNATURE_SHA256: 691589473dcf857062fa5814f652171ac916413aeb3d540c2f7c45217aa85980
  CONTIGUOUS_ARGUMENT_PUSH_RUN_BEFORE_CALL:
    P 007daab6  50                   push eax
    P 007daab7  ff75fc               push dword ptr [ebp - 4]
  ARGUMENT_SOURCE_TRACE:
    operand=eax from 007daab6  50                   push eax
      eax nearest_definer=007daab3  c1e002               shl eax, 2
        definer_uses=eax
        D 007daaa6  8b4704               mov eax, dword ptr [edi + 4]
        D 007daab1  8bc6                 mov eax, esi
        D 007daab3  c1e002               shl eax, 2
    operand=dword ptr [ebp - 4] from 007daab7  ff75fc               push dword ptr [ebp - 4]
      ebp nearest_definer=incoming/no body write

=== SITE 007daae2 ===
  CALL_ROW: 007daae2  e85e64ffff           call 0x7d0f45
  CALL_BYTES: e85e64ffff  RAW5: e85e64ffff  COMPUTED_TARGET: 0x7d0f45
  CAPSTONE_DETAIL_FALSE_AT_CALL: [('call', '0x7d0f45')]
  BODY: start=007daa39 end_ret=007dab9e ret_row=007dab9e  c3                   ret instr_count=140 byte_span=165
  BODY_INSTRUCTIONS:
    007daa39  3bdf                 cmp ebx, edi
    007daa3b  0f850c010000         jne 0x7dab4d
    007daa41  6a04                 push 4
    007daa43  e8e8e9feff           call 0x7c9430
    007daa48  3bc7                 cmp eax, edi
    007daa4a  59                   pop ecx
    007daa4b  a3e481b700           mov dword ptr [0xb781e4], eax
    007daa50  74df                 je 0x7daa31
    007daa52  8938                 mov dword ptr [eax], edi
    007daa54  393dec81b700         cmp dword ptr [0xb781ec], edi
    007daa5a  7513                 jne 0x7daa6f
    007daa5c  6a04                 push 4
    007daa5e  e8cde9feff           call 0x7c9430
    007daa63  3bc7                 cmp eax, edi
    007daa65  59                   pop ecx
    007daa66  a3ec81b700           mov dword ptr [0xb781ec], eax
    007daa6b  74c4                 je 0x7daa31
    007daa6d  8938                 mov dword ptr [eax], edi
    007daa6f  2b7508               sub esi, dword ptr [ebp + 8]
    007daa72  8b3de481b700         mov edi, dword ptr [0xb781e4]
    007daa78  897dfc               mov dword ptr [ebp - 4], edi
    007daa7b  56                   push esi
    007daa7c  ff7508               push dword ptr [ebp + 8]
    007daa7f  e8d0000000           call 0x7dab54
    007daa84  8bf0                 mov esi, eax
    007daa86  59                   pop ecx
    007daa87  85f6                 test esi, esi
    007daa89  59                   pop ecx
    007daa8a  7c43                 jl 0x7daacf
    007daa8c  833f00               cmp dword ptr [edi], 0
    007daa8f  743e                 je 0x7daacf
    007daa91  85db                 test ebx, ebx
    007daa93  7432                 je 0x7daac7
    007daa95  ff34b7               push dword ptr [edi + esi*4]
    007daa98  8d3cb7               lea edi, [edi + esi*4]
    007daa9b  e848e9feff           call 0x7c93e8
    007daaa0  59                   pop ecx
    007daaa1  833f00               cmp dword ptr [edi], 0
    007daaa4  740b                 je 0x7daab1
    007daaa6  8b4704               mov eax, dword ptr [edi + 4]
    007daaa9  46                   inc esi
    007daaaa  8907                 mov dword ptr [edi], eax
    007daaac  83c704               add edi, 4
    007daaaf  ebf0                 jmp 0x7daaa1
    007daab1  8bc6                 mov eax, esi
    007daab3  c1e002               shl eax, 2
    007daab6  50                   push eax
    007daab7  ff75fc               push dword ptr [ebp - 4]
    007daaba  e88664ffff           call 0x7d0f45
    007daabf  59                   pop ecx
    007daac0  85c0                 test eax, eax
    007daac2  59                   pop ecx
    007daac3  743c                 je 0x7dab01
    007daac5  eb35                 jmp 0x7daafc
    007daac7  8b4508               mov eax, dword ptr [ebp + 8]
    007daaca  8904b7               mov dword ptr [edi + esi*4], eax
    007daacd  eb32                 jmp 0x7dab01
    007daacf  85db                 test ebx, ebx
    007daad1  757a                 jne 0x7dab4d
    007daad3  85f6                 test esi, esi
    007daad5  7d02                 jge 0x7daad9
    007daad7  f7de                 neg esi
    007daad9  8d04b508000000       lea eax, [esi*4 + 8]
    007daae0  50                   push eax
    007daae1  57                   push edi
    007daae2  e85e64ffff           call 0x7d0f45
    007daae7  59                   pop ecx
    007daae8  85c0                 test eax, eax
    007daaea  59                   pop ecx
    007daaeb  0f8440ffffff         je 0x7daa31
    007daaf1  8b4d08               mov ecx, dword ptr [ebp + 8]
    007daaf4  890cb0               mov dword ptr [eax + esi*4], ecx
    007daaf7  8364b00400           and dword ptr [eax + esi*4 + 4], 0
    007daafc  a3e481b700           mov dword ptr [0xb781e4], eax
    007dab01  837d0c00             cmp dword ptr [ebp + 0xc], 0
    007dab05  7446                 je 0x7dab4d
    007dab07  ff7508               push dword ptr [ebp + 8]
    007dab0a  e8916affff           call 0x7d15a0
    007dab0f  40                   inc eax
    007dab10  40                   inc eax
    007dab11  50                   push eax
    007dab12  e819e9feff           call 0x7c9430
    007dab17  8bf0                 mov esi, eax
    007dab19  59                   pop ecx
    007dab1a  85f6                 test esi, esi
    007dab1c  59                   pop ecx
    007dab1d  742e                 je 0x7dab4d
    007dab1f  ff7508               push dword ptr [ebp + 8]
    007dab22  56                   push esi
    007dab23  e8c8a0ffff           call 0x7d4bf0
    007dab28  8bc6                 mov eax, esi
    007dab2a  59                   pop ecx
    007dab2b  2b4508               sub eax, dword ptr [ebp + 8]
    007dab2e  59                   pop ecx
    007dab2f  0345f8               add eax, dword ptr [ebp - 8]
    007dab32  802000               and byte ptr [eax], 0
    007dab35  40                   inc eax
    007dab36  f7db                 neg ebx
    007dab38  1bdb                 sbb ebx, ebx
    007dab3a  f7d3                 not ebx
    007dab3c  23d8                 and ebx, eax
    007dab3e  53                   push ebx
    007dab3f  56                   push esi
    007dab40  ff152c137e00         call dword ptr [0x7e132c]
    007dab46  56                   push esi
    007dab47  e89ce8feff           call 0x7c93e8
    007dab4c  59                   pop ecx
    007dab4d  33c0                 xor eax, eax
    007dab4f  e9e0feffff           jmp 0x7daa34
    007dab54  56                   push esi
    007dab55  8b35e481b700         mov esi, dword ptr [0xb781e4]
    007dab5b  57                   push edi
    007dab5c  8b06                 mov eax, dword ptr [esi]
    007dab5e  85c0                 test eax, eax
    007dab60  742d                 je 0x7dab8f
    007dab62  8b7c2410             mov edi, dword ptr [esp + 0x10]
    007dab66  57                   push edi
    007dab67  50                   push eax
    007dab68  ff742414             push dword ptr [esp + 0x14]
    007dab6c  e86e9affff           call 0x7d45df
    007dab71  83c40c               add esp, 0xc
    007dab74  85c0                 test eax, eax
    007dab76  750d                 jne 0x7dab85
    007dab78  8b06                 mov eax, dword ptr [esi]
    007dab7a  8a0438               mov al, byte ptr [eax + edi]
    007dab7d  3c3d                 cmp al, 0x3d
    007dab7f  741e                 je 0x7dab9f
    007dab81  84c0                 test al, al
    007dab83  741a                 je 0x7dab9f
    007dab85  8b4604               mov eax, dword ptr [esi + 4]
    007dab88  83c604               add esi, 4
    007dab8b  85c0                 test eax, eax
    007dab8d  75d7                 jne 0x7dab66
    007dab8f  8bc6                 mov eax, esi
    007dab91  2b05e481b700         sub eax, dword ptr [0xb781e4]
    007dab97  c1f802               sar eax, 2
    007dab9a  f7d8                 neg eax
    007dab9c  5f                   pop edi
    007dab9d  5e                   pop esi
    007dab9e  c3                   ret
  NEAREST_PRECEDING_CONDITIONAL_BRANCH: 007daad5  7d02                 jge 0x7daad9
  WINDOW_24_BEFORE_CALL: rows 1384417..1384440 (call row 1384441)
    007daaaa  8907                 mov dword ptr [edi], eax
    007daaac  83c704               add edi, 4
    007daaaf  ebf0                 jmp 0x7daaa1
    007daab1  8bc6                 mov eax, esi
    007daab3  c1e002               shl eax, 2
    007daab6  50                   push eax
    007daab7  ff75fc               push dword ptr [ebp - 4]
    007daaba  e88664ffff           call 0x7d0f45
    007daabf  59                   pop ecx
    007daac0  85c0                 test eax, eax
    007daac2  59                   pop ecx
    007daac3  743c                 je 0x7dab01
    007daac5  eb35                 jmp 0x7daafc
    007daac7  8b4508               mov eax, dword ptr [ebp + 8]
    007daaca  8904b7               mov dword ptr [edi + esi*4], eax
    007daacd  eb32                 jmp 0x7dab01
    007daacf  85db                 test ebx, ebx
    007daad1  757a                 jne 0x7dab4d
    007daad3  85f6                 test esi, esi
    007daad5  7d02                 jge 0x7daad9
    007daad7  f7de                 neg esi
    007daad9  8d04b508000000       lea eax, [esi*4 + 8]
    007daae0  50                   push eax
    007daae1  57                   push edi
  REGISTERS_USED_IN_WINDOW: eax ebp ebx ecx edi esi
  WRITES_TO_THOSE_REGISTERS_IN_BODY_BEFORE_CALL:
    eax: write_count=5 nearest=007daad9  8d04b508000000       lea eax, [esi*4 + 8]
      W 007daaa6  8b4704               mov eax, dword ptr [edi + 4]
      W 007daab1  8bc6                 mov eax, esi
      W 007daab3  c1e002               shl eax, 2
      W 007daac7  8b4508               mov eax, dword ptr [ebp + 8]
      W 007daad9  8d04b508000000       lea eax, [esi*4 + 8]
    ebp: write_count=0 NO_BODY_WRITE (incoming value)
    ebx: write_count=0 NO_BODY_WRITE (incoming value)
    ecx: write_count=7 nearest=007daac2  59                   pop ecx
      W 007daa65  59                   pop ecx
      W 007daa86  59                   pop ecx
      W 007daa89  59                   pop ecx
      W 007daaa0  59                   pop ecx
      W 007daabf  59                   pop ecx
      W 007daac2  59                   pop ecx
    edi: write_count=3 nearest=007daaac  83c704               add edi, 4
      W 007daa72  8b3de481b700         mov edi, dword ptr [0xb781e4]
      W 007daa98  8d3cb7               lea edi, [edi + esi*4]
      W 007daaac  83c704               add edi, 4
    esi: write_count=4 nearest=007daad7  f7de                 neg esi
      W 007daa6f  2b7508               sub esi, dword ptr [ebp + 8]
      W 007daa84  8bf0                 mov esi, eax
      W 007daaa9  46                   inc esi
      W 007daad7  f7de                 neg esi
  PUSH_OR_IMMEDIATE_OPERANDS_IN_WINDOW:
    I 007daaac  83c704               add edi, 4
    I 007daaaf  ebf0                 jmp 0x7daaa1
    I 007daab3  c1e002               shl eax, 2
    I 007daab6  50                   push eax
    I 007daab7  ff75fc               push dword ptr [ebp - 4]
    I 007daaba  e88664ffff           call 0x7d0f45
    I 007daac3  743c                 je 0x7dab01
    I 007daac5  eb35                 jmp 0x7daafc
    I 007daac7  8b4508               mov eax, dword ptr [ebp + 8]
    I 007daaca  8904b7               mov dword ptr [edi + esi*4], eax
    I 007daacd  eb32                 jmp 0x7dab01
    I 007daad1  757a                 jne 0x7dab4d
    I 007daad5  7d02                 jge 0x7daad9
    I 007daad9  8d04b508000000       lea eax, [esi*4 + 8]
    I 007daae0  50                   push eax
    I 007daae1  57                   push edi
  push_or_immediate_row_count: 16
  ARGUMENT_TEMPLATE_SIGNATURE:
    T00 add edi, 4
    T01 jmp 0x7daaa1
    T02 shl eax, 2
    T03 push eax
    T04 push dword ptr [ebp - 4]
    T05 call 0x7d0f45
    T06 je 0x7dab01
    T07 jmp 0x7daafc
    T08 mov eax, dword ptr [ebp + 8]
    T09 mov dword ptr [edi + esi*4], eax
    T10 jmp 0x7dab01
    T11 jne 0x7dab4d
    T12 jge 0x7daad9
    T13 lea eax, [esi*4 + 8]
    T14 push eax
    T15 push edi
  SIGNATURE_ROW_COUNT: 16
  SIGNATURE_SHA256: 8aeff2a0e09066a50ff69e2b41d632d9787828497046136840545e54ccba6312
  CONTIGUOUS_ARGUMENT_PUSH_RUN_BEFORE_CALL:
    P 007daae0  50                   push eax
    P 007daae1  57                   push edi
  ARGUMENT_SOURCE_TRACE:
    operand=eax from 007daae0  50                   push eax
      eax nearest_definer=007daad9  8d04b508000000       lea eax, [esi*4 + 8]
        definer_uses=eax esi
        D 007daab3  c1e002               shl eax, 2
        D 007daac7  8b4508               mov eax, dword ptr [ebp + 8]
        D 007daad9  8d04b508000000       lea eax, [esi*4 + 8]
    operand=edi from 007daae1  57                   push edi
      edi nearest_definer=007daaac  83c704               add edi, 4
        definer_uses=edi
        D 007daa72  8b3de481b700         mov edi, dword ptr [0xb781e4]
        D 007daa98  8d3cb7               lea edi, [edi + esi*4]
        D 007daaac  83c704               add edi, 4

PAIRWISE ARGUMENT-TEMPLATE COMPARISON
  007c9745 vs 007daaba: signature_identical=False lenA=17 lenB=15
    first_diff_index=0 A=mov eax, dword ptr [ebp - 4] B=jl 0x7daacf
    contiguous_push_operands: A=[eax,dword ptr [0xb78bc0]] B=[eax,dword ptr [ebp - 4]] identical=False
  007c9745 vs 007daae2: signature_identical=False lenA=17 lenB=16
    first_diff_index=0 A=mov eax, dword ptr [ebp - 4] B=add edi, 4
    contiguous_push_operands: A=[eax,dword ptr [0xb78bc0]] B=[eax,edi] identical=False
  007daaba vs 007daae2: signature_identical=False lenA=15 lenB=16
    first_diff_index=0 A=jl 0x7daacf B=add edi, 4
    contiguous_push_operands: A=[eax,dword ptr [ebp - 4]] B=[eax,edi] identical=False
  ALL_THREE_WINDOW_SIGNATURES_IDENTICAL: False
  ALL_THREE_CONTIGUOUS_ARG_TEMPLATES_IDENTICAL: False
  IMMEDIATE_TOKENS 007c9745: 0x10 0x7c96f3 0x7c9703 0x7c9772 0x7cbec1 0x7d107d 0xb78bbc 0xb78bc0 0xc 4
  IMMEDIATE_TOKENS 007daaba: 0 0x7c93e8 0x7daaa1 0x7daab1 0x7daac7 0x7daacf 2 4
  IMMEDIATE_TOKENS 007daae2: 0x7d0f45 0x7daaa1 0x7daad9 0x7daafc 0x7dab01 0x7dab4d 2 4 8
  COMMON_IMMEDIATE_TOKENS: 4

VERDICT: H2
  Rationale: argument templates differ; each site builds comparator arguments from a distinct chain (global [0xb78bc0] plus call-return+0x10; loop counter esi shifted plus [ebp-4]; esi*4+8 plus edi). No single shared argument template.
