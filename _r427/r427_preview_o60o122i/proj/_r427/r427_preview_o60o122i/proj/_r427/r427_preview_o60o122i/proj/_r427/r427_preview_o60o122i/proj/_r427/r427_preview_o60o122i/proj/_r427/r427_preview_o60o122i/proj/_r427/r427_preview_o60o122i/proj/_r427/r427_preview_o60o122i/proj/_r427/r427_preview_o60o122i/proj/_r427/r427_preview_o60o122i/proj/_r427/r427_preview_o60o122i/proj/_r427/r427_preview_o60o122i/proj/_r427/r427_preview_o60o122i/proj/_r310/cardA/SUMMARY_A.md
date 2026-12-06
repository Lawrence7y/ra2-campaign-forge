# R310 Card A Summary

VERDICT: H1
Q1 are 0x7cd960 and 0x7cd989 two phases of one lifecycle wrapper chain: YES one chain (H1)

HASH CHECKS
path=/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e expected=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e PASS
path=/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 expected=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 PASS
path=/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json sha256=4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688 expected=4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688 PASS
TSV total rows: 1392706
TSV CR bytes: 0
PE image_base=0x400000 symbols.json image_base=00400000 TSV addresses are VAs (RVA=VA-ImageBase)

CONTROLS
POS_CONTROL_CALL e8073b0000 @0x7cd87a -> 0x7d1386: PASS
POS_CONTROL_PE_BYTES @0x7cd87a fileoff=0x3cd87a: TSV=e8073b0000 PE=e8073b0000 PASS
POS_CONTROL_PE_BYTES @0x7d1386 fileoff=0x3d1386: TSV=56 PE=56 PASS
NEG_CONTROL fake target 0x7d1387 direct call xrefs count=0: PASS

DIRECT CALL XREF COUNTS
target=0x7cd960 name=helper_A count=1
target=0x7cd989 name=helper_B count=1
target=0x7d1386 name=wrapper_A count=1
target=0x7d13da name=wrapper_B count=0
target=0x7d13f8 name=sub_helper_13f8 count=2
target=0x7d140b name=nearby_140b count=14
target=0x7d1387 name=NEGATIVE_FAKE count=0

FULL DIRECT CALL XREF LISTS
target=0x7cd960 count=1
  from=0x7d1387 bytes=e8d4c5ffff mnemonic=call operand=0x7cd960
target=0x7cd989 count=1
  from=0x7d13da bytes=e8aac5ffff mnemonic=call operand=0x7cd989
target=0x7d1386 count=1
  from=0x7cd87a bytes=e8073b0000 mnemonic=call operand=0x7d1386
target=0x7d13da count=0
target=0x7d13f8 count=2
  from=0x7d13bf bytes=e834000000 mnemonic=call operand=0x7d13f8
  from=0x7d144a bytes=e8a9ffffff mnemonic=call operand=0x7d13f8
target=0x7d140b count=14
  from=0x7cd4a5 bytes=e8613f0000 mnemonic=call operand=0x7d140b
  from=0x7d168e bytes=e878fdffff mnemonic=call operand=0x7d140b
  from=0x7d1697 bytes=e86ffdffff mnemonic=call operand=0x7d140b
  from=0x7d4881 bytes=e885cbffff mnemonic=call operand=0x7d140b
  from=0x7d4a6e bytes=e898c9ffff mnemonic=call operand=0x7d140b
  from=0x7d4bcf bytes=e837c8ffff mnemonic=call operand=0x7d140b
  from=0x7d4bd8 bytes=e82ec8ffff mnemonic=call operand=0x7d140b
  from=0x7d52c3 bytes=e843c1ffff mnemonic=call operand=0x7d140b
  from=0x7d5802 bytes=e804bcffff mnemonic=call operand=0x7d140b
  from=0x7d58f6 bytes=e810bbffff mnemonic=call operand=0x7d140b
  from=0x7dc1ec bytes=e81a52ffff mnemonic=call operand=0x7d140b
  from=0x7dc1fd bytes=e80952ffff mnemonic=call operand=0x7d140b
  from=0x7dc223 bytes=e8e351ffff mnemonic=call operand=0x7d140b
  from=0x7dc22e bytes=e8d851ffff mnemonic=call operand=0x7d140b
target=0x7d1387 count=0

STRICT BODY 0x7d1386
body size=29 start=0x7d1386 end=0x7d13d5 calls=6 indirect_calls=3 sentinel_refs=2
BODY ROWS
  0x7d1386 56 push esi
  0x7d1387 e8d4c5ffff call 0x7cd960
  0x7d138c ff1530137e00 call dword ptr [0x7e1330]
  0x7d1392 83f8ff cmp eax, -1
  0x7d1395 a3a8c78700 mov dword ptr [0x87c7a8], eax
  0x7d139a 743a je 0x7d13d6
  0x7d139c 6a74 push 0x74
  0x7d139e 6a01 push 1
  0x7d13a0 e8cf1f0000 call 0x7d3374
  0x7d13a5 8bf0 mov esi, eax
  0x7d13a7 59 pop ecx
  0x7d13a8 85f6 test esi, esi
  0x7d13aa 59 pop ecx
  0x7d13ab 7429 je 0x7d13d6
  0x7d13ad 56 push esi
  0x7d13ae ff35a8c78700 push dword ptr [0x87c7a8]
  0x7d13b4 ff15ac127e00 call dword ptr [0x7e12ac]
  0x7d13ba 85c0 test eax, eax
  0x7d13bc 7418 je 0x7d13d6
  0x7d13be 56 push esi
  0x7d13bf e834000000 call 0x7d13f8
  0x7d13c4 59 pop ecx
  0x7d13c5 ff15d0117e00 call dword ptr [0x7e11d0]
  0x7d13cb 834e04ff or dword ptr [esi + 4], 0xffffffff
  0x7d13cf 6a01 push 1
  0x7d13d1 8906 mov dword ptr [esi], eax
  0x7d13d3 58 pop eax
  0x7d13d4 5e pop esi
  0x7d13d5 c3 ret 
CALLS
  0x7d1387 e8d4c5ffff call 0x7cd960
  0x7d138c ff1530137e00 call dword ptr [0x7e1330]
  0x7d13a0 e8cf1f0000 call 0x7d3374
  0x7d13b4 ff15ac127e00 call dword ptr [0x7e12ac]
  0x7d13bf e834000000 call 0x7d13f8
  0x7d13c5 ff15d0117e00 call dword ptr [0x7e11d0]
INDIRECT CALL SLOTS
  0x7d138c ff1530137e00 call dword ptr [0x7e1330]
  0x7d13b4 ff15ac127e00 call dword ptr [0x7e12ac]
  0x7d13c5 ff15d0117e00 call dword ptr [0x7e11d0]
SENTINEL 0x87c7a8 REFERENCES
  0x7d1395 a3a8c78700 mov dword ptr [0x87c7a8], eax
  0x7d13ae ff35a8c78700 push dword ptr [0x87c7a8]

STRICT BODY 0x7d13da
body size=8 start=0x7d13da end=0x7d13f7 calls=2 indirect_calls=1 sentinel_refs=2
BODY ROWS
  0x7d13da e8aac5ffff call 0x7cd989
  0x7d13df a1a8c78700 mov eax, dword ptr [0x87c7a8]
  0x7d13e4 83f8ff cmp eax, -1
  0x7d13e7 740e je 0x7d13f7
  0x7d13e9 50 push eax
  0x7d13ea ff1548137e00 call dword ptr [0x7e1348]
  0x7d13f0 830da8c78700ff or dword ptr [0x87c7a8], 0xffffffff
  0x7d13f7 c3 ret 
CALLS
  0x7d13da e8aac5ffff call 0x7cd989
  0x7d13ea ff1548137e00 call dword ptr [0x7e1348]
INDIRECT CALL SLOTS
  0x7d13ea ff1548137e00 call dword ptr [0x7e1348]
SENTINEL 0x87c7a8 REFERENCES
  0x7d13df a1a8c78700 mov eax, dword ptr [0x87c7a8]
  0x7d13f0 830da8c78700ff or dword ptr [0x87c7a8], 0xffffffff

UNIQUE CALL SITE OF 0x7d1386
call_count=1
  0x7cd87a e8073b0000 call 0x7d1386
enclosing_function_start=0x7cd80f
enclosing_function_start_bytes=55 8bec
enclosing_function_name=std_frame_function (push ebp / mov ebp, esp / SEH prologue)

CHAIN REASONING
wrapper_A 0x7d1386 calls helper_A 0x7cd960 once at 0x7d1387, then writes sentinel dword [0x87c7a8] at 0x7d1395 and pushes it at 0x7d13ae.
wrapper_B 0x7d13da calls helper_B 0x7cd989 once at 0x7d13da, then reads sentinel [0x87c7a8] at 0x7d13df and clears it at 0x7d13f0.
Both wrappers share the same lifecycle sentinel dword, so the two helpers are two phases of one lifecycle wrapper chain.

HASH_GATE PASS
