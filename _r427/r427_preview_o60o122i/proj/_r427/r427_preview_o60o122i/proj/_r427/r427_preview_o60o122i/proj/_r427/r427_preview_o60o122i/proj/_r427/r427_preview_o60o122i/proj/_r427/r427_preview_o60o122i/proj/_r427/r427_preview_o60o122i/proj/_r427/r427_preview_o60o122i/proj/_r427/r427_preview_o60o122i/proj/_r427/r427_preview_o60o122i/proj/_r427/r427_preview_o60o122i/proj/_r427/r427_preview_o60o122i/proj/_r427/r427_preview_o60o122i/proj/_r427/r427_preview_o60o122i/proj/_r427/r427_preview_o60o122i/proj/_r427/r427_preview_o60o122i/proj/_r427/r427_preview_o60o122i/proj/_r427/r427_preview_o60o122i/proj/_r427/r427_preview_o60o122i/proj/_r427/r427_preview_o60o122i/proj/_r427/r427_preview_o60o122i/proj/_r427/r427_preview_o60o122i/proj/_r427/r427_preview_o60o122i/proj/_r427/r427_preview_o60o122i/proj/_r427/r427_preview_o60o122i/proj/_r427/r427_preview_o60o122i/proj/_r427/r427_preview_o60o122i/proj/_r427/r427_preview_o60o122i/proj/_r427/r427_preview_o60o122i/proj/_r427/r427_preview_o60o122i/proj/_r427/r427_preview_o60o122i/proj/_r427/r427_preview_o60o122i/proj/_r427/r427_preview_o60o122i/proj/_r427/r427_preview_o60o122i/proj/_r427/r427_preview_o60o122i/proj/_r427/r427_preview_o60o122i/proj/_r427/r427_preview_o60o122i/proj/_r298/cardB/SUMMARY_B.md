# R298 Card B Summary
VERDICT=H2

## Verdict
H2: 0x7cbe1c is an unrelated utility that reuses the 0xb78bc0 / 0xb78bbc cursor pair as a read-only range, not a writer in the 0x7c970c helper family and not a thin forwarder.
REQUESTED_TURNS=80 ACTUAL_TOOL_TURNS_AT_SUMMARY_WRITE=6

Distinguishing observations:
1. 0x7cbe1c reads both globals at 7cbe56 bytes a1c08bb700, 7cbe5f bytes 8b0dbc8bb700 and 7cbe78 bytes 3b35c08bb700, and has zero writes to either global. The 0x7c970c body instead writes the pair at 7c9761 bytes a3c08bb700, 7c976c bytes 890dbc8bb700 and 7c9778 bytes 8305bc8bb70004.
2. The strict 0x7cbe1c body contains direct E8 calls to 0x7cbec1, 0x7cbed3, 0x7cbed3 and 0x7cbeca, plus indirect calls through 0x7e11a4 and 0x7e11b0. It contains no call to 0x7c970c or 0x7c978a, so H3 forwarding is not observed.
3. Exact decoded E8 in-edges into 0x7cbe1c come from 0x7cbde4 bytes e833000000, 0x7cbdf5 bytes e822000000, 0x7cbe04 bytes e813000000 and 0x7cbe13 bytes e804000000. Fake target 0x7cbe1d has zero in-edges. The family in-edge source set is distinct and documented in result.txt.
4. The only backward branch is 0x7cbe7e bytes 73ed to 0x7cbe6d; its segment contains memory load 8b06 and indirect call ffd0, but no rep movs and no cursor store. H1 allocator or copy-loop structure comparable to 0x7c970c is not observed.

## Body table
BODY_7CBE1C_TABLE_START rows=48
007cbe1c 57 push edi
007cbe1d e89f000000 call 0x7cbec1
007cbe22 6a01 push 1
007cbe24 5f pop edi
007cbe25 393d0482b700 cmp dword ptr [0xb78204], edi
007cbe2b 7511 jne 0x7cbe3e
007cbe2d ff742408 push dword ptr [esp + 8]
007cbe31 ff15a4117e00 call dword ptr [0x7e11a4]
007cbe37 50 push eax
007cbe38 ff15b0117e00 call dword ptr [0x7e11b0]
007cbe3e 837c240c00 cmp dword ptr [esp + 0xc], 0
007cbe43 53 push ebx
007cbe44 8b5c2414 mov ebx, dword ptr [esp + 0x14]
007cbe48 893d0082b700 mov dword ptr [0xb78200], edi
007cbe4e 881dfc81b700 mov byte ptr [0xb781fc], bl
007cbe54 753c jne 0x7cbe92
007cbe56 a1c08bb700 mov eax, dword ptr [0xb78bc0]
007cbe5b 85c0 test eax, eax
007cbe5d 7422 je 0x7cbe81
007cbe5f 8b0dbc8bb700 mov ecx, dword ptr [0xb78bbc]
007cbe65 56 push esi
007cbe66 8d71fc lea esi, [ecx - 4]
007cbe69 3bf0 cmp esi, eax
007cbe6b 7213 jb 0x7cbe80
007cbe6d 8b06 mov eax, dword ptr [esi]
007cbe6f 85c0 test eax, eax
007cbe71 7402 je 0x7cbe75
007cbe73 ffd0 call eax
007cbe75 83ee04 sub esi, 4
007cbe78 3b35c08bb700 cmp esi, dword ptr [0xb78bc0]
007cbe7e 73ed jae 0x7cbe6d
007cbe80 5e pop esi
007cbe81 68d05d8100 push 0x815dd0
007cbe86 68c05d8100 push 0x815dc0
007cbe8b e843000000 call 0x7cbed3
007cbe90 59 pop ecx
007cbe91 59 pop ecx
007cbe92 68dc5d8100 push 0x815ddc
007cbe97 68d45d8100 push 0x815dd4
007cbe9c e832000000 call 0x7cbed3
007cbea1 59 pop ecx
007cbea2 59 pop ecx
007cbea3 85db test ebx, ebx
007cbea5 5b pop ebx
007cbea6 7407 je 0x7cbeaf
007cbea8 e81d000000 call 0x7cbeca
007cbead 5f pop edi
007cbeae c3 ret 
BODY_7CBE1C_TABLE_END
007cbe56 a1c08bb700 mov eax, dword ptr [0xb78bc0] global=00b78bc0 mode=read
007cbe5f 8b0dbc8bb700 mov ecx, dword ptr [0xb78bbc] global=00b78bbc mode=read
007cbe78 3b35c08bb700 cmp esi, dword ptr [0xb78bc0] global=00b78bc0 mode=read

## Cursor reference census
CURSOR_7CBE1C_READ_COUNT=3
CURSOR_7CBE1C_WRITE_COUNT=0
CURSOR_7C970C_READ_COUNT=7
CURSOR_7C970C_WRITE_COUNT=3
CURSOR_7C979C_READ_COUNT=2
CURSOR_7C979C_WRITE_COUNT=2
POS_REF 007cbe56 global=00b78bc0 mode=read in_table=YES
POS_REF 007cbe5f global=00b78bbc mode=read in_table=YES
POS_REF 007cbe78 global=00b78bc0 mode=read in_table=YES
NEG_FAKE_GLOBAL 00b78bc1 all_tsv_operand_refs=0 body_operand_refs=0
NEG_FAKE_GLOBAL 00b78bbd all_tsv_operand_refs=0 body_operand_refs=0
NEG_VTABLE_IMMEDIATE_STORES_COUNT=0

## Pattern counts
PATTERN_COUNTS_7CBE1C_START
E8_DIRECT_CALL_COUNT=4
INDIRECT_IAT_CALL_COUNT=2
REP_MOVS_COUNT=0
EXPLICIT_BACKWARD_BRANCH_COUNT=1
VTABLE_LITERAL_USE_COUNT=0
VTABLE_IMMEDIATE_STORE_COUNT=0
OFFSET_5518_REFERENCE_COUNT=0
OFFSET_5518_WRITE_COUNT=0
SUB_ESP_COUNT=0
ADD_ESP_COUNT=0
ENTER_COUNT=0
PUSH_COUNT=10
POP_COUNT=8
PATTERN_COUNTS_7CBE1C_END
VTABLE_LITERAL_USES_7CBE1C_START
VTABLE_LITERAL_USES_7CBE1C_END
OFFSET_5518_7CBE1C_START
OFFSET_5518_7CBE1C_END
ENTER_COUNT=0
PUSH_COUNT=10
POP_COUNT=8

## In-edges and source body controls
E8_INEDGE_CENSUS_START
TARGET 007cbe1c COUNT=4
  src=007cbde4 row=1362636 bytes=e833000000 mnemonic=call operands=0x7cbe1c operand_targets=007cbe1c
  src=007cbdf5 row=1362642 bytes=e822000000 mnemonic=call operands=0x7cbe1c operand_targets=007cbe1c
  src=007cbe04 row=1362648 bytes=e813000000 mnemonic=call operands=0x7cbe1c operand_targets=007cbe1c
  src=007cbe13 row=1362654 bytes=e804000000 mnemonic=call operands=0x7cbe1c operand_targets=007cbe1c
TARGET 007cbe1d COUNT=0
TARGET 007c970c COUNT=1
  src=007c978e row=1358751 bytes=e879ffffff mnemonic=call operands=0x7c970c operand_targets=007c970c
TARGET 007c978a COUNT=336
  src=0040ad6f row=14977 bytes=e816ea3b00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0040afaf row=15238 bytes=e8d6e73b00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0040b5ab row=15917 bytes=e8dae13b00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0040bd90 row=16812 bytes=e8f5d93b00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0040be06 row=16850 bytes=e87fd93b00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0040c1e6 row=17281 bytes=e89fd53b00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0040c7d6 row=17949 bytes=e8afcf3b00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0040cbb6 row=18380 bytes=e8cfcb3b00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0040d19f row=19071 bytes=e8e6c53b00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0040d20f row=19109 bytes=e876c53b00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0040d31f row=19267 bytes=e866c43b00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0040d376 row=19297 bytes=e80fc43b00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0040d3f6 row=19333 bytes=e88fc33b00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0040d476 row=19369 bytes=e80fc33b00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0040d4f6 row=19405 bytes=e88fc23b00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0040e03b row=20670 bytes=e84ab73b00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0040e0eb row=20716 bytes=e89ab63b00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0040e19b row=20762 bytes=e8eab53b00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0040e24b row=20808 bytes=e83ab53b00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0040e2fb row=20854 bytes=e88ab43b00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0040e7a6 row=21372 bytes=e8dfaf3b00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0040eb6e row=21799 bytes=e817ac3b00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0040ebb8 row=21836 bytes=e8cdab3b00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0040ebee row=21853 bytes=e897ab3b00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0040ee76 row=22144 bytes=e80fa93b00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0040f284 row=22633 bytes=e801a53b00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0040f4c6 row=22880 bytes=e8bfa23b00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0040fb66 row=23623 bytes=e81f9c3b00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0040ff1f row=24048 bytes=e866983b00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004128d6 row=28366 bytes=e8af6e3b00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0041cbba row=43118 bytes=e8cbcb3a00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0041d2b6 row=43838 bytes=e8cfc43a00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004200b6 row=48173 bytes=e8cf963a00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=00420916 row=49099 bytes=e86f8e3a00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=00423904 row=53117 bytes=e8815e3a00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0042aaac row=62896 bytes=e8d9ec3900 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004301ae row=71274 bytes=e8d7953900 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=00438586 row=83729 bytes=e8ff113900 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004567cb row=123036 bytes=e8ba2f3700 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0045ec57 row=133707 bytes=e82eab3600 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=00466316 row=143318 bytes=e86f343600 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=00466694 row=143552 bytes=e8f1303600 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=00471786 row=158191 bytes=e8ff7f3500 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004796f4 row=170623 bytes=e891003500 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0048d228 row=198034 bytes=e85dc53300 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0048e6d6 row=199964 bytes=e8afb03300 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0049b415 row=219798 bytes=e870e33200 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004a6ca6 row=238084 bytes=e8df2a3200 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004a8672 row=240353 bytes=e813113200 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004a8705 row=240419 bytes=e880103200 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004a8c6e row=240815 bytes=e8170b3200 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004a8dce row=240933 bytes=e8b7093200 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004c1dc6 row=274367 bytes=e8bf793000 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004c3c46 row=277277 bytes=e83f5b3000 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004c5246 row=279292 bytes=e83f453000 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004c6120 row=280769 bytes=e865363000 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004d0786 row=296042 bytes=e8ff8f2f00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004d0810 row=296084 bytes=e8758f2f00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004d3196 row=299754 bytes=e8ef652f00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e6516 row=327300 bytes=e86f322e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e6596 row=327336 bytes=e8ef312e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e6616 row=327372 bytes=e86f312e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e6696 row=327408 bytes=e8ef302e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e6716 row=327444 bytes=e86f302e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e6796 row=327480 bytes=e8ef2f2e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e6816 row=327516 bytes=e86f2f2e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e6896 row=327552 bytes=e8ef2e2e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e6916 row=327588 bytes=e86f2e2e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e6996 row=327624 bytes=e8ef2d2e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e6a16 row=327660 bytes=e86f2d2e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e6a96 row=327696 bytes=e8ef2c2e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e6b16 row=327732 bytes=e86f2c2e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e6b96 row=327768 bytes=e8ef2b2e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e6c16 row=327804 bytes=e86f2b2e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e6c96 row=327840 bytes=e8ef2a2e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e6d16 row=327876 bytes=e86f2a2e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e6d96 row=327912 bytes=e8ef292e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e6e16 row=327948 bytes=e86f292e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e6e96 row=327984 bytes=e8ef282e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e6f16 row=328020 bytes=e86f282e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e6f96 row=328056 bytes=e8ef272e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e7016 row=328092 bytes=e86f272e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e7096 row=328128 bytes=e8ef262e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e7116 row=328164 bytes=e86f262e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e7196 row=328200 bytes=e8ef252e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e7216 row=328236 bytes=e86f252e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e7296 row=328272 bytes=e8ef242e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e7316 row=328308 bytes=e86f242e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e7396 row=328344 bytes=e8ef232e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e7416 row=328380 bytes=e86f232e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e7496 row=328416 bytes=e8ef222e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e7516 row=328452 bytes=e86f222e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e7596 row=328488 bytes=e8ef212e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e7616 row=328524 bytes=e86f212e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e7696 row=328560 bytes=e8ef202e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e7716 row=328596 bytes=e86f202e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e7796 row=328632 bytes=e8ef1f2e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e7816 row=328668 bytes=e86f1f2e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e7896 row=328704 bytes=e8ef1e2e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e7916 row=328740 bytes=e86f1e2e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e7996 row=328776 bytes=e8ef1d2e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e7a16 row=328812 bytes=e86f1d2e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e7a96 row=328848 bytes=e8ef1c2e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e7b16 row=328884 bytes=e86f1c2e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e7b96 row=328920 bytes=e8ef1b2e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e7c16 row=328956 bytes=e86f1b2e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e7c96 row=328992 bytes=e8ef1a2e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e7d1f row=329045 bytes=e8661a2e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e7d76 row=329075 bytes=e80f1a2e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e7dcf row=329105 bytes=e8b6192e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e7e01 row=329129 bytes=e884192e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e7e3f row=329159 bytes=e846192e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e7f66 row=329270 bytes=e81f182e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e7fe6 row=329306 bytes=e89f172e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e803f row=329336 bytes=e846172e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e807d row=329364 bytes=e808172e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e80ca row=329396 bytes=e8bb162e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004e80ff row=329425 bytes=e886162e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004f12e9 row=346469 bytes=e89c842d00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004f1312 row=346480 bytes=e873842d00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=004f5126 row=352365 bytes=e85f462d00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=00506802 row=375439 bytes=e8832f2c00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=005068ec row=375484 bytes=e8992e2c00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=00523c6a row=416876 bytes=e81b5b2a00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=005395b6 row=447822 bytes=e8cf012900 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=00539656 row=447866 bytes=e82f012900 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=005396f6 row=447910 bytes=e88f002900 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0053caa6 row=452412 bytes=e8dfcc2800 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=00543ea6 row=463245 bytes=e8df582800 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=00544d52 row=464362 bytes=e8334a2800 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=00547c8a row=467456 bytes=e8fb1a2800 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0054e2c7 row=476141 bytes=e8beb42700 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0054fdf6 row=478862 bytes=e88f992700 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=005503a6 row=479352 bytes=e8df932700 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=00550b1f row=479944 bytes=e8668c2700 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=00554676 row=485408 bytes=e80f512700 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=005546f6 row=485444 bytes=e88f502700 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=005569d6 row=488827 bytes=e8af2d2700 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0055e36a row=500244 bytes=e81bb42600 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0056506f row=507766 bytes=e816472600 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0056c32b row=516770 bytes=e85ad42500 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0058b74f row=558597 bytes=e836e02300 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0058bc66 row=559061 bytes=e81fdb2300 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=005a9c2a row=596423 bytes=e85bfb2100 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=005b3b00 row=610910 bytes=e8855c2100 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=005bda0e row=624623 bytes=e877bd2000 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=005bf806 row=627349 bytes=e87f9f2000 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=005cd2c9 row=649132 bytes=e8bcc41f00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=005d4c86 row=661410 bytes=e8ff4a1f00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=005d4d06 row=661446 bytes=e87f4a1f00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=005d5b0a row=663036 bytes=e87b3c1f00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=005d5e5f row=663326 bytes=e826391f00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=005d5ebf row=663347 bytes=e8c6381f00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=005d5f1a row=663369 bytes=e86b381f00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=005d5f7e row=663405 bytes=e807381f00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=005d5fd2 row=663423 bytes=e8b3371f00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=005d606c row=663475 bytes=e819371f00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=005d60bf row=663493 bytes=e8c6361f00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=005d61a0 row=663571 bytes=e8e5351f00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=005d61f3 row=663589 bytes=e892351f00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=005d7a11 row=665804 bytes=e8741d1f00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=005d7a68 row=665823 bytes=e81d1d1f00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=005d7ad3 row=665848 bytes=e8b21c1f00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=005d7b8f row=665896 bytes=e8f61b1f00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=005d7d12 row=666013 bytes=e8731a1f00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=005d7ea6 row=666114 bytes=e8df181f00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=005d7efa row=666132 bytes=e88b181f00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=005daefe row=670847 bytes=e887e81e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=005dfa21 row=676840 bytes=e8649d1e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=005dfa57 row=676853 bytes=e82e9d1e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=005dfa8d row=676866 bytes=e8f89c1e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=005f5bc7 row=707090 bytes=e8be3b1d00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=005f7026 row=709236 bytes=e85f271d00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=005f768a row=709720 bytes=e8fb201d00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=005fc814 row=716364 bytes=e871cf1c00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=005fc8b8 row=716399 bytes=e8cdce1c00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=005fcc45 row=716631 bytes=e840cb1c00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=005fcce6 row=716665 bytes=e89fca1c00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=005fe50a row=718729 bytes=e87bb21c00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=005ff206 row=719907 bytes=e87fa51c00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0060053f row=721619 bytes=e846921c00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0060073a row=721774 bytes=e84b901c00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0060090a row=721924 bytes=e87b8e1c00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=00600ada row=722074 bytes=e8ab8c1c00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=00610e59 row=741987 bytes=e82c891b00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=00610ee5 row=742017 bytes=e8a0881b00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=006291c6 row=775051 bytes=e8bf051a00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0062d744 row=780772 bytes=e841c01900 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=00633616 row=789051 bytes=e86f611900 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=006336b6 row=789095 bytes=e8cf601900 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=00633756 row=789139 bytes=e82f601900 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=006337f6 row=789183 bytes=e88f5f1900 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=00633896 row=789227 bytes=e8ef5e1900 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=00633936 row=789271 bytes=e84f5e1900 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0064298f row=811876 bytes=e8f66d1800 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=00646da4 row=818194 bytes=e8e1291800 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=00646e53 row=818279 bytes=e832291800 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=00647635 row=818910 bytes=e850211800 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=00652898 row=832914 bytes=e8ed6e1700 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=006528df row=832947 bytes=e8a66e1700 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0065292f row=832989 bytes=e8566e1700 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=006590c6 row=841707 bytes=e8bf061700 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0065b196 row=844969 bytes=e8efe51600 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0065f9e6 row=852005 bytes=e89f9d1600 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=00663840 row=857816 bytes=e8455f1600 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=006642cd row=858774 bytes=e8b8541600 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0068329e row=899647 bytes=e8e7641400 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0068c366 row=910432 bytes=e81fd41300 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0069001a row=915736 bytes=e86b971300 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0069225e row=919085 bytes=e827751300 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=00692bf5 row=919873 bytes=e8906b1300 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=006a4c35 row=944716 bytes=e8504b1200 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=006a4c6f row=944736 bytes=e8164b1200 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=006a4caf row=944762 bytes=e8d64a1200 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=006a4cfe row=944795 bytes=e8874a1200 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=006a4d4f row=944828 bytes=e8364a1200 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=006a4d8f row=944854 bytes=e8f6491200 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=006a4df7 row=944899 bytes=e88e491200 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=006af156 row=958279 bytes=e82fa61100 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=006b23e6 row=963231 bytes=e89f731100 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=006b6c46 row=969704 bytes=e83f2b1100 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=006ba174 row=974676 bytes=e811f61000 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=006bb296 row=976309 bytes=e8efe41000 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=006bd841 row=979236 bytes=e844bf1000 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=006c6ae4 row=996320 bytes=e8a12c1000 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=006c6b56 row=996375 bytes=e82f2c1000 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=006cf0dc row=1008123 bytes=e8a9a60f00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=006cfbbe row=1009364 bytes=e8c79b0f00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=006cfc0f row=1009397 bytes=e8769b0f00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=006cfc4f row=1009423 bytes=e8369b0f00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=006d0a54 row=1010695 bytes=e8318d0f00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=006d1a96 row=1012139 bytes=e8ef7c0f00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=006d1b46 row=1012199 bytes=e83f7c0f00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=006d85cc row=1020629 bytes=e8b9110f00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=006da2cc row=1022948 bytes=e8b9f40e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=006dbf0d row=1025163 bytes=e878d80e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=006dc252 row=1025405 bytes=e833d50e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=006dcfb6 row=1026920 bytes=e8cfc70e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=006e4d96 row=1038599 bytes=e8ef490e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=006e5b16 row=1039960 bytes=e86f3c0e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=006e6a70 row=1041603 bytes=e8152d0e00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=006f2ac9 row=1059385 bytes=e8bc6c0d00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=006f2b0e row=1059411 bytes=e8776c0d00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=006fe08d row=1074313 bytes=e8f8b60c00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0071a406 row=1111020 bytes=e87ff30a00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0071de7e row=1116245 bytes=e807b90a00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0071e656 row=1117008 bytes=e82fb10a00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=00721676 row=1121749 bytes=e80f810a00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=00725306 row=1127596 bytes=e87f440a00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=00725386 row=1127632 bytes=e8ff430a00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=00725406 row=1127668 bytes=e87f430a00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=00725486 row=1127704 bytes=e8ff420a00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=00725506 row=1127740 bytes=e87f420a00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=00725586 row=1127776 bytes=e8ff410a00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=00725606 row=1127812 bytes=e87f410a00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=00725686 row=1127848 bytes=e8ff400a00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=00725706 row=1127884 bytes=e87f400a00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=00725786 row=1127920 bytes=e8ff3f0a00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=00725806 row=1127956 bytes=e87f3f0a00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=00725886 row=1127992 bytes=e8ff3e0a00 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=007392c2 row=1156747 bytes=e8c3040900 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0074c3b6 row=1182017 bytes=e8cfd30700 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=00750336 row=1187616 bytes=e84f940700 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=00752246 row=1190544 bytes=e83f750700 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=00753a20 row=1192819 bytes=e8655d0700 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=00753aa0 row=1192858 bytes=e8e55c0700 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=007591b6 row=1200288 bytes=e8cf050700 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=007619c0 row=1211981 bytes=e8c57d0600 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=007623f0 row=1212623 bytes=e895730600 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=007635c6 row=1214017 bytes=e8bf610600 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=007660a6 row=1218360 bytes=e8df360600 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=00775d86 row=1242213 bytes=e8ff390500 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=007786f4 row=1246206 bytes=e891100500 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0077b8ad row=1250272 bytes=e8d8de0400 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0077b8df row=1250301 bytes=e8a6de0400 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0077b916 row=1250327 bytes=e86fde0400 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0077b956 row=1250353 bytes=e82fde0400 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0077b996 row=1250379 bytes=e8efdd0400 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0077b9d6 row=1250405 bytes=e8afdd0400 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0077ba16 row=1250431 bytes=e86fdd0400 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0077baca row=1250482 bytes=e8bbdc0400 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0077bc9a row=1250625 bytes=e8ebda0400 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0077be6a row=1250768 bytes=e81bd90400 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0077c03a row=1250911 bytes=e84bd70400 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0077c20a row=1251054 bytes=e87bd50400 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0077c366 row=1251172 bytes=e81fd40400 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0077c43a row=1251229 bytes=e84bd30400 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0077c596 row=1251347 bytes=e8efd10400 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0077c5f6 row=1251379 bytes=e88fd10400 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0077c656 row=1251411 bytes=e82fd10400 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0077c6b6 row=1251443 bytes=e8cfd00400 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0077c716 row=1251475 bytes=e86fd00400 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0077c776 row=1251507 bytes=e80fd00400 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0077c7d6 row=1251539 bytes=e8afcf0400 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0077c836 row=1251571 bytes=e84fcf0400 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0077c896 row=1251603 bytes=e8efce0400 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0077c8f6 row=1251635 bytes=e88fce0400 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0077c956 row=1251667 bytes=e82fce0400 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0077c9b6 row=1251699 bytes=e8cfcd0400 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0077ca0f row=1251729 bytes=e876cd0400 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0077ca3f row=1251753 bytes=e846cd0400 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0077caea row=1251804 bytes=e89bcc0400 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0077ccba row=1251947 bytes=e8cbca0400 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0077ce66 row=1252104 bytes=e81fc90400 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0077cec6 row=1252136 bytes=e8bfc80400 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0077cf1f row=1252166 bytes=e866c80400 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0077cf7f row=1252210 bytes=e806c80400 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0077cfaf row=1252234 bytes=e8d6c70400 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0077cfdf row=1252258 bytes=e8a6c70400 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0077d00f row=1252282 bytes=e876c70400 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0077d03f row=1252306 bytes=e846c70400 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0077d06f row=1252330 bytes=e816c70400 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0077d09f row=1252354 bytes=e8e6c60400 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0077d0cf row=1252378 bytes=e8b6c60400 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0077d0ff row=1252402 bytes=e886c60400 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0077d139 row=1252427 bytes=e84cc60400 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0077d17e row=1252450 bytes=e807c60400 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0077d1af row=1252483 bytes=e8d6c50400 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0077d9ff row=1253404 bytes=e886bd0400 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=0077da2f row=1253428 bytes=e856bd0400 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=00797c5e row=1287394 bytes=e8271b0300 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=007a7ece row=1308286 bytes=e8b7180200 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=007af2cb row=1318890 bytes=e8baa40100 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=007af2fb row=1318902 bytes=e88aa40100 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=007af32b row=1318914 bytes=e85aa40100 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=007af367 row=1318934 bytes=e81ea40100 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=007af3fb row=1318997 bytes=e88aa30100 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=007af42b row=1319009 bytes=e85aa30100 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=007af45b row=1319021 bytes=e82aa30100 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=007af497 row=1319041 bytes=e8eea20100 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=007b009f row=1320071 bytes=e8e6960100 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=007b00df row=1320097 bytes=e8a6960100 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=007b0129 row=1320125 bytes=e85c960100 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=007b0169 row=1320147 bytes=e81c960100 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=007b01a9 row=1320169 bytes=e8dc950100 mnemonic=call operands=0x7c978a operand_targets=007c978a
  src=007b01e9 row=1320191 bytes=e89c950100 mnemonic=call operands=0x7c978a operand_targets=007c978a
TARGET 007c979c COUNT=0
FAKE_TARGET 007cbe1d COUNT=0
E8_RESOLVE_MISMATCH_COUNT=0
E8_INEDGE_CENSUS_END
SOURCE_CONTEXT_START
SOURCE 007cbde4 SITE_ROW=1362636
SOURCE_ROW 007cbde4 e833000000 call 0x7cbe1c
SOURCE_PE_32_007cbde4 va=007cbde4 rva=003cbde4 section=.text bytes=e83300000083c40cc36a006a01ff74240ce82200000083c40cc36a016a006a00
PRECEDING_15_START
PRECEDING_15_END count=15
CALL_SITE
FOLLOWING_15_START
FOLLOWING_15_END count=15
SOURCE 007cbdf5 SITE_ROW=1362642
SOURCE_ROW 007cbdf5 e822000000 call 0x7cbe1c
SOURCE_PE_32_007cbdf5 va=007cbdf5 rva=003cbdf5 section=.text bytes=e82200000083c40cc36a016a006a00e81300000083c40cc36a016a016a00e804
PRECEDING_15_START
PRECEDING_15_END count=15
CALL_SITE
FOLLOWING_15_START
FOLLOWING_15_END count=15
SOURCE 007cbe04 SITE_ROW=1362648
SOURCE_ROW 007cbe04 e813000000 call 0x7cbe1c
SOURCE_PE_32_007cbe04 va=007cbe04 rva=003cbe04 section=.text bytes=e81300000083c40cc36a016a016a00e80400000083c40cc357e89f0000006a01
PRECEDING_15_START
PRECEDING_15_END count=15
CALL_SITE
FOLLOWING_15_START
FOLLOWING_15_END count=15
SOURCE 007cbe13 SITE_ROW=1362654
SOURCE_ROW 007cbe13 e804000000 call 0x7cbe1c
SOURCE_PE_32_007cbe13 va=007cbe13 rva=003cbe13 section=.text bytes=e80400000083c40cc357e89f0000006a015f393d0482b7007511ff742408ff15
PRECEDING_15_START
PRECEDING_15_END count=15
CALL_SITE
FOLLOWING_15_START
FOLLOWING_15_END count=15
SOURCE_CONTEXT_END

## PE anchors
PE_WINDOW_64_7CBE1C va=007cbe1c rva=003cbe1c section=.text bytes=57e89f0000006a015f393d0482b7007511ff742408ff15a4117e0050ff15b0117e00837c240c00538b5c2414893d0082b700881dfc81b700753ca1c08bb70085
PE_ANCHORS_START
PE_ANCHOR_7CBE1C va=007cbe1c rva=003cbe1c section=.text bytes=57e89f0000006a015f393d0482b70075
PE_ANCHOR_FIRST_RET va=007cbeae rva=003cbeae section=.text bytes=c3ff742408893d0482b700ff1514127e
PE_ANCHOR_7C970C va=007c970c rva=003c970c section=.text bytes=56e8af270000ff35c08bb700e8607900
PE_ANCHOR_7C979C va=007c979c rva=003c979c section=.text bytes=6880000000e88afcffff85c059a3c08b
PE_ANCHOR_CURSOR_REF_007cbe56 va=007cbe56 rva=003cbe56 section=.text bytes=a1c08bb70085c074228b0dbc8bb70056
PE_ANCHOR_CURSOR_REF_007cbe5f va=007cbe5f rva=003cbe5f section=.text bytes=8b0dbc8bb700568d71fc3bf072138b06
PE_ANCHOR_CURSOR_REF_007cbe78 va=007cbe78 rva=003cbe78 section=.text bytes=3b35c08bb70073ed5e68d05d810068c0
PE_ANCHORS_END

## Hashes
TSV_SHA256=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
PE_SHA256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
EMITTED_LINES_SHA256=7b362c751ffd40b43329389e820b07f749c31fe855bf34acab376c144e09ed4f
RESULT_FILE_SHA256=9e08108910ef69b48706140a4f734297f00c32afbfb5a333493107a03f206eba

## Missing evidence
No missing target rows for 0x7cbe1c, 0x7c970c or 0x7c979c strict bodies.
No E8 byte/operand target mismatches.
