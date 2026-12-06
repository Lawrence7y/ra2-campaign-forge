# S296S Card B Summary

## Verdict

H1.

The ten writes are not one repeated static pattern. Distinguishing observations from the emitted result:

- Three writes use bytes c70698217e00 into [esi]: 0x4115a9, 0x4115d9, 0x41165f. Each is in a separate ret-delimited function body of 24, 24 and 15 rows.
- Two writes use bytes c744244498217e00 into [esp + 0x44]: 0x5ff593 and 0x5ff715. They share one ret-delimited function body with 290 rows between rets, and each function contains the other write.
- Two writes use absolute globals with different destination addresses: 0x753a3a writes dword ptr [0xb2d928], and 0x753aba writes dword ptr [0xb2d7f0]. Both are 12-row ret-delimited bodies.
- One write uses dword ptr [eax]: 0x4aec70, bytes c70098217e00, in a 14-row ret-delimited body.
- The vtable itself at 0x7e2198 has slot0 0x4115d0; slots 1 through 7 are 0x4c9150. This static PE value is compatible with the near-0x4115xx group but is not by itself an object-identity or runtime-call claim.
- The corpus is silent on references to each write address: all ten addresses have direct_call=0, direct_jmp=0, other=0, total=0.

No runtime landing point, allocation result, object identity or dynamic call path is inferred.

## Exact counts

- TSV rows: 1392706; expected 1392706; malformed 0.
- Rows whose operand text contains 0x7e2198: 10; expected 10.
- Distinct write addresses: 10; address set matches expected.
- Reference counts for each of the ten write addresses: direct_call 0, direct_jmp 0, other 0, total 0.

## Ten writes and ret-delimited function bodies

| Write address | TSV row | Bytes | Operands | Preceding ret row,addr,bytes | Following ret row,addr,bytes | Rows between rets exclusive | Other 0x7e2198 writes in body |
|---|---:|---|---|---|---|---:|---:|
| 0x4115a9 | 26587 | c70698217e00 | dword ptr [esi], 0x7e2198 | 26569, 0x411592, c3 | 26594, 0x4115bd, c20400 | 24 | 0 |
| 0x4115d9 | 26614 | c70698217e00 | dword ptr [esi], 0x7e2198 | 26596, 0x4115c2, c3 | 26621, 0x4115ed, c20400 | 24 | 0 |
| 0x41165f | 26687 | c70698217e00 | dword ptr [esi], 0x7e2198 | 26679, 0x41164d, c3 | 26695, 0x411675, c20400 | 15 | 0 |
| 0x4aec70 | 248923 | c70098217e00 | dword ptr [eax], 0x7e2198 | 248909, 0x4aec55, c20400 | 248924, 0x4aec76, c20800 | 14 | 0 |
| 0x4ba709 | 264958 | c70698217e00 | dword ptr [esi], 0x7e2198 | 264908, 0x4ba69e, c21000 | 264961, 0x4ba711, c3 | 52 | 0 |
| 0x4c1b2b | 274075 | c70698217e00 | dword ptr [esi], 0x7e2198 | 274026, 0x4c1ab2, c3 | 274082, 0x4c1b3f, c20400 | 55 | 0 |
| 0x5ff593 | 720220 | c744244498217e00 | dword ptr [esp + 0x44], 0x7e2198 | 720094, 0x5ff413, c3 | 720385, 0x5ff7f6, c3 | 290 | 1: 0x5ff715 |
| 0x5ff715 | 720328 | c744244498217e00 | dword ptr [esp + 0x44], 0x7e2198 | 720094, 0x5ff413, c3 | 720385, 0x5ff7f6, c3 | 290 | 1: 0x5ff593 |
| 0x753a3a | 1192833 | c70528d9b20098217e00 | dword ptr [0xb2d928], 0x7e2198 | 1192821, 0x753a26, c3 | 1192834, 0x753a44, c3 | 12 | 0 |
| 0x753aba | 1192872 | c705f0d7b20098217e00 | dword ptr [0xb2d7f0], 0x7e2198 | 1192860, 0x753aa6, c3 | 1192873, 0x753ac4, c3 | 12 | 0 |

Rows between rets means following_ret_row - preceding_ret_row - 1. Other writes are counted strictly between the two ret rows.

## PE anchors

ImageBase 0x400000.

- Vtable 0x7e2198, rva 0x3e2198, .rdata, file offset 0x3e2198, 32 bytes: d015410050914c0050914c0050914c0050914c0050914c0050914c0050914c00
- slot0 0x7e2198 = 0x4115d0
- slot1 0x7e219c = 0x4c9150
- slot2 0x7e21a0 = 0x4c9150
- slot3 0x7e21a4 = 0x4c9150
- slot4 0x7e21a8 = 0x4c9150
- slot5 0x7e21ac = 0x4c9150
- slot6 0x7e21b0 = 0x4c9150
- slot7 0x7e21b4 = 0x4c9150

Write-site and plus-one negative-control anchors, 16 bytes each:

- 0x4aec70: c70098217e00c2080090909090909090; 0x4aec71: 0098217e00c208009090909090909056
- 0x4ba709: c70698217e005e5bc390909090909090; 0x4ba70a: 0698217e005e5bc39090909090909090
- 0x4c1b2b: c70698217e00740956e80470300083c4; 0x4c1b2c: 0698217e00740956e80470300083c404
- 0x5ff593: c744244498217e003d81000000894424; 0x5ff594: 44244498217e003d8100000089442414
- 0x5ff715: c744244498217e00897424140f8f91fe; 0x5ff716: 44244498217e00897424140f8f91feff
- 0x753a3a: c70528d9b20098217e00c39090909090; 0x753a3b: 0528d9b20098217e00c3909090909090
- 0x753aba: c705f0d7b20098217e00c39090909090; 0x753abb: 05f0d7b20098217e00c3909090909090

Global-target anchors:

- 0xb2d928, rva 0x72d928, .data: unavailable_bss_tail_no_raw_bytes; plus-one 0xb2d929 also unavailable.
- 0xb2d7f0, rva 0x72d7f0, .data: unavailable_bss_tail_no_raw_bytes; plus-one 0xb2d7f1 also unavailable.
- .data section is va 0x412000, virtual_size 0x367be4, raw_size 0x6c000, raw_offset 0x412000. Both global targets are beyond raw_size, so no file bytes exist at their mapped VAs. Their addresses are distinct, but the card's byte-not-identical negative control is unavailable rather than pass or fail. No zero-filled runtime contents are assumed.

## Controls

- target_row_count_equals_ten: PASS, actual 10.
- target_address_set_matches_expected: PASS.
- 0x4115a9, 0x4115d9, 0x41165f each have bytes c70698217e00 into [esi]: PASS, one row each.
- global target addresses distinct: PASS.
- global target bytes not identical: UNAVAILABLE_BSS_TAIL_NO_RAW_BYTES.
- TSV sha256: PASS.
- TSV row count: PASS.
- PE sha256: PASS.
- Result file CR count 0, backtick count 0.
- Script file CR count 0, backtick count 0.
- Script syntax check: PASS.

## Hashes

- TSV sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- evidence.py sha256: 47457d54525f0dcda9199a5961a50944f12eff2a36f166c4ef65090340fcb0aa
- result.txt file sha256: 732b82a64a80254b6c4fa7ebcf99526c66a568ff45ace1ba8d17e9982eb0a5de
- Result text embedded sha256: 9d60f16a63e291f60ef16b14ad8a64877185d8181d4565c403aaa30b37f00eb1
- Result text sha256 scope: all bytes before the RESULT_TEXT_SHA256 line.

The expected-vs-actual PE global-target byte-comparison control could not be evaluated in-file because both VAs lie in the .data BSS tail. This is recorded explicitly in result.txt and SUMMARY_B.md; no runtime zero-initialization is asserted.

## Turn accounting

Requested budget: 80 turns. Actual main-session tool calls used for this card: 9 Bash calls plus file-authoring calls. No gamemd.exe launch, no whole-.text detail disassembly, no writes outside _r296s/cardB.
