# S391 R391 Card A - Summary

- File: `ra2bench/gamemd.exe`, sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` (expected `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`, match=True).
- Actual harness turns used: **13** (1 mem budget, 2 card/hash/modules, 3-5 symbols schema, 6 first script, 7-13 repair/rerun/verification).
- Method: one bounded Python pass; pefile section mapping; capstone detail=True only on nine 256-byte windows and four 48-byte callee prologues; no broad disasm_lite scan needed because all nine call addresses are literal inputs.
- No `gamemd.exe` execution; raw-file static evidence only; no runtime claims.

## Positive controls (bytes24 / rel32 recomputation)
| call | bytes24 match | call bytes | disp | target | formula |
|---|---|---|---|---|---|
| 0x7d5647 | True | `e8783e0000` | 15992 | 0x7d94c4 | 0x7d5647 + 5 + 15992 = 0x7d94c4 |
| 0x7d2a9e | True | `e8056c0000` | 27653 | 0x7d96a8 | 0x7d2a9e + 5 + 27653 = 0x7d96a8 |
| 0x7d3101 | True | `e8a2650000` | 26018 | 0x7d96a8 | 0x7d3101 + 5 + 26018 = 0x7d96a8 |
| 0x7d7662 | True | `e841200000` | 8257 | 0x7d96a8 | 0x7d7662 + 5 + 8257 = 0x7d96a8 |
| 0x7d2aac | True | `e8566c0000` | 27734 | 0x7d9707 | 0x7d2aac + 5 + 27734 = 0x7d9707 |
| 0x7d3148 | True | `e8ba650000` | 26042 | 0x7d9707 | 0x7d3148 + 5 + 26042 = 0x7d9707 |
| 0x7d570c | True | `e8f63f0000` | 16374 | 0x7d9707 | 0x7d570c + 5 + 16374 = 0x7d9707 |
| 0x7d7678 | True | `e88a200000` | 8330 | 0x7d9707 | 0x7d7678 + 5 + 8330 = 0x7d9707 |
| 0x7d969a | True | `e868000000` | 104 | 0x7d9707 | 0x7d969a + 5 + 104 = 0x7d9707 |

## Verdicts
| caller | target | verdict | distinguishing evidence |
|---|---|---|---|
| 0x7d5647 | 0x7d94c4 | H2 | Distinct caller: 3 push/mov argument instruction(s) in the 32 bytes before the call (push esi [56], push esi [56], push ebx [53]); call bytes e8783e0000; bounded span decode finds terminator leave  [c9] at 0x7d5717 strictly between 0x7d5647 and 0x7d94c4, and no frame setup spanning both; bytes show separate stack frames. |
| 0x7d2a9e | 0x7d96a8 | H2 | Distinct caller: 2 push/mov argument instruction(s) in the 32 bytes before the call (push edi [57], push esi [56]); call bytes e8056c0000; bounded span decode finds terminator ret  [c3] at 0x7d2ab8 strictly between 0x7d2a9e and 0x7d96a8, and no frame setup spanning both; bytes show separate stack frames. |
| 0x7d3101 | 0x7d96a8 | H2 | Distinct caller: 1 push/mov argument instruction(s) in the 32 bytes before the call (push ebx [53]); call bytes e8a2650000; bounded span decode finds terminator ret  [c3] at 0x7d3163 strictly between 0x7d3101 and 0x7d96a8, and no frame setup spanning both; bytes show separate stack frames. |
| 0x7d7662 | 0x7d96a8 | H2 | Distinct caller: 2 push/mov argument instruction(s) in the 32 bytes before the call (push edi [57], push esi [56]); call bytes e841200000; bounded span decode finds terminator ret  [c3] at 0x7d7684 strictly between 0x7d7662 and 0x7d96a8, and no frame setup spanning both; bytes show separate stack frames. |
| 0x7d2aac | 0x7d9707 | H2 | Distinct caller: 4 push/mov argument instruction(s) in the 32 bytes before the call (push edi [57], push esi [56], push esi [56], push esi [56]); call bytes e8566c0000; bounded span decode finds terminator ret  [c3] at 0x7d2ab8 strictly between 0x7d2aac and 0x7d9707, and no frame setup spanning both; bytes show separate stack frames. |
| 0x7d3148 | 0x7d9707 | H2 | Distinct caller: 1 push/mov argument instruction(s) in the 32 bytes before the call (push ebx [53]); call bytes e8ba650000; bounded span decode finds terminator ret  [c3] at 0x7d3163 strictly between 0x7d3148 and 0x7d9707, and no frame setup spanning both; bytes show separate stack frames. |
| 0x7d570c | 0x7d9707 | H2 | Distinct caller: 1 push/mov argument instruction(s) in the 32 bytes before the call (push ebx [53]); call bytes e8f63f0000; bounded span decode finds terminator leave  [c9] at 0x7d5717 strictly between 0x7d570c and 0x7d9707, and no frame setup spanning both; bytes show separate stack frames. |
| 0x7d7678 | 0x7d9707 | H2 | Distinct caller: 6 push/mov argument instruction(s) in the 32 bytes before the call (push edi [57], push esi [56], push dword ptr [esp + 0x18] [ff742418], push dword ptr [esp + 0x18] [ff742418]); call bytes e88a200000; bounded span decode finds terminator ret  [c3] at 0x7d7684 strictly between 0x7d7678 and 0x7d9707, and no frame setup spanning both; bytes show separate stack frames. |
| 0x7d969a | 0x7d9707 | H2 | Distinct caller: 1 push/mov argument instruction(s) in the 32 bytes before the call (push esi [56]); call bytes e868000000; bounded span decode finds terminator ret  [c3] at 0x7d96a7 strictly between 0x7d969a and 0x7d9707, and no frame setup spanning both; bytes show separate stack frames. |

## Terminators between call and callee
- 0x7d5647 -> 0x7d94c4: leave  [c9] @ 0x7d5717; callee entry in window=False
- 0x7d2a9e -> 0x7d96a8: ret  [c3] @ 0x7d2ab8; callee entry in window=False
- 0x7d3101 -> 0x7d96a8: ret  [c3] @ 0x7d3163; callee entry in window=False
- 0x7d7662 -> 0x7d96a8: ret  [c3] @ 0x7d7684; callee entry in window=False
- 0x7d2aac -> 0x7d9707: ret  [c3] @ 0x7d2ab8; callee entry in window=False
- 0x7d3148 -> 0x7d9707: ret  [c3] @ 0x7d3163; callee entry in window=False
- 0x7d570c -> 0x7d9707: leave  [c9] @ 0x7d5717; callee entry in window=False
- 0x7d7678 -> 0x7d9707: ret  [c3] @ 0x7d7684; callee entry in window=False
- 0x7d969a -> 0x7d9707: ret  [c3] @ 0x7d96a7; callee entry in window=True

## Callee prologue comparison
| entry | first instructions |
|---|---|
| 0x7d94c4 | mov ecx, dword ptr [esp + 4] [8b4c2404]; push esi [56]; cmp ecx, dword ptr [0xb78b80] [3b0d808bb700]; push edi [57]; jae 0x7d9527 [7355]; mov eax, ecx [8bc1] |
| 0x7d9601 | push ebp [55]; mov ebp, esp [8bec]; push ebx [53]; xor bl, bl [32db]; test byte ptr [ebp + 0xc], 8 [f6450c08]; push esi [56] |
| 0x7d96a8 | mov eax, dword ptr [esp + 4] [8b442404]; push ebx [53]; mov ecx, eax [8bc8]; and eax, 0x1f [83e01f]; sar ecx, 5 [c1f905]; push esi [56] |
| 0x7d9707 | mov eax, dword ptr [esp + 4] [8b442404]; mov ecx, eax [8bc8]; and eax, 0x1f [83e01f]; sar ecx, 5 [c1f905]; lea eax, [eax + eax*8] [8d04c0]; mov ecx, dword ptr [ecx*4 + 0xb78a80] [8b0c8d808ab700] |

## Controls & invariants
- Positive: all nine bytes24/disp/target match=True; sections match=True.
- Negative: shifted VA all non-branch/unmapped=False **EXCEPTION**: [{"va": "0x7d2aac", "shifted": "0x7e2aac", "status": "decoded", "first": "jo 0x7e2ab3 [7005]", "is_branch": true}] (literal bytes 0x7005 at 0x7e2aac decode as `jo`, recorded verbatim, no fabrication); 0xdeadbeef unmapped=True raw dword occurrences=0; fabricated symbol hits=0; every target recomputed from signed rel32; no raw-derived inference labeled runtime.
- Invariants: ALL PASS - file_sha256_matches_target=True, pe_sections_match_card=True, all_nine_bytes24_match=True, all_nine_displacements_match=True, all_nine_targets_recomputed=True, nine_windows_decoded=True, each_window_256_bytes=True, each_window_full_instruction_listing=True, callee_prologues_48_bytes=True, shifted_va_control_checked_and_exception_recorded=True, all_shifted_va_nonbranch_or_unmapped=False, deadbeef_unmapped_zero_occurrences=True, fabricated_symbol_zero_hits=True, no_runtime_facts_claimed=True, no_gamemd_execution=True, write_scope_r391_carda_only=True, all_invariants_pass=True

Artifacts: `result.json` (machine-readable, full listings), `evidence.txt` (complete instruction listings).
