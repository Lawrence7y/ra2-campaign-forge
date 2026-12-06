# R300a Card B Summary

## Verdict

H1. The writes at 0x45eb78 and 0x45eb9a are two phases of one construction path, not an either-or selection between unrelated classes.

The distinguishing observation is that both writes occur inside one ret-delimited function: the most recent ret before 0x45eb78 is 0x45e961, the next ret after it is 0x45ebb0, and no ret lies between the two writes. The first write installs 0x7e2104, construction proceeds through the call at 0x45eb95 to 0x43ad00, and the second write then installs 0x7e2070 into the same dword ptr [esi] slot before the global store at 0x45eba0 writes esi to 0x89ddc0.

No runtime object identity or allocator result is inferred. The verdict is limited to the static control flow and byte evidence emitted by the collector.

## One-function versus two-function proof

Evidence from result.txt:

- MOST_RECENT_RET_BEFORE: 45e961 c3 ret
- NEXT_RET_AFTER: 45ebb0 c3 ret
- FUNCTION_ROW_COUNT: 178
- FUNCTION_START: 45e962
- FUNCTION_END_RET: 45ebb0
- NO_INTERVENING_RET_BETWEEN_WRITERS: yes
- WRITER_ROW: 45eb78 c70604217e00 mov dword ptr [esi], 0x7e2104
- WRITER_ROW: 45eb9a c70670207e00 mov dword ptr [esi], 0x7e2070
- INTERVENING_CALL_43AD00: 43ad00 8b442404 mov eax, dword ptr [esp + 4]
- The call instruction at 0x45eb95 is 45eb95 e866c1fdff call 0x43ad00.
- GLOBAL_STORE_89DDC0: 45eba0 8935c0dd8900 mov dword ptr [0x89ddc0], esi

This rejects the H2 requirement that each write sit in a different ret-delimited function.

## Vtable operand-address rows

- COUNT_0x7e2104: 52
- COUNT_0x7e2070: 52
- COUNT_BOTH_IN_SAME_ROW: 0
- COUNT_UNION: 104

The full 104 rows are emitted in result.txt under OPERAND_VTABLE_ADDRESS_ROWS. The corpus systematically pairs the two addresses in nearby rows; for example 0x410d3b / 0x410d4d, 0x410d3b-adjacent construction pairs, 0x45eb78 / 0x45eb9a, and 0x7bc9cb / 0x7bc9dd. The fact that no row contains both constants is consistent with two sequential instructions, not evidence of separate classes.

## PE anchors and controls

ImageBase 0x400000; .text RVA 0x1000 maps to file offset 0x1000.

- 0x45eb78 file offset 0x5eb78: c70604217e008bc88946040fafc85153
- 0x45eb79 file offset 0x5eb79: 0604217e008bc88946040fafc851538d
- 0x45eb9a file offset 0x5eb9a: c70670207e008935c0dd89005f5e5d5b
- 0x45eb9b file offset 0x5eb9b: 0670207e008935c0dd89005f5e5d5b81
- 0x7e2104 file offset 0x3e2104: a0154100f0ba7b0090bb7b00f0bc7b00
- 0x7e2105 file offset 0x3e2105: 154100f0ba7b0090bb7b00f0bc7b0050
- 0x7e2070 file offset 0x3e2070: 50164100f0ba7b0090bb7b00f0bc7b00
- 0x7e2071 file offset 0x3e2071: 164100f0ba7b0090bb7b00f0bc7b0050

Positive controls:

- Writer bytes at 0x45eb78 begin with c70604217e00.
- Writer bytes at 0x45eb9a begin with c70670207e00.
- Both writes target the same object slot dword ptr [esi].
- The two 16-byte vtable blocks differ.

Negative control:

- Every address+1 block differs from its aligned block; CONTROL_PLUS1_DIFFERS is True for all four anchors, and address_plus1_bytes_differ_for_all_four_anchors is True.

## Vtable slot tables

First eight dwords, little-endian, decoded from bounded PE reads:

| Slot index | 0x7e2104 dword | TSV row | 0x7e2070 dword | TSV row |
|---:|---|---|---|---|
| 0 | 0x4115a0 | 4115a0 8a442404 mov al, byte ptr [esp + 4] | 0x411650 | 411650 56 push esi |
| 1 | 0x7bbaf0 | NO_TSV_ROW for the exact dword value in result.txt | 0x7bbaf0 | NO_TSV_ROW for the exact dword value in result.txt |
| 2 | 0x7bbb90 | 7bbb90 83ec40 sub esp, 0x40 | 0x7bbb90 | 7bbb90 83ec40 sub esp, 0x40 |
| 3 | 0x7bbcf0 | 7bbcf0 83ec20 sub esp, 0x20 | 0x7bbcf0 | 7bbcf0 83ec20 sub esp, 0x20 |
| 4 | 0x7bb050 | 7bb050 55 push ebp | 0x7bb050 | 7bb050 55 push ebp |
| 5 | 0x7bb020 | 7bb020 8b442408 mov eax, dword ptr [esp + 8] | 0x7bb020 | 7bb020 8b442408 mov eax, dword ptr [esp + 8] |
| 6 | 0x7bbab0 | 7bbab0 8b442404 mov eax, dword ptr [esp + 4] | 0x7bbab0 | 7bbab0 8b442404 mov eax, dword ptr [esp + 4] |
| 7 | 0x7bb340 | 7bb340 32c0 xor al, al | 0x7bb340 | 7bb340 32c0 xor al, al |

The first slot differs between the two tables; slots 1 through 7 match in the first eight decoded dwords. Thus the tables are distinct but share most of the sampled entry body.

## Dispatch-slot counts and function bodies

Corpus-wide counts from result.txt:

- COUNT_call_dword_ptr_[eax+0x78]: 112
- COUNT_jmp_dword_ptr_[eax+0x10]: 3

Examples emitted:

- 419d6b ff5078 call dword ptr [eax + 0x78]
- 535cf2 ff6010 jmp dword ptr [eax + 0x10]
- 683fa7 ff6010 jmp dword ptr [eax + 0x10]
- 7b9d82 ff6010 jmp dword ptr [eax + 0x10]

Function-body checks for the two slot-offset observations:

- 0x7bbaf0: PREV_RET 7bbae0 c20400 ret 4; NEXT_RET 7bbb7e c20c00 ret 0xc; ROW_COUNT 53; CALL78_COUNT 1; JMP10_COUNT 0; BODY78 7bbb01 ff5078 call dword ptr [eax + 0x78]
- 0x535cf0: PREV_RET 535ced c20400 ret 4; NEXT_RET 535d1d c20400 ret 4; ROW_COUNT 24; CALL78_COUNT 0; JMP10_COUNT 1; BODY10 535cf2 ff6010 jmp dword ptr [eax + 0x10]

These counts show that the dispatch offsets exist in separate bounded function bodies, but they do not override the direct same-function proof for the two writer instructions.

## Hashes and reproducibility

- TSV path: /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv
- TSV SHA256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- TSV rows: 1392706
- PE path: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
- PE SHA256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- result.txt body SHA256: eafa26828847adc90de3deb6667e755f04cfe0885aa4bb7c1810da6ca8090808
- Result hash scope: all lines before RESULT_BODY_SHA256; the hash line and the following note line are excluded.

The script /home/t628/projects/ra2-campaign-forge/_r300a/cardB/evidence.py performs one streaming pass over insn.tsv, bounded PE seeks only, and writes result.txt.

## Turn count

Requested: 80 turns. Actual: 21 main-session tool calls including the initial memory/path check, corpus discovery, script creation, iterative validation, final regeneration, and summary writing. The final three deliverables were produced without launching gamemd.exe and without whole-.text detail disassembly.
