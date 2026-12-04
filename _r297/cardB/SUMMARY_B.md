# S297-R22-B SUMMARY_B

## Verdict

H1 is selected for the direct-call portion of the S3 loop, with one explicit boundary: the indirect call at 0x7d33c9 is not statically resolved by this card and requires the Card A slot-write analysis.

Observations that distinguish H1 from H2:

- The S3 loop 0x7d3394..0x7d33e9 contains exactly 30 indexed instructions and 0 writes to the EBX register, matching R296.
- Direct call targets are 0x7cd9f5, 0x7cfb13, 0x7cda56 and 0x7d06e8. The first indexed segment of each target has EBX-register write counts 0, 18, 0 and 0 respectively.
- 0x7cfb13 saves EBX at 0x7cfb24 (push ebx) before its 18 EBX writes and has 9 EBX restore candidates in the 256-instruction window. The window contains no ret, so this card does not claim a per-ret proof beyond the emitted window.
- The chosen positive control 0x4072ea..0x407300 is a 12-instruction ret-free loop with 1 EBX write at 0x4072f0, detected by the same enumeration. This rules out the "method cannot detect a loop-internal EBX write" branch of H2.
- The indirect call at 0x7d33c9 through dword ptr [0x7e1278] remains unresolved here. If its target writes EBX without restore and reaches loop reentry, that would support H2, but no such target is inferred in this card.

## Method

- One streaming pass over /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv built an address index of 1392706 decoded rows.
- Loop enumeration used the indexed rows from the inclusive start/end addresses.
- EBX write detection counts writes to the EBX register itself (including pop ebx and xchg with ebx) and excludes cmp/test, push, and memory writes through [ebx].
- For each direct call target, up to 256 instructions were emitted. Segments were split at ret boundaries so writes from later functions in the window are not attributed to the target entry segment.
- PE reads used 17-byte small seeks at each direct target; 16 bytes are reported as the anchor and the 17th as the extra byte.
- All emitted lines are in result.txt; sha256_of_all_emitted_lines in that file covers the payload before the hash line.

## S3 loop instruction list

Range 0x7d3394..0x7d33e9, 30 instructions:

| addr | bytes | mnemonic | operands |
|---|---|---|---|
| 0x7d3394 | 33ff | xor | edi, edi |
| 0x7d3396 | 83fee0 | cmp | esi, -0x20 |
| 0x7d3399 | 773a | ja | 0x7d33d5 |
| 0x7d339b | 3b1d84c58700 | cmp | ebx, dword ptr [0x87c584] |
| 0x7d33a1 | 771d | ja | 0x7d33c0 |
| 0x7d33a3 | 6a09 | push | 9 |
| 0x7d33a5 | e84ba6ffff | call | 0x7cd9f5 |
| 0x7d33aa | 53 | push | ebx |
| 0x7d33ab | e863c7ffff | call | 0x7cfb13 |
| 0x7d33b0 | 6a09 | push | 9 |
| 0x7d33b2 | 8bf8 | mov | edi, eax |
| 0x7d33b4 | e89da6ffff | call | 0x7cda56 |
| 0x7d33b9 | 83c40c | add | esp, 0xc |
| 0x7d33bc | 85ff | test | edi, edi |
| 0x7d33be | 752b | jne | 0x7d33eb |
| 0x7d33c0 | 56 | push | esi |
| 0x7d33c1 | 6a08 | push | 8 |
| 0x7d33c3 | ff359c8bb700 | push | dword ptr [0xb78b9c] |
| 0x7d33c9 | ff1578127e00 | call | dword ptr [0x7e1278] |
| 0x7d33cf | 8bf8 | mov | edi, eax |
| 0x7d33d1 | 85ff | test | edi, edi |
| 0x7d33d3 | 7522 | jne | 0x7d33f7 |
| 0x7d33d5 | 833dc482b70000 | cmp | dword ptr [0xb782c4], 0 |
| 0x7d33dc | 7419 | je | 0x7d33f7 |
| 0x7d33de | 56 | push | esi |
| 0x7d33df | e804d3ffff | call | 0x7d06e8 |
| 0x7d33e4 | 85c0 | test | eax, eax |
| 0x7d33e6 | 59 | pop | ecx |
| 0x7d33e7 | 7414 | je | 0x7d33fd |
| 0x7d33e9 | eba9 | jmp | 0x7d3394 |

S3 EBX-register write count: 0. Call count: 5.

## Call table

| call site | operand | kind | target | callee entry-segment EBX writes | save evidence |
|---|---|---|---|---|---|
| 0x7d33a5 | 0x7cd9f5 | direct | 0x7cd9f5 | 0 in first segment (37 instructions) | none needed |
| 0x7d33ab | 0x7cfb13 | direct | 0x7cfb13 | 18 in first segment (256 instructions) | push ebx at 0x7cfb24 before all 18 writes; 9 restore candidates in window |
| 0x7d33b4 | 0x7cda56 | direct | 0x7cda56 | 0 in first segment (7 instructions) | none needed |
| 0x7d33c9 | dword ptr [0x7e1278] | indirect | unresolved | not available | Card A slot-write analysis required |
| 0x7d33df | 0x7d06e8 | direct | 0x7d06e8 | 0 in first segment (11 instructions) | none needed |

## Callee EBX analysis

- 0x7cd9f5: first segment 0x7cd9f5, 37 instructions, 0 EBX writes. Later segments in the 256-instruction window contain writes, but they begin after a ret and are not attributed to the call target entry segment.
- 0x7cfb13: first segment 0x7cfb13, 256 instructions, 18 EBX writes; first save at 0x7cfb24 (push ebx) precedes every listed write. The 256-instruction window contains 9 EBX restore candidates and no ret. The emitted lines list every write address.
- 0x7cda56: first segment 0x7cda56, 7 instructions, 0 EBX writes. Later segments begin after ret and are not attributed to the target entry segment.
- 0x7d06e8: first segment 0x7d06e8, 11 instructions, 0 EBX writes. Later segments begin after ret and are not attributed to the target entry segment.
- 0x7d33c9: indirect call through dword ptr [0x7e1278], unresolved by this card. Missing evidence: the target address stored at 0x7e1278 at the relevant program point, its callee body, and its EBX save/restore behavior. Card A slot-write analysis is required.

## Positive control

Selected loop: 0x4072ea..0x407300, 12 instructions, no ret in the body.

| addr | bytes | mnemonic | operands |
|---|---|---|---|
| 0x4072ea | 8b36 | mov | esi, dword ptr [esi] |
| 0x4072ec | 85f6 | test | esi, esi |
| 0x4072ee | 7426 | je | 0x407316 |
| 0x4072f0 | 8b5e08 | mov | ebx, dword ptr [esi + 8] |
| 0x4072f3 | 3bf3 | cmp | esi, ebx |
| 0x4072f5 | 741f | je | 0x407316 |
| 0x4072f7 | 85f6 | test | esi, esi |
| 0x4072f9 | 741b | je | 0x407316 |
| 0x4072fb | 3bfb | cmp | edi, ebx |
| 0x4072fd | 7e03 | jle | 0x407302 |
| 0x4072ff | 40 | inc | eax |
| 0x407300 | ebe8 | jmp | 0x4072ea |

Positive-control EBX write count: 1 at 0x4072f0. Detected nonzero: YES. Call count in loop: 0.

## PE anchors

ImageBase: 0x400000. .text RVA: 0x1000, file offset: 0x1000.

| call site | target | file offset | 16-byte anchor | extra byte |
|---|---|---|---|---|
| 0x7d33a5 | 0x7cd9f5 | 0x3cd9f5 | 558bec8b450856833c85a8c28700008d | 34 |
| 0x7d33ab | 0x7cfb13 | 0x3cfb13 | 558bec83ec14a1948bb7008b15988bb7 | 00 |
| 0x7d33b4 | 0x7cda56 | 0x3cda56 | 558bec8b4508ff3485a8c28700008d | 11 |
| 0x7d33df | 0x7d06e8 | 0x3d06e8 | a1c882b70085c0740fff742404ffd085 | c0 |

## Controls

- insn.tsv sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, expected match: True.
- insn.tsv rows: 1392706, expected match: True.
- gamemd.exe sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, expected match: True.
- S3 loop instruction count: 30, expected match: True.
- S3 EBX write count: 0, expected match: True.
- Positive-control EBX write count: 1, nonzero expected: True.
- Negative control: all four 16-byte PE windows are distinct; duplicate=False for each target.

## Artifact hashes

- result.txt sha256: 6fe70de7c767067202538de47edf168017ee3563aaa831d3574dac99a25ebca1
- result.txt bytes: 43149, lines: 1180, CR count: 0, backtick count: 0.
- evidence.py sha256: d5dc072df647615a355309f2f00279bbb85924e678a1380be0f8d99b97396fe8, CR count: 0, backtick count: 0.
- sha256_of_all_emitted_lines in result.txt: c0cdd13b88b34306239a90d668c1e9716e935b757ce6593c67317e631375bbff.

## Turns

Requested: 80. Actual: not available from the emitted evidence; no turn counter was printed by the card.
