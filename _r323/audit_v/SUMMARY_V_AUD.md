# R323V Auditor Summary - independent recomputation

Role: R323V auditor, family hy4, provider magpie-anthropic, model work/cn:hy4flash-free.
Method: one independently written Python script at _r323/audit_v/audit.py; one streaming TSV pass plus bounded PE header and anchor reads and bounded symbols.json head/tail reads. Result emitted once to _r323/audit_v/result.txt. No gamemd.exe launch, no detail disassembly, no runtime or object-identity claim.

## Verdict

Claim A: AGREE with executor summary _r323/cardV_A/SUMMARY_V_A.md.
Claim B: AGREE with executor summary _r323/cardV_B/SUMMARY_V_B.md.

Both summaries existed at final read time. Their exact counts match the auditor's independently computed numbers on every compared field. Auditor numbers remain candidates only; lead session rule D recomputation is still expected.

## Claim A exact counts

- TSV rows: 1392706; parse errors: 0; hash match: yes.
- Four exact rows present: 0x665fe8 e8f31be1ff call 0x477be0; 0x665ff9 c786cc060000d84d7e00 mov dword ptr [esi + 0x6cc], 0x7e4dd8; 0x66607d e85e1be1ff call 0x477be0; 0x66608e c78634070000d84d7e00 mov dword ptr [esi + 0x734], 0x7e4dd8.
- Two fake addresses absent: 0x665fe9 rows 0; 0x66607e rows 0.
- Decoded direct E8 callers: 0x665fe8 has 0; 0x66607d has 0.
- Decoded operand references outside self rows: 0 for 0x665fe8; 0 for 0x66607d.
- Raw LE32 literal occurrences in instruction bytes: 0 for 0x665fe8; 0 for 0x66607d.
- Register-or-memory indirect call rows: 26531; indirect jmp rows: 816; combined 27347. Indirect sites statically naming either peer: 0.
- Total decoded direct E8 calls in corpus: 68245; calls to 0x477be0: 88.
- symbols.json bounded scan: 0 head or tail token hits for 665fe8, 66607d, 665ff9, 66608e, 7e4dd8, 477be0. This is a bounded control, not a claim about the entire file.

Executor comparison for Claim A: callers_fe8 0 vs 0 AGREE; callers_07d 0 vs 0 AGREE; operand_refs_total 0 vs 0 AGREE; raw_le32_total 0 vs 0 AGREE; indirect_call_jmp_total 27347 vs 27347 AGREE; body_direct_e8_477be0 53 vs 53 AGREE; body_slot_writes 2 vs 2 AGREE; body_7e4dd8_writes 55 vs 55 AGREE; overall claim_a_verdict AGREE.

## Claim B exact counts

- Strict parent ret body bounds: 0x665647 low ret c20400 and 0x667a26 high ret c3; body decoded rows 1628; ret rows inside body 2.
- Direct E8 calls to 0x477be0 inside body: 53.
- Decoded writes to disp32 0x6cc or 0x734: exactly 2, at 0x665ff9 and 0x66608e.
- Decoded immediate writes of 0x7e4dd8 inside body: 55.
- Store decomposition:
  0x665ff9 bytes c786cc060000d84d7e00, opcode c7, modrm 86, disp32 0x6cc (1740), imm32 0x7e4dd8 (8277464).
  0x66608e bytes c78634070000d84d7e00, opcode c7, modrm 86, disp32 0x734 (1844), imm32 0x7e4dd8 (8277464).
  They share opcode, modrm and immediate, differing only in disp32.
- Between constructor call at 0x665fe8 and slot write at 0x665ff9: ESI writes 0; ret rows 0.
- Between constructor call at 0x66607d and slot write at 0x66608e: ESI writes 0; ret rows 0.

Executor comparison for Claim B: body_direct_e8_477be0 53 vs 53 AGREE; body_slot_writes 2 vs 2 AGREE; body_7e4dd8_writes 55 vs 55 AGREE; interval_clean true vs true AGREE; same_opcode_modrm_imm true vs true AGREE; overall claim_b_verdict AGREE.

## PE anchors

PE image base 0x400000; .text RVA 0x1000 maps to file offset 0x1000. 64-byte anchor strings from independent PE read:
- 0x665fe8 RVA 0x265fe8 off 0x265fe8 dword 0xe11bf3e8: e8f31be1ff89bee0060000899edc060000c786cc060000d84d7e0089aee806000089aeec06000089aef006000089aef406000089aef806000089aefc06000089
- 0x665ff9 RVA 0x265ff9 off 0x265ff9 dword 0x6cc86c7: c786cc060000d84d7e0089aee806000089aeec06000089aef006000089aef406000089aef806000089aefc06000089ae0007000089ae0407000089ae08070000
- 0x66607d RVA 0x26607d off 0x26607d dword 0xe11b5ee8: e85e1be1ff89be48070000899e44070000c78634070000d84d7e0089ae50070000899e58070000c7865c0700000000e03f899e60070000c78664070000000008
- 0x66608e RVA 0x26608e off 0x26608e dword 0x73486c7: c78634070000d84d7e0089ae50070000899e58070000c7865c0700000000e03f899e60070000c7866407000000000840b80000f03f899e6807000089866c0700
- 0x477be0 RVA 0x77be0 off 0x77be0 dword 0x424448b: 8b442404568bf133d23bc2895604894608c6460c0188560dc706b84d7e0074248b4c240c3bca7409894e048bc65ec20800c1e00250e8fd11350083c404894604

The 0x665fe8 and 0x66607d 64-byte anchors match executor card A exactly; the 0x665ff9 and 0x66608e 64-byte anchors match executor card A and card B exactly.

## Controls

Positive: three input hashes match; row count exact; four exact rows present; parent bounds exact; two stores decoded as C7 modrm 86 with common immediate; PE anchor bytes match TSV rows; both constructor-to-slot intervals have zero ESI writes and zero ret rows.
Negative: fake 0x665fe9 and 0x66607e rows 0; zero decoded E8 callers to either peer; zero decoded operand references to either peer outside self rows; zero raw LE32 peer literals in corpus instruction bytes; zero indirect sites statically naming either peer; zero CR and zero backticks in result.txt and this summary. audit.py contains zero CR and zero backticks after final edit.
Scope: static decoded rows only; no runtime execution-order claim, no object identity claim, no dynamic inference.

## Hashes

- insn.tsv expected and actual: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- gamemd.exe expected and actual: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- symbols.json expected and actual: 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688
- cardV_A/SUMMARY_V_A.md sha256: 9bbc2498108258fb7845de7691436743b77aee73dccf81847eeee87332fe66b3
- cardV_B/SUMMARY_V_B.md sha256: e5cec834af10c852be1c3ba62006edb6aa711c1e1c37502f7be5d44d47817ef3
- audit_v/audit.py sha256: d1326b9d26cfd1a84eb3fb4ad224a5d777d3898c8a14a5c085828b31286853f4
- audit_v/result.txt sha256: 27761f0ca6fe95a18ef0945eea04027890fd54079916320d62acb8100deb5c38

## Requested versus actual turn count

Requested budget: 80 turns.
Actual turns used: 13 assistant turns including this delivery, plus two background broad searches that were started early and left running; they were not used as evidence for any verdict. Well under budget.
