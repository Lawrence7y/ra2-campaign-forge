# R323S3 evidence: store paths and remaining vtable-store bodies

## Scope

Static TSV, PE and symbols.json evidence only. No gamemd.exe launch, no runtime identity or execution-order claim, no whole-text detail disassembly, no gate or FACT_INDEX edit.

Corpus anchors:
- TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, rows 1392706.
- PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, image base 0x400000.
- symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.

Two free HY4 executor cards were dispatched at 80 requested turns:
- task 2002, card S323-R3-A, 69 reported turns, 9.52 minutes, OVERTIME recorded.
- task 2003, card S323-R3-B, 12 reported turns, 4.18 minutes, no OVERTIME.

## Question 1: 0x66a9d6 versus 0x66af05

Card A verdict H2. The two 0x7e4e78 stores lie on one fall-through path in the same ret-bounded body. The common body is 0x6691ce..0x66b8ee, with clean ret boundaries. The original 0x669000..0x66b000 window contains 2267 rows and two rets at 0x6691c1 and 0x6691ce; the extended scan 0x66b001..0x66c000 found the first following ret at 0x66b8ee.

Control-flow census strictly between the two stores: 78 transfer instructions, of which 38 are diverting branches and 40 are direct calls. All 38 diverting branches have both taken and fall-through edges rejoining before 0x66af05; zero diverting branches escape the store span. Direct calls are treated as calls that return, not as bypass arms. This supports the static address-order conclusion only.

Destination census in the common body uses operand dword ptr [ebx] and contains four writes:
- 0x66a9d6: c703784e7e00, mov dword ptr [ebx], 0x7e4e78
- 0x66a9dc: c703d84d7e00, mov dword ptr [ebx], 0x7e4dd8
- 0x66af05: c703784e7e00, mov dword ptr [ebx], 0x7e4e78
- 0x66af0b: c703d84d7e00, mov dword ptr [ebx], 0x7e4dd8

PE 64-byte anchors were read for all three target addresses, each returning 64 bytes. The first six bytes at 0x66a9d6 and 0x66af05 are identical c703784e7e00, and the first six bytes at 0x66af0b are c703d84d7e00. Symbol cross-check for the three vtable immediates found one class each: 0x7e4e78 to ?$DynamicVectorClass@H, 0x7e4dd8 to ?$TypeList@H and 0x7e4db8 to ?$VectorClass@H.

Lead rule-D recomputation confirmed the hashes, row count, target rows, ret boundaries, 38 rejoin branches, zero escaping diverting branches, four destination writes and three PE anchors. A simpler independent direct-target count also observed 133 direct operands with 95 outside the store span; those include calls and branches whose paired edges are resolved in card A's per-branch analysis, so the 38/0 diverting-branch result remains the decisive statistic.

Negative control: fake address 0x66a9d7 was absent from TSV and was not treated as a target.

## Question 2: remaining 0x7e4e78 stores

Card B verdict H2. The four remaining store rows are:
- 0x4887b1: c78674010000784e7e00, mov dword ptr [esi + 0x174], 0x7e4e78
- 0x5c14e1: c706784e7e00, mov dword ptr [esi], 0x7e4e78
- 0x5c150b: c706784e7e00, mov dword ptr [esi], 0x7e4e78
- 0x6f43d1: c707784e7e00, mov dword ptr [edi], 0x7e4e78

Whole-corpus operand-token census: 101 hits for 0x7e4db8, 26 hits for 0x7e4e78, total 127. Each of the four targets has a clean ret boundary, but zero show the paired 0x7e4db8-before-0x7e4e78 write; two have an ecx-to-this prologue and zero are full peers.

Strict ret boundaries recomputed by lead:
- 0x4887b1: 0x488756..0x4887e0
- 0x5c14e1 and 0x5c150b: 0x5c1465..0x5c163c
- 0x6f43d1: 0x6f42f8..0x6f44ef

Control comparison produced an important correction to the prior-round premise. Strict ret boundaries recomputed by lead are 0x477bd9..0x477c0e for 0x477be0, 0x4779d6..0x477a65 for 0x4779d9 and 0x477da8..0x477e0a for 0x477dab. In the strict body, 0x477be0 contains the 0x7e4db8 write at 0x477bf8 but no 0x7e4e78 write, so it is not itself a full paired-body peer; 0x4779d9 and 0x477dab retain the paired pattern. This does not erase the earlier separate evidence that 0x477be0 is a constructor-like body, but it narrows the strict paired-body claim.

PE slot equality for 0x7e4e78 passed. The seven PE dwords are 0x477b10, 0x477c30, 0x477e10, 0x477840, 0x477f10, 0x477870 and 0x477890, exactly matching symbols.json class ?$DynamicVectorClass@H with vfunc_count 7. No runtime claim is made beyond that symbol mapping.

Negative control: fake address 0x4887b2 was absent from TSV and was not counted as a target.

## Lead rule-D recomputation

The independent lead script is _r323/lead/ruleD_recompute_s3.py; its machine-readable output is _r323/lead/ruleD_recompute_s3.json and its stdout is _r323/lead/ruleD_recompute_s3.stdout. It re-streamed the corpus, re-read bounded PE bytes and re-parsed symbols.json. All 18 checks passed: hashes and row count, card A target presence/fake absence/ret window/body bounds/38 rejoin/0 escape/four writes/PE anchors/three symbol matches, card B target presence/fake absence/census counts/slot equality/result markers, card A verdict marker, and LF/backtick hygiene of all four result files.

## Artifacts

- Card A: lead/next_re_20261117_r14/_cards/S323-R3-A.md, _r323/cardA3/evidence.py, _r323/cardA3/result.txt, _r323/cardA3/SUMMARY_A3.md
- Card B: lead/next_re_20261117_r14/_cards/S323-R3-B.md, _r323/cardB3/evidence.py, _r323/cardB3/result.txt, _r323/cardB3/SUMMARY_B3.md
- Lead recomputation: _r323/lead/ruleD_recompute_s3.py, _r323/lead/ruleD_recompute_s3.json
- Four-piece append script: _r323/lead/four_piece_append_s3.py
