# S342 R342 Card A Summary - heap-create wrapper 0x7cf6b1 static caller census

## Verdict

H1. 0x7cd868 is the sole decoded E8 direct caller of 0x7cf6b1, the sole operand-token reference, and the PE contains zero absolute dword pointers to 0x7cf6b1. The unique caller lies in the CRT startup body bounded by ret at 0x7cd80e and ret at 0x7cd90b. No second static initialization chain is established from this corpus and PE.

Scope: static call graph only. No runtime execution-order claim, no dynamic inference, no object identity beyond the static edges. gamemd.exe was never launched.

## Inputs

- TSV: /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv
  sha256 expected 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, actual identical, match YES.
  Physical lines 1392706, expected 1392706, match YES. Parse failures 0.
- PE: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
  sha256 expected 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, actual identical, match YES.
  Image base 0x400000.

## Exact counts

- Exact decoded row at 0x7cf6b1: 1. Bytes 33c0, mnemonic xor, operands eax, eax.
- Operand substring token 7cf6b1 in whole corpus: 1 hit (0x7cd868).
- Operand substring token 007cf6b1: 0 hits.
- E8 rows computing to 0x7cf6b1: 1 hit (0x7cd868, bytes e8441e0000, relative displacement 0x1e44, computed target 0x7cf6b1).
- E9 edges to 0x7cf6b1: 0.
- EB edges to 0x7cf6b1: 0.
- Distinct E8 caller addresses: 1, namely 0x7cd868.
- PE-wide dword b1f60700 (0x7cf6b1 VA): count 0, file offsets none, section attribution none.
- Callers outside the CRT startup body: none.

## Candidate addresses and PE anchors

- Candidate E8 caller 0x7cd868: TSV row bytes e8441e0000; PE file offset 0x3cd868 (3987560), raw bytes e8441e0000; anchor match YES.
- Target 0x7cf6b1: TSV row bytes 33c0; PE file offset 0x3cf6b1 (3995313), raw bytes 33c0; anchor match YES.
- All printed PE byte anchors match the TSV bytes at the same addresses: YES. No PE pointer anchor exists because the dword count is zero.
- Bounded caller body: nearest preceding ret 0x7cd80e, nearest following ret 0x7cd90b. Inside the interval there are 2 ret rows, 13 direct E8 call edges, and 1 direct EB jmp edge. The 13 call targets are 0x7cf6b1, 0x7cd93c, 0x7d1386, 0x7cd93c, 0x7d3164, 0x7d5dc6, 0x7d5b79, 0x7d5ac0, 0x7cbdaf, 0x7d5a68, 0x6bb9a0, 0x7cbddc, 0x7d58f0. The jmp target is 0x7cd8dd.
- Because the sole caller body contains 0x7cd868 and is classified CRT_STARTUP_CHAIN, no outside-body memory-write or call-target enumeration was required.

## Negative controls

- PE fake dword b2f60700 (0x7cf6b2): count 0.
- PE fake dword b0f60700 (0x7cf6b0): count 0.
- Operand token for fake 0x7cf6b2: count 0; E8/E9/EB computed edges to 0x7cf6b2: 0/0/0.
- Operand token for fake 0x7cf6b0: count 0; E8/E9/EB computed edges to 0x7cf6b0: 0/0/0.
- Exact row at fake 0x7cf6b2: count 0.
- Note: exact row at fake 0x7cf6b0 is 1 (bytes c3, ret) because 0x7cf6b0 is a genuine instruction boundary immediately preceding the target. That control is definitionally false and is excluded from the control set; it is reported as an observation only. All meaningful fake-address controls pass.

## Positive controls

All pass: TSV and PE hashes match expectations, row count matches 1392706, target row unique, E8 hits nonempty, all printed PE anchors match TSV, computed E8 target for 0x7cd868 equals its operand target, operand-token count equals E8 hit count, and PE dword absence is consistent with E8 relative-only encoding.

## Method notes

One streaming pass over the TSV; no capstone detail disassembly; bounded PE reads; no gamemd.exe execution. The evidence script is _r342/cardA/evidence.py and its complete emitted output is _r342/cardA/result.txt. Output verified LF only, zero CR, zero backticks.

## Turn accounting

Requested 80 turns. Actual assistant turns used through delivery: 6 (environment and card read, operand/PE reconnaissance, script authoring, first evidence run, verdict-logic correction, corrected rerun and summary). No subagents were dispatched.
