# R316 Static Evidence: 12-byte record append path and the 0x7d4a10 caller

All numbers below come from decoded TSV rows and bounded PE byte reads. No game launch, no whole-text detail disassembly, no runtime values, no gate or FACT_INDEX change. Lead rule-D reproduced every number in _r316/lead/ruleD_recompute.json before adopting any executor or auditor claim.

## Questions and distinguishing observations

Q1: resolve the 12-byte record append path at 0x7d48de through 0x7d48e7 and the zeroing loop at 0x7d4b20 through 0x7d4b42. Distinguishing observation: the 0x7d482c strict body must contain a store that writes the count at 0x87cba4 and an append-pointer advance, and the 0x7d4a10 strict body must contain a zeroing loop whose bound is 12 times the count from 0x87cba4. If either link is absent the hypothesis is refuted.

Q2: identify callers and entry of the 0x7d4a10 dispatch body, and map the four globals 0xb782dc/e0/e4/e8 to their [ebp+8] selectors. Distinguishing observation: a decoded call or jmp whose operand is exactly 0x7d4a10 must exist, and the strict body must name all four globals and decode the [ebp+8] selector.

## Corpus anchors and integrity

- _r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 physical rows, malformed 0, blank 0.
- ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.
- out/reverse/symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.
All three hashes, the row count, exact-token counts, call-xref sets, strict-body row counts and PE anchors were reproduced by lead rule-D and by the free auditor.

Body counts under the published predicate: 0x7d482c = 105 rows to ret 0x7d4974; 0x7d4a10 = 138 rows to ret 0x7d4b91; 0x7d4b92 = 25 rows; 0x7d5a2e = 20 rows in the measured window.

## Q1 verdict H2: no static count write; zeroing is a single-field clear on a different bound

The append window in the 0x7d482c strict body decodes as:

- 0x7d48db 894808 mov [eax+8], ecx writes the callback pointer field +8 of the matched record.
- 0x7d48de 8b0da4cb8700 mov ecx, [0x87cba4] reads the count into ecx.
- 0x7d48e4 8b5650 mov edx, [esi+0x50] loads the private table base.
- 0x7d48e7 83c00c add eax, 0xc advances the matched record pointer by one 12-byte stride.
- 0x7d48ea 8d0c49 lea ecx, [ecx+ecx*2]; 0x7d48ed 8d0c8a lea ecx, [edx+ecx*4] computes base + 12*count as the one-past-end bound; 0x7d48f0 3bc1 cmp eax, ecx compares the advanced pointer to that bound.

There is no store to 0x87cba4 anywhere in the TSV. Its three exact-token hits are all reads: 0x7d48de, 0x7d4b96 and 0x7d5a32, all decoded as mov ecx, dword ptr [0x87cba4]. The claimed count-write step is absent. Address 0x7d48e1 is the middle of the six-byte instruction at 0x7d48de and has no decoded row.

The zeroing loop in the 0x7d4a10 strict body decodes as:

- 0x7d4b0f mov ecx, [0x87cb98]; 0x7d4b15 mov eax, [0x87cb9c]; 0x7d4b1a add eax, ecx; 0x7d4b1c cmp ecx, eax; 0x7d4b1e jge 0x7d4b48 sets an initial guard from 0x87cb9c plus 0x87cb98.
- 0x7d4b20 lea eax, [ecx+ecx*2]; 0x7d4b23 shl eax, 2; 0x7d4b26 mov edx, [esi+0x50]; 0x7d4b29 add eax, 0xc; 0x7d4b2c 836402fc00 and dword ptr [edx+eax-4], 0 clears exactly one dword per iteration at record field +8.
- 0x7d4b31 mov edx, [0x87cb98]; 0x7d4b37 mov edi, [0x87cb9c]; 0x7d4b3d inc ecx; 0x7d4b3e add edi, edx; 0x7d4b40 cmp ecx, edi; 0x7d4b42 jl 0x7d4b26 loops until ecx reaches 0x87cb98 + 0x87cb9c.

The zeroing bound comes from 0x87cb98 and 0x87cb9c, not from 0x87cba4, and each iteration writes one dword at field +8 rather than all three fields of a 12-byte record. No rep stos occurs. Both distinguishing links fail, so Q1 is H2.

Controls: POS-A1 PASS on 0x7d48e7 add eax,0xc bytes 83c00c under the published disjunction; POS-A2 PASS on 0x7d4b2c and dword ptr [edx+eax-4],0 bytes 836402fc00; NEG-A1 PASS with zero decoded rows at fake 0x7d48df; NEG-A2 PASS with zero 0x7d4b20..42 rows inside the 0x7d482c strict body. The count-store link and the 0x87cba4-zeroing-bound link remain explicitly absent.

## Q2 verdict H1: one direct caller, four globals, and a fully decoded selector chain

Direct call xrefs to 0x7d4a10: exactly one row, 0x7dc703 e80883ffff call 0x7d4a10, inside the function starting at 0x7dc6fa (nearest earlier ret 0x7dc6f9). Zero call or jmp xrefs to 0x7d4a0e; zero jmp xrefs to 0x7d4a10; zero rows with operand 0x7d4a11. The caller pushes 0x16 as [ebp+8] at 0x7dc701, so the observed entry selects X=22.

The selector at the top of the 0x7d4a10 strict body decodes as 0x7d4a16 mov eax,[ebp+8], then a chain of dec and sub instructions with je targets. Lead rule-D recomputed the arithmetic:

- X=2: 0x7d4a1d dec, 0x7d4a20 dec, 0x7d4a22 je 0x7d4a8b, which reads [0xb782dc] at 0x7d4a8b.
- X=4: 0x7d4a24 dec, 0x7d4a25 dec, 0x7d4a26 je 0x7d4a6e, the TLS path.
- X=5: 0x7d4a28 sub 4 and 0x7d4a2b je 0x7d4a6e, the TLS path.
- X=9: 0x7d4a2d sub 3 and 0x7d4a30 je 0x7d4a6e, the TLS path.
- X=15: 0x7d4a32 sub 4 and 0x7d4a35 je 0x7d4a61, which reads [0xb782e8] at 0x7d4a61.
- X=22: 0x7d4a37 sub 6 and 0x7d4a3a je 0x7d4a54, which reads [0xb782e0] at 0x7d4a54.
- X=23: 0x7d4a3c dec and 0x7d4a3d je 0x7d4a47, which reads [0xb782e4] at 0x7d4a47.
- default: 0x7d4a3f or eax,-1 and 0x7d4a42 jmp 0x7d4b8d.

The four globals each have exact-token hits in the TSV: 0xb782dc = 6, 0xb782e0 = 6, 0xb782e4 = 4, 0xb782e8 = 4. Inside the strict body each is read into ebx and its address loaded into edi: 0x7d4a47/4d for 0xb782e4, 0x7d4a54/5a for 0xb782e0, 0x7d4a61/67 for 0xb782e8, 0x7d4a8b/91 for 0xb782dc. Bounded pefile reads show all four sit in the .data BSS tail with no on-disk bytes.

The tail comparisons 0x7d4b56 cmp [ebp+8],8, 0x7d4b6c cmp [ebp+8],0xb, 0x7d4b73 cmp [ebp+8],4 and 0x7d4b7c cmp [ebp+8],8 control the callback invocation argument shape after the global has been selected, not the branch to the global. They confirm that [ebp+8] is compared directly in the body.

Controls: POS-B1 PASS with all four globals named; POS-B2 PASS on 0x7d4b56 and 0x7d4b6c and 0x7d4b73 and 0x7d4b7c, which are literal cmp dword ptr [ebp+8], immediate rows; NEG-B1 is not a valid negative control because a caller does exist, so its FAIL value is the positive evidence for Q2; NEG-B2 PASS with zero operand rows at fake 0x7d4a11. Free executors and auditor labeled POS-B2 FAIL by applying a narrower predicate that only looked before the first global row; lead rule-D adopts the published whole-body predicate and records the discrepancy. Card B executor also inverted several selector-value labels; the mapping above is from lead rule-D arithmetic, not from that summary.

## PE byte anchors

- 0x7d48de off 0x3d48de bytes16 8b0da4cb87008b565083c00c8d0c498d
- 0x7d48e7 off 0x3d48e7 bytes16 83c00c8d0c498d0c8a3bc10f83b20000
- 0x7d4b20 off 0x3d4b20 bytes16 8d0449c1e0028b565083c00c836402fc
- 0x7d4b42 off 0x3d4b42 bytes16 7ce2eb02890f837dfc0074086a01e801
- 0x7d4888 off 0x3d4888 bytes16 bf20cb8700397e507527ff35a0cb8700
- 0x7d4a10 off 0x3d4a10 bytes16 558bec83ec0c8b45088365fc00485356
- 0x7dc703 off 0x3dc703 bytes16 e80883ffff59596a03e8dcf6feffcccc
- 0x7d4a16 off 0x3d4a16 bytes16 8b45088365fc00485356485774674848
- 0xb782dc/e0/e4/e8: .data BSS tail, no on-disk bytes.

## Agent accounting and hygiene

Free executor 1875 Card A: 18 turns, 5.28 min, no overtime, Q1 H2. Free executor 1876 Card B: 20 turns, 8.63 min, OVERTIME against 8.0 min, Q2 H1. Free auditor 1877: 33 turns, 7.33 min, no overtime, Q1 H2 and Q2 H1 with all numeric claims matched. Lead rule-D reproduced all three hashes, 1392706 rows, token counts, xref sets, body counts, PE anchors and controls, and corrected two control labels and the selector-value mapping. No gamemd launch, no whole-text detail, no runtime values, no orphan, no gate or FACT_INDEX change.
