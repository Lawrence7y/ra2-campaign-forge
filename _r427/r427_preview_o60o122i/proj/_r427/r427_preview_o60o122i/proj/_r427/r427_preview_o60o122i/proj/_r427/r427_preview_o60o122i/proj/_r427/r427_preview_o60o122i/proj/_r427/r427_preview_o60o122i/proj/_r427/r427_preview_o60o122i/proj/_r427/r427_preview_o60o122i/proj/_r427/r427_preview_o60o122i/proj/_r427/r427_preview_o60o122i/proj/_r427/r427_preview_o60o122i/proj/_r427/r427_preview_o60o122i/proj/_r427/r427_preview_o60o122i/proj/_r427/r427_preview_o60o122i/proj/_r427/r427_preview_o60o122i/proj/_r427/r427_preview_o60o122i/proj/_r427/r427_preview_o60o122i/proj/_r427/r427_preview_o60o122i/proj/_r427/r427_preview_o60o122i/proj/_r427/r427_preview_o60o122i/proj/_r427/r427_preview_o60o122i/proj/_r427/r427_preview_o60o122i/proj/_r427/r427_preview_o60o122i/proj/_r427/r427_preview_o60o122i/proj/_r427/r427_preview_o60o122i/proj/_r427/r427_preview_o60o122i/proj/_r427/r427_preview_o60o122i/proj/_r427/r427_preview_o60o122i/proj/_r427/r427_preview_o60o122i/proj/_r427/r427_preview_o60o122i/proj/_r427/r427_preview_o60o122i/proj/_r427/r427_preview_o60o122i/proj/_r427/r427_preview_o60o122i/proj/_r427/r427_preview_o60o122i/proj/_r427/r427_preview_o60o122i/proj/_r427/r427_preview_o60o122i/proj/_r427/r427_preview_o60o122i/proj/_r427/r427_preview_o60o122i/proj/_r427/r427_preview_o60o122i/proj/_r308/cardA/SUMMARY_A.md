# R308 Card A Summary

## Verdict

H1. 6 of 22 accessor call sites pass an argument loaded directly from the published 0xb78bc4 object table (mov eax, dword ptr [0xb78bc4]; mov eax, dword ptr [eax+esi*4] / push dword ptr [eax+esi*4]). This establishes a static data-flow link from the object table into the object-to-array accessor wrappers. No caller in this pass passes a literal 0x87bf50..0x87c1b0 object VA; the range check instead exists inside wrapper 0x7cb44b.

One streaming TSV pass over 1,392,706 rows; 22 distinct call sites (0x7cb416 has 0 callers because that address is the wrapper entry itself).

## Hashes

| corpus | sha256 | expected |
|---|---|---|
| insn.tsv | 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e | match |
| gamemd.exe | 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 | match |
| symbols.json | 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688 | match |

## Per-caller table

| call site | wrapper | source category | body rows | argument-source evidence |
|---|---|---|---:|---|
| 0x7cb142 | 0x7cb428 | constant | 11 | 7cb13b	6a01	push	1; 7cb13d	bbffff0000	mov	ebx, 0xffff; 7cb142	e8e1020000	call	0x7cb428 |
| 0x7cb28b | 0x7cb428 | b78bc4_deref | 20 | 7cb277	a1c48bb700	mov	eax, dword ptr [0xb78bc4] |
| 0x7d2dd7 | 0x7cb428 | b78bc4_deref | 20 | 7d2dc3	a1c48bb700	mov	eax, dword ptr [0xb78bc4] |
| 0x7d57b5 | 0x7cb428 | b78bc4_deref | 16 | 7d57a7	a1c48bb700	mov	eax, dword ptr [0xb78bc4] |
| 0x7c94de | 0x7cb44b | stack_parameter | 13 | 7c94d9	ff7514	push	dword ptr [ebp + 0x14]; 7c94dc	8bf0	mov	esi, eax; 7c94de	e8681f0000	call	0x7cb44b |
| 0x7c95f5 | 0x7cb44b | stack_parameter | 21 | 7c95f0	ff7514	push	dword ptr [ebp + 0x14]; 7c95f3	8bf0	mov	esi, eax; 7c95f5	e8511e0000	call	0x7cb44b |
| 0x7ca77f | 0x7cb44b | other_global_or_register | 15 | 7ca77c	56	push	esi; 7ca77d	8bf8	mov	edi, eax; 7ca77f	e8c70c0000	call	0x7cb44b |
| 0x7ca806 | 0x7cb44b | other_global_or_register | 20 | 7ca800	e807840000	call	0x7d2c0c; 7ca805	56	push	esi; 7ca806	e8400c0000	call	0x7cb44b |
| 0x7ca838 | 0x7cb44b | other_global_or_register | 9 | 7ca835	56	push	esi; 7ca836	8bf8	mov	edi, eax; 7ca838	e80e0c0000	call	0x7cb44b |
| 0x7cb1be | 0x7cb44b | other_global_or_register | 8 | 7cb1bb	56	push	esi; 7cb1bc	8bf8	mov	edi, eax; 7cb1be	e888020000	call	0x7cb44b |
| 0x7cb32f | 0x7cb44b | other_global_or_register | 19 | 7cb329	e8de780000	call	0x7d2c0c; 7cb32e	56	push	esi; 7cb32f	e817010000	call	0x7cb44b |
| 0x7cb831 | 0x7cb44b | other_global_or_register | 19 | 7cb82e	8bf8	mov	edi, eax; 7cb830	56	push	esi; 7cb831	e815fcffff	call	0x7cb44b |
| 0x7cd57f | 0x7cb44b | other_global_or_register | 64 | 7cd57d	59	pop	ecx; 7cd57e	56	push	esi; 7cd57f	e8c7deffff	call	0x7cb44b |
| 0x7cd59f | 0x7cb44b | other_global_or_register | 76 | 7cd599	89460c	mov	dword ptr [esi + 0xc], eax; 7cd59c	896e10	mov	dword ptr [esi + 0x10], ebp; 7cd59f	e8a7deffff	call	0x7cb44b |
| 0x7d2fbb | 0x7cb44b | stack_parameter | 9 | 7d2fb5	ff742418	push	dword ptr [esp + 0x18]; 7d2fb9	8bf0	mov	esi, eax; 7d2fbb	e88b84ffff	call	0x7cb44b |
| 0x7d9eec | 0x7cb44b | stack_parameter | 9 | 7d9ee6	ff742418	push	dword ptr [esp + 0x18]; 7d9eea	8bf0	mov	esi, eax; 7d9eec	e85a15ffff	call	0x7cb44b |
| 0x7da504 | 0x7cb44b | other_global_or_register | 10 | 7da501	56	push	esi; 7da502	8bf8	mov	edi, eax; 7da504	e8420fffff	call	0x7cb44b |
| 0x7da62b | 0x7cb44b | stack_parameter | 9 | 7da625	ff742418	push	dword ptr [esp + 0x18]; 7da629	8bf0	mov	esi, eax; 7da62b	e81b0effff	call	0x7cb44b |
| 0x7cb18d | 0x7cb47a | constant | 43 | 7cb18a	56	push	esi; 7cb18b	6a01	push	1; 7cb18d	e8e8020000	call	0x7cb47a |
| 0x7cb2db | 0x7cb47a | b78bc4_deref | 50 | 7cb277	a1c48bb700	mov	eax, dword ptr [0xb78bc4]; 7cb290	a1c48bb700	mov	eax, dword ptr [0xb78bc4]; 7cb2d2	a1c48bb700	mov	eax, dword ptr [0xb78bc4] |
| 0x7d2def | 0x7cb47a | b78bc4_deref | 29 | 7d2dc3	a1c48bb700	mov	eax, dword ptr [0xb78bc4]; 7d2dde	8b0dc48bb700	mov	ecx, dword ptr [0xb78bc4] |
| 0x7d57e1 | 0x7cb47a | b78bc4_deref | 32 | 7d57a7	a1c48bb700	mov	eax, dword ptr [0xb78bc4]; 7d57ba	a1c48bb700	mov	eax, dword ptr [0xb78bc4]; 7d57d8	a1c48bb700	mov	eax, dword ptr [0xb78bc4] |

## Argument source histogram

| category | count |
|---|---:|
| b78bc4_deref | 6 |
| constant | 2 |
| other_global_or_register | 9 |
| stack_parameter | 5 |

## Controls

- Positive: wrapper bodies at 0x7cb416, 0x7cb428, 0x7cb44b, 0x7cb47a reconstructed in the single pass; each contains direct call to 0x7cd9f5 or 0x7cda56.
- Negative: fake address 0x7cb417 produced 0 direct call rows in the same pass.
- PE anchor: 12 representative call sites; all 12 have 0xE8 first byte, computed E8 target equals the TSV operand target, and 24-byte file reads come from section .text at file offset VA - 0x400000 + 0x1000.
- Output sanity: result CR count 0, backtick count 0.

## Artifacts

- evidence.py: single-pass streaming evidence generator (TSV pass + bounded PE reads).
- result.txt: full evidence (646 lines, no CR, no backticks).

## Turn count

Actual turns used by this executor: 12.
