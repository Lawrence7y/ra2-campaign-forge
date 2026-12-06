# R315 Independent Audit

Role: auditor, family hy4, model work/cn:hy4flash-free. Static only. One script, one invocation, one TSV stream.

## Corpus integrity

| artifact | expected sha256 | actual sha256 | status |
| --- | --- | --- | --- |
| _r281_lead/insn.tsv | 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e | 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e | PASS |
| ra2bench/gamemd.exe | 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 | 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 | PASS |
| out/reverse/symbols.json | 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688 | 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688 | PASS |

Physical TSV rows: 1392706. CR bytes: 0. Malformed rows: 0.

## Counts recomputed from primary sources

### Direct call xrefs (mnemonic call, operand exactly 0xX)

- 0x7d4b92: 2
- 0x7d4a0e: 0
- 0x7d4a0f: 0
- 0x7d4b93: 0
- 0x7d140b: 18

### Exact-token hits (substring of operands, exact hex token)

- 0x87cba4: 3
- 0x87cba0: 2
- 0x87cb20: 3
- 0x7d140b: 18
- 0x7d4a0e: 0
- 0x7d4b92: 2
- 0x7d4a0f: 0
- 0x7d4b93: 0

### Strict-body row counts (start through first ret inclusive)

- 0x7d4b92: 25 rows, first ret 0x7d4bce
- 0x7d4a0e (first decoded row 0x7d4a10): 138 rows, first ret 0x7d4b91
- 0x7d482c: 105 rows, first ret 0x7d4974

### PE anchors (8-byte bounded reads)

| VA | RVA | section | delta | file offset | bytes |
| --- | --- | --- | --- | --- | --- |
| 0x7d4b92 | 0x3d4b92 | .text | 0x3d3b92 | 4017042 | 8b5424088b0da4cb |
| 0x7d4b96 | 0x3d4b96 | .text | 0x3d3b96 | 4017046 | 8b0da4cb8700568b |
| 0x7d4ba9 | 0x3d4ba9 | .text | 0x3d3ba9 | 4017065 | 8d3c498d3cba83c0 |
| 0x7d4bbb | 0x3d4bbb | .text | 0x3d3bbb | 4017083 | 8d0c498d0c8a3bc1 |
| 0x7d4bce | 0x3d4bce | .text | 0x3d3bce | 4017102 | c3e837c8ffff83c0 |
| 0x7d48bd | 0x3d48bd | .text | 0x3d38bd | 4016317 | e8d00200005985c0 |
| 0x7d4a7b | 0x3d4a7b | .text | 0x3d3a7b | 4016763 | e8120100008bf859 |
| 0x7d4a0e | 0x3d4a0e | .text | 0x3d3a0e | 4016654 | 0400558bec83ec0c |
| 0x7d4a6e | 0x3d4a6e | .text | 0x3d3a6e | 4016750 | e898c9ffff8bf0ff |
| 0x7d4a75 | 0x3d4a75 | .text | 0x3d3a75 | 4016757 | ff7650ff7508e812 |
| 0x7d482c | 0x3d482c | .text | 0x3d382c | 4016172 | 558bec53568b750c |
| 0x7d4974 | 0x3d4974 | .text | 0x3d3974 | 4016500 | c38b3de082b70089 |
| 0x7d140b | 0x3d140b | .text | 0x3d040b | 4002827 | 5657ff1500127e00 |
| 0x87cb20 | 0x47cb20 | .data | 0x6ab20 | 4705056 | 050000c00b000000 |
| 0x87cba4 | 0x47cba4 | .data | 0x6aba4 | 4705188 | 0a00000002000000 |

## Controls

| control | status | justification |
| --- | --- | --- |
| POS-A1 | PASS | 7d4b96	8b0da4cb8700	mov	ecx, dword ptr [0x87cba4] |
| POS-A2 | PASS | 7d4b92	8b542408	mov	edx, dword ptr [esp + 8] ; 7d4b9d	8b742408	mov	esi, dword ptr [esp + 8] ; 7d4ba1	397204	cmp	dword ptr [edx + 4], esi ; 7d4bb6	397004	cmp	dword ptr [eax + 4], esi ; 7d4bc5	397004	cmp	dword ptr [eax + 4], esi ; 7d4ba9	8d3c49	lea	edi, [ecx + ecx*2] ; 7d4bac	8d3cba	lea	edi, [edx + edi*4] ; 7d4bbb	8d0c49	lea	ecx, [ecx + ecx*2] ; 7d4bbe	8d0c8a	lea	ecx, [edx + ecx*4] |
| NEG-A1 | PASS | direct call xrefs to fake target 0x7d4b93 = 0 |
| NEG-A2 | PASS | decoded write rows to any memory operand in body 0x7d4b92 = 0 |
| POS-B1 | PASS | 7d4a6e	e898c9ffff	call	0x7d140b |
| POS-B2 | PASS | 7d4a75	ff7650	push	dword ptr [esi + 0x50] |
| NEG-B1 | PASS | direct call xrefs to fake start 0x7d4a0f = 0 ; exact-token rows for 0x7d4a0f = 0 |
| NEG-B2 | PASS | rows at 0x7d4a7b in 0x7d482c strict body (end 0x7d4974) = 0 |

## Core verdicts

Q1 (12-byte record schema at 0x7d4b92): H1

12-byte stride established by lea ecx,[ecx+ecx*2] (times 3) then lea [edx+ecx*4] (times 4); count from mov ecx,dword ptr [0x87cba4]; key field +4 confirmed by cmp dword ptr [eax+4],esi; base from first stack argument mov edx,dword ptr [esp+8]; both direct call sites pass [esi+0x50] as argument one and a key as argument two; return is hit pointer or zero via xor eax,eax. Limitation: fields +0 and +8 are never read or written in the strict body; only +4 is accessed.

Q2 (enclosing function of 0x7d4a7b): H1

Enclosing function of 0x7d4a7b starts at derived 0x7d4a0e (preceded by ret 4 at 0x7d4a0d); strict body first decoded row 0x7d4a10, first ret 0x7d4b91, 138 rows. Body has its own call to 0x7d140b at 0x7d4a6e, mov esi,eax at 0x7d4a73, push dword ptr [esi+0x50] at 0x7d4a75 immediately before call 0x7d4b92 at 0x7d4a7b. The 0x7d482c strict body ends at 0x7d4974 and contains no row at 0x7d4a7b, so these are separate strict bodies. No direct call xref or exact-token row to 0x7d4a0e was found.

## Executor claim refutations

- _r315/cardA/result.txt claimed required VERDICT line = absent; recomputed = H1. cardA result.txt omits required VERDICT line; auditor recomputes Q1 independently

## What this evidence does not establish

- No runtime values: actual pointer in [esi+0x50], table identity, allocation or mutation are not established.
- No dynamic call trace: that control reaches 0x7d4a6e or that 0x7d4a7b executes with this object is not established.
- No semantic proof that 0x7d140b returns a TLS object beyond decoded call and mov esi,eax.
- No xref to 0x7d4a0e was found by the published predicate; entry path is not established.
- The copy-on-write characterization is a static interpretation, not proved by bytes alone.
- Fields +0 and +8 of the 12-byte record are never accessed in the 0x7d4b92 strict body.
