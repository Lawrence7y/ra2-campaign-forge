# Card B summary - S343 R343

## Verdict

H1

The two anchor groups are in distinct ret-bounded bodies. The 0x7cfa group lies in the 0x7cf7e8..0x7cfb12 body (previous ret 0x7cf7e7, next ret 0x7cfb12, 264 instructions) with 3 whole-corpus E8 direct edges into 0x7cf7e8. The 0x7d02 group lies in the 0x7d02e1..0x7d038e body (previous ret 0x7d02bd, next ret 0x7d038e, 45 instructions) with zero E8/E9 direct edges into its estimated entry. Their stride/field feature sequences are not identical: the first body has 7 rows containing 0x14, 24 containing 0xc, 26 containing 0x10, and 101 field-displacement rows; the second has 2, 1, 4 and 8 respectively. Both contain the same 4-instruction tail stride motif at 0x7cfabd..0x7cfad1 and 0x7d0360..0x7d0374, but this local tail identity does not merge the bodies and does not make the full sequences identical. Static evidence therefore supports separate consumer bodies rather than one inlined body or two identical bodies. No runtime execution-order, dynamic, or object-identity claim is made.

## Exact counts

- TSV physical rows: 1392706
- TSV expected rows: 1392706
- TSV parse failures: 0
- TSV expected-hash match: True
- PE expected-hash match: True
- Exact anchor rows found: 6 of 6
- Ret-bounded body 1: entry 0x7cf7e8, previous ret 0x7cf7e7, next ret 0x7cfb12, 264 instructions
- Ret-bounded body 2: entry 0x7d02e1, previous ret 0x7d02bd, next ret 0x7d038e, 45 instructions
- Direct E8/E9 edges into 0x7cf7e8: 3 (callers 0x7c9406, 0x7d0fd8, 0x7d101c)
- Direct E8/E9 edges into 0x7d02e1: 0
- Total feature rows containing 0x14: 9
- Total feature rows containing 0x28: 0
- Total feature rows containing 0x0c: 25
- Total feature rows containing 0x10: 30
- Total field-displacement rows (disp 0,4,8,0xc,0x10): 109
- Role classifications: field_read=70, field_write=23, compare=8, stride_add=7, other=27
- Feature rows with empty mnemonic: 0
- Result file lines: 658

## Candidate addresses

Anchors with exact TSV rows: 0x7cfa21, 0x7cfa41, 0x7cfa5b, 0x7d02cb, 0x7d02e8, 0x7d0302.
Fake addresses: 0x7cfa22 (0 exact TSV rows), 0x7d02cc (0 exact TSV rows).

## PE anchors

- VA 0x7cfa21, RVA 0x3cfa21, file offset 0x3cfa21, section .text, PE16=8b0d888bb7008b3d90127e00c1e10f03. TSV bytes 8b0d888bb700; prefix match True; contiguous TSV chain 8b0d888bb7008b3d90127e00 is a PE16 prefix.
- VA 0x7d02cb, RVA 0x3d02cb, file offset 0x3d02cb, section .text, PE16=8b0d888bb7006800400000c1e10f0348. TSV bytes 8b0d888bb700; prefix match True; contiguous TSV chain 8b0d888bb7006800400000 is a PE16 prefix.

## Controls

Positive: TSV hash match True, PE hash match True, expected row count match True, parse failures 0, six exact anchors True, both PE/TSV windows True, all feature mnemonics non-empty True.
Negative: fake TSV addresses 0x7cfa22 and 0x7d02cc each have 0 exact rows; fake PE dwords at both addresses are 0d888bb7 and have 0 exact instruction-byte occurrences.

## Hashes

- TSV sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- evidence.py sha256 (final run): 40d8cbd65847130ffb40346206ba7add3ee3ccbc6529b1099269780e8b5ee724
- result.txt sha256 (final run): ccb7d7a1e4cb9198e9a61e68259fdf9dfd3c85a9a277dc15c276a20e41ddf0df

## Turn count

Requested: 80. Actual: 12 assistant turns including reconnaissance, script authoring and patching, two full one-pass evidence runs with control fixes, compact output reads, and this summary. Actual turn count is below the 80-turn request budget.
