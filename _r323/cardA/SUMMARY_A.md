# R323 Card A Summary

## verdict

H2. No shared owner or key-field interpretation follows from the static evidence.

## decision basis

- All three direct call sites are confirmed. The raw-rel32 and decoded-operand census reports 0x7d48bd and 0x7d4a7b to 0x7d4b92, and 0x7d5903 to 0x7d5a2e. Deduplicated by (target, source), there are three distinct sites; the emitted census counts 4, 2 rows for the two helpers because both raw-rel32 and operand-token paths are printed.
- The table base 0x87cba0 and count 0x87cba4 do not occur in all three caller bodies:
  - 0x87cba0 body counts: 2, 0, 0.
  - 0x87cba4 body counts: 1, 0, 0.
- Pre-call stack arguments are consistent with a table pointer and a second argument, but the second argument does not trace to 0x87cba4 in the 0x7d4a7b and 0x7d5903 callers:
  - 0x7d48bd: push dword ptr [esi + 0x50], push ebx; two 0x87cba0 uses precede the call.
  - 0x7d4a7b: push dword ptr [esi + 0x50], push dword ptr [ebp + 8]; zero global tokens in the 32-row pre-window.
  - 0x7d5903: push dword ptr [esi + 0x50], push dword ptr [ebp + 8]; zero 0x87cba0 and zero 0x87cba4 in that body.
- The helper bodies themselves read 0x87cba4: one at 0x7d4b96 and one at 0x7d5a32. This is helper-internal behavior, not evidence that all callers share one owning body.
- Offset enumeration does not show both field 0 and field 4 consistently used in every caller. The 0x7d4a7b body has no operand offset 0 or 4 hit; it only has [ebp + 8] and immediate comparisons 4, 8, 0xb. Therefore static evidence alone cannot identify offsets 0 and 4 as two distinct key fields across the caller family.

## exact counts

- Corpus rows: 1392706.
- Edge census:
  - 0x7d4b92: count 4 rows, sources 0x7d48bd twice and 0x7d4a7b twice.
  - 0x7d5a2e: count 2 rows, source 0x7d5903 twice.
  - Positive control 0x595cef to 0x5ad9f0: count 2 rows, present True.
  - Fake 0x7d4b93: 0 edges, 0 token hits.
  - Fake 0x7d5a2f: 0 edges, 0 token hits.
- Strict ret-delimited caller bodies:
  - 0x7d48bd: start 0x7d482c, 105 rows, cap_hit False.
  - 0x7d4a7b: start 0x7d4975, 195 rows, cap_hit False.
  - 0x7d5903: start 0x7d58f0, 102 rows, cap_hit False.
- Helper-body token classification:
  - 0x7d4b92: 2 operand-token hits outside its strict body.
  - 0x7d5a2e: 1 operand-token hit outside its strict body.
- Global and fake exact operand-token counts:
  - 0x87cb98: 4.
  - 0x87cb9c: 4.
  - 0x87cba0: 2.
  - 0x87cba4: 3.
  - 0x87cb99: 0.
  - 0x87cb9d: 0.
  - 0x87cba1: 0.
  - 0x87cba5: 0.
- Offset and scale enumeration:
  - 0x7d48bd: 5 hits, including [eax + 4] compare and one lea ecx, [edx + ecx*4].
  - 0x7d4a7b: 9 hits, all [ebp + 8] or immediate comparisons 4, 8, 0xb; no [base + 0] or [base + 4] record-field hit.
  - 0x7d5903: 7 hits, including [eax + 4] read and [eax + 8] writes; no [base + 0] record-field hit.

## anchors

All nine bounded PE reads returned exactly 32 bytes and the VA minus 0x400000 mapping holds:

- 0x7d4b92 file offset 0x3d4b92 .text 8b5424088b0da4cb8700568b742408397204578bc274128d3c498d3cba83c00c
- 0x7d5a2e file offset 0x3d5a2e .text 8b5424088b0da4cb8700568b7424083932578bc274118d3c498d3cba83c00c3b
- 0x7d48bd file offset 0x3d48bd .text e8d00200005985c0590f84960000008b78083958040f85d20000008b4d0c8948
- 0x7d4a7b file offset 0x3d4a7b .text e8120100008bf85983c708598b1feb1d8b1ddc82b700bfdc82b7006a01c745fc
- 0x7d5903 file offset 0x3d5903 .text e8260100005985c0590f840f0100008b580885db895d080f840101000083fb05
- 0x87cb98 file offset 0x47cb98 .data 0300000007000000780000000a00000002000000ec9b7f0008000000c09b7f00
- 0x87cb9c file offset 0x47cb9c .data 07000000780000000a00000002000000ec9b7f0008000000c09b7f0009000000
- 0x87cba0 file offset 0x47cba0 .data 780000000a00000002000000ec9b7f0008000000c09b7f0009000000949b7f00
- 0x87cba4 file offset 0x47cba4 .data 0a00000002000000ec9b7f0008000000c09b7f0009000000949b7f000a000000

## controls

- Positive: helper entries decode in TSV: True.
- Positive: every PE anchor read returns 32 bytes: True.
- Positive: symbols.json parses: True.
- Positive: known real edge 0x595cef to 0x5ad9f0 present: True.
- Negative: fake targets 0x7d4b93 and 0x7d5a2f have zero exact in-edges and zero exact operand-token hits.
- Negative: fake neighbor 0x87cba5 has zero exact operand-token hits; 0x87cb99, 0x87cb9d and 0x87cba1 also zero.
- Result.txt CR count: 0.
- Result.txt backtick count: 0.
- Symbols lookup for any class, vfunc, COL or type descriptor address equal to either helper or the four globals: zero matches.

## hashes

- TSV sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- Symbols sha256: 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688

## turn count

- Requested: 80 turns.
- Actual: 8 turns in this executor session after card receipt, including environment probe, evidence-script creation, correction of little-endian rel32 decoding, final verification and summary.
- One streaming TSV pass per successful evidence run; the final result.txt was produced by the corrected single-pass script.

## scope

This verdict is static only. It makes no runtime claim and no object lifetime claim beyond the emitted instructions.
