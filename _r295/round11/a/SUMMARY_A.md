# R295 round11 card A summary: shared slot function bodies

Role exec, family hy4, model work/cn:hy4flash-free. Static only: no gamemd.exe launch, no whole-text detail disassembly, no invariant-file writes, no backticks in any output file. All numbers measured in one script run.

SLOT_BODY_VERDICT=H2

## Inputs and controls
- PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 (PASS).
- Corpus sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 lines (PASS).
- ImageBase 0x400000; .text 0x401000-0x7e038d; .rdata 0x7e1000-0x811074; .data 0x812000-0x87ebe4.
- 23 COL-prefixed seven-slot tables found in 0x7ee800..0x7eec00 (PASS, matches prior family count).
- Positive control: 0x401000 disassembled through the same per-window loop, 71 instructions to first ret, class CALL_HELPER (PASS).
- Negative control: 0x5d0611, a corpus instruction boundary in .text that is not any family slot and not a direct caller of any target; 18 instructions to first ret, class CALL_HELPER (PASS). It does not match the FIELD_ACCESSOR or COMPARISON_HELPER templates of the eight targets.
- All controls OK; CONTROLS_OK; DONE.

## Compact result table

Window bytes are the first 32 hex chars of the exact 256-byte window; full windows are in result_a.txt. First-ret counts are instruction counts, not byte counts. Slot positions are vt address and zero-based slot index. Caller count is exact E8 plus E9 from the corpus.

| address | bytes (first 128 bits) | first-ret insn count | slot positions | caller count | semantic class |
|---|---|---|---|---|---|
| 0x5d05f0 | 8b51048b4c24088b442404568b34ca | 10 | 0x7eeb54:6, 0x7eeb74:6 | 0 | FIELD_ACCESSOR |
| 0x5d0660 | 8b41048b4c24048b0488c204009090 | 4 | 0x7eeb34:6, 0x7eeb94:6 | 0 | FIELD_ACCESSOR |
| 0x5d06c0 | 8b41048b4c24048b0488c204009090 | 4 | 0x7eeb14:6, 0x7eebb4:6 | 0 | FIELD_ACCESSOR |
| 0x5d07e0 | 8b41048b4c24048b0488c204009090 | 4 | 0x7eea54:6, 0x7eeaf4:6 | 0 | FIELD_ACCESSOR |
| 0x5d07f0 | 8b4424045355568b5008578b7908 | 35 | 0x7eeb54:1, 0x7eeb74:1 | 0 | COMPARISON_HELPER |
| 0x5d0ae0 | 53568b7108578b7c24103b7708 | 26 | 0x7eeb34:1, 0x7eeb94:1 | 0 | COMPARISON_HELPER |
| 0x5d0d40 | 53568b7108578b7c24103b7708 | 26 | 0x7eeb14:1, 0x7eebb4:1 | 0 | COMPARISON_HELPER |
| 0x5d1460 | 53568b7108578b7c24103b7708 | 26 | 0x7eea54:1, 0x7eeaf4:1 | 0 | COMPARISON_HELPER |

## Discriminating evidence

Q1, body windows. Each target was read as an exact 256-byte window through the section table and disassembled with capstone 5.0.7 CS_MODE_32, detail=True set only inside the single-function loop. The loop stops at the first ret and never disassembles whole .text. Full instruction lines with addresses, mnemonics, operands, raw bytes, and typed operands are in result_a.txt under DISASM TARGET.

Four functions (0x5d0660, 0x5d06c0, 0x5d07e0, and the structurally identical 0x5d05f0) are short mov-based element accessors. Typical body is mov eax,[ecx+4]; mov ecx,[esp+4]; mov eax,[eax+ecx*4]; ret 4. 0x5d05f0 is a two-dword variant: it loads [ecx+4] as a base, indexes by [esp+8] times 8, copies both dwords to the destination in [esp+4], saves and restores esi, and returns 8. Its semantics are field/element copy, so it is FIELD_ACCESSOR under the refined rule; the earlier OTHER label in the first pass was caused by counting the paired push esi/pop esi as argument setup.

Four functions (0x5d07f0, 0x5d0ae0, 0x5d0d40, 0x5d1460) are comparison helpers. Their bodies begin with push-based register saves, load [ecx+8] and [arg+8] as counts, compare them, test for zero, walk parallel element arrays with a loop, call a helper, and finally set fields [this+0x10], [this+8], [this+0x0d]. The observed initial cmp/test pattern matches the comparison-helper discriminator. None contains a zero-dword store to this in the first basic block, so none is DESTRUCTOR_LIKE.

Q2, slot positions and RTTI. Each of the eight functions appears in exactly two of the 23 tables: one DynamicVectorClass and one VectorClass specialization of the same element type. The four accessor functions occupy slot 6 in their tables; the four comparison helpers occupy slot 1. Pairings are Point2D with 0x5d05f0 and 0x5d07f0, MSTextEntry with 0x5d0660 and 0x5d0ae0, MapSelection with 0x5d06c0 and 0x5d0d40, and MSSfxEntry with 0x5d07e0 and 0x5d1460. This is consistent with base-template helpers reused across DynamicVector and Vector siblings; it does not prove runtime identity or call frequency.

Q3, direct callers. The corpus scan is one streaming pass over all 1392706 lines, selecting only mnemonic call with opcode prefix e8 and mnemonic jmp with opcode prefix e9 whose printed target equals one of the eight addresses. All eight have e8_count=0 and e9_count=0 with empty caller lists. This is a measured absence of direct calls in the corpus, not a claim that functions are never invoked; vtable-indirect invocation would not appear as an E8/E9 target.

## Hypothesis evaluation

H1 is not supported: the bodies are not a uniform short mov/mov/mov/ret template across all eight. Four are short accessors and four are multi-instruction comparison helpers, with distinct first-ret counts of 10, 4, 4, 4, 35, 26, 26, and 26.

H2 is supported: the eight functions split into two clean semantic families that align with slot position and with DynamicVector/Vector RTTI sibling pairs. Slot 6 holds the short element accessors and slot 1 holds the comparison helpers, repeated across four element types.

H3 is not supported as a destructor interpretation: none of the eight has the destructor-like zero-dword store to this in the measured window. The negative control at 0x5d0611, which lies immediately after one accessor, does contain stores of zero to [esi+0x10] and a call, and classifies CALL_HELPER, so it is a useful contrasting body.

## Artifacts
- evidence_a.py sha256 ca311f664acf9b9721a4bdcde12c379bde45922f266e4a721f749bc3dbfc04ca
- result_a.txt sha256 1e9333e86726397b2221f1cfcde4cfc70dd6863ef2d1ea3cc4f707f423ca02ed, 246 lines, ends CONTROLS_OK then DONE
- SUMMARY_A.md this file

DONE
