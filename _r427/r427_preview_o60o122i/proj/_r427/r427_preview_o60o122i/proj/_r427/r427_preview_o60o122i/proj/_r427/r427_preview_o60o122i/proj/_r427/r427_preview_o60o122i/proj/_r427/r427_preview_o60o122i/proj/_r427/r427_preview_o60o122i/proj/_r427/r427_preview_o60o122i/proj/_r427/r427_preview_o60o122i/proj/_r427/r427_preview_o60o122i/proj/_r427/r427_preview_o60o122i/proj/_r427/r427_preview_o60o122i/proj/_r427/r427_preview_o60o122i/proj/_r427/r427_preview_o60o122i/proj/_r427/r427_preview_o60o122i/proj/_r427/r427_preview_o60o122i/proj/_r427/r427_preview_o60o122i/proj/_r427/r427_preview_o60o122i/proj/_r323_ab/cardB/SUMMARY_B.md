# S323 R5B2 Card B Summary

Verdict: H1

Method: static only. One Python collector streamed insn.tsv exactly once, read bounded PE headers and slot dwords, and emitted result.txt once. gamemd.exe was not launched. No whole-text detail disassembly was used. No runtime execution-order claim or dynamic inference is made.

## Corpus and hashes

- TSV: /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv
  sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, expected match True
- PE: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
  sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, expected match True
- Symbols: /home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json
  sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688
- Physical lines 1392706, expected 1392706, parse failures 0
- PE machine 0x14c, optional magic 0x10b, sections 5, image base 0x400000, symbol classes 988

## Symbols fields used by the verdict

- vtable_va 007E4E78 -> class ?$DynamicVectorClass@H, vfunc_count 7, vfuncs 00477B10 00477C30 00477E10 00477840 00477F10 00477870 00477890
- vtable_va 007E4DB8 -> class ?$VectorClass@H, vfunc_count 7, vfuncs 00478630 00477C30 00477C70 00477D20 00477D50 00477D90 00477890
- Exact ordered list equality for 0x7e4e78: PE dwords equal symbol vfuncs, result True.

## Raw PE slot numbers

All slots below are dword values read from .rdata with image base 0x400000.

0x7e4e78, seven nonnull slots then zero:
  index 0  0x7e4e78 -> 0x477b10
  index 1  0x7e4e7c -> 0x477c30
  index 2  0x7e4e80 -> 0x477e10
  index 3  0x7e4e84 -> 0x477840
  index 4  0x7e4e88 -> 0x477f10
  index 5  0x7e4e8c -> 0x477870
  index 6  0x7e4e90 -> 0x477890
  index 7  0x7e4e94 -> 0x0 terminator

0x7e4db8, first seven slots match ?$VectorClass@H:
  index 0  0x7e4db8 -> 0x478630
  index 1  0x7e4dbc -> 0x477c30
  index 2  0x7e4dc0 -> 0x477c70
  index 3  0x7e4dc4 -> 0x477d20
  index 4  0x7e4dc8 -> 0x477d50
  index 5  0x7e4dcc -> 0x477d90
  index 6  0x7e4dd0 -> 0x477890
The enumeration continued past the class slot count because .rdata stores a contiguous vtable chain with COL pointers between tables. The first zero dword is at 0x7e4e94 after 55 nonzero dwords; the safe cap of 64 was not reached. Full 0x7e4db8 chain enumeration is in result.txt S2.

## Constructor anchors and PE bytes

- 0x477bf8 count 1: c706b84d7e00 mov dword ptr [esi], 0x7e4db8
- 0x477df3 count 1: c706784e7e00 mov dword ptr [esi], 0x7e4e78
- 0x477df9 count 1: c746140a000000 mov dword ptr [esi + 0x14], 0xa
- 0x477e00 count 1: c7461000000000 mov dword ptr [esi + 0x10], 0
Fake addresses 0x477df4, 0x477dfa and 0x477e01: zero rows and zero direct-call targets.
Strict constructor body 0x477da8..0x477e0a filtered rows: 0x477dcb writes 0x7e4db8, 0x477df3 writes 0x7e4e78, 0x477df9 writes 0xa to plus 0x14, 0x477e00 writes 0 to plus 0x10. Body 0x477bd9..0x477c0e filtered row: 0x477bf8 writes 0x7e4db8. This is a base-then-derived vtable write sequence with separate tail-field writes, as H1 states.

## Direct call cross references

For all seven 0x7e4e78 slot targets (0x477b10, 0x477c30, 0x477e10, 0x477840, 0x477f10, 0x477870, 0x477890), direct call count is 0 each. They are enumerated explicitly as ZERO_CALL in result.txt S5. Zero direct calls are consistent with virtual dispatch and do not contradict H1, which requires enumeration, not a nonzero count.

For the 0x7e4db8 chain, 0x477d20 has 74 direct calls (0x4773e3 through 0x712dfe), 0x478440 has 1 direct call (0x644fe1), and every other enumerated nonzero dword has 0 direct calls. All caller addresses, bytes and operands are listed in result.txt S5. Fake call targets total 0.

## Consumer body separation

Anchors 0x66fe06, 0x66fe0c and 0x66fe26 share nearest-ret bounds 0x66d527 to 0x671e8b. The body has 5069 rows and exactly two ret rows at those bounds. No 0x7e4e78 or 0x7e4db8 slot target and no constructor anchor lies in that interval: overlap_count 0.

## Controls

Positive controls, all True: TSV hash match, PE hash match, row count match, zero parse failures, each corrected anchor unique, seven nonnull slots at 0x7e4e78, symbols exact list equality, consumer bounds identical.
Negative controls, all True: fake address rows absent, fake call targets absent, no slot or anchor in consumer body, zero-call targets present and reported rather than assumed absent.
Hygiene: result.txt LF_ONLY True, CR_COUNT 0, BACKTICK_COUNT 0. evidence.py and this summary are LF only with zero CR and zero backticks.

## Turn count

Requested 80 turns, actual 10 turns to delivery including this summary (9 evidence turns before it). Delivered early because reproducible evidence was complete.
