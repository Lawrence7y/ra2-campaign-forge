# S375 R375 Card B — SUMMARY_B

## Verdict

**H3 (undecidable under the stated H1/H2 disjunction).**

Distinguishing sentence: 16/52 ret-first VAs have both a preceding ret within 64 bytes and a following ret within 64 bytes, but none of the four mid-instruction VAs is a push imm32 operand interior (one is a 0xc3 interior byte of a larger instruction, the other three are genuine instruction starts), so neither H1 nor H2 is supported and the byte windows do not separate them into one coherent class.

The ret-first VAs are not isolated single-byte stubs: 37/52 have their preceding 8 bytes all nop/int3 and 16/52 sit within 64 bytes of both a preceding and a following ret, which is a real boundary-tail signal. But H2's specific "push-immediate operand misread" component is false for all four mid VAs. A bounded 64KB backward scan plus a 64-byte local resync found no 0x68 imm32 operand covering any of them. Only 0x648340 is a genuine mid-instruction interior byte (offset 5 inside `0090909090c3` decoded from 0x64833b); 0x48db70 and 0x62d760 are exactly `c3 90...` ret-alignment tails, and 0x6291d0 is a genuine `mov eax,[0xac4914]` start. Hence the data supports "boundary tails exist" but not the push-immediate mechanism that would make H2 win, and not H1's push-immediate misread claim either.

## Artifacts

- `_r375/cardB/result.json` — full 52 per-VA ret rows, four mid-instruction rows, histograms, controls, invariants, verdict.
- `_r375/cardB/evidence.txt` — human-readable evidence dump.
- `_r375/cardB/s375_cardB_evidence.py` — single bounded pass that generated both artifacts.

## File hash and mapping

- `ra2bench/gamemd.exe` sha256: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- Image base 0x400000; `.text` virtual `[0x401000, 0x7e038d)`, raw pointer 0x1000; byte-verified `va - 0x400000` formula used throughout.

## Ret-first distance histograms

- Preceding ret: 0-8 = 5, 9-16 = 19, 17-32 = 0, 33-64 = 2, >64 = 26. Within 64: 26/52.
- Following ret: 0-8 = 0, 9-16 = 8, 17-32 = 6, 33-64 = 9, >64 = 29. Within 64: 23/52.
- Both within 64 bytes: 16/52.
- Preceding 8 bytes all nop/int3: 37/52.

## Four mid-instruction VAs

| VA | bytes16 | container instruction | offset inside | push imm32 interior |
|---|---|---|---|---|
| 0x48db70 | c3909090909090909090909090909090 | `ret` at 0x48db70 (`c3`) | 0 | no |
| 0x6291d0 | a11449ac005333dbc7051049ac0044f8 | `mov eax, dword ptr [0xac4914]` at 0x6291d0 (`a11449ac00`) | 0 | no |
| 0x62d760 | c3909090909090909090909090909090 | `ret` at 0x62d760 (`c3`) | 0 | no |
| 0x648340 | c3909090909090909090909090909090 | `add byte ptr [eax-0x3c6f6f70], dl` at 0x64833b (`0090909090c3`) | 5 | no |

Under the R374 full resynchronization (64KB chunks, 64-byte overlap, `disasm_lite`) none of the four is an instruction start, matching the R374 `not_at_start` count of 4. The local container above is recovered by a separate bounded 64-byte backward sweep; the two views differ because global chunk-linear sweep and local alignment can disagree on these nop-padded tails — that disagreement itself is part of why H1/H2 is not cleanly separable.

## Controls

Positive — all PASS:

- 0x48db70 bytes16 == `c3909090909090909090909090909090`
- 0x648340 bytes16 == `c3909090909090909090909090909090`
- 0x6291d0 bytes16 == `a11449ac005333dbc7051049ac0044f8`
- R374 `first_instruction` partition: `mov 220, push 7, ret 52, jmp 1`

Negative — all PASS:

- 0x7cbde4 bytes == `e833000000`, not in ret-first set
- 0xdeadbeef unmapped (outside `.text` virtual range)
- fabricated symbol `R375_FAKE_ENTRY_SYMBOL` has zero hits in `out/reverse/symbols.json`

## Invariants

All 13 invariants PASS in `result.json`, including file hash, byte-verified formula, 52 ret rows, R374 class partition, 4 mid rows, all positive/negative controls, histogram partitions, resync method/not-at-start count, and verdict check.

## Harness turn count

Actual harness turn count for this card: **12** (1 batched recon Bash, 1 structure-inspection Bash, 1 script write, 6 Bash/Edit verification-and-fix steps, 1 final summary write, plus this report). No gamemd.exe launch; no writes outside `_r375/cardB`.
