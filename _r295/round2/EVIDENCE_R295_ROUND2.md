# R295 round-two evidence: vtable slot dispatch and container caller/callback forensics

Baseline: PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476; corpus _r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 lines. Static-only; gamemd.exe was not launched.

## Questions and discriminating observations

Q1: are 0x7ee350 slot offsets consumed by register-indirect dispatch, and can the vtable write be tied to a specific object offset? Discriminator: per-slot offset call/jmp counts, the decoded displacement of the only immediate write of 0x007ee350, and the base register at matching indirect sites.
Q2: what are the upper callers of proven container entries 0x5d7e50/0x5d7590, and is registered callback 0x5d5b20 dispatched via the four container globals? Discriminator: direct E8/E9 caller sets, absolute-global indirect call/jmp operands, and literal/LE byte-form occurrences of 0x5d5b20.

## Q1 results (A, card task 1420)

- 24 dwords at 0x7ee350 dumped; slot0 = 0x005c5990 (.text), 24/24 byte match of the 0x5c5990 instruction body.
- The sole immediate installation write is at 0x5c1530: c70650e37e00 mov dword ptr [esi], 0x7ee350. In 32-bit ModRM mod=00 rm=110, this is [esi] with displacement 0x0; enclosing function window has preceding ret 0x5c1465 and following ret 0x5c163c.
- Across slot offsets 0x0..0x5c there are 10998 indirect calls and 26 indirect jmps; all 24 offsets have hits. Offset 0x0 has 817 indirect calls; exactly 1 of them uses esi as base, at 0x7ac571 (ff16 call [esi]).
- Literal-offset criterion yields MATCH only for offset 0x0 (write displacement 0x0). H1 (slots only installed, never dispatched) is refuted at the displacement level. Object-identity tie is NOT established: the unique esi-based call at 0x7ac571 is a list-node destructor callback context, not a proven 0x7ee350 object vptr.
- Control correction: the card predicted zero indirect calls at offset 0xf0; measured 27 real call [reg+0xf0] lines outside the 24-slot range. Recorded as CONTROL_NOTE, does not affect verdict.
- All 9 card assertions PASS; output _r295/round2/a/cardA.txt, 218 lines LF-only.

## Q2 results (B, card task 1421)

- Direct E8/E9 edges to 0x5d7e50: 1, caller 0x6be0eb. To 0x5d7590: 6, callers 0x5d7d5a, 0x5d7d86, 0x5d7db2, 0x5d7dde, 0x5d7e0a, 0x5d7e36. Distinct caller counts 1 and 6; asymmetry is real.
- No indirect call/jmp whose operand is an absolute dword ptr at 0xabfda0/0xa4/0xb0/0xb4: 0 sites. Fabricated global 0xabfdfc: 0 sites.
- Literal 005d5b20 as corpus operand text: 0 lines. Little-endian byte form 205b5d00: 17 lines, all push instructions, including the previously proven registration push at 0x5d7d0d.
- No caller of either entry has global-immediate argument setup within the 16-instruction window (0 of 7). Body byte matches 24/24 for both entries.
- Verdict: H2 (multi-caller entries plus callback dispatch via four-global head) refuted; the callback-consumption clause of H1 holds with zero indirect sites, while its narrow-caller clause holds for only 1 of 2 entries. Correct reading: asymmetric entry edges plus zero static callback dispatch.
- All 7 card assertions PASS; output _r295/round2/b/cardB.txt, 330 lines LF-only.
- Label correction carried forward: cardB phrase "80 mov-immediate writes" is mislabeled. Under memory-syntax convention: 80 mov rows referencing a global in any operand position = 60 stores (17 immediate, 43 register) + 20 loads; plus 10 mov rows that load the global address into a register. The H2 refutation does not depend on this count.

## Cross-family audit and lead recomputation

- Deepseek audit task 1422 (32 turns, 403 s, no OVERTIME): 10/10 claims reproduce numerically; B5 flagged LABEL_DEFECT. Artifacts _r295/round2/audit/audit.py, audit.txt, AUDIT_R295_ROUND2.md; 9/9 self-tests PASS with positive and negative controls.
- Lead wrote _r295/round2/lead_recalc.py; single synchronous run _r295/round2/lead_recalc.txt reproduces all 9 groups: hashes/lines, slot0 and write decode, 817 offset-0 calls with sole esi site 0x7ac571, 10998/26 totals, 0x4012ef control, both caller sets, zero global indirect dispatch, 17 LE push lines, both 24/24 body matches, and B5 classification 80 rows = 17 immediate writes + 43 register stores + 20 loads (excluding 10 register-loaded-address rows). Lead achieved LEAD_RECALC_ALL_PASS after correcting three script-side parsing mismatches (slot-hit scope, operand regex width, and memory-syntax scope); no card or audit conclusion changed.
- Measurement traps documented by the audit and confirmed by lead: 32-bit mod=00 rm=110 means [esi] without disp32; capstone prints small displacements in decimal; scaled-index operands must not be treated as plain [reg+disp].

## Scope and exclusions

No dynamic work. Runtime object identity, container values, and 3805 register call/jmp landing points remain win-main tasks. FACT_INDEX/check_disc/V657 were not modified. No orphan processes at closeout.
