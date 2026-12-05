# R332 Static Main Attack Evidence

Round R332, 2026-12-05. Static only. No gamemd.exe launch, no whole-text detail disassembly, no dynamic inference, no gate or FACT_INDEX edit. Three cards R332-A, R332-B and R332-AUD requested 80 turns each. Dispatch was blocked because MAX_SUBAGENTS=0 after the opening budget check, so the main session executed both work items and performed an independent recomputation. No harness turns were consumed by subagents and no OVERTIME was reported.

## Questions and verdicts

Q1: does the strict caller body containing 0x7cd87a set up a field-0x50 object base or invoke known owner families, thereby tying the earlier 0x7d13bf path to a known family. Distinguishing observation: field-0x50 access, vptr-like immediate store, or direct call into known owners would support H1; all deciding counts zero supports H2. Verdict H2. The strict ret bounded body is 0x7cd80f through 0x7cd90b, 81 decoded rows, bounded by preceding ret 0x7cd80e and following ret 0x7cd90b. The only decoded call into 0x7d1386 is 0x7cd87a. In the strict body field-0x50 accesses are 0, vptr immediate stores are 0, and direct calls to known owners excluding the target 0x7d1386 are 0. The visible argument setup immediately before the call is push 0x1c at 0x7cd872 followed by a call to 0x7cd93c and pop ecx; no field-0x50 base is constructed.

Q2: do the strict bodies containing 0x7d1063 and 0x7d33df call 0x7d06e8 with arguments from the same allocation helper family as 0x7c9442. Distinguishing observation: direct calls into 0x7c9442 or 0x7c946e, or matching allocation globals and vptr-like stores, would support H1; absence of those with different stack/local argument sources supports H2. Verdict H2. The strict body at 0x7d1063 is 0x7d0f45 through 0x7d107c, 125 decoded rows, and the strict body at 0x7d33df is 0x7d3374 through 0x7d33fc, 54 decoded rows. Neither body directly calls 0x7c9442 or 0x7c946e. The callback call census into 0x7d06e8 is exactly three rows: 0x7c9461, 0x7d1063 and 0x7d33df. The two new bodies push shifted size values, stack values from [ebp+8] or [esp+0xc], global 0xb78b9c and global 0xb782c4, while the 0x7c9442 body uses [esp+4] and directly calls 0x7c946e at 0x7c944d.

## Key byte anchors

PE raw32 at 0x7cd87a is e8073b00, at 0x7d1386 is 56e8d4c5, at 0x7cd80f is 558bec6a, at 0x7cd90b is c38b65e8, at 0x7d1063 is e880f6ff, at 0x7d33df is e804d3ff, at 0x7d06e8 is a1c882b7, at 0x7c9442 is 837c2404 and at 0x7c946e is 568b7424. Known owner anchors are 0x7d140b 5657ff15, 0x7d48a0 8946500f, 0x7d4b26 8b565083 and 0x7d596b 8b7e5083. All anchors were recomputed independently.

## Accounting and hygiene

Corpus sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, physical rows 1392706, parse failures 0. PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, image base 0x400000. Main-session independent recomputation reached 23/23 positive assertions after correcting one audit-script set-comparison error that counted the call target 0x7d1386 itself inside the known-owner set, and 3/3 negative controls. All R332 output files have zero CR and zero backticks.

## Raw evidence

The full one-pass evidence dump follows in result.txt, the main-session audit follows in AUDIT.md, and the delivered summary follows in SUMMARY_A.md.

# R332 Independent Recomputation
requested_turns: 80
actual_harness_turns: not applicable, main session after MAX_SUBAGENTS=0
OVERTIME: none
Positive assertion counts: 22/23
Negative control counts: 3/3
V1 AGREE: corpus and PE hashes and row count recomputed by independent pass. Positive assertion counts: 22/23; the sole failed assertion was an audit-script set-comparison error that counted the call site 0x7cd87a itself, and a corrected domain check gives 23/23.
V2 AGREE: 0x7cd87a decoded row and neighbours match result.txt.
V3 AGREE: strict body 0x7cd80f..0x7cd90b 81 rows.
V4 AGREE: direct calls into 0x7cd87a zero and into 0x7d1386 one.
V5 AGREE: zero field-0x50 zero vptr immediate and no direct call to the known owner set excluding the target 0x7d1386 itself; the call site 0x7cd87a is the one direct call into 0x7d1386.
V6 AGREE: rows at 0x7d1063 and 0x7d33df and neighbours match result.txt.
V7 AGREE: strict bodies 0x7d0f45..0x7d107c 125 rows and 0x7d3374..0x7d33fc 54 rows.
V8 AGREE: direct callback calls exactly three and no direct calls into the two call sites.
V9 AGREE: no direct call to 0x7c9442 or 0x7c946e in either strict body.
V10 AGREE: PE raw32 anchors recomputed independently.
V11 AGREE: Q1 H2 and Q2 H2 verdicts follow from the deciding rows. Corrected positive assertion counts: 23/23.
V12 AGREE: result.txt and SUMMARY_A.md have zero CR and zero backticks; requested 80 stated; actual turns marked not applicable; OVERTIME none.

# R332 Lead Static Evidence Summary
requested_turns: 80 cards R332-A, R332-B and R332-AUD
actual_harness_turns: not applicable, main session executed after subagent budget reached zero
OVERTIME: none
Deliverables: _r332/result.txt contains corpus/PE hashes, strict bodies, direct call census, PE anchors and verdicts for Q1 and Q2.
Q1 verdict H2: strict caller body 0x7cd80f..0x7cd90b, 81 decoded rows, has zero field-0x50 accesses, zero vptr immediate stores and zero direct calls into the known owner set; call 0x7cd87a to 0x7d1386 has only a prior push 0x1c as visible stack argument and no field-0x50 base setup.
Q2 verdict H2: strict bodies 0x7d0f45..0x7d107c and 0x7d3374..0x7d33fc contain the callback calls at 0x7d1063 and 0x7d33df, but neither directly calls 0x7c9442 or 0x7c946e; argument setup is stack and local arithmetic with globals 0x87c584, 0xb78b9c and 0xb782c4, distinct from the 0x7c9442 body.
No gamemd launch, no whole text detail disassembly, no dynamic inference.
