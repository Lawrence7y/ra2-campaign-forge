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
