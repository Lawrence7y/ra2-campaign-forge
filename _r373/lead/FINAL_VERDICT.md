# R373 lead final verdict (independent recompute, 32/32 PASS)

## Game-code questions
1. Which static code routines reach the callback-registry consumer loop at 0x7cbe56 and the forward loop at 0x7cbede?
2. What static sources supply values appended through 0x7c970c / 0x7c978a into the dword registry based at 0xb78bc0 and ending at 0xb78bbc?

## Verdict
The consumer region is a shared, multi-caller function-shaped cluster. Eight exact E8 sites resolve by rel32 arithmetic to three helper entries: 0x7cbec1, 0x7cbeca and 0x7cbed3. The owner 0x7cbe1c has four upstream callers using zero/nonzero immediate flags, but static bytes alone do not determine runtime registry contents or call order. No vtable or object-model claim is made.

The append-site card's final verdict is H2: among 337 exact calls to 0x7c970c/0x7c978a, 296 push absolute VA code entries that all map to .text, four register-derived values trace to mov eax,0x7fff, and 37 remain unclassified. There are zero data-global or API-result argument sources. Treating the same immediates as RVAs maps only 94 values and provides no code evidence, so the VA interpretation is retained.

## Lead recompute
_r373/lead/lead_recompute.txt: 32 rows, 32 PASS, 0 FAIL. Checks include 8 call rel32 targets, 4 consumer anchor bytes, 4 owner call rel32 targets, 4 instruction-sequence controls, 2 classification-sum checks, verdict/allpass state, 4 register-source pairs, section-end rejection, 3 raw negative controls, and one fake-symbol control.

## Card accounting
- Task 2223: HY4-free executor, 80 requested / 36 actual turns (card-reported). Three invariants FAIL; its H3 conclusion is not accepted. Only its raw E8 candidates were used and independently recomputed.
- Task 2224: HY4-free executor, 80 requested; final artifacts report H2 with all invariants PASS. The wait_subagents CLI did not return a usable turn-count field before compaction, so no exact harness turn count is asserted here.

## Controls
No gamemd.exe launch, no whole-text detail disassembly, no dynamic inference, no gate/FACT_INDEX edits. Both dispatched sessions produced artifacts; no orphan forensics worker remained at closeout. The re-tool wait_subagents 2223 2224 wrapper was still open at compaction and will terminate with the parent session.
