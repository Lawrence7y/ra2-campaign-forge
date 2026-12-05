# EVIDENCE R356 - gamemd.exe static argument provenance and jump-table construct classes

## Question and distinguishing observation
Question A: do the 183 register-derived and one stack-derived argument forms at the 188 E8 calls to 0x7ca090 cluster into one repeated source pattern, or stay diffuse? Observation: one preceding-write row per site with normalized source pattern, distinct pattern count and top pattern frequency.
Question B: do the 12 real jump-table targets from bases 0x7ca0f0, 0x7ca16c and 0x7ca1d8, with 0x7ca1e8 as control base, resolve to one common construct or split into classes? Observation: per-target body window, enclosing region, IAT resolution and normalized construct signature.

## Verdicts
Card A task 2164: VERDICT H2. 188 calls split into immediate 4, register derived 183, stack derived 1, other 0. Across all 184 register and stack sites there are 53 distinct normalized patterns; the top pattern lea eax, [eax + esi*IMM + IMM] occurs 26 times, 14.2 percent of 183, well below the 60 percent H1 threshold. The single stack site at 0x7da295 uses push dword ptr [ebp + 0x14] with no prior write to that slot in the 16-row window, and its pattern is not shared with any register site. Second statistic: register-site source classes immediate 9, global 5, register 146, none 23.
Card B task 2165: VERDICT H2. Twelve targets lie in one ret-bounded region 0x7ca090..0x7ca226 but split into two construct signatures: DIRECT_E8_CALL at 0x7ca19c, 0x7ca1a4, 0x7ca1ac, 0x7ca1b4, 0x7ca1bc and 0x7ca1cf, and LOCAL_REGISTER_OR_STACK_ONLY at 0x7ca12c, 0x7ca150, 0x7ca194, 0x7ca1f0, 0x7ca1fc and 0x7ca210. Absolute global writes 0, vtable-style indirect calls 0, neither 12. The 0x7ca1e8 slot values are code bytes, not targets, consistent with R355.

## Anchors and hashes
Corpus insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 physical rows, parse failures 0.
PE gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, image base 0x400000, five sections.
Key bytes: call 0x42de3e e84dc23900; call 0x7da295 e8f6fdfeff; jmp table rows 0x7ca0c5 ff2495d8a17c00, 0x7ca0dd ff2485f0a07c00, 0x7ca0e4 ff248de8a17c00, 0x7ca0ec ff248d6ca17c00; slot 0x7ca0f8 2ca17c00 gives 0x7ca12c; slot 0x7ca180 9ca17c00 gives 0x7ca19c; control base 0x7ca1e8 true 4B value 0x5e08458b.

## Controls and recompute
Both execution cards report explicit positive and negative controls: hashes, row count, PE and TSV byte agreement, fake target 0x7ca091, site plus one, slot plus one and target plus one controls all pass. All six result files are LF only with zero CR and zero backticks.
Lead independent recompute at _r356/lead/lead_recompute.txt: 38 checks, 38 PASS, 0 FAIL. It re-streams the TSV once, re-parses the PE once, verifies all 188 call addresses and bytes against corpus and PE, all 184 preceding-write rows, pattern counts, the 12 target set against PE slot values and corpus rows, and the R355 control base 4B values. No orphan processes remain.
Cross-family audit task 2166 returned REJECT 4 of 9. Lead replay _r356/audit/lead_audit_recompute.txt passed 36 of 36 and adjudicated all five FAILs as auditor assertion-logic or wording issues, not evidence defects. The two cards stand.

## Hygiene
No gamemd.exe launch, no dynamic inference, no whole-text detail disassembly, no gate or FACT_INDEX edit, no shared ledger edit outside the four-piece append, CR invariants preserved.
